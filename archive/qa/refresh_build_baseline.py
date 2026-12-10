"""Offline deterministic build-default generator; --check is the only network mode."""

import argparse
import datetime as dt
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import stat
import tempfile
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

SOURCE = 'https://www.veeam.com/kb2680'
MAX_BYTES = 2 * 1024 * 1024
HEADERS = ('Version', 'Build Number', 'Release Date', 'Release Notes')
BUILD = re.compile(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\Z')
LABEL = re.compile(r'Veeam Backup & Replication (\d+\.\d+(?:\.\d+)?(?:\.\d+)?)(?:\s+P\d+)?\Z')
BASELINE = 'pack/catalog/build-baseline.json'
DEFAULTS = ('pack/maester-pack.json', 'pack/tests/Test.MP.VBR.1001.ps1', 'pack/helpers/30.Controls.ps1',
            'pack/docs/baseline.md', 'pack/tests/Test.MP.VBR.1001.md')


def build_parts(value):
    if not isinstance(value, str) or not BUILD.fullmatch(value):
        raise ValueError('Invalid four-part build')
    numbers = tuple(int(part) for part in value.split('.'))
    if any(part > 2147483647 for part in numbers):
        raise ValueError('Build component out of range')
    return numbers


def version(value):
    numbers = build_parts(value)
    if numbers[:2] != (13, 1):
        raise ValueError('Build outside supported 13.1 family')
    return numbers


def date(value):
    if not isinstance(value, str) or not re.fullmatch(r'\d{4}-\d{2}-\d{2}', value):
        raise ValueError('Invalid ISO date')
    parsed = dt.date.fromisoformat(value)
    if parsed > dt.datetime.now(dt.timezone.utc).date():
        raise ValueError('Future release/check date')
    return parsed


def safe_url(url):
    parts = urlsplit(url)
    if (parts.scheme != 'https' or parts.hostname != 'www.veeam.com' or
            parts.netloc != 'www.veeam.com' or parts.path != '/kb2680' or
            parts.query or parts.fragment or parts.username or parts.password or parts.port):
        raise ValueError('Unapproved KB URL or redirect')


class SameOriginRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        safe_url(newurl)
        return super().redirect_request(request, fp, code, msg, headers, newurl)


def fetch():
    safe_url(SOURCE)
    with build_opener(SameOriginRedirect()).open(Request(SOURCE, headers={'Accept': 'text/html'}), timeout=30) as response:
        safe_url(response.url)
        if response.headers.get_content_type() != 'text/html':
            raise ValueError('Unexpected KB content type')
        body = response.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise ValueError('KB response too large')
    return body.decode('utf-8', errors='strict')


class Tables(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tables = []
        self.table = None
        self.row = None
        self.cell = None
        self.depth = 0

    def handle_starttag(self, tag, attrs):
        if tag == 'table':
            if self.table is None:
                self.table = []
                self.depth = 1
            else:
                self.depth += 1
        elif self.table is not None and self.depth == 1:
            if tag == 'tr':
                self.row = []
            elif tag in ('td', 'th') and self.row is not None:
                self.cell = [tag, []]

    def handle_data(self, data):
        if self.cell is not None:
            self.cell[1].append(data)

    def handle_endtag(self, tag):
        if self.table is None:
            return
        if tag in ('td', 'th') and self.cell is not None:
            kind, text = self.cell
            self.row.append((kind, ' '.join(''.join(text).split())))
            self.cell = None
        elif tag == 'tr' and self.row is not None:
            self.table.append(self.row)
            self.row = None
        elif tag == 'table':
            self.depth -= 1
            if self.depth == 0:
                self.tables.append(self.table)
                self.table = None


def parse(html, qualified_families=('13.1',)):
    qualified_families = set(qualified_families)
    if '13.1' not in qualified_families or not qualified_families.issubset({'13.1', '13.2'}):
        raise ValueError('Unexpected qualified product families')
    if len(html.encode('utf-8')) > MAX_BYTES:
        raise ValueError('KB response too large')
    parser = Tables()
    parser.feed(html)
    matches = []
    for table in parser.tables:
        for index, row in enumerate(table):
            if tuple(text for _, text in row) == HEADERS:
                matches.append((table, index))
    if len(matches) != 1:
        raise ValueError('Expected exactly one KB build table')
    table, start = matches[0]
    releases = {}
    observed = {}
    newer = set()
    section = False
    for row in table[start + 1:]:
        cells = [text for _, text in row]
        if len(cells) == 1 and re.fullmatch(r'Veeam Backup & Replication \d+ Releases', cells[0]):
            section_major = int(cells[0].split(' ')[-2])
            if section_major > 13:
                newer.add(str(section_major))
            section = cells[0] == 'Veeam Backup & Replication 13 Releases'
            continue
        if not section:
            continue
        if len(cells) != 4:
            if cells and cells[0].startswith('Veeam Backup & Replication '):
                raise ValueError('Malformed product build row')
            continue
        label = LABEL.fullmatch(cells[0])
        if not label:
            # The real 13-release table includes the 13.0 appliance, whose label
            # has deployment text rather than a dotted product version. It is
            # not a candidate for this Windows/VBR 13.1 baseline.
            other = BUILD.fullmatch(cells[1])
            if other and tuple(int(part) for part in cells[1].split('.')[:2]) < (13, 1):
                continue
            if cells[0].startswith('Veeam Backup & Replication '):
                raise ValueError('Unrecognized product build row')
            continue
        family = label.group(1).split('.')[:2]
        family_name = '.'.join(family)
        if family_name not in qualified_families:
            if all(part.isdecimal() for part in family) and tuple(map(int, family)) > (13, 1):
                newer.add('.'.join(family))
            continue
        numbers = build_parts(cells[1])
        label_parts = tuple(int(part) for part in label.group(1).split('.'))
        if numbers[:len(label_parts)] != label_parts or (len(label_parts) == 2 and numbers[2] != 0):
            raise ValueError('Product label/build mismatch')
        released = date(cells[2]).isoformat()
        if cells[1] in observed and observed[cells[1]] != released:
            raise ValueError('Conflicting dates for build')
        observed[cells[1]] = released
        if family_name != '13.1':
            # Already-qualified families are valid table context, not 13.1 candidates.
            continue
        releases[cells[1]] = released
    if newer:
        raise ValueError('Newer product family requires manual qualification: ' + ','.join(sorted(newer)))
    if not releases:
        raise ValueError('No qualifying 13.1 builds')
    latest = max(releases, key=version)
    return latest, releases[latest]


def baseline(root):
    data = json.loads((root / BASELINE).read_text(encoding='utf-8'))
    required={'Family', 'MinimumVersion', 'Source', 'ReleaseDate', 'CheckedDate'}
    if (not required.issubset(data) or set(data)-required-{'SupportedFamilies'} or
            data['Family'] != '13.1' or data['Source'] != SOURCE):
        raise ValueError('Unexpected baseline metadata')
    if 'SupportedFamilies' in data:
        families=data['SupportedFamilies']
        if not isinstance(families,list) or len(families)!=2 or {f.get('Family') for f in families if isinstance(f,dict)}!={'13.1','13.2'}:
            raise ValueError('Unexpected supported families')
        for family in families:
            if (not {'Family','MinimumVersion','ApiRevision'}.issubset(family) or
                set(family)-{'Family','MinimumVersion','ApiRevision','Source','ReleaseDate','CheckedDate'}):
                raise ValueError('Unexpected supported family metadata')
            value=family['MinimumVersion']
            if not isinstance(value,str) or not re.fullmatch(r'\d+\.\d+\.\d+\.\d+',value):
                raise ValueError('Invalid family minimum')
            minimum=tuple(int(part) for part in value.split('.'))
            expected_minor=1 if family['Family']=='13.1' else 2
            if minimum[:2]!=(13,expected_minor) or family['ApiRevision']!=('1.3-rev2' if expected_minor==1 else '1.3-rev3'):
                raise ValueError('Unsupported family/revision pair')
    version(data['MinimumVersion'])
    if date(data['ReleaseDate']) > date(data['CheckedDate']):
        raise ValueError('Release date follows checked date')
    return data


def substitutions(old, new):
    quoted = lambda v: re.escape(v)
    return {
        'pack/maester-pack.json': [(r'("Version": "\d+\.\d+\.)(\d+)(")', None),
                              (r'("VBR\.MinimumServerBuild": \{"Type":"string","Default":")' + quoted(old) + r'(",)', new)],
        'pack/tests/Test.MP.VBR.1001.ps1': [(r"(\$MinimumServerBuild = ')" + quoted(old) + r"(')", new)],
        'pack/helpers/30.Controls.ps1': [(r"(\[version\]\$MinimumVersion = ')" + quoted(old) + r"(')", new),
                                    (r"(MinimumVersion = \[version\]')" + quoted(old) + r"(')", new)],
        'pack/docs/baseline.md': [(r'(\| MinimumServerBuild \| )' + quoted(old) + r'( \|)', new)],
        'pack/tests/Test.MP.VBR.1001.md': [(r'(The pack default is \*\*)' + quoted(old) + r'(\*\*)', new)],
    }


def prepare(root, candidate=None, release_date=None):
    current = baseline(root)
    old = current['MinimumVersion']
    files = {}
    rules = substitutions(old, candidate or old)
    for name, replacements in rules.items():
        content = (root / name).read_text(encoding='utf-8')
        for pattern, replacement in replacements:
            if replacement is None:
                matches = list(re.finditer(pattern, content))
                if len(matches) != 1:
                    raise ValueError('Pack version missing or ambiguous')
                if candidate is not None:
                    patch = int(matches[0].group(2)) + 1
                    content = content[:matches[0].start(2)] + str(patch) + content[matches[0].end(2):]
            else:
                content, count = re.subn(pattern, lambda m: m.group(1) + replacement + m.group(2), content)
                if count != 1:
                    raise ValueError('Default missing or ambiguous: ' + name)
        files[name] = content
        if name.endswith('.json'):
            json.loads(content)  # Validate the complete document before any write.
    if candidate is None:
        return current, files
    if version(candidate) <= version(old):
        raise ValueError('Candidate must be newer')
    if date(release_date) < date(current['ReleaseDate']):
        raise ValueError('Candidate release predates stored baseline')
    updated = dict(current, MinimumVersion=candidate, ReleaseDate=release_date,
                   CheckedDate=dt.datetime.now(dt.timezone.utc).date().isoformat())
    files[BASELINE] = json.dumps(updated, indent=2) + '\n'
    return current, files


def apply(root, candidate, released):
    _, files = prepare(root, candidate, released)
    staged = {}
    original = {}
    replaced = []
    try:
        for name, text in files.items():
            path = root / name
            original[name] = path.read_bytes()
            fd, tmp = tempfile.mkstemp(prefix='.build-baseline-', dir=path.parent)
            staged[name] = tmp
            os.fchmod(fd, stat.S_IMODE(path.stat().st_mode))
            with os.fdopen(fd, 'wb') as stream:
                stream.write(text.encode('utf-8'))
        for name, tmp in staged.items():
            os.replace(tmp, root / name)
            replaced.append(name)
    except Exception:
        for name in reversed(replaced):
            (root / name).write_bytes(original[name])
        raise
    finally:
        for tmp in staged.values():
            if os.path.exists(tmp):
                os.unlink(tmp)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[2])
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument('--check', action='store_true')
    mode.add_argument('--apply', type=Path, metavar='PROPOSAL_JSON')
    args = cli.parse_args()
    root = args.root.resolve()
    current, _ = prepare(root)
    if args.check:
        qualified = {current['Family'], *(entry['Family'] for entry in current.get('SupportedFamilies', []))}
        candidate, released = parse(fetch(), qualified_families=qualified)
        if version(candidate) < version(current['MinimumVersion']):
            raise ValueError('KB latest build is below stored baseline')
        if candidate == current['MinimumVersion']:
            return
        if date(released) < date(current['ReleaseDate']):
            raise ValueError('KB candidate release predates stored baseline')
        proposal = {'Family': '13.1', 'MinimumVersion': candidate, 'ReleaseDate': released}
        print(json.dumps(proposal, sort_keys=True))
        return
    raw = args.apply.read_bytes()
    if len(raw) > 8192:
        raise ValueError('Proposal too large')
    proposal = json.loads(raw)
    if not isinstance(proposal, dict) or set(proposal) != {'Family', 'MinimumVersion', 'ReleaseDate'} or proposal['Family'] != '13.1':
        raise ValueError('Invalid proposal shape')
    apply(root, proposal['MinimumVersion'], proposal['ReleaseDate'])


if __name__ == '__main__':
    main()
