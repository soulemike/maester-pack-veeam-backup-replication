import importlib.util
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('refresh_build_baseline', ROOT / 'archive/qa/refresh_build_baseline.py')
refresh = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = refresh
spec.loader.exec_module(refresh)


def table(rows):
    return '<table><tr><th>Version</th><th>Build Number</th><th>Release Date</th><th>Release Notes</th></tr>' + ''.join(
        '<tr>' + ''.join('<td>' + cell + '</td>' for cell in row) + '</tr>' for row in rows) + '</table>'


SECTION = ['Veeam Backup & Replication 13 Releases']
CURRENT = ['Veeam Backup & Replication 13.1.2', '13.1.2.57', '2026-10-27', 'KB4738']
QUALIFIED_132 = ['Veeam Backup & Replication 13.2.0', '13.2.0.193', '2026-12-01', 'KB4738']


class BuildRefreshTests(unittest.TestCase):
    def test_offline_defaults_consistent(self):
        baseline, _ = refresh.prepare(ROOT)
        self.assertEqual(baseline['Family'], '13.1')
        self.assertEqual(refresh.version(baseline['MinimumVersion'])[:2], (13, 1))

    def test_realistic_table_and_duplicates(self):
        content = table([SECTION, CURRENT, CURRENT,
                          ['Veeam Backup & Replication 13.1.1', '13.1.1.18', '2026-08-01', 'KB'],
                          ['Veeam Backup & Replication 13.1.0', '13.1.0.411', '2026-01-01', 'KB'],
                          ['Veeam Backup & Replication 13 Veeam Software Appliance', '13.0.0.4967', '2025-09-03', 'HTML']])
        self.assertEqual(refresh.parse(content), ('13.1.2.57', '2026-10-27'))

    def test_unrecognized_absent_conflict_and_new_family_fail(self):
        cases = [[], [SECTION, ['Veeam Backup & Replication 13.1.2', '13.1.2.57', 'bad', 'KB']],
                 [SECTION, CURRENT, [*CURRENT[:2], '2026-10-28', 'KB']],
                 [SECTION, CURRENT, ['Veeam Backup & Replication 13.2.0', '13.2.0.1', '2026-10-28', 'KB']],
                 [SECTION, ['Veeam Backup & Replication 13.1.2', '13.1.2.56', '2026-10-27', 'KB'],
                  ['Veeam Backup & Replication 13.1.2', '13.1.2.57', '2026-10-27', 'KB']],
                 [SECTION, ['Veeam Backup & Replication 13.1.3', '13.1.2.58', '2026-10-27', 'KB']]]
        for rows in cases[:4] + cases[5:]:
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                refresh.parse(table(rows))
        self.assertEqual(refresh.parse(table(cases[4])), ('13.1.2.57', '2026-10-27'))

    def test_reject_oversize_bad_versions_and_redirects(self):
        with self.assertRaises(ValueError):
            refresh.parse('x' * (refresh.MAX_BYTES + 1))
        for value in ('0.0.0.0', '13.1.0', '13.1.2.999999999999999999999', '13.2.0.1'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                refresh.version(value)
        for url in ('http://www.veeam.com/kb2680', 'https://www.veeam.com.evil/kb2680',
                    'https://user@www.veeam.com/kb2680', 'https://www.veeam.com:443/kb2680',
                    'https://www.veeam.com/kb2680?x=1', 'https://www.veeam.com/kb2680#part'):
            with self.subTest(url=url), self.assertRaises(ValueError):
                refresh.safe_url(url)
        with self.assertRaises(ValueError):
            refresh.SameOriginRedirect().redirect_request(None, None, 302, '', {}, 'https://evil.example/kb2680')

    def test_qualified_132_is_context_not_a_131_update_candidate(self):
        current = refresh.baseline(ROOT)
        qualified = {current['Family'], *(entry['Family'] for entry in current['SupportedFamilies'])}
        html = table([SECTION, QUALIFIED_132, CURRENT])
        self.assertEqual(refresh.parse(html, qualified), ('13.1.2.57', '2026-10-27'))
        with self.assertRaisesRegex(ValueError, 'manual qualification'):
            refresh.parse(html)
        with self.assertRaisesRegex(ValueError, 'No qualifying 13.1'):
            refresh.parse(table([SECTION, QUALIFIED_132]), qualified)
        with self.assertRaisesRegex(ValueError, 'outside supported 13.1'):
            refresh.version('13.2.0.193')

    def test_unqualified_families_and_malformed_qualified_rows_still_fail_closed(self):
        qualified = {'13.1', '13.2'}
        for row in (
            ['Veeam Backup & Replication 13.3.0', '13.3.0.1', '2026-12-01', 'KB'],
            ['Veeam Backup & Replication 14 Releases'],
            [QUALIFIED_132[0], '14.0.0.1', QUALIFIED_132[2], 'KB'],
            [QUALIFIED_132[0], 'not-a-build', QUALIFIED_132[2], 'KB'],
            [*QUALIFIED_132[:2], 'bad-date', 'KB'],
        ):
            with self.subTest(row=row), self.assertRaises(ValueError):
                refresh.parse(table([SECTION, CURRENT, row]), qualified)
        with self.assertRaisesRegex(ValueError, 'Conflicting dates'):
            refresh.parse(table([SECTION, CURRENT, QUALIFIED_132,
                                 [*QUALIFIED_132[:2], '2026-12-02', 'KB']]), qualified)
        with self.assertRaisesRegex(ValueError, 'Unexpected qualified'):
            refresh.parse(table([SECTION, CURRENT]), {'13.1', '13.2', '13.3'})

    def test_check_uses_reviewed_qualification_without_writing_defaults(self):
        names = (*refresh.DEFAULTS, refresh.BASELINE)
        before = {name: (ROOT / name).read_bytes() for name in names}
        stored = refresh.baseline(ROOT)
        current_row = ['Veeam Backup & Replication ' + '.'.join(stored['MinimumVersion'].split('.')[:3]),
                       stored['MinimumVersion'], stored['ReleaseDate'], 'KB']
        with patch.object(sys, 'argv', ['refresh_build_baseline.py', '--root', str(ROOT), '--check']), \
                patch.object(refresh, 'fetch', return_value=table([SECTION, QUALIFIED_132, current_row])), \
                patch('builtins.print') as output:
            refresh.main()
        output.assert_not_called()
        self.assertEqual({name: (ROOT / name).read_bytes() for name in names}, before)

    def test_lower_equal_and_higher_do_not_write_on_failed_preflight(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in (*refresh.DEFAULTS, refresh.BASELINE):
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / name, root / name)
            before = {name: (root / name).read_bytes() for name in (*refresh.DEFAULTS, refresh.BASELINE)}
            current = refresh.baseline(root)
            old = current['MinimumVersion']
            values = list(refresh.version(old))
            values[3] += 1
            candidate = '.'.join(map(str, values))
            pack = json.loads(before['pack/maester-pack.json'])
            parts = pack['Version'].split('.')
            expected_pack = '.'.join(parts[:2] + [str(int(parts[2])+1)])
            refresh.prepare(root)
            for rejected in ('13.1.0.0', old):
                with self.assertRaises(ValueError):
                    refresh.apply(root, rejected, current['ReleaseDate'])
            (root / 'pack/tests/Test.MP.VBR.1001.ps1').write_text('unexpected')
            with self.assertRaises(ValueError):
                refresh.apply(root, candidate, current['ReleaseDate'])
            self.assertEqual((root / refresh.BASELINE).read_bytes(), before[refresh.BASELINE])
            (root / 'pack/tests/Test.MP.VBR.1001.ps1').write_bytes(before['pack/tests/Test.MP.VBR.1001.ps1'])
            refresh.apply(root, candidate, current['ReleaseDate'])
            self.assertEqual(refresh.baseline(root)['MinimumVersion'], candidate)
            self.assertEqual(next(f for f in refresh.baseline(root)['SupportedFamilies'] if f['Family'] == '13.2'),
                             next(f for f in current['SupportedFamilies'] if f['Family'] == '13.2'))
            self.assertEqual(json.loads((root / 'pack/maester-pack.json').read_text())['Version'], expected_pack)
            refresh.prepare(root)
            updated = refresh.baseline(root)
            current_row = ['Veeam Backup & Replication ' + '.'.join(candidate.split('.')[:3]),
                           candidate, updated['ReleaseDate'], 'KB']
            after = {name: (root / name).read_bytes() for name in (*refresh.DEFAULTS, refresh.BASELINE)}
            with patch.object(sys, 'argv', ['refresh_build_baseline.py', '--root', str(root), '--check']), \
                    patch.object(refresh, 'fetch', return_value=table([SECTION, QUALIFIED_132, current_row])), \
                    patch('builtins.print') as output:
                refresh.main()
            output.assert_not_called()
            self.assertEqual({name: (root / name).read_bytes() for name in after}, after)


if __name__ == '__main__':
    unittest.main()
