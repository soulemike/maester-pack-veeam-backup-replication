"""Offline checks for the published pack banner and connection examples."""
import json
import pathlib
import re
import struct
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[3]
PACK = ROOT / 'pack'


def active_example_lines(example):
    """Ignore full-line comments in these simple connection examples only."""
    return '\n'.join(line for line in example.splitlines()
                     if not line.lstrip().startswith('#'))


def normalize_readme_presentation(text):
    """Ignore known banner/demo blocks and this repository's documentation URL forms."""
    text = text.replace('(https://github.com/soulemike/maester-pack-veeam-backup-replication/blob/main/pack/docs/', '(docs/')
    text = text.replace('(pack/docs/', '(docs/')
    text = text.replace('(pack/assets/', '(assets/')
    text = re.sub(r'(?m)^!\[[^\]\n]*\]\(assets/banner\.png\)\n\n', '', text)
    text = re.sub(r'(?m)^(?:## Demo Recording\n\n)?!\[Demo\]\(\./mp\.vbr\.gif\)\n\n', '', text)
    return text


class PackPresentationTests(unittest.TestCase):
    def test_manifest_registers_a_supported_banner(self):
        manifest = json.loads((PACK / 'maester-pack.json').read_text())
        self.assertEqual(manifest['Banner'], 'assets/banner.png')
        image = (PACK / manifest['Banner']).read_bytes()
        self.assertEqual(image[:8], b'\x89PNG\r\n\x1a\n')
        self.assertEqual(struct.unpack('>II', image[16:24]), (1200, 630))
        self.assertLessEqual(len(image), 1_000_000)

    def test_readmes_match_except_demo_and_relative_links(self):
        root = (ROOT / 'README.md').read_text()
        pack = (PACK / 'README.md').read_text()
        self.assertEqual(normalize_readme_presentation(root), normalize_readme_presentation(pack))

    def test_readme_comparison_allows_optional_banner_and_separate_demo_section(self):
        content = '# Checks\n\n## Quickstart\n\nInstall and run.\n\n'
        root = content + '## Demo Recording\n\n![Demo](./mp.vbr.gif)\n\n[Setup](pack/docs/setup.md)\n'
        pack = content.replace('# Checks\n\n', '# Checks\n\n![Banner](assets/banner.png)\n\n') + '[Setup](docs/setup.md)\n'
        self.assertEqual(normalize_readme_presentation(root), normalize_readme_presentation(pack))

    def test_readme_comparison_still_detects_content_and_unrelated_image_drift(self):
        content = '# Checks\n\n## Quickstart\n\nInstall and run.\n'
        self.assertNotEqual(normalize_readme_presentation(content),
                            normalize_readme_presentation(content.replace('Install and run.', 'Different instructions.')))
        self.assertNotEqual(normalize_readme_presentation(content),
                            normalize_readme_presentation(content + '\n![Screenshot](assets/other.png)\n'))

    def test_pack_readme_documentation_links_work_outside_github(self):
        text = (PACK / 'README.md').read_text()
        links = re.findall(r'\]\(([^)]+)\)', text)
        doc_links = [link for link in links if '/docs/' in link or link.startswith('docs/')]
        self.assertEqual(len(doc_links), 7)
        self.assertEqual(sum(link.endswith('/pqc-readiness.md') for link in doc_links), 1)
        self.assertEqual(sum(link.endswith('/environment-summary.md') for link in doc_links), 1)
        prefix = 'https://github.com/soulemike/maester-pack-veeam-backup-replication/blob/main/pack/docs/'
        for link in doc_links:
            with self.subTest(link=link):
                self.assertTrue(link.startswith(prefix))
                relative = link.removeprefix(prefix).split('#', 1)[0]
                self.assertTrue((PACK / 'docs' / relative).is_file())
        root_link = '[Setup](pack/docs/setup.md)\n'
        published_link = '[Setup](' + prefix + 'setup.md)\n'
        self.assertEqual(normalize_readme_presentation(root_link), normalize_readme_presentation(published_link))

    def test_primary_examples_match_the_maester_guide(self):
        guide = json.loads((PACK / 'maester-pack.guide.json').read_text())
        command = guide['Connect']['Steps'][0]['Command']
        self.assertNotIn('Profile =', active_example_lines(command))
        self.assertNotIn('AllowAdministrator', command)
        intro = (ROOT / 'README.md').read_text().split('\n\n')[1]
        self.assertEqual(guide['Summary'], ' '.join(intro.split()).replace('**', ''))
        for path in (ROOT / 'README.md', PACK / 'README.md', PACK / 'docs/setup.md'):
            with self.subTest(path=path.relative_to(ROOT)):
                text = path.read_text()
                prose = ' '.join(text.split())
                self.assertIn(guide['Connect']['Steps'][0]['Text'], prose)
                block = re.findall(r'```powershell\n(.*?)```', text, re.S)[0]
                self.assertIn(guide['Prerequisites'][0]['Command'], block)
                self.assertIn(command, block)
                self.assertIn(guide['Run']['Commands'][0]['Command'], block)
        readme_prose = ' '.join((ROOT / 'README.md').read_text().split()).replace('**', '')
        for note in guide['Run']['Notes']:
            self.assertIn(note, readme_prose)

    def test_certificate_bypass_is_documented_as_optional_not_default(self):
        guide = json.loads((PACK / 'maester-pack.guide.json').read_text())
        command = guide['Connect']['Steps'][0]['Command']
        self.assertNotIn('SkipCertificateCheck', active_example_lines(command))
        self.assertIn('# SkipCertificateCheck = $true', command)
        for path in (ROOT / 'README.md', PACK / 'README.md'):
            with self.subTest(path=path.relative_to(ROOT)):
                text = path.read_text()
                self.assertIn('# SkipCertificateCheck = $true', text)
                block = re.findall(r'```powershell\n(.*?)```', text, re.S)[0]
                self.assertNotIn('SkipCertificateCheck', active_example_lines(block))
                self.assertIn('explicitly approved temporary first run', text)
                self.assertIn('server-identity verification', ' '.join(text.split()))
                self.assertIn('docs/setup.md', text)
        full_setup = (PACK / 'docs/setup.md').read_text()
        block = re.findall(r'```powershell\n(.*?)```', full_setup, re.S)[0]
        self.assertNotIn('SkipCertificateCheck', active_example_lines(block))
        self.assertIn('SkipCertificateCheck = $true', full_setup)
        self.assertIn('explicitly approved temporary first run', full_setup)
        self.assertIn('impersonated server', full_setup)

    def test_quickstarts_stay_compact_and_link_to_full_details(self):
        for path in (ROOT / 'README.md', PACK / 'README.md'):
            with self.subTest(path=path.relative_to(ROOT)):
                text = path.read_text()
                self.assertLessEqual(len(text.splitlines()), 60)
                blocks = re.findall(r'```powershell\n(.*?)```', text, re.S)
                self.assertEqual(len(blocks), 1)
                for command in ('Install-PSResource', 'Install-MtPack', 'Connect-Maester', 'Invoke-Maester'):
                    self.assertIn(command, blocks[0])
                for detail in ('Profile =', 'AllowAdministrator', 'AuthenticationMethod =', 'ServiceClassPolicyJson', 'Get-Help'):
                    self.assertNotIn(detail, text)
                for page in ('setup.md', 'baseline.md', 'troubleshooting.md', 'compatibility.md'):
                    self.assertIn('docs/' + page, text)
        guide = json.loads((PACK / 'maester-pack.guide.json').read_text())
        self.assertLessEqual(len(guide['Connect']['Notes']), 2)
        self.assertLessEqual(len(guide['Run']['Notes']), 2)
        self.assertTrue(guide['Connect']['More'].endswith('/pack/docs/setup.md'))
        self.assertNotIn('Credential =', guide['AppOnly']['Text'])

    def test_advanced_guidance_remains_in_full_documentation(self):
        setup = (PACK / 'docs/setup.md').read_text()
        baseline = (PACK / 'docs/baseline.md').read_text()
        for detail in ('Legacy connection parameters', 'Application authentication',
                       'Supplying credentials', 'Pack installation and cooldown',
                       'REST endpoint and TLS', 'Command help', 'Get-Help Invoke-Maester'):
            self.assertIn(detail, setup)
        for detail in ('Reading the report', '**Current state**', '**Required state**',
                       '**Passed:**', '**Failed:**', '**Investigate:**', '**Skipped:**',
                       '**Error:**', 'ScopeMode', 'ServiceClassPolicyJson', 'RequiredRecoveryDays'):
            self.assertIn(detail, baseline)

    def test_comment_filter_preserves_enabled_certificate_bypass(self):
        comment = '    # SkipCertificateCheck = $true'
        active = '    SkipCertificateCheck = $true # temporary opt-in'
        self.assertNotIn('SkipCertificateCheck', active_example_lines(comment))
        self.assertIn('SkipCertificateCheck', active_example_lines(active))


if __name__ == '__main__':
    unittest.main()
