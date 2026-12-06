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
        normalized = root.replace('![Demo](./mp.vbr.gif)\n\n', '')
        normalized = normalized.replace('(pack/docs/', '(docs/')
        normalized = normalized.replace('(pack/assets/', '(assets/')
        self.assertEqual(normalized, (PACK / 'README.md').read_text())

    def test_primary_connection_examples_explain_target_server(self):
        guide = json.loads((PACK / 'maester-pack.guide.json').read_text())
        command = guide['Connect']['Steps'][0]['Command']
        self.assertIn('Replace this with your target Veeam Backup & Replication', command)
        self.assertNotIn('Profile =', active_example_lines(command))
        self.assertNotIn('AllowAdministrator', command)
        self.assertIn('Veeam credentials', guide['Connect']['Steps'][0]['Text'])
        for path in (ROOT / 'README.md', PACK / 'README.md', PACK / 'docs/setup.md'):
            with self.subTest(path=path.relative_to(ROOT)):
                block = re.findall(r'```powershell\n(.*?)```', path.read_text(), re.S)[0]
                connection = re.search(
                    r'Connect-Maester -Service VBR.RestApi -ServiceSetting @\{.*?\n\}',
                    block, re.S)
                self.assertIsNotNone(connection)
                self.assertEqual(active_example_lines(connection.group()), active_example_lines(command))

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
                self.assertIn('server-identity verification', text)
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
