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
        self.assertIn('automatically validates read access', guide['Connect']['Steps'][0]['Text'])
        for path in (ROOT / 'README.md', PACK / 'README.md', PACK / 'docs/setup.md'):
            with self.subTest(path=path.relative_to(ROOT)):
                block = re.findall(r'```powershell\n(.*?)```', path.read_text(), re.S)[0]
                connection = re.search(
                    r'Connect-Maester -Service VBR.RestApi -ServiceSetting @\{.*?\n\}',
                    block, re.S)
                self.assertIsNotNone(connection)
                self.assertEqual(connection.group(), command)

    def test_certificate_bypass_is_documented_as_optional_not_default(self):
        guide = json.loads((PACK / 'maester-pack.guide.json').read_text())
        command = guide['Connect']['Steps'][0]['Command']
        self.assertNotIn('SkipCertificateCheck', active_example_lines(command))
        notes = ' '.join(guide['Connect']['Notes'])
        self.assertIn('SkipCertificateCheck = $true', notes)
        self.assertIn('explicitly approved temporary first run', notes)
        self.assertIn('impersonated server', notes)
        for path in (ROOT / 'README.md', PACK / 'README.md', PACK / 'docs/setup.md'):
            with self.subTest(path=path.relative_to(ROOT)):
                text = path.read_text()
                block = re.findall(r'```powershell\n(.*?)```', text, re.S)[0]
                self.assertNotIn('SkipCertificateCheck', active_example_lines(block))
                self.assertIn('SkipCertificateCheck = $true', text)
                self.assertIn('impersonated server', text)

    def test_comment_filter_preserves_enabled_certificate_bypass(self):
        comment = '    # SkipCertificateCheck = $true'
        active = '    SkipCertificateCheck = $true # temporary opt-in'
        self.assertNotIn('SkipCertificateCheck', active_example_lines(comment))
        self.assertIn('SkipCertificateCheck', active_example_lines(active))


if __name__ == '__main__':
    unittest.main()
