"""Offline controller contract tests: no Azure, credential source or live VM access."""
import argparse
import contextlib
import base64
import gzip
import hashlib
import importlib.util
import json
import shutil
import zipfile
import subprocess
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[2] / 'lab/scripts/run_api_baseline_assessment.py'
spec = importlib.util.spec_from_file_location('api_baseline_controller', SCRIPT)
controller = importlib.util.module_from_spec(spec)
spec.loader.exec_module(controller)


class FakeAzure:
    instances = []

    def __init__(self, folder, task, nonce, source):
        self.folder, self.task, self.nonce, self.source = folder, task, nonce, source
        self.started = False
        self.created = False
        self.calls = []
        self.deadline = __import__('time').monotonic() + 7200
        self.fail_at = None
        self.wrong_owner = False
        controls = json.loads((controller.ROOT / 'pack/catalog/coverage.json').read_text())['Controls']
        self.test_count=len(controls)
        outcomes=[dict(Id=row['TestId'], Result='Skipped' if row.get('Execution') == 'AlwaysSkipped' else 'Investigate') for row in controls]
        embedded=base64.b64encode(gzip.compress(json.dumps({'Tests':outcomes}).encode()))
        self.html = b'<html><body>Offline placeholder - not live evidence</body><script id="maester-report-data" data-encoding="gzip+base64">'+embedded+b'</script></html>'
        self.report = gzip.compress(embedded)
        self.template_digest=controller.sha(self.html.replace(embedded,b'__MAESTER_DATA__'))
        self.receipt = json.dumps(dict(taskId=task, runId=controller.RUN, hostName=controller.HOST,
            testCount=self.test_count, skippedCount=7, engine='3.0.0', certificateBypass=False, analyzerStarted=False,
            backupOrRestoreCommandsIssued=False, htmlSha256=controller.sha(self.html),
            templateSha256=self.template_digest,transport='EmbeddedData',htmlBytes=len(self.html),
            gzipSha256=controller.sha(self.report), gzipBytes=len(self.report),
            outcomes=outcomes)).encode()
        FakeAzure.instances.append(self)

    def vm(self, vm):
        self.calls.append(('vm', vm))
        if self.wrong_owner:
            controller.fail('VmOwnership')
        return 'PowerState/running' if vm == controller.VBR and self.started and not self.deallocated else 'PowerState/deallocated'

    def require_new_command(self):
        self.calls.append(('absent',))

    deallocated = False

    def power(self, operation):
        self.calls.append(('power', operation))
        if operation == 'start':
            self.started = True
        else:
            self.deallocated = True

    def await_power(self, target, seconds=600):
        self.calls.append(('await', target))

    def retire(self):
        self.calls.append(('retire',))

    def action(self, name, *, offset=0, meta='', cipher='', budget=5400):
        self.calls.append(('action', name, offset))
        if name == self.fail_at:
            controller.fail('MockRpc')
        result = dict(taskId=self.task, runId=controller.RUN, hostName=controller.HOST,
                      action=name, offset=offset, state='READY')
        if name == 'KEY':
            result.update(nonce=self.nonce, modulus=base64.b64encode(b'\x80' + b'\x00' * 511).decode(),
                          exponent=base64.b64encode(b'\x01\x00\x01').decode())
        if name == 'STAGE':
            result.update(length=len(base64.b64decode(cipher)), state='STAGED')
        if name == 'STATUS':
            result.update(testCount=self.test_count, receiptBytes=len(self.receipt), receiptSha256=controller.sha(self.receipt),
                           gzipBytes=len(self.report), gzipSha256=controller.sha(self.report),
                           templateSha256=self.template_digest,transport='EmbeddedData',
                          htmlSha256=controller.sha(self.html))
        if name == 'PULL':
            data = self.receipt if meta == 'receipt' else self.report
            chunk = data[offset:offset + controller.PULL]
            result.update(kind=meta, total=len(data), length=len(chunk), state='CHUNK', chunkBase64=base64.b64encode(chunk).decode())
        if name == 'CLEAN':
            result.update(secretsAbsent=True, state='CLEAN')
        return result


class ControllerTests(unittest.TestCase):
    def setUp(self):
        FakeAzure.instances.clear()

    @contextlib.contextmanager
    def offline_bundle_fixture(self):
        approved=Path('/home/azureuser/.local/share/opencode-v2/profile/tmp/opencode')
        with tempfile.TemporaryDirectory(dir=approved if approved.is_dir() else None) as directory:
            fixture=Path(directory)
            shutil.copytree(controller.ROOT/'pack',fixture/'pack')
            (fixture/'archive/lab/guest').mkdir(parents=True)
            shutil.copyfile(controller.ROOT/'archive/lab/guest/Invoke-ApiBaselineAssessment.ps1',fixture/'archive/lab/guest/Invoke-ApiBaselineAssessment.ps1')
            versions=json.loads((controller.ROOT/'archive/qa/versions.json').read_text())
            (fixture/'.tools').mkdir()
            for name in ('Maester','Pester','Microsoft.Graph.Authentication'):
                package=fixture/'.tools'/f"{name}-{versions[name]['Version']}.nupkg"
                with zipfile.ZipFile(package,'w') as archive:
                    archive.writestr(name+'.psd1','@{}')
                versions[name]['Sha256']=controller.sha(package.read_bytes())
            (fixture/'archive/qa').mkdir(parents=True)
            (fixture/'archive/qa/versions.json').write_text(json.dumps(versions))
            def fake_git(argv,**kwargs):
                if argv[:2]==['git','rev-parse']:return subprocess.CompletedProcess(argv,0,'a'*40+'\n','')
                if argv[:2]==['git','show']:return subprocess.CompletedProcess(argv,0,(fixture/'pack/assets/banner.png').read_bytes(),b'')
                raise AssertionError('Unexpected external call in bundle fixture')
            with patch.object(controller,'ROOT',fixture),patch.object(controller.subprocess,'run',side_effect=fake_git):
                yield fixture

    def test_explicit_flags_default_off_and_no_vm_start(self):
        args = argparse.Namespace(start_only_vbr=False, supervised_waiver=False,
                                  authorized_user=None, credential=None)
        with self.assertRaisesRegex(RuntimeError, 'ExplicitAuthorizationRequired'):
            controller.launch(args, FakeAzure)
        self.assertFalse(FakeAzure.instances)

    def test_key_wrong_nonce_owner_and_modulus(self):
        row = dict(taskId='a' * 16, runId=controller.RUN, hostName=controller.HOST,
                   action='KEY', nonce='b' * 32,
                   modulus=base64.b64encode(b'\x80' + b'\x00' * 511).decode(), exponent='AQAB')
        controller.validate_key(row, 'a' * 16, 'b' * 32)
        for field, value in (('nonce', 'c' * 32), ('runId', 'x'), ('hostName', 'foreign'),
                             ('modulus', 'AA=='), ('exponent', 'Aw==')):
            wrong = dict(row, **{field: value})
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                controller.validate_key(wrong, 'a' * 16, 'b' * 32)

    def test_chunks_replay_missing_offset_and_corruption(self):
        row = dict(taskId='a' * 16, runId=controller.RUN, hostName=controller.HOST,
                   action='PULL', offset=0, length=2, total=3, chunkBase64='YWI=')
        self.assertEqual(controller.consume_chunk(row, 'a' * 16, 0, 3), b'ab')
        for change in ({'offset': 1}, {'total': 4}, {'length': 3}, {'chunkBase64': '!!'}, {'taskId': 'other'}):
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                controller.consume_chunk(dict(row, **change), 'a' * 16, 0, 3)
        with self.assertRaisesRegex(RuntimeError, 'ChunkReplay'):
            controller.consume_chunk(dict(row, kind='receipt'), 'a' * 16, 0, 3, 'report')

    def test_report_dataset_is_decoded_and_malformed_payload_rejected(self):
        raw=json.dumps({'Tests':[{'Id':'MP.VBR.5010','Result':'Skipped'}]}).encode()
        html=b'<script id="maester-report-data" data-encoding="gzip+base64">'+base64.b64encode(gzip.compress(raw))+b'</script>'
        self.assertEqual(controller.report_json_bytes(html),raw)
        for bad in (b'<html></html>',b'<script id="maester-report-data" data-encoding="gzip+base64">!!</script>'):
            with self.assertRaises(RuntimeError):
                controller.report_json_bytes(bad)

    def test_native_report_reconstruction_requires_identical_template(self):
        payload=base64.b64encode(gzip.compress(b'{"Tests":[]}'))
        template=b'<html><script id="maester-report-data" data-encoding="gzip+base64">old</script></html>'
        canonical=template.replace(b'old',b'__MAESTER_DATA__')
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'template.html';path.write_bytes(template)
            self.assertEqual(controller.reconstruct_report(payload,path,controller.sha(canonical)),template.replace(b'old',payload))
            with self.assertRaisesRegex(RuntimeError,'ReportTemplateMismatch'):
                controller.reconstruct_report(payload,path,'0'*64)

    def test_current_rest_credentials_are_used_without_provisioning_fallback(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(controller,'PRIVATE',Path(directory)):
            path=Path(directory)/'rest-credentials.json'
            path.write_text(json.dumps({'admin':'current-test-only','reader':'reader-test-only'}))
            self.assertEqual(controller.read_approved_credential(path),(controller.HOST+r'\opvbradmin','current-test-only'))
            old=Path(directory)/'credentials.json'
            old.write_text(json.dumps({'server':'old-test-only','agent':'x','vbrService':'x','vbrReader':'x','encryption':'x'}))
            with self.assertRaisesRegex(RuntimeError,'CredentialScope'):
                controller.read_approved_credential(old)

    def test_payload_446_limit_before_pwsh_and_no_secret_argv(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(controller, 'PRIVATE', Path(directory)):
                path = Path(directory) / 'existing-approved.json'
                user = controller.HOST + r'\opvbradmin'
                max_password = 'p' * (446 - len(user.encode()) - 1)
                path.write_text(json.dumps(dict(username=user, password=max_password + 'x')))
                with self.assertRaisesRegex(RuntimeError, 'OaepPayloadTooLong'):
                    controller.encrypt_credential(path, {'modulus': 'a', 'exponent': 'b'})
                path.write_text(json.dumps(dict(username=user, password=max_password)))
                with patch.object(controller.subprocess, 'run') as proc:
                    proc.return_value.returncode = 0
                    proc.return_value.stdout = base64.b64encode(b'X' * 512).decode()
                    controller.encrypt_credential(path, {'modulus': 'a', 'exponent': 'b'})
                    argv = proc.call_args.args[0]
                    self.assertNotIn(max_password, repr(argv))
                    self.assertNotIn(max_password, repr(proc.call_args.kwargs.get('env')))
                    self.assertIn('payload', proc.call_args.kwargs['input'])

    def test_allowlist_and_guest_source(self):
        with self.offline_bundle_fixture():data = controller.bundle_bytes()
        with __import__('io').BytesIO(data) as stream, __import__('zipfile').ZipFile(stream) as archive:
            names = archive.namelist()
            self.assertIn('pack/tests/frameworks', ' '.join(names))
            self.assertIn('guest/Invoke-ApiBaselineAssessment.ps1', names)
            self.assertIn('pack/catalog/coverage.json', names)
            self.assertFalse(any(x.startswith(('archive/', 'private/', 'runtime/')) or
                x.endswith(('.iso', '.lic', '.nupkg')) for x in names))
            hashes = json.loads(archive.read('module-hashes.json'))
            self.assertIn('Maester/Maester.psd1', hashes)
        script = controller.source_script('a' * 16, 'b' * 32)
        self.assertNotIn('ConvertTo-SecureString', script)
        self.assertNotIn('Start-E2E', script)
        self.assertNotIn('protectedParameters', script)
        self.assertIn('RSACryptoServiceProvider', script)
        self.assertIn('DataProtectionScope]::CurrentUser', script)

    def test_full_ssh_bundle_preserves_banner_without_remote_download(self):
        with self.offline_bundle_fixture():data=controller.bundle_bytes(remote_assets=False)
        with __import__('io').BytesIO(data) as stream,__import__('zipfile').ZipFile(stream) as archive:
            self.assertIn('pack/assets/banner.png',archive.namelist())
            self.assertEqual(json.loads(archive.read('remote-assets.json')),[])

    def test_guest_credential_parameter_cannot_be_a_command_line_string(self):
        guest=controller.ROOT/'archive/lab/guest/Invoke-ApiBaselineAssessment.ps1'
        result=controller.subprocess.run(['pwsh','-NoProfile','-NonInteractive','-File',str(guest),
            '-TaskFolder','/nonexistent-test-only','-AssessmentCredential','not-a-credential'],capture_output=True,text=True,timeout=20)
        self.assertNotEqual(result.returncode,0)
        self.assertIn('AssessmentCredential',result.stderr)
        self.assertIn('NonInteractive',result.stderr)
        text=guest.read_text()
        self.assertIn('$AssessmentCredential.Password.IsReadOnly()',text)
        self.assertIn("'\\opvbradmin'",text)
        self.assertIn('DataProtectionScope]::CurrentUser',text)

    def test_mock_failures_always_deallocate_only_vbr(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(controller, 'PRIVATE', Path(directory)), patch.object(controller, 'bundle_bytes', return_value=b'zip'), \
                 patch.object(controller, 'encrypt_credential', return_value=base64.b64encode(b'X' * 512).decode()), \
                 patch.object(controller, 'secure_write', wraps=controller.secure_write):
                (Path(directory) / 'unused').write_text(json.dumps(dict(username=controller.HOST + r'\opvbradmin', password='mock-only')))
                template=Path(directory)/'template.html';template.write_bytes(b'<script id="maester-report-data">old</script>')
                args = argparse.Namespace(start_only_vbr=True, supervised_waiver=True,
                         authorized_user='approved-lab-user', credential=Path(directory) / 'unused', estimated_report_bytes=200000,html_template=template)
                real_action = FakeAzure.action
                for failing in ('KEY', 'STAGE', 'RUN', 'PULL'):
                    with self.subTest(failing=failing), patch.object(FakeAzure, 'action', autospec=True) as action:
                        def mock_action(self_, name, **kwargs):
                            if name == failing:
                                controller.fail('MockRpc')
                            return real_action(self_, name, **kwargs)
                        action.side_effect = mock_action
                        with self.assertRaises(RuntimeError):
                            controller.launch(args, FakeAzure)
                        az = FakeAzure.instances[-1]
                        self.assertIn(('power', 'deallocate'), az.calls)
                        self.assertNotIn(('power', 'startAgent'), az.calls)
                        self.assertNotIn(('power', 'deallocateAgent'), az.calls)
                        self.assertTrue((az.folder / 'completion.json').is_file())
                        self.assertFalse(list(az.folder.glob('request-*.json')))

    def test_successful_mock_preserves_native_report_and_cleans_owned_vm(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            (root/'pack/catalog').mkdir(parents=True)
            (root/'pack/catalog/coverage.json').write_bytes((controller.ROOT/'pack/catalog/coverage.json').read_bytes())
            credential=root/'credential.json'
            credential.write_text(json.dumps({'username':controller.HOST+r'\opvbradmin','password':'mock-only'}))
            template=root/'template.html'
            prototype=FakeAzure(root,'a'*16,'b'*32,'source')
            template.write_bytes(prototype.html)
            args=argparse.Namespace(start_only_vbr=True,supervised_waiver=True,authorized_user='approved-lab-user',
                credential=credential,estimated_report_bytes=200000,html_template=template)
            with patch.object(controller,'ROOT',root),patch.object(controller,'PRIVATE',root),\
                patch.object(controller,'bundle_bytes',return_value=b'zip'),\
                patch.object(controller,'encrypt_credential',return_value=base64.b64encode(b'X'*512).decode()):
                folder=controller.launch(args,FakeAzure)
                self.assertEqual((folder/'review-report.html').read_bytes(),prototype.html)
                self.assertEqual(json.loads((folder/'completion.json').read_text())['issues'],[])
                self.assertTrue(list((root/'.tools/api-baseline-e2e').glob('*/review-report.json')))
                self.assertIn(('power','deallocate'),FakeAzure.instances[-1].calls)

    def test_wrong_owner_before_start_and_cleanup_failure_blocks(self):
        with tempfile.TemporaryDirectory() as directory:
            credential = Path(directory) / 'input.json'
            credential.write_text(json.dumps(dict(username=controller.HOST + r'\opvbradmin', password='mock-only')))
            template=Path(directory)/'template.html';template.write_bytes(b'<script id="maester-report-data">old</script>')
            args = argparse.Namespace(start_only_vbr=True, supervised_waiver=True,
                                      authorized_user='approved-lab-user', credential=credential, estimated_report_bytes=200000,html_template=template)
            with patch.object(controller, 'PRIVATE', Path(directory)), patch.object(controller, 'bundle_bytes', return_value=b'zip'), \
                 patch.object(controller, 'encrypt_credential', return_value=base64.b64encode(b'X' * 512).decode()):
                class Foreign(FakeAzure):
                    def vm(self, vm):
                        controller.fail('VmOwnership')
                with self.assertRaisesRegex(RuntimeError, 'VmOwnership'):
                    controller.launch(args, Foreign)
                self.assertNotIn(('power', 'start'), FakeAzure.instances[-1].calls)

                class NoCleanup(FakeAzure):
                    def action(self, name, **kwargs):
                        if name == 'RUN':
                            controller.fail('MockRpc')
                        if name == 'CLEAN':
                            controller.fail('CleanupFailed')
                        return super().action(name, **kwargs)
                with self.assertRaisesRegex(RuntimeError, 'GuestSecretCleanupUnverified'):
                    controller.launch(args, NoCleanup)
                self.assertIn(('power', 'deallocate'), FakeAzure.instances[-1].calls)

    def test_azure_request_body_removed_on_failed_rpc_and_no_secret_argv(self):
        with tempfile.TemporaryDirectory() as directory:
            az = controller.Azure(Path(directory), 'a' * 16, 'b' * 32,
                                  controller.source_script('a' * 16, 'b' * 32))
            ciphertext = base64.b64encode(b'X' * 512).decode()
            with patch.object(az, 'cli', side_effect=RuntimeError('mock transport')) as cli:
                with self.assertRaisesRegex(RuntimeError, 'mock transport'):
                    az.action('RUN', cipher=ciphertext)
                self.assertFalse(list(Path(directory).glob('request-*.json')))
                self.assertNotIn(ciphertext, repr(cli.call_args.args))
                self.assertIn('--body', cli.call_args.args[0])


if __name__ == '__main__':
    unittest.main()
