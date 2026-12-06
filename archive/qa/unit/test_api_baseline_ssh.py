"""Pure-mock SSH controller checks; these tests never connect to Azure or read private inputs."""
import argparse
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[2]/'lab/scripts/run_api_baseline_ssh.py'
spec = importlib.util.spec_from_file_location('ssh_controller', SCRIPT)
import sys
sys.path.insert(0, str(SCRIPT.parent))
ssh = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ssh)


class OfflineTests(unittest.TestCase):
    def validate_retention_fixture(self, retention_result='Skipped', reason='All assessed jobs use day-based retention', other_skip=False):
        controls=json.loads((ssh.ROOT/'pack/catalog/coverage.json').read_text())['Controls']
        tests=[{'Id':c['TestId'],'Result':('Skipped' if c.get('Execution')=='AlwaysSkipped' else retention_result if c['TestId']=='MP.VBR.2011' else 'Passed'),'ResultDetail':{'TestResult':reason if c['TestId']=='MP.VBR.2011' else 'Synthetic evidence'}} for c in controls]
        if other_skip:next(t for t in tests if t['Id']=='MP.VBR.2010')['Result']='Skipped'
        data=json.dumps({'Tests':tests}).encode()
        html=b'Synthetic report fixture'
        receipt=dict(taskId='a'*16,runId=ssh.shared.RUN,engine='3.0.0',testCount=len(controls),skippedCount=7,certificateBypass=False,analyzerStarted=False,backupOrRestoreCommandsIssued=False,htmlSha256=ssh.digest(html),outcomes=tests)
        receipt_bytes=json.dumps(receipt).encode()
        result=dict(taskId='a'*16,htmlName='TestResults-synthetic.html',jsonName='TestResults-synthetic.json',receiptSha256=ssh.digest(receipt_bytes),htmlSha256=ssh.digest(html),jsonSha256=ssh.digest(data))
        with tempfile.TemporaryDirectory() as directory:
            folder=Path(directory)
            (folder/'receipt.json').write_bytes(receipt_bytes)
            (folder/result['htmlName']).write_bytes(html)
            (folder/result['jsonName']).write_bytes(data)
            with patch.object(ssh.shared,'report_json_bytes',return_value=data),patch.object(ssh.shared,'read_approved_credential',return_value=('synthetic-user','SYNTHETIC_PASSWORD')):
                return ssh.validate_reports(folder,result,Path('never-read'))

    def test_conditional_retention_skip_requires_visible_all_day_based_evidence(self):
        self.assertEqual(len(self.validate_retention_fixture()[2]),len(json.loads((ssh.ROOT/'pack/catalog/coverage.json').read_text())['Controls']))
        with self.assertRaisesRegex(RuntimeError,'RetentionSkipEvidence'):
            self.validate_retention_fixture(reason='Evidence missing')

    def test_retention_never_passes_or_authorizes_other_active_test_skips(self):
        for result in ('Failed','Investigate','Error'):
            with self.subTest(result=result):self.validate_retention_fixture(retention_result=result)
        with self.assertRaisesRegex(RuntimeError,'Outcomes'):
            self.validate_retention_fixture(retention_result='Passed')
        with self.assertRaisesRegex(RuntimeError,'Outcomes'):
            self.validate_retention_fixture(other_skip=True)

    def test_native_export_equivalence_preserves_findings_and_real_errors(self):
        a={'Tests':[{'Id':'test','Result':'Skipped','ErrorRecord':['native skip'],'ResultDetail':{'RelatedObjects':[],'TestResult':'Not assessed'}}]}
        b={'Tests':[{'Id':'test','Result':'Skipped','ResultDetail':{'RelatedObjects':None,'TestResult':'Not assessed'}}]}
        self.assertEqual(ssh.canonical_native_export(a),ssh.canonical_native_export(b))
        error={'Tests':[{'Id':'test','Result':'Error','ErrorRecord':['real collection error'],'ResultDetail':{'TestResult':'Error'}}]}
        self.assertEqual(ssh.canonical_native_export(error)['Tests'][0]['ErrorRecord'],['real collection error'])

    def test_flags_default_off_and_no_factory_called(self):
        args = argparse.Namespace(authorize_start_deallocate=False, supervised_waiver=True,
                                  authorize_ssh=True, credential=Path('never-read'))
        with patch.object(ssh, 'Azure') as factory, self.assertRaisesRegex(RuntimeError, 'ExplicitAuthorizationRequired'):
            ssh.launch(args, factory)
        factory.assert_not_called()

    def test_upgrade_precheck_requires_its_own_approval_before_factory_or_credentials(self):
        args=argparse.Namespace(authorize_start_deallocate=True,supervised_waiver=True,authorize_ssh=True,credential=Path('never-read'),operation='UpgradePrecheck',authorize_upgrade_precheck=False)
        with patch.object(ssh,'Azure') as factory,patch.object(ssh.shared,'read_approved_credential') as credential,self.assertRaisesRegex(RuntimeError,'MaintenanceAuthorizationRequired'):
            ssh.launch(args,factory)
        factory.assert_not_called();credential.assert_not_called()

    def test_upgrade_execution_requires_all_specific_approvals_before_factory(self):
        args=argparse.Namespace(authorize_start_deallocate=True,supervised_waiver=True,authorize_ssh=True,credential=Path('never-read'),operation='UpgradeExecution',authorize_upgrade=False,accept_irreversible_upgrade=True,authorize_analyzer_quiescence=True,iso=Path('never-read.iso'))
        with patch.object(ssh,'Azure') as factory,patch.object(ssh.shared,'read_approved_credential') as credential,self.assertRaisesRegex(RuntimeError,'UpgradeAuthorizationRequired'):
            ssh.launch(args,factory)
        factory.assert_not_called();credential.assert_not_called()

    def test_identity_validation_requires_specific_approval_before_factory(self):
        args=argparse.Namespace(authorize_start_deallocate=True,supervised_waiver=True,authorize_ssh=True,credential=Path('never-read'),operation='IdentityValidation',authorize_application_validation=False)
        with patch.object(ssh,'Azure') as factory,patch.object(ssh.shared,'read_approved_credential') as credential,self.assertRaisesRegex(RuntimeError,'ApplicationValidationAuthorizationRequired'):
            ssh.launch(args,factory)
        factory.assert_not_called();credential.assert_not_called()

    def test_pending_upgrade_never_authorizes_deallocation_or_fake_success(self):
        def check(receipt):
            data=json.dumps(receipt).encode()
            with tempfile.TemporaryDirectory() as directory:
                folder=Path(directory);(folder/'maintenance-receipt.json').write_bytes(data)
                status={'taskId':'a'*16,'nonce':'b'*32,'receiptSha256':ssh.digest(data)}
                with patch.object(ssh.shared,'read_approved_credential',return_value=('mock-user','MATERIAL_SECRET')):
                    return ssh.validate_upgrade_execution(folder,status,Path('never-read'))
        base={'taskId':'a'*16,'nonce':'b'*32,'runId':ssh.shared.RUN,'hostName':ssh.shared.HOST,'operation':'UpgradeExecution','state':'PENDING','terminalSafeToDeallocate':False,'pointOfNoReturn':True,'installerStarted':True}
        self.assertFalse(check(base)['terminalSafeToDeallocate'])
        with self.assertRaisesRegex(RuntimeError,'UnsafePendingUpgrade'):check(dict(base,terminalSafeToDeallocate=True))
        with self.assertRaisesRegex(RuntimeError,'UpgradeSuccessEvidence'):check(dict(base,state='SUCCEEDED',terminalSafeToDeallocate=True,installerStarted=False))

    def test_upgrade_receipt_requires_exact_boolean_gates_and_no_ready_blockers(self):
        gates={k:True for k in ('trustAndTls','restFacts','sessionsIdle','hostReadiness','loggingSafe','nativeAgentInventory')}
        def check(receipt):
            data=json.dumps(receipt).encode()
            with tempfile.TemporaryDirectory() as directory:
                folder=Path(directory);(folder/'maintenance-receipt.json').write_bytes(data)
                status={'taskId':'a'*16,'nonce':'b'*32,'receiptSha256':ssh.digest(data)}
                with patch.object(ssh.shared,'read_approved_credential',return_value=('mock-user','MATERIAL_SECRET')):
                    return ssh.validate_upgrade_precheck(folder,status,Path('never-read'))
        base={'taskId':'a'*16,'nonce':'b'*32,'runId':ssh.shared.RUN,'hostName':ssh.shared.HOST,'operation':'UpgradePrecheck','state':'READY','checks':gates,'blockedReasons':[]}
        self.assertEqual(check(base)['state'],'READY')
        for bad in (dict(base,checks=dict(gates,loggingSafe=False)),dict(base,checks=dict(gates,loggingSafe='true')),dict(base,checks={}),dict(base,blockedReasons=['Unknown'])):
            with self.assertRaisesRegex(RuntimeError,'MaintenanceChecks'):check(bad)
        with self.assertRaisesRegex(RuntimeError,'SecretInMaintenanceReceipt'):check(dict(base,measurements={'bad':'MATERIAL_SECRET'}))

    def test_public_source_and_scope_fail_closed(self):
        for value in ('0.0.0.0', '127.0.0.1', '169.254.1.2', '::1', 'nonsense'):
            with self.subTest(value=value), self.assertRaises(RuntimeError):
                ssh.exact_ip(value, public=True)
        with patch.object(ssh.urllib.request, 'urlopen') as mock:
            mock.return_value.__enter__.return_value.read.side_effect = [b'8.8.8.8', b'1.1.1.1']
            with self.assertRaisesRegex(RuntimeError, 'ControllerIpDisagreement'):
                ssh.controller_ip()

    def test_preexisting_public_ssh_rule_is_blocker(self):
        basic = dict(direction='Inbound', access='Allow', protocol='Tcp', destinationPortRange='22',
                     destinationAddressPrefix='*', sourceAddressPrefix='Internet')
        self.assertTrue(ssh.exposes_ssh({'properties': basic}, '10.1.2.3'))
        for source in ('*', '0.0.0.0/0', '8.8.8.8/32', '10.0.0.0/0'):
            self.assertTrue(ssh.exposes_ssh({'properties': dict(basic, sourceAddressPrefix=source)}, '10.1.2.3'))
        for source in ('10.64.30.5/32','10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'):
            self.assertFalse(ssh.exposes_ssh({'properties':dict(basic,sourceAddressPrefix=source)},'10.1.2.3'))
        self.assertFalse(ssh.exposes_ssh({'properties': dict(basic, sourceAddressPrefix='VirtualNetwork')}, '10.1.2.3'))
        self.assertFalse(ssh.exposes_ssh({'properties': dict(basic, access='Deny')}, '10.1.2.3'))

    def test_nsg_cleanup_refuses_foreign_replacement(self):
        with tempfile.TemporaryDirectory() as directory:
            az = ssh.Azure(Path(directory), 'a'*16, 'b'*32)
            az.nsg_attempted = True
            az.rule_id = '/subscriptions/'+ssh.shared.SUB+'/resourceGroups/mock/providers/Microsoft.Network/networkSecurityGroups/mock/securityRules/owned'
            az.rule = {'properties': {'sourceAddressPrefix': '8.8.8.8/32', 'destinationPortRange': '22'}}
            with patch.object(az, 'get', return_value={'id': az.rule_id, 'properties': {
                    'provisioningState': 'Succeeded', 'sourceAddressPrefix': '0.0.0.0/0', 'destinationPortRange': '22'}}), \
                    patch.object(az, 'cli') as cli:
                with self.assertRaisesRegex(RuntimeError, 'NsgRuleUnverified'):
                    az.nsg_close()
                cli.assert_not_called()

    def test_effective_network_manager_policy_is_checked_without_modification(self):
        with tempfile.TemporaryDirectory() as directory:
            az=ssh.Azure(Path(directory),'a'*16,'b'*32);az.nic_id='nic';az.nsg_id='nsg';az.private_ip='10.1.2.3'
            manager='/subscriptions/'+ssh.shared.SUB+'/resourceGroups/mock/providers/Microsoft.Network/adminNetworkSecurityGroups/policy'
            policy={'association':{'networkManager':{'id':manager}},'networkSecurityGroup':{},'effectiveSecurityRules':[{'direction':'Outbound','access':'Deny','protocol':'All','sourceAddressPrefix':'::/0','destinationPortRange':'0-65535'}]}
            data={'value':[{'networkSecurityGroup':{'id':'nsg'},'effectiveSecurityRules':[]},policy]}
            with patch.object(az,'cli',return_value=data):az.effective_groups()
            policy['effectiveSecurityRules']=[{'direction':'Inbound','access':'AlwaysAllow','protocol':'All','sourceAddressPrefix':'Internet','destinationPortRange':'0-65535'}]
            with patch.object(az,'cli',return_value=data),self.assertRaisesRegex(RuntimeError,'EffectivePublicSsh'):az.effective_groups()

    def test_ssh_does_not_trust_tofu_or_use_agent_or_password(self):
        with tempfile.TemporaryDirectory() as directory:
            opts = ssh.ssh_args(Path(directory), '8.8.8.8')
            self.assertIn('StrictHostKeyChecking=yes', opts)
            self.assertIn('BatchMode=yes', opts)
            self.assertIn('IdentitiesOnly=yes', opts)
            self.assertIn('ForwardAgent=no', opts)
            self.assertIn('HostKeyAlgorithms=ssh-ed25519', opts)
            self.assertIn('UpdateHostKeys=no', opts)
            self.assertNotIn('ssh-keyscan', ' '.join(opts))

    def test_bundle_and_script_contract_without_live_connectivity(self):
        bootstrap = (ssh.GUEST/'Initialize-ApiBaselineSsh.ps1').read_text()
        bridge = (ssh.GUEST/'Invoke-ApiBaselineSshBridge.ps1').read_text()
        script = SCRIPT.read_text()
        for forbidden in ('New-ScheduledTask', 'Install-WindowsFeature', 'New-LocalUser', 'Set-Service -StartupType',
                          'ssh-keyscan', 'StrictHostKeyChecking=no', 'backup-restore'):
            self.assertNotIn(forbidden, bootstrap+'\n'+bridge+'\n'+script)
        self.assertIn('ExportParameters($false)', bridge)
        self.assertIn('-AssessmentCredential $credential', bridge)
        self.assertIn('Get-NetFirewallRule', bootstrap)
        self.assertIn('journal.json', bootstrap)
        self.assertIn('bundle_bytes(remote_assets=False,maintenance=', script)

    def test_report_names_checked_before_file_read(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(RuntimeError, 'ReportName'):
                ssh.validate_reports(Path(directory), {'htmlName': '../foreign.html', 'jsonName': 'TestResults-a.json'},
                                     Path('never-read'))

    def test_request_body_has_only_public_data(self):
        with tempfile.TemporaryDirectory() as directory:
            az = ssh.Azure(Path(directory), 'a'*16, 'b'*32)
            source = 'param($ConfigBase64,$Action)'
            cfg = dict(taskId='a'*16, runId='c'*32, hostName='mpvbr-scccccccc', nonce='b'*32,
                       publicKey='ssh-ed25519 MOCK task', controllerIp='8.8.8.8', privateIp='10.1.2.3')
            with patch.object(az, 'cli', return_value={'value': [{'message': json.dumps(dict(action='OPEN',
                    taskId=az.task, nonce=az.nonce, runId=ssh.shared.RUN, hostName=ssh.shared.HOST))}]}):
                az.legacy(source, cfg, 'OPEN')
            text = (Path(directory)/'legacy-open.json').read_text()
            self.assertNotIn('password', text.lower())
            self.assertNotIn('ciphertext', text.lower())
            self.assertNotIn('privatekey', text.lower())
            self.assertEqual(json.loads(text)['commandId'], 'RunPowerShellScript')


if __name__ == '__main__':
    unittest.main()
