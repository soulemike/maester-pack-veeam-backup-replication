"""Pure-mock SSH controller checks; these tests never connect to Azure or read private inputs."""
import argparse
import base64
import gzip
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
    def validate_retention_fixture(self, retention_result='Skipped', reason='All assessed jobs use day-based retention', other_skip=False, change=None, provenance=None, summary=None, strip_summary_element=False):
        controls=json.loads((ssh.ROOT/'pack/catalog/coverage.json').read_text())['Controls']
        tests=[{'Id':c['TestId'],'Result':('Skipped' if c.get('Execution')=='AlwaysSkipped' else retention_result if c['TestId']=='MP.VBR.2011' else 'Passed'),'ResultDetail':{'TestResult':reason if c['TestId']=='MP.VBR.2011' else 'Synthetic evidence'}} for c in controls]
        expected_id='12345678-1234-1234-1234-123456789abc'
        proof=dict(automaticAccessDiscovery=True,administratorReadsRestricted=False,authenticationMethod='Password',apiRevision='1.3-rev3',transportSecurity='Verified',accessValidation='IdentityInventoryReadValidated',roleSource='ViewAllUsers',adminOperationAccess='ReadValidated',vbrId=expected_id,origin='https://'+ssh.shared.HOST+':9419/',roleValidation='Unavailable',assignedRoles=[],connectedAt='2026-01-01T00:00:00Z',accessValidatedAt='2026-01-01T00:00:01Z',adminOperationValidatedAt='2026-01-01T00:00:02Z')
        visible=provenance if provenance is not None else '\n'.join('- '+k+': '+v for k,v in {'Authentication method':'Password','API revision':'1.3-rev3','Transport security':'Verified','Server identity':expected_id,'Automatic access discovery':'Yes','Administrator reads restricted':'No','Access validation':'IdentityInventoryReadValidated','Role source':'ViewAllUsers'}.items())+'\n- Administrator endpoint ViewAllUsers: ReadValidated; GET access checked at: 2026-01-01 UTC'
        next(t for t in tests if t['Id']=='MP.VBR.4032')['ResultDetail']['TestResult']=visible
        if other_skip:next(t for t in tests if t['Id']=='MP.VBR.2010')['Result']='Skipped'
        if change:change(tests,proof)
        html=b'Synthetic report fixture'
        dataset={'Tests':tests}
        if summary is not None:
            tests.append({'Id':'MP.VBR.0001','Result':'Skipped'})
            dataset['Attachments']=[{'Name':'Environment Summary','TestId':'MP.VBR.0001','ContentType':'text/html','Id':'a'*32,'Size':len(summary)}]
            if not strip_summary_element:
                html += b'<script id="maester-attachment-' + b'a'*32 + b'">' + base64.b64encode(gzip.compress(summary)) + b'</script>'
        data=json.dumps(dataset).encode()
        receipt=dict(taskId='a'*16,runId=ssh.shared.RUN,engine='3.0.0',testCount=len(tests),skippedCount=7+int(summary is not None),errorCount=0,expectedVbrId=expected_id,actualVbrId=expected_id,presentedCertificateSha256=ssh.shared.PIN,connectProof=proof,postRunProof=proof.copy(),certificateBypass=False,analyzerStarted=False,backupOrRestoreCommandsIssued=False,htmlSha256=ssh.digest(html),outcomes=tests)
        if change and hasattr(change,'receipt'):change.receipt(receipt)
        receipt_bytes=json.dumps(receipt).encode()
        result=dict(taskId='a'*16,htmlName='TestResults-synthetic.html',jsonName='TestResults-synthetic.json',receiptSha256=ssh.digest(receipt_bytes),htmlSha256=ssh.digest(html),jsonSha256=ssh.digest(data))
        with tempfile.TemporaryDirectory() as directory:
            folder=Path(directory)
            (folder/'receipt.json').write_bytes(receipt_bytes)
            (folder/result['htmlName']).write_bytes(html)
            (folder/result['jsonName']).write_bytes(data)
            with patch.object(ssh.shared,'report_json_bytes',return_value=data),patch.object(ssh.shared,'read_approved_credential',return_value=('synthetic-user','SYNTHETIC_PASSWORD')):
                return ssh.validate_reports(folder,result,Path('never-read'),expected_id,include_environment_summary=summary is not None)

    def test_inventory_attachment_must_exist_and_is_scanned_after_decompression(self):
        summary=b'<h1>Environment Summary</h1>'
        self.assertEqual(self.validate_retention_fixture(summary=summary)[2][-1]['Id'],'MP.VBR.0001')
        with self.assertRaisesRegex(RuntimeError,'EnvironmentSummary'):
            self.validate_retention_fixture(summary=summary,strip_summary_element=True)
        with self.assertRaisesRegex(RuntimeError,'SecretInReport'):
            self.validate_retention_fixture(summary=summary+b'SYNTHETIC_PASSWORD')

    def test_conditional_retention_skip_requires_visible_all_day_based_evidence(self):
        self.assertEqual(len(self.validate_retention_fixture()[2]),len(json.loads((ssh.ROOT/'pack/catalog/coverage.json').read_text())['Controls']))
        with self.assertRaisesRegex(RuntimeError,'RetentionSkipEvidence'):
            self.validate_retention_fixture(reason='Evidence missing')

    def test_retention_never_passes_or_authorizes_other_active_test_skips(self):
        for result in ('Failed','Investigate'):
            with self.subTest(result=result):self.validate_retention_fixture(retention_result=result)
        with self.assertRaisesRegex(RuntimeError,'Outcomes'):
            self.validate_retention_fixture(retention_result='Error')
        with self.assertRaisesRegex(RuntimeError,'Outcomes'):
            self.validate_retention_fixture(retention_result='Passed')
        with self.assertRaisesRegex(RuntimeError,'Outcomes'):
            self.validate_retention_fixture(other_skip=True)

    def test_pqc_failed_observation_is_allowed_but_unknown_or_skipped_is_not(self):
        self.validate_retention_fixture(change=lambda tests, proof: next(
            t for t in tests if t['Id']=='MP.VBR.4033').update(Result='Failed'))
        for result in ('Investigate', 'Skipped', 'Error'):
            with self.subTest(result=result), self.assertRaisesRegex(RuntimeError,'Outcomes'):
                self.validate_retention_fixture(change=lambda tests, proof, result=result: next(
                    t for t in tests if t['Id']=='MP.VBR.4033').update(Result=result))

    def test_native_export_equivalence_preserves_findings_and_real_errors(self):
        a={'Tests':[{'Id':'test','Result':'Skipped','ErrorRecord':['native skip'],'ResultDetail':{'RelatedObjects':[],'TestResult':'Not assessed'}}]}
        b={'Tests':[{'Id':'test','Result':'Skipped','ResultDetail':{'RelatedObjects':None,'TestResult':'Not assessed'}}]}
        self.assertEqual(ssh.canonical_native_export(a),ssh.canonical_native_export(b))
        error={'Tests':[{'Id':'test','Result':'Error','ErrorRecord':['real collection error'],'ResultDetail':{'TestResult':'Error'}}]}
        self.assertEqual(ssh.canonical_native_export(error)['Tests'][0]['ErrorRecord'],['real collection error'])

    def test_receipt_and_rendered_provenance_both_required(self):
        def mutate_receipt(tests,proof):pass
        mutate_receipt.receipt=lambda r:r.update(presentedCertificateSha256='f'*64 if ssh.shared.PIN != 'f'*64 else 'e'*64)
        with self.assertRaisesRegex(RuntimeError,'ReceiptIntegrity'):self.validate_retention_fixture(change=mutate_receipt)
        mutate_receipt.receipt=lambda r:r['postRunProof'].update(profile='Auto')
        with self.assertRaisesRegex(RuntimeError,'ConnectionProof'):self.validate_retention_fixture(change=mutate_receipt)
        mutate_receipt.receipt=lambda r:r.update(errorCount=1)
        with self.assertRaisesRegex(RuntimeError,'ReceiptIntegrity'):self.validate_retention_fixture(change=mutate_receipt)
        with self.assertRaisesRegex(RuntimeError,'ProvenanceMismatch'):
            self.validate_retention_fixture(provenance='- Authentication method: Password\n- API revision: 1.3-rev2')
        with self.assertRaisesRegex(RuntimeError,'Outcomes'):
            self.validate_retention_fixture(change=lambda tests,proof:next(t for t in tests if t['Id']=='MP.VBR.2010').update(Result='Error'))

    def test_connection_proof_requires_exact_flags_and_no_legacy_aliases(self):
        def mutation(tests, proof):pass
        for key, values in (('automaticAccessDiscovery', (False, 1, 'true', None)),
                            ('administratorReadsRestricted', (True, 0, 'false', None))):
            for value in values:
                with self.subTest(key=key, value=value):
                    mutation.receipt=lambda receipt, key=key, value=value:receipt['postRunProof'].__setitem__(key, value)
                    with self.assertRaisesRegex(RuntimeError, 'ConnectionProof'):
                        self.validate_retention_fixture(change=mutation)
        for alias in ('profile','accessMode'):
            with self.subTest(alias=alias):
                mutation.receipt=lambda receipt, alias=alias:receipt['postRunProof'].__setitem__(alias, 'Auto')
                with self.assertRaisesRegex(RuntimeError, 'ConnectionProof'):
                    self.validate_retention_fixture(change=mutation)

    def test_rendered_provenance_requires_literal_flag_rows(self):
        normal='\n'.join('- '+k+': '+v for k,v in {'Authentication method':'Password','API revision':'1.3-rev3','Transport security':'Verified','Server identity':'12345678-1234-1234-1234-123456789abc','Automatic access discovery':'Yes','Administrator reads restricted':'No','Access validation':'IdentityInventoryReadValidated','Role source':'ViewAllUsers'}.items())+'\n- Administrator endpoint ViewAllUsers: ReadValidated; GET access checked at: 2026-01-01 UTC'
        for replaced in ('- Automatic access discovery: No','- Administrator reads restricted: Yes','- Requested restriction: Auto','- Detected access mode: ComprehensiveAdministrator'):
            original='- Automatic access discovery: Yes' if 'discovery' in replaced or 'Requested' in replaced else '- Administrator reads restricted: No'
            with self.subTest(replaced=replaced),self.assertRaisesRegex(RuntimeError, 'ProvenanceMismatch'):
                self.validate_retention_fixture(provenance=normal.replace(original,replaced))
        for alias in ('- Requested restriction: Auto','- Detected access mode: ComprehensiveAdministrator'):
            with self.subTest(alias=alias),self.assertRaisesRegex(RuntimeError, 'ProvenanceMismatch'):
                self.validate_retention_fixture(provenance=normal+'\n'+alias)

    def test_assessment_rejects_missing_or_invalid_guid_before_factory(self):
        for guid in (None,'not-a-guid','00000000-0000-0000-0000-00000000000g'):
            args=argparse.Namespace(authorize_start_deallocate=True,supervised_waiver=True,authorize_ssh=True,credential=Path('never-read'),operation='Assessment',expected_vbr_id=guid)
            with self.subTest(guid=guid),patch.object(ssh.shared,'read_approved_credential') as credential,patch.object(ssh,'Azure') as factory,self.assertRaisesRegex(RuntimeError,'InstallationIdentityRequired'):
                ssh.launch(args,factory)
            credential.assert_not_called();factory.assert_not_called()

    def test_installer_guard_clean_pending_and_unverified(self):
        with tempfile.TemporaryDirectory() as directory:
            folder=Path(directory);task='a'*16;nonce='b'*32
            base=dict(taskId=task,runId=ssh.shared.RUN,nonce=nonce,hostName=ssh.shared.HOST,windowsInstallerInProgress=False,msiserverState='Running',veeamSetupPresent=False,taskWorkerPresent=False,taskMediaAttached=False)
            with patch.object(ssh,'transfer'),patch.object(ssh,'process',return_value=json.dumps(base).encode()):
                clean=ssh.check_installer_activity(folder,'8.8.8.8',task,nonce)
            self.assertFalse(any(clean[k] for k in ('windowsInstallerInProgress','veeamSetupPresent','taskWorkerPresent','taskMediaAttached')))
            for index,field in enumerate(('windowsInstallerInProgress','veeamSetupPresent','taskWorkerPresent','taskMediaAttached')):
                target=folder/str(index);target.mkdir()
                with patch.object(ssh,'transfer'),patch.object(ssh,'process',return_value=json.dumps(dict(base,**{field:True})).encode()):
                    self.assertTrue(ssh.check_installer_activity(target,'8.8.8.8',task,nonce)[field])
            target=folder/'unverified';target.mkdir()
            with patch.object(ssh,'transfer',side_effect=RuntimeError('SSH unavailable')),self.assertRaises(RuntimeError):
                ssh.check_installer_activity(target,'8.8.8.8',task,nonce)

    def test_completion_guard_precedes_cleanup_and_deallocation(self):
        source=SCRIPT.read_text()
        block=source[source.index('    finally:\n        handlers={sig:signal.signal'):source.index('    if operation in (\'UpgradePrecheck\',\'UpgradeExecution\',\'IdentityValidation\'):\n        return folder')]
        self.assertLess(block.index('check_installer_activity('),block.index('if az.bootstrap_attempted and cfg:'))
        self.assertLess(block.index('check_installer_activity('),block.index('az.nsg_close()'))
        self.assertLess(block.index('check_installer_activity('),block.index("az.power('deallocate')"))
        self.assertIn('safe_to_deallocate=False\n                problems.append(\'InstallerActivityUnverified\')',block)
        self.assertIn('vmRetainedManualInterventionRequired',block)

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
                                      Path('never-read'),'12345678-1234-1234-1234-123456789abc')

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
