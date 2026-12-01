import datetime as dt
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[3]/'archive/lab/scripts'))
import run_e2e as runner


class ManagedEntryTests(unittest.TestCase):
    def setUp(self):
        self.plan={'runId':'a'*32,'vmIds':['/vm/mpvbr-s12345678','/vm/mpvbr-a12345678'],
                   'deadlineUtc':(dt.datetime.now(dt.timezone.utc)+dt.timedelta(hours=4)).isoformat(),
                   'resourceGroup':'lab','location':'westus3','cleanupReserveSeconds':1800}
        self.config={'runId':self.plan['runId'],'attemptId':'12345678','bundleSha256':'b'*64,
                     'multiScopeAuthorized':True,
                     'testDeadlineUtc':runner.guest_deadline(self.plan)}

    def test_script_order_and_no_credential_reads_or_key_bytes(self):
        script=runner.build_managed_e2e_script(self.plan,self.config,'mpvbr-e2e-12345678','c'*32,
                                                'd'*64,'e'*64,'f'*64,self.config['testDeadlineUtc'])
        points=['$owner=Get-Content','UtcNow -ge','mpvbr-e2e-12345678.started','Start-E2E.ps1" -Algorithm SHA256',
                'Run-Entry.ps1" -Algorithm SHA256','control_key" -Algorithm SHA256',
                'SetAccessRuleProtection','reports.zip','RedirectStandardOutput','Start-Process']
        for earlier,later in zip(points[:-3],points[1:-2]):self.assertLess(script.index(earlier),script.index(later))
        self.assertLess(script.index('reports.zip'),script.index('Start-Process'))
        self.assertIn("Host='mpvbr-s12345678'",script)
        self.assertIn("Nonce='"+'c'*32+"'",script)
        self.assertNotIn('credentials.json',script)
        self.assertNotIn('Get-Content -LiteralPath $key',script)
        self.assertNotIn('ssh.exe',script)

    def test_deadline_and_report_acceptance_fail_closed(self):
        self.assertEqual(dt.datetime.fromisoformat(self.plan['deadlineUtc'])-
                         dt.datetime.fromisoformat(runner.guest_deadline(self.plan).replace('Z','+00:00')),
                         dt.timedelta(seconds=2700))
        self.assertLess(dt.datetime.fromisoformat(runner.guest_deadline(self.plan).replace('Z','+00:00')),
                        dt.datetime.fromisoformat(self.plan['deadlineUtc'])-dt.timedelta(seconds=900))
        good={'State':'Complete','RunId':self.plan['runId'],'AttemptId':'12345678','BundleSha256':'b'*64}
        multi={'RunId':self.plan['runId'],'AttemptId':'12345678','State':'Complete',
               'ScenarioNames':['multiple-baseline','multiple-mixed','multiple-restored']}
        runner.validate_report_acceptance(good,self.config,multi)
        for key,value in [('AttemptId','wrong'),('BundleSha256','c'*64),('State','Failed')]:
            wrong=dict(good,**{key:value})
            with self.assertRaises(RuntimeError):runner.validate_report_acceptance(wrong,self.config,multi)
        for bad in (None,dict(multi,AttemptId='old'),dict(multi,State='Skipped'),dict(multi,ScenarioNames=['multiple-baseline'])):
            with self.assertRaisesRegex(RuntimeError,'Lab.MultiQualificationIncomplete'):
                runner.validate_report_acceptance(good,self.config,bad)

    def test_receipt_requires_exact_attempt_and_numeric_exit(self):
        row={'Host':'mpvbr-s12345678','RunId':'a'*32,'AttemptId':'12345678','Nonce':'c'*32,
             'ChildExitCode':1,'State':'Failed'}
        self.assertEqual(runner.managed_receipt(json.dumps(row),self.plan,self.config,'c'*32),row)
        for value in (dict(row,AttemptId='old'),dict(row,ChildExitCode='1'),dict(row,State='Succeeded')):
            with self.assertRaises(RuntimeError):runner.managed_receipt(json.dumps(value),self.plan,self.config,'c'*32)

    def test_create_error_queries_same_id_no_second_create_and_redacts_terminal_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)
            (folder/'controller_ed25519').write_bytes(b'private-key')
            (folder/'credentials.json').write_text(json.dumps({'password':'a-private-password'}))
            (folder/'manifest.json').write_text('{}')
            created=[]
            def fake_az(args,**kwargs):
                if args[:3]==['vm','run-command','create']:
                    created.append(args)
                    raise RuntimeError('Lab.AzureFailure.Timeout')
                self.assertEqual(args[:3],['rest','--method','get'])
                name=created[0][created[0].index('--name')+1]
                return {'id':self.plan['vmIds'][0]+'/runCommands/'+name,'properties':{
                    'source':{'script':created[0][created[0].index('--script')+1]},
                    'instanceView':{'executionState':'Failed','exitCode':1,'output':'a-private-password','error':'a-private-password'}}}
            with patch.object(runner,'load_plan',return_value=self.plan),patch.object(runner,'az',side_effect=fake_az),\
                 patch.object(runner,'local',return_value='STAGE_OWNED'),patch.object(runner,'private_json') as stored,\
                 patch.object(runner,'budget_timeout',return_value=300):
                result=runner.execute_managed_e2e(folder/'manifest.json',self.config,[],'1.2.3.4')
            self.assertEqual(len(created),1)
            self.assertEqual(result['state'],'Failed')
            self.assertEqual(result['output'],'[REDACTED]')
            self.assertEqual(result['error'],'[REDACTED]')
            self.assertIsNone(result['receipt'])
            self.assertTrue(stored.called)

    def test_wrong_id_or_source_rejected_after_create_error(self):
        for mismatch in ('id','source'):
            with self.subTest(mismatch=mismatch),tempfile.TemporaryDirectory() as tmp:
                folder=Path(tmp)
                (folder/'controller_ed25519').write_bytes(b'key')
                (folder/'credentials.json').write_text('{}')
                created=[]
                def fake_az(args,**kwargs):
                    if args[:3]==['vm','run-command','create']:
                        created.append(args)
                        raise RuntimeError('Lab.AzureFailure.Timeout')
                    name=created[0][created[0].index('--name')+1]
                    expected=self.plan['vmIds'][0]+'/runCommands/'+name
                    script=created[0][created[0].index('--script')+1]
                    return {'id':'/vm/foreign' if mismatch=='id' else expected,
                            'properties':{'source':{'script':'foreign' if mismatch=='source' else script}}}
                with patch.object(runner,'load_plan',return_value=self.plan),patch.object(runner,'az',side_effect=fake_az),\
                     patch.object(runner,'local',return_value='STAGE_OWNED'),patch.object(runner,'private_json'),patch.object(runner,'budget_timeout',return_value=300):
                    with self.assertRaisesRegex(RuntimeError,'Lab.ManagedEntryOwnershipMismatch'):
                        runner.execute_managed_e2e(folder/'manifest.json',self.config,[],'1.2.3.4')
                self.assertEqual(len(created),1)


if __name__=='__main__':unittest.main()
