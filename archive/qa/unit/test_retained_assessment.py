"""Offline guard tests: do not start Azure or read credentials."""
import pathlib
import sys
import unittest
import tempfile
import datetime as dt
import json
import zipfile
import hashlib
import shutil
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / 'lab/scripts'))
import run_retained_assessment as retained


class RetainedAssessmentGuards(unittest.TestCase):
    @staticmethod
    def temp_folder():
        preferred = pathlib.Path('/home/azureuser/.local/share/opencode-v2/profile/tmp/opencode')
        return tempfile.TemporaryDirectory(dir=preferred if preferred.is_dir() else None)

    def test_new_window_requires_supervised_timer_waiver_at_both_gates(self):
        with self.temp_folder() as temp:
            folder = pathlib.Path(temp)
            now = dt.datetime.now(dt.timezone.utc)
            deadline = (now + dt.timedelta(hours=1)).isoformat().replace('+00:00','Z')
            old = {'runId':'1'*32,'vmIds':['server','agent'],'sdkCertificateSha256':'a'*64,
                   'deadlineUtc':'previous-deadline'}
            scope = {'JobIds':[]}
            plan = {**old,'retainedSource':'private-source','previousWindowDeadlineUtc':'previous-deadline',
                'approval':{'retainedReportOnly':True,'temporaryOwnedSshNsgFirewallKeyCommands':True,
                            'retainedRestCredentialsWithoutRotation':True,
                            'supervisedNoIndependentShutdownTimerWaiver':False},
                'cleanupReserveSeconds':1800,'retainedWindowHours':1,'computeWindowStartedUtc':now.isoformat().replace('+00:00','Z'),
                'deadlineUtc':deadline,'taskDeadlineUtc':deadline}
            (folder/'scope.json').write_text(json.dumps(scope))
            (folder/'assessment-policy.json').write_text(json.dumps({'ServiceClassPolicyJson':''}))
            authorization = {'ownerRunId':old['runId'],'certificateSha256':old['sdkCertificateSha256'],
                'deadlineUtc':deadline,'cleanupReserveSeconds':1800,
                **{k:True for k in ('temporaryOwnedSshNsgFirewallKeyCommandsApproved',
                    'retainedRestCredentialsWithoutRotationApproved','supervisedNoIndependentShutdownTimerWaiver',
                    'noNewVmsDisksOrVbrMutations','deallocateBoth')},
                'supervisedNoIndependentShutdownTimerRisk':
                    'SIGKILL or supervisor loss can leave VMs running; supervised active task only'}
            (folder/'authorization.json').write_text(json.dumps(authorization))
            with patch.object(retained.lab,'load_plan',return_value=plan),patch.object(retained,'read_scope',return_value=(old,scope)):
                with self.assertRaisesRegex(RuntimeError,'Lab.RetainedWindowMismatch'):
                    retained.verify_window(folder/'manifest.json')
                plan['approval']['supervisedNoIndependentShutdownTimerWaiver']=True
                authorization['supervisedNoIndependentShutdownTimerWaiver']=False
                (folder/'authorization.json').write_text(json.dumps(authorization))
                with self.assertRaisesRegex(RuntimeError,'Lab.RetainedAuthorizationMismatch'):
                    retained.verify_window(folder/'manifest.json')
                authorization['supervisedNoIndependentShutdownTimerWaiver']=True
                (folder/'authorization.json').write_text(json.dumps(authorization))
                self.assertIs(retained.verify_window(folder/'manifest.json'),plan)

    def test_native_complete_allows_failures_but_not_missing_execution(self):
        ids=[f'MP.VBR.{i:04d}' for i in range(21)]
        catalog={'Controls':[{'TestId':id} for id in ids]}
        summary={'ErrorCode':None,'AllControlsExecuted':True,'NativeMaesterVersion':'3.0.0',
                 'AllControlCount':21,'AllControlMatrix':[{'Id':id,'Result':'Failed' if i==0 else 'Investigate'}
                                                     for i,id in enumerate(ids)]}
        retained.validate_complete_native_report(summary,catalog,ids)
        for key,value in (('ErrorCode','Lab.Failed'),('AllControlsExecuted',False),
                          ('NativeMaesterVersion','2.0.0'),('AllControlCount',20)):
            with self.subTest(key=key):
                failed={**summary,key:value}
                with self.assertRaisesRegex(RuntimeError,'Lab.RetainedNativeReportIncomplete'):
                    retained.validate_complete_native_report(failed,catalog,ids)

    def test_unstaged_guests_skip_cleanup_commands_with_journal_proof(self):
        with self.temp_folder() as temp:
            folder=pathlib.Path(temp);(folder/'controller_ed25519.pub').write_text('ssh-ed25519 AAAA lab')
            plan={'vmIds':['server','agent'],'runId':'1'*32,'resourceGroup':'lab','location':'westus3'}
            (folder/'guest-stage.json').write_text(json.dumps({'attemptId':'12345678',
                'bootstrapAttempted':{'server':False,'agent':False},'credentialTransferAttempted':False}))
            records=[]
            with patch.object(retained.lab,'load_plan',return_value=plan),patch.object(retained.lab,'assert_owned'), \
                 patch.object(retained.lab,'az',return_value={}) as az, \
                 patch.object(retained.lab,'private_json',side_effect=lambda path,data:records.append(data)):
                retained.cleanup_retained_guests(folder/'manifest.json','12345678')
            self.assertEqual(len(records[-1]['vms']),2)
            self.assertTrue(all(x['notStaged'] for x in records[-1]['vms']))
            self.assertFalse(any('run-command' in call.args[0] for call in az.call_args_list))

    def test_pending_owned_cleanup_is_not_deleted_and_both_guests_attempted(self):
        with self.temp_folder() as temp:
            folder=pathlib.Path(temp);(folder/'controller_ed25519.pub').write_text('ssh-ed25519 AAAA lab')
            plan={'vmIds':['server','agent'],'runId':'1'*32,'resourceGroup':'lab','location':'westus3'}
            (folder/'guest-stage.json').write_text(json.dumps({'attemptId':'12345678',
                'bootstrapAttempted':{'server':True,'agent':True},'credentialTransferAttempted':False}))
            scripts={};deletes=[];records=[]
            def az(args,timeout=120,parse=True):
                if args[:2]==['vm','get-instance-view']:
                    return {'instanceView':{'statuses':[{'code':'PowerState/running'}]}}
                if args[:3]==['vm','run-command','create']:
                    scripts[args[args.index('--name')+1]]=args[args.index('--script')+1]
                    return None
                if args[:3]==['rest','--method','get']:
                    identity=args[args.index('--url')+1].split('?',1)[0].removeprefix('https://management.azure.com')
                    return {'id':identity,'properties':{'source':{'script':scripts[identity.rsplit('/',1)[-1]]},
                        'instanceView':{'executionState':'Pending'}}}
                if args[:3]==['rest','--method','delete']:
                    deletes.append(args)
                return {}
            with patch.object(retained.lab,'load_plan',return_value=plan),patch.object(retained.lab,'assert_owned'), \
                 patch.object(retained.lab,'az',side_effect=az),patch.object(retained.time,'monotonic',side_effect=[0,131,0,131]), \
                 patch.object(retained.lab,'private_json',side_effect=lambda path,data:records.append(data)):
                with self.assertRaisesRegex(RuntimeError,'Lab.RetainedCleanupIncomplete'):
                    retained.cleanup_retained_guests(folder/'manifest.json','12345678')
            self.assertEqual(len(scripts),2)
            self.assertEqual(deletes,[])
            self.assertTrue(all(row['commandUnresolved'] for row in records[-1]['vms']))

    def test_real_bundle_matches_exact_pack_shape_and_runtime_allowlist(self):
        with self.temp_folder() as temp:
            folder=pathlib.Path(temp)
            repo_root=retained.lab.ROOT
            pack_root=retained.lab.PACK_ROOT
            fixture_root=folder/'repository'
            tools=fixture_root/'.tools';tools.mkdir(parents=True)
            versions=json.loads((repo_root/'archive/qa/versions.json').read_text())
            # Packaging needs bytes and pinned digests, not executable modules.
            # Keep this offline guard independent of downloads or a local cache.
            for name in ('Maester','Microsoft.Graph.Authentication','Pester'):
                package=tools/f"{name}-{versions[name]['Version']}.nupkg"
                with zipfile.ZipFile(package,'w') as archive:
                    archive.writestr(name+'.nuspec','<package><metadata><id>'+name+'</id></metadata></package>')
                versions[name]['Sha256']=hashlib.sha256(package.read_bytes()).hexdigest()
            versions_path=fixture_root/'archive/qa/versions.json'
            versions_path.parent.mkdir(parents=True)
            versions_path.write_text(json.dumps(versions))
            guest_root=fixture_root/'archive/lab/guest';guest_root.mkdir(parents=True)
            for name in ('Invoke-RetainedAssessment.ps1','Invoke-NativeAssessment.ps1'):
                shutil.copyfile(repo_root/'archive/lab/guest'/name,guest_root/name)
            with patch.object(retained.lab,'ROOT',fixture_root),patch.object(retained.lab,'PACK_ROOT',pack_root), \
                 patch.object(retained.lab,'load_plan',return_value={}),patch.object(retained.lab,'private_json'):
                bundle=retained.report_bundle(folder/'manifest.json')
            expected={'pack/'+p.relative_to(pack_root).as_posix() for p in pack_root.rglob('*') if p.is_file()}
            expected.update({'guest/Invoke-RetainedAssessment.ps1','guest/Invoke-NativeAssessment.ps1','versions.json'})
            expected.update({'runtime/'+name+'.nupkg' for name in ('Maester','Microsoft.Graph.Authentication','Pester')})
            with zipfile.ZipFile(bundle) as archive:
                self.assertEqual(set(archive.namelist()),expected)
                self.assertEqual(len(archive.namelist()),len(expected))
                self.assertIn('pack/tests/suite.json',expected)
                self.assertIn('pack/assets/banner.png',expected)
                self.assertIn('pack/assets/banner.svg',expected)
                self.assertEqual(json.loads(archive.read('versions.json'))['Maester']['Version'],'3.0.0')
                for name in ('Maester','Microsoft.Graph.Authentication','Pester'):
                    self.assertEqual(hashlib.sha256(archive.read('runtime/'+name+'.nupkg')).hexdigest(),versions[name]['Sha256'])
                self.assertFalse(any(x.startswith('guest/') and x not in
                    ('guest/Invoke-RetainedAssessment.ps1','guest/Invoke-NativeAssessment.ps1') for x in expected))
            with patch.object(retained.lab,'ROOT',fixture_root),patch.object(retained.lab,'PACK_ROOT',pack_root), \
                 patch.object(retained.lab,'load_plan',return_value={}),patch.object(retained.lab,'private_json'):
                package=tools/f"Maester-{versions['Maester']['Version']}.nupkg"
                package.write_bytes(b'corrupt runtime fixture')
                with self.assertRaisesRegex(RuntimeError,'Lab.RuntimePackageIntegrity'):
                    retained.report_bundle(folder/'manifest.json','-00000001')
                package.unlink()
                with self.assertRaisesRegex(RuntimeError,'Lab.RuntimePackageIntegrity'):
                    retained.report_bundle(folder/'manifest.json','-00000002')

    def test_service_class_policy_must_partition_approved_ids(self):
        scope = {'JobIds': [f'00000000-0000-0000-0000-{n:012x}' for n in (1,2,3)]}
        policy = {'Classes': [
            {'Name':'Lab14Day','MinimumRetentionDays':14,'RequiredJobBackupDays':['Monday'], 'JobIds':scope['JobIds'][:2]},
            {'Name':'Lab28Day','MinimumRetentionDays':28,'RequiredJobBackupDays':['Monday','Tuesday'], 'JobIds':scope['JobIds'][2:]}]}
        self.assertIn('Lab28Day', retained.validate_service_policy(policy, scope))
        policy['Classes'][1]['JobIds'] = [scope['JobIds'][0]]
        with self.assertRaisesRegex(RuntimeError, 'Lab.InvalidServiceClassPolicy'):
            retained.validate_service_policy(policy, scope)
        policy['Classes'][1]['JobIds'] = scope['JobIds'][2:]
        policy['Classes'][1]['MinimumRetentionDays'] = 14
        with self.assertRaisesRegex(RuntimeError, 'Lab.InvalidServiceClassPolicy'):
            retained.validate_service_policy(policy, scope)

    def test_window_rejects_oversized_and_boolean_leases_before_private_io(self):
        for hours in (0, 3, True, 1.5):
            with self.subTest(hours=hours), patch.object(retained, 'read_scope', side_effect=AssertionError('read')):
                with self.assertRaisesRegex(RuntimeError, 'Lab.InvalidRetainedWindow'):
                    retained.new_window(pathlib.Path('/nonexistent/foreign-report'), hours=hours)

    def test_source_cannot_be_substituted(self):
        with self.assertRaisesRegex(RuntimeError, 'Lab.RetainedSourceMismatch'):
            retained.read_scope(pathlib.Path('/nonexistent/foreign-report'))

    def test_launch_requires_explicit_gate(self):
        text = (pathlib.Path(retained.__file__).read_text())
        self.assertIn("args.ga_reviewed_and_start_approved", text)
        self.assertIn("raise SystemExit('Lab.ExplicitLaunchGateMissing')", text)

    def test_bundle_and_guest_do_not_name_mutating_harness(self):
        script = pathlib.Path(retained.__file__).read_text()
        guest = (pathlib.Path(retained.__file__).resolve().parents[1] / 'guest/Invoke-RetainedAssessment.ps1').read_text()
        for text in (script, guest):
            for name in ('Seed-Vbr.ps1','Seed-MultiScope.ps1','Install-Vbr.ps1','Start-E2E.ps1','Invoke-DirectMulti.ps1'):
                self.assertNotIn(name, text)

    def test_reader_inventory_uses_catalog_count_instead_of_historical_twenty_one(self):
        guest = (pathlib.Path(retained.__file__).resolve().parents[1] / 'guest/Invoke-RetainedAssessment.ps1').read_text()
        self.assertIn('$readerIds.Count -ne $readerCatalogIds.Count', guest)
        self.assertIn('$readerCatalogIds|Where-Object{$_ -cnotin $readerIds}', guest)
        self.assertNotIn('$readerIds.Count -ne 21', guest)

    def test_partial_access_open_failure_still_closes_access_and_deallocates(self):
        with self.temp_folder() as temp:
            folder = pathlib.Path(temp)
            (folder / 'known_hosts').write_text('host server-pin\n')
            (folder / 'agent_known_hosts').write_text('host agent-pin\n')
            plan = {'vmIds':['server','agent'], 'retainedSource':str(folder),
                    'serverHostKey':'server-pin', 'agentHostKey':'agent-pin'}
            with patch.object(retained, 'verify_window', return_value=plan), \
                  patch.object(retained, 'report_bundle', return_value=folder/'bundle.zip'), \
                  patch.object(retained, 'local_exact_bundle_preflight'), \
                 patch.object(retained.e2e, 'key_pair', return_value=(folder/'key','public')), \
                 patch.object(retained.e2e, 'budget_timeout', return_value=60), \
                 patch.object(retained.signal, 'signal'), patch.object(retained.signal, 'alarm'), \
                 patch.object(retained.lab, 'assert_owned'), \
                 patch.object(retained.lab, 'az', return_value={'instanceView':{'statuses':[{'code':'PowerState/deallocated'}]}}), \
                 patch.object(retained.e2e, 'reopen_owned_scp', side_effect=RuntimeError('Lab.OpenFailed')), \
                 patch.object(retained, 'cleanup_retained_guests', side_effect=RuntimeError('Lab.CleanupFailed')), \
                 patch.object(retained, 'retire_retained_bootstraps'), \
                 patch.object(retained.lab, 'ignore_cleanup_signals'), \
                 patch.object(retained.lab, 'private_json'), \
                 patch.object(retained.e2e, 'close_scp') as close, \
                 patch.object(retained.lab, 'deallocate') as deallocate:
                with self.assertRaisesRegex(RuntimeError, 'Lab.OpenFailed'):
                    retained.run(folder/'manifest.json')
                close.assert_called_once()
                deallocate.assert_called_once()

    def test_live_bundle_contains_companions_and_icon_but_no_controller_key(self):
        text = pathlib.Path(retained.__file__).read_text()
        self.assertIn("glob('Test.MP.VBR.*.md')", text)
        self.assertIn('helpers/assets/veeam-backup-replication.svg', text)
        staged = text.split('for source, dest in (',1)[1].split('# The guest child',1)[0]
        self.assertNotIn('control_key', staged)
        self.assertNotIn('agent_known_hosts', staged)


if __name__ == '__main__':
    unittest.main()
