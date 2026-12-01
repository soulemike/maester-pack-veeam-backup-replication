import sys
import json
import hashlib
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'archive/lab/scripts'))
import run_e2e as runner


class CommandRetentionTests(unittest.TestCase):
    def test_source_bundle_contains_only_allowlisted_pack_and_explicit_lab_inputs(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            pack = root / 'pack'
            for name in ('helpers', 'connectors', 'tests', 'catalog', 'public', 'docs'):
                (pack / name).mkdir(parents=True)
                (pack / name / 'shipped.txt').write_text('synthetic')
            for name in ('maester-pack.json', 'maester-pack.guide.json', 'README.md', 'LICENSE'):
                (pack / name).write_text('synthetic')
            guest = root / 'archive/lab/guest'
            guest.mkdir(parents=True)
            for name in ('Install-Vbr.ps1', 'Seed-Vbr.ps1', 'Start-E2E.ps1'):
                (guest / name).write_text('synthetic')
            (root / 'archive/lab/runtime-pins.json').write_text('{}')
            qa = root / 'archive/qa'
            qa.mkdir(parents=True)
            (qa / 'versions.json').write_text(json.dumps({name: {'Version': '1', 'Sha256': hashlib.sha256(b'synthetic').hexdigest()}
                for name in ('Microsoft.Graph.Authentication', 'Maester', 'Pester')}))
            tools = root / '.tools'
            tools.mkdir()
            for name in ('Microsoft.Graph.Authentication', 'Maester', 'Pester'):
                (tools / f'{name}-1.nupkg').write_bytes(b'synthetic')
            (root / '.private').mkdir()
            (root / '.private/secret.txt').write_text('excluded')
            (qa / 'development.txt').write_text('excluded')
            (root / 'image.iso').write_text('excluded')
            with patch.object(runner, 'ROOT', root), patch.object(runner, 'PACK_ROOT', pack), \
                 patch.object(runner, 'load_plan', return_value={}), patch.object(runner, 'private_json'):
                bundle = runner.source_bundle(root / 'manifest.json')
            with zipfile.ZipFile(bundle) as archive:
                names = set(archive.namelist())
                self.assertIn('pack/maester-pack.json', names)
                self.assertIn('pack/docs/shipped.txt', names)
                self.assertIn('guest/Start-E2E.ps1', names)
                self.assertTrue(all(name.startswith(('pack/', 'guest/', 'runtime/')) or name in ('runtime-pins.json', 'versions.json') for name in names))
                self.assertFalse(any(part in ('.private', '.tools', 'archive', 'qa', 'lab') for name in names for part in Path(name).parts))

    def test_cleanup_waits_for_owned_terminal_success_not_pending_exit_zero(self):
        import tempfile
        vm='/subscriptions/test/resourceGroups/lab/providers/Microsoft.Compute/virtualMachines/mpvbr-a01234567'
        plan={'runId':'0123456789abcdef0123456789abcdef','resourceGroup':'lab','location':'westus3','vmIds':[vm.replace('mpvbr-a','mpvbr-s'),vm]}
        created={}; gets=[]
        def fake(args, **kwargs):
            if args[:2]==['vm','show']:return {}
            if args[:2]==['vm','get-instance-view']:return {'instanceView':{'statuses':[{'code':'PowerState/running'}]}}
            if args[:3]==['vm','run-command','create']:
                created['name']=args[args.index('--name')+1];created['script']=args[args.index('--script')+1]
                self.assertEqual(args[args.index('--async-execution')+1],'true');return {}
            gets.append(1)
            state='Pending' if len(gets)==1 else 'Succeeded'
            return {'id':vm+'/runCommands/'+created['name'],'properties':{'source':{'script':created['script']},
                'instanceView':{'executionState':state,'exitCode':0,'output':'' if state=='Pending' else json.dumps({'Host':'mpvbr-a01234567','Purpose':'Agent','RunId':plan['runId'],'Nonce':'a'*32,'SecretsAbsent':True,'KeyAbsent':True})+'\nCLEANUP_OK'}}}
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'manifest.json';(Path(folder)/'controller_ed25519.pub').write_text('ssh-ed25519 AAAABBBB lab')
            with patch.object(runner,'load_plan',return_value=plan),patch.object(runner,'assert_owned'), \
                 patch.object(runner,'prune_completed_lab_commands'),patch.object(runner,'az',side_effect=fake), \
                  patch.object(runner,'private_json'),patch.object(runner.time,'sleep'),patch.object(runner.secrets,'token_hex',return_value='a'*32):
                self.assertTrue(runner.cleanup_guest_credentials(path,vm))
        self.assertEqual(len(gets),2)

    def test_windows_agent_control_ports_are_private_peer_only(self):
        import json
        template=json.loads((Path(__file__).resolve().parents[3]/'archive/lab/azure/main.json').read_text())
        rules={rule['name']:rule['properties'] for resource in template['resources'] if resource['type']=='Microsoft.Network/networkSecurityGroups' for rule in resource['properties']['securityRules']}
        self.assertIn('6184-6195',rules['VbrPrivateServices']['destinationPortRanges'])
        self.assertEqual(rules['VbrPrivateServices']['sourceAddressPrefix'],'10.64.30.4/32')
        self.assertIn('10005',rules['AgentPrivateServices']['destinationPortRanges'])
        self.assertEqual(rules['AgentPrivateServices']['sourceAddressPrefix'],'10.64.30.5/32')
        self.assertEqual(rules['TemporaryControllerSCP']['destinationPortRange'],'22')

    def test_media_reuse_requires_exact_owned_successful_install_receipt(self):
        plan={'runId':'owned','vmIds':['/virtualMachines/mpvbr-s01234567']}
        evidence={'Host':'MPVBR-S01234567','Owner':'owned','ReceiptOwner':'owned','State':'Success','ServicePresent':True}
        self.assertTrue(runner.owned_install_receipt_matches(plan,evidence))
        for key,value in [('Host','foreign'),('Owner','foreign'),('ReceiptOwner','foreign'),('State','Failed'),('ServicePresent',False),('ServicePresent','true')]:
            bad=dict(evidence);bad[key]=value
            self.assertFalse(runner.owned_install_receipt_matches(plan,bad))

    def test_guest_cleanup_timeout_records_incomplete_and_cancels_alarm(self):
        saved = []
        with patch.object(runner, 'load_plan', return_value={'vmIds':['one','two']}), \
             patch.object(runner.signal, 'signal'), patch.object(runner.signal, 'alarm') as alarm, \
             patch.object(runner, 'cleanup_guest_credentials_ssh', side_effect=TimeoutError('expired')), \
             patch.object(runner, 'private_json', side_effect=lambda p,v:saved.append(v)):
            with self.assertRaises(TimeoutError):
                runner.cleanup_running_guests(Path('manifest.json'))
        self.assertEqual(alarm.call_args_list[0].args, (360,))
        self.assertEqual(alarm.call_args_list[-1].args, (0,))
        self.assertFalse(saved[0]['complete'])

    def test_cleanup_receipt_rejects_foreign_missing_or_ambiguous_proof(self):
        plan={'runId':'a'*32,'vmIds':['/vm/mpvbr-s11111111','/vm/mpvbr-a11111111']}
        row={'Host':'mpvbr-a11111111','Purpose':'Agent','RunId':plan['runId'],'Nonce':'b'*32,'SecretsAbsent':True,'KeyAbsent':True}
        good=json.dumps(row)+'\nCLEANUP_OK'
        self.assertEqual(runner.cleanup_receipt(good,plan,plan['vmIds'][1],'b'*32),row)
        for key,value in [('Host','foreign'),('Nonce','c'*32),('SecretsAbsent','true'),('KeyAbsent',False),('Purpose','Vbr')]:
            wrong=dict(row);wrong[key]=value
            with self.assertRaises(RuntimeError):runner.cleanup_receipt(json.dumps(wrong)+'\nCLEANUP_OK',plan,plan['vmIds'][1],'b'*32)
        for bad in (json.dumps(row)+'\n'+json.dumps(row)+'\nCLEANUP_OK',json.dumps(row),'CLEANUP_OK'):
            with self.assertRaises(RuntimeError):runner.cleanup_receipt(bad,plan,plan['vmIds'][1],'b'*32)

    def test_legacy_script_exact_and_new_guard_precedes_removal(self):
        plan={'runId':'a'*32,'vmIds':['/vm/mpvbr-s11111111','/vm/mpvbr-a11111111']}
        public='ssh-ed25519 AAAABBBB lab'
        legacy=runner.legacy_cleanup_script(plan['runId'],public)
        self.assertEqual(legacy,"$ErrorActionPreference='Stop'; $o=Get-Content C:/mpvbrstage/owner.json -Raw|ConvertFrom-Json; if($o.RunId -cne '"+plan['runId']+"'){throw 'Lab.CleanupOwnerMismatch'}; foreach($p in @('C:/mpvbrstage/control_key','C:/mpvbrstage/credentials.json','C:/mpvbrstage/agent-config.json')){if(Test-Path $p){Remove-Item $p -Force};if(Test-Path $p){throw 'Lab.SecretRemovalFailed'}}; $f='C:/ProgramData/ssh/administrators_authorized_keys'; if(Test-Path $f){$remaining=@(Get-Content $f|Where-Object{$_ -cne '"+public+"'});Set-Content $f -Value $remaining -Encoding ascii;if(@(Get-Content $f|Where-Object{$_ -ceq '"+public+"'}).Count){throw 'Lab.KeyAuthorizationRemovalFailed'}}; Write-Output CLEANUP_OK")
        script=runner.cleanup_script(plan,plan['vmIds'][1],public,'b'*32)
        self.assertLess(script.index('Lab.CleanupOwnerMismatch'),script.index('Lab.CleanupHostMismatch'))
        self.assertLess(script.index('Lab.CleanupHostMismatch'),script.index('Lab.CleanupPurposeMismatch'))
        self.assertLess(script.index('Lab.CleanupPurposeMismatch'),script.index('Remove-Item'))
        self.assertLess(script.index('Remove-Item'),script.index('SecretsAbsent=$true'))
        self.assertLess(len('powershell.exe -NoProfile -NonInteractive -EncodedCommand '+__import__('base64').b64encode(script.encode('utf-16le')).decode()),7500)

    def test_cleanup_three_phases_and_private_proxy_options(self):
        import tempfile
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'manifest.json'; vmids=['/vm/mpvbr-s11111111','/vm/mpvbr-a11111111']
            plan={'runId':'a'*32,'vmIds':vmids,'verifiedServerAddress':'8.8.8.8','serverHostKey':'ssh-ed25519 AAAABBBB','agentHostKey':'ssh-ed25519 AAAACCCC'}
            (Path(folder)/'controller_ed25519').write_text('key')
            (Path(folder)/'controller_ed25519.pub').write_text('ssh-ed25519 AAAABBBB lab')
            (Path(folder)/'known_hosts').write_text('8.8.8.8 ssh-ed25519 AAAABBBB\n')
            (Path(folder)/'agent_known_hosts').write_text('10.64.30.5 ssh-ed25519 AAAACCCC\n')
            with patch.object(runner,'load_plan',return_value=plan),patch.object(runner,'assert_owned'),patch.object(runner,'az',return_value={'instanceView':{'statuses':[{'code':'PowerState/running'}]}}),patch.object(runner,'local',side_effect=RuntimeError('Lab.LocalCommandFailed')) as local:
                with self.assertRaises(RuntimeError):runner.cleanup_guest_credentials_ssh(path,vmids[1])
            args=local.call_args.args[0]
            self.assertEqual(args[0],'ssh')
            self.assertIn('opagent@10.64.30.5',args)
            self.assertIn('-F',args)
            self.assertIn('/dev/null',args)
            self.assertIn('IdentitiesOnly=yes',args)
            self.assertIn('StrictHostKeyChecking=yes',args)
            self.assertIn('BatchMode=yes',args)
            proxy=next(item for item in args if item.startswith('ProxyCommand='))
            self.assertIn('opvbradmin@8.8.8.8',proxy)
            self.assertIn('UserKnownHostsFile='+str(Path(folder)/'known_hosts'),proxy)
            self.assertIn('-W',proxy)
        calls=[];saved=[]
        def ssh(path,vm):calls.append(('ssh',vm));raise RuntimeError('failed')
        def azure(path,vm):calls.append(('azure',vm));return vm==vmids[0]
        with patch.object(runner,'load_plan',return_value=plan),patch.object(runner,'cleanup_guest_credentials_ssh',side_effect=ssh),patch.object(runner,'cleanup_guest_credentials',side_effect=azure),patch.object(runner,'private_json',side_effect=lambda p,v:saved.append(v)),patch.object(runner.signal,'signal'),patch.object(runner.signal,'alarm') as alarm:
            runner.cleanup_running_guests(Path('manifest.json'))
        self.assertEqual(calls,[('ssh',vmids[1]),('ssh',vmids[0]),('azure',vmids[0]),('azure',vmids[1])])
        self.assertEqual(alarm.call_args_list[-1].args,(0,))
        self.assertTrue(saved[0]['vms'][0]['removed'])

    def test_prior_gate_blocks_bootstrap_and_scp_but_deallocates(self):
        import tempfile
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'manifest.json'
            plan={'runId':'a'*32,'vmIds':['vm-vbr','vm-agent'],'approval':{},'shutdownGuardsVerified':True,'deadlineUtc':'2099-01-01T00:00:00Z'}
            calls=[]
            with patch.object(runner,'load_plan',return_value=plan),patch.object(runner,'require_approval'), \
                 patch.object(runner,'source_bundle',return_value=Path(folder)/'bundle.zip'), \
                 patch.object(runner,'key_pair',return_value=(Path(folder)/'controller_ed25519','ssh-ed25519 AAAABBBB lab')), \
                 patch.object(runner.ROOT.__class__,'glob',return_value=[Path(folder)/'approved.lic']), \
                 patch.object(runner,'budget_timeout',return_value=1000),patch.object(runner,'create_compute',side_effect=lambda p:calls.append('create')), \
                 patch.object(runner,'settle_prior_cleanups',side_effect=RuntimeError('Lab.PriorCleanupDidNotFinish')), \
                 patch.object(runner,'bootstrap_ssh',side_effect=AssertionError('bootstrap forbidden')), \
                 patch.object(runner,'local',side_effect=AssertionError('SCP forbidden')), \
                 patch.object(runner,'cancel_and_settle',side_effect=lambda p:calls.append('settle')), \
                 patch.object(runner,'cleanup_running_guests',side_effect=lambda p:calls.append('cleanup')), \
                 patch.object(runner,'close_scp',side_effect=lambda p:calls.append('close')), \
                 patch.object(runner,'deallocate',side_effect=lambda p:calls.append('deallocate')), \
                 patch.object(runner.signal,'signal'),patch.object(runner.signal,'alarm'):
                with self.assertRaisesRegex(RuntimeError,'Lab.PriorCleanupDidNotFinish'):runner.run(path)
            self.assertEqual(calls,['create','settle','close','deallocate'])

    def test_prior_gate_requires_exact_old_script_terminal_success_and_confirmed_deletion(self):
        old='b'*32
        new=old  # Operating-window repair retains the exact resource-owner RunId.
        vm='/subscriptions/test/resourceGroups/lab/providers/Microsoft.Compute/virtualMachines/mpvbr-s'+old[:8]
        name='mpvbr-secret-cleanup-12345678'
        public='ssh-ed25519 AAAABBBB lab'
        script=runner.legacy_cleanup_script(old,public)
        plan={'subscription':'test','resourceGroup':'lab','runId':new,'vmIds':[vm],'previousOwnedPublicKey':public,
              'priorCleanupCommands':[{'vmId':vm,'name':name,'script':script}]}
        calls=[];responses=iter(['Pending','Succeeded'])
        def az(args,**kwargs):
            if args[:2]==['vm','show']:return {'id':vm,'tags':{'Project':'mp.vbr','RunId':old}}
            if args[:2]==['vm','get-instance-view']:return {'instanceView':{'statuses':[{'code':'PowerState/running'}],'vmAgent':{'statuses':[{'code':'ProvisioningState/succeeded'}]}}}
            if '/runCommands?' in args[args.index('--url')+1]:return {'value':[]}
            method=args[args.index('--method')+1]
            calls.append(method)
            if method=='delete':return {}
            if calls.count('get')==3:raise RuntimeError('Lab.AzureFailure.ResourceNotFound')
            return {'id':vm+'/runCommands/'+name,'properties':{'source':{'script':script},'instanceView':{
                'executionState':next(responses),'exitCode':0,'output':'CLEANUP_OK'}}}
        with patch.object(runner,'load_plan',return_value=plan),patch.object(runner,'az',side_effect=az),patch.object(runner,'budget_timeout',return_value=600), \
             patch.object(runner,'private_json'),patch.object(runner.time,'sleep'):
            runner.settle_prior_cleanups(Path('manifest.json'))
        self.assertEqual(calls,['get','get','delete','get'])
        plan['priorCleanupCommands'][0]['script']=script+'; Write-Output foreign'
        with patch.object(runner,'load_plan',return_value=plan),patch.object(runner,'az',side_effect=AssertionError('unowned fetch forbidden')):
            with self.assertRaises(RuntimeError):runner.settle_prior_cleanups(Path('manifest.json'))

    def test_only_exact_owned_terminal_bootstraps_are_retired(self):
        vm = '/subscriptions/test/resourceGroups/lab/providers/Microsoft.Compute/virtualMachines/mpvbr-s01234567'
        plan = {'runId': '0123456789abcdef0123456789abcdef'}
        names = ['mpvbr-ssh-vbr-11111111', 'mpvbr-ssh-vbr-22222222',
                 'mpvbr-ssh-vbr-33333333', 'mpvbr-secret-cleanup-44444444', 'mpvbr-secret-cleanup-55555555', 'unrelated']
        entries = [{'name': name, 'id': vm+'/runCommands/'+name} for name in names]
        entries += [{'name': 'unrelated'+str(i)} for i in range(14)]
        deleted = []
        saved = []
        binding = "-RunId '"+plan['runId']+"' -ExpectedHostname 'mpvbr-s01234567'"

        def fake(args, **kwargs):
            if args[:2] == ['vm', 'show']:return {}
            url = args[args.index('--url')+1]
            if args[args.index('--method')+1] == 'delete':
                deleted.append(url)
                return {}
            if '/runCommands?' in url:return {'value': entries}
            name = url.split('/runCommands/')[1].split('?')[0]
            script = 'foreign' if name.endswith(('22222222','55555555')) else binding
            if name.endswith('44444444'):
                script = "$o=Get-Content C:/mpvbrstage/owner.json -Raw|ConvertFrom-Json; if($o.RunId -cne '"+plan['runId']+"'){throw 'Lab.CleanupOwnerMismatch'}; Write-Output CLEANUP_OK"
            return {'id': vm+'/runCommands/'+name, 'properties': {
                'source': {'script': script},
                'instanceView': {'executionState': 'Running' if name.endswith('33333333') else 'Succeeded'}}}

        with patch.object(runner, 'load_plan', return_value=plan), patch.object(runner, 'assert_owned'), \
             patch.object(runner, 'az', side_effect=fake), \
             patch.object(runner, 'private_json', side_effect=lambda p,v:saved.append(v)):
            runner.prune_completed_lab_commands(Path('manifest.json'), vm)
        self.assertEqual(len(deleted), 2)
        self.assertIn('11111111', deleted[0])
        self.assertIn('44444444', deleted[1])
        self.assertEqual(len(saved), 2)


if __name__ == '__main__':
    unittest.main()
