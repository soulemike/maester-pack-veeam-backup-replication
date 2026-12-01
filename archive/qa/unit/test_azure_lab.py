import importlib.util
import json
import datetime as dt
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("azure_lab", ROOT / "archive/lab/scripts/azure_lab.py")
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)


class LabSafetyTests(unittest.TestCase):
    def test_roots_keep_private_state_at_repository_and_pack_inputs_separate(self):
        self.assertEqual(lab.ROOT, ROOT)
        self.assertEqual(lab.PACK_ROOT, ROOT / 'pack')
        self.assertEqual(lab.ROOT / '.private', ROOT / '.private')
        self.assertNotEqual(lab.PACK_ROOT / '.private', lab.ROOT / '.private')

    def setUp(self):
        self.run = "a" * 32
        self.base = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/lab"
        self.plan = {"runId": self.run, "project": "mp.vbr", "approval": {}, "review": {}}

    def test_explicit_approval_and_review_are_required(self):
        with self.assertRaisesRegex(RuntimeError, "ApprovalMissing"):
            lab.require_approval(self.plan, "mediaStage")
        self.plan["approval"] = {key: True for key in ("deployment", "eula", "resourceBoundedSpendWaiver", "temporaryRestrictedSsh")}
        with self.assertRaisesRegex(RuntimeError, "ReviewMissing"):
            lab.require_approval(self.plan, "mediaStage")
        self.plan["review"]["mediaStage"] = True
        lab.require_approval(self.plan, "mediaStage")

    def test_ownership_requires_exact_id_and_both_tags(self):
        resource_id = self.base + "/providers/Microsoft.Compute/virtualMachines/mpvbr-saaaaaaaa"
        resource = {"id": resource_id, "tags": {"Project": "mp.vbr", "RunId": self.run}}
        lab.assert_owned(resource, self.plan, resource_id)
        for changed in ({"id": resource_id + "x", "tags": resource["tags"]},
                        {"id": resource_id, "tags": {"Project": "mp.vbr", "RunId": "other"}},
                        {"id": resource_id, "tags": {"RunId": self.run}}):
            with self.assertRaisesRegex(RuntimeError, "OwnershipMismatch"):
                lab.assert_owned(changed, self.plan, resource_id)

    def test_no_cleanup_is_attempted_for_foreign_vm(self):
        target = self.base + "/providers/Microsoft.Compute/virtualMachines/mpvbr-saaaaaaaa"
        self.plan["vmIds"] = [target]
        calls = []

        def fake_az(args, **kwargs):
            calls.append(args)
            return {"id": target, "tags": {"Project": "different", "RunId": self.run}}

        with patch.object(lab, "load_plan", return_value=self.plan), patch.object(lab, "private_json"), patch.object(lab, "az", side_effect=fake_az):
            with self.assertRaisesRegex(RuntimeError, "DeallocationIncomplete"):
                lab.deallocate(ROOT / ".private/e2e/test/manifest.json")
        self.assertEqual(len(calls), 1)
        self.assertNotIn("deallocate", calls[0])

    def test_template_is_two_vms_in_new_vnet_with_no_public_management_rule(self):
        template = json.loads((ROOT / "archive/lab/azure/main.json").read_text())
        resources = template["resources"]
        self.assertEqual(len([r for r in resources if r["type"] == "Microsoft.Compute/virtualMachines"]), 2)
        self.assertEqual(len([r for r in resources if r["type"] == "Microsoft.Network/virtualNetworks"]), 1)
        for resource in resources:
            self.assertEqual(resource["location"], "[parameters('location')]")
            self.assertEqual(resource["tags"], "[variables('tags')]")
            if resource["type"] == "Microsoft.Network/networkSecurityGroups":
                rules = resource["properties"]["securityRules"]
                self.assertTrue(any(r["properties"]["access"] == "Deny" and r["properties"]["sourceAddressPrefix"] == "*" for r in rules))
                for rule in rules:
                    if rule["properties"]["access"] == "Allow":
                        if rule["name"] == "TemporaryControllerSCP":
                            self.assertEqual(rule["properties"]["sourceAddressPrefix"], "[concat(parameters('controllerIp'),'/32')]")
                            self.assertEqual(rule["properties"]["destinationPortRange"], "22")
                        else:
                            self.assertIn(rule["properties"]["sourceAddressPrefix"], ("10.64.30.4/32", "10.64.30.5/32"))

    def test_scp_design_has_no_blob_account_or_role_assignment(self):
        source = (ROOT / "archive/lab/scripts/azure_lab.py").read_text()
        self.assertNotIn('"storage", "account", "create"', source)
        self.assertNotIn('"role", "assignment", "create"', source)
        self.assertNotIn('"storage", "account", "keys"', source)

    def test_not_found_is_not_clean_while_creation_is_unsettled(self):
        self.plan.update(vmIds=[self.base+'/providers/Microsoft.Compute/virtualMachines/mpvbr-saaaaaaaa'], computeAttempted=True, deploymentSettled=False)
        saved = []
        with patch.object(lab,'load_plan',return_value=self.plan), patch.object(lab,'private_json',side_effect=lambda p,v:saved.append(v)), patch.object(lab,'az',side_effect=RuntimeError('Lab.AzureFailure.ResourceNotFound')):
            with self.assertRaisesRegex(RuntimeError,'DeallocationIncomplete'):
                lab.deallocate(ROOT/'.private/e2e/test/manifest.json')
        self.assertFalse(saved[-1]['vms'][0]['deallocated'])
        self.assertFalse(saved[-1]['vms'][0]['notCreated'])

    def test_conflicting_deallocation_is_retried(self):
        target=self.base+'/providers/Microsoft.Compute/virtualMachines/mpvbr-saaaaaaaa'
        self.plan['vmIds']=[target]
        attempts=[]
        def fake(args,**kwargs):
            if args[:2]==['vm','show']:
                return {'id':target,'tags':{'Project':'mp.vbr','RunId':self.run}}
            if args[:2]==['vm','deallocate']:
                attempts.append(args)
                if len(attempts)==1:raise RuntimeError('Lab.AzureFailure.Conflict')
                return ''
            return {'instanceView':{'statuses':[{'code':'PowerState/deallocated'}]}}
        with patch.object(lab,'load_plan',return_value=self.plan), patch.object(lab,'private_json'), patch.object(lab,'az',side_effect=fake), patch.object(lab.time,'sleep'):
            lab.deallocate(ROOT/'.private/e2e/test/manifest.json')
        self.assertEqual(len(attempts),2)

    def test_cancel_waits_for_provider_operations_to_settle(self):
        self.plan.update(computeAttempted=True,resourceGroup='lab',deadlineUtc=lab.stamp(lab.now()+dt.timedelta(hours=4)))
        operations=[]
        cancelled=[]
        def fake(args,**kwargs):
            if args[:3]==['deployment','group','cancel']:
                cancelled.append(args);return ''
            if args[:3]==['deployment','group','show']:return 'Canceled'
            operations.append(args)
            return [{'properties':{'provisioningState':'Running' if len(operations)==1 else 'Succeeded'}}]
        with patch.object(lab,'load_plan',return_value=self.plan), patch.object(lab,'private_json'), patch.object(lab,'az',side_effect=fake), patch.object(lab.time,'sleep'):
            lab.cancel_and_settle(ROOT/'.private/e2e/test/manifest.json')
        self.assertEqual(len(cancelled),1)
        self.assertEqual(len(operations),2)
        self.assertTrue(self.plan['deploymentSettled'])

    def test_failed_schedule_rebind_aborts_and_deallocates(self):
        target=self.base+'/providers/Microsoft.Compute/virtualMachines/mpvbr-saaaaaaaa'
        schedule=self.base+'/providers/Microsoft.DevTestLab/schedules/shutdown-computevm-mpvbr-saaaaaaaa'
        self.plan.update(subscription='11111111-1111-1111-1111-111111111111',resourceGroup='lab',suffix='aaaaaaaa',
                         vmIds=[target],shutdownScheduleIds=[schedule,schedule],shutdownGuardsVerified=True,
                         computeTemplateValidated=True,shutdownTimeUtc='1200',deadlineUtc=lab.stamp(lab.now()+dt.timedelta(hours=4)),createdResources=[])
        # Exercise the two-guard precondition with the two planned VM slots.
        self.plan['vmIds']=[target,target]
        self.plan['approval']={key:True for key in ('deployment','eula','resourceBoundedSpendWaiver','temporaryRestrictedSsh')}
        self.plan['review']={'computeStage':True}
        events=[]
        def fake(args,**kwargs):
            if args[:2]==['rest','--method']:
                return {'id':schedule,'tags':{'Project':'mp.vbr','RunId':self.run},'properties':{'status':'Enabled','targetResourceId':target,'dailyRecurrence':{'time':'1200'}}}
            if args[:2]==['vm','show']:
                return {'id':target,'tags':{'Project':'mp.vbr','RunId':self.run},'storageProfile':{'osDisk':{'managedDisk':{'id':self.base+'/providers/Microsoft.Compute/disks/owned'}}}}
            return ''
        with patch.object(lab,'load_plan',return_value=self.plan),patch.object(lab,'private_json'),patch.object(lab,'assert_resource_absent'),patch.object(lab,'verify_local_media'),patch.object(lab,'az',side_effect=fake),patch.object(lab,'ignore_cleanup_signals'),patch.object(lab,'rebind_shutdown_guards',side_effect=RuntimeError('Lab.ShutdownRebindFailed')),patch.object(lab,'cancel_and_settle',side_effect=lambda p:events.append('cancel')),patch.object(lab,'deallocate',side_effect=lambda p:events.append('deallocate')):
            with self.assertRaisesRegex(RuntimeError,'ShutdownRebindFailed'):
                lab.create_compute(ROOT/'.private/e2e/test/manifest.json')
        self.assertEqual(events,['cancel','deallocate'])


if __name__ == "__main__":
    unittest.main()
