"""Private lab control plane. No credential fallback, role grants, or broad cleanup."""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess
import time
import uuid

ROOT = Path(__file__).resolve().parents[3]
PACK_ROOT = ROOT / 'pack'
UTC = dt.timezone.utc
PROJECT = "mp.vbr"
AZ_DIAGNOSTIC_PATH = None  # Set only by a task-owned window before Azure operations.


def now():
    return dt.datetime.now(UTC)


def stamp(value):
    return value.isoformat().replace("+00:00", "Z")


def install_signal_handlers():
    def cancelled(signum, frame):
        raise KeyboardInterrupt("Lab.Cancelled")
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, cancelled)


def ignore_cleanup_signals():
    # Cleanup is bounded; a second graceful termination must not interrupt it.
    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(sig, signal.SIG_IGN)


def private_json(path, value):
    path = Path(path)
    private = ROOT / ".private" / "e2e"
    if not private.resolve().is_relative_to(ROOT.resolve()) or not path.resolve().is_relative_to(private.resolve()) or path.is_symlink():
        raise RuntimeError("Lab.UnsafePrivatePath")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temp = path.with_name(path.name + "." + uuid.uuid4().hex + ".new")
    try:
        with os.fdopen(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600), "w") as stream:
            json.dump(value, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
    finally:
        if temp.exists():
            temp.unlink()
    os.chmod(path, 0o600)


def az(args, timeout=120, parse=True):
    # No shell and no secret-bearing arguments. Sensitive bodies use private @files.
    process = subprocess.Popen(["az", *args, "--only-show-errors"], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True, start_new_session=True)
    try:
        output, error = process.communicate(timeout=timeout)
        if process.returncode:
            # Azure error bodies may contain sensitive input. Emit only a safe code.
            diagnostic = error[:65536]
            for argument in args:
                if argument.startswith('@'):
                    parent = Path(argument[1:]).parent
                    secrets_file = parent / 'credentials.json'
                    if secrets_file.resolve().is_relative_to((ROOT / '.private/e2e').resolve()) and secrets_file.is_file():
                        for secret in json.loads(secrets_file.read_text()).values():
                            if isinstance(secret, str):
                                diagnostic = diagnostic.replace(secret, '[REDACTED]')
            private_json(AZ_DIAGNOSTIC_PATH or ROOT / '.private/e2e/preflight/azure-last-error.json', {'error': diagnostic})
            code = re.search(r"ERROR:\s+\(([A-Za-z0-9]+)\)", error)
            if not code:
                code = re.search(r'"code"\s*:\s*"([A-Za-z0-9]+)"', error)
            raise RuntimeError("Lab.AzureFailure." + (code.group(1) if code else "Unknown"))
        return json.loads(output) if parse and output.strip() else output.strip()
    except subprocess.TimeoutExpired:
        raise RuntimeError("Lab.AzureTimeout") from None
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.communicate()


def prepare(subscription, group):
    if str(uuid.UUID(subscription)) != subscription.lower() or not re.fullmatch(r"[A-Za-z0-9_.()-]{1,90}", group):
        raise RuntimeError("Lab.InvalidScope")
    run_id = uuid.uuid4().hex
    base = f"/subscriptions/{subscription}/resourceGroups/{group}"
    suffix = run_id[:8]
    plan = {
        "runId": run_id, "subscription": subscription, "resourceGroup": group,
        "location": "westus3", "suffix": suffix, "project": PROJECT,
        "operatingWindowHours": 4, "retention": "DeallocatedIndefinitely",
        "vmIds": [base + "/providers/Microsoft.Compute/virtualMachines/mpvbr-s" + suffix,
                  base + "/providers/Microsoft.Compute/virtualMachines/mpvbr-a" + suffix],
        "createdResources": [],
        "approval": {"deployment": False, "eula": False, "resourceBoundedSpendWaiver": False, "temporaryRestrictedSsh": False},
        "review": {"computeStage": False},
    }
    path = ROOT / ".private/e2e" / run_id / "manifest.json"
    private_json(path, plan)
    return path


def load_plan(path):
    path = Path(path).resolve()
    if not path.is_relative_to((ROOT / ".private/e2e").resolve()):
        raise RuntimeError("Lab.InvalidManifest")
    plan = json.loads(path.read_text())
    if str(uuid.UUID(plan["subscription"])) != plan["subscription"].lower() or not re.fullmatch(r"[A-Za-z0-9_.()-]{1,90}", plan["resourceGroup"]):
        raise RuntimeError("Lab.InvalidScope")
    if plan["project"] != PROJECT or plan["location"] != "westus3" or plan["operatingWindowHours"] != 4:
        raise RuntimeError("Lab.InvalidManifest")
    if not re.fullmatch(r"[a-f0-9]{32}", plan["runId"]) or plan["suffix"] != plan["runId"][:8]:
        raise RuntimeError("Lab.InvalidManifest")
    base = f"/subscriptions/{plan['subscription']}/resourceGroups/{plan['resourceGroup']}"
    expected = [base + "/providers/Microsoft.Compute/virtualMachines/mpvbr-s" + plan["suffix"],
                base + "/providers/Microsoft.Compute/virtualMachines/mpvbr-a" + plan["suffix"]]
    if plan["vmIds"] != expected:
        raise RuntimeError("Lab.InvalidManifest")
    return plan


def require_approval(plan, stage):
    if not all(plan["approval"].get(key) is True for key in ("deployment", "eula", "resourceBoundedSpendWaiver", "temporaryRestrictedSsh")):
        raise RuntimeError("Lab.ApprovalMissing")
    if plan["review"].get(stage) is not True:
        raise RuntimeError("Lab.ReviewMissing")


def assert_owned(resource, plan, expected_id):
    tags = resource.get("tags", {})
    if resource.get("id", "").lower() != expected_id.lower() or tags.get("Project") != PROJECT or tags.get("RunId") != plan["runId"]:
        raise RuntimeError("Lab.OwnershipMismatch")


def assert_resource_absent(resource_id):
    try:
        az(["resource", "show", "--ids", resource_id, "-o", "json"])
    except RuntimeError as error:
        if str(error) in ("Lab.AzureFailure.ResourceNotFound", "Lab.AzureFailure.NotFound"):
            return
        raise
    raise RuntimeError("Lab.ResourceNameAlreadyExists")


def verify_local_media():
    record = json.loads((ROOT / ".private/e2e/preflight/media-integrity.json").read_text())
    pin = json.loads((ROOT / "archive/lab/runtime-pins.json").read_text())["VbrIso"]
    source = ROOT / pin["FileName"]
    if not record["matchesVendorHash"] or record["sha256"] != pin["Sha256"] or record["bytes"] != source.stat().st_size:
        raise RuntimeError("Lab.MediaIntegrityMissing")
    return source


def shutdown_schedules(path):
    plan = load_plan(path)
    require_approval(plan, "computeStage")
    verify_local_media()
    if plan.get("deadlineUtc"):
        raise RuntimeError("Lab.ExistingLeaseCannotBeExtended")
    for vm_id in plan["vmIds"]:
        assert_resource_absent(vm_id)
    start = now()
    plan["computeWindowStartedUtc"] = stamp(start)
    plan["deadlineUtc"] = stamp(start + dt.timedelta(hours=4))
    # Reserve ten minutes for Azure's asynchronous deallocation and recovery.
    schedule_time = (start + dt.timedelta(hours=4, minutes=-10)).strftime("%H%M")
    plan["shutdownScheduleIds"] = []
    plan["shutdownTimeUtc"] = schedule_time
    private_json(path, plan)
    for vm_id in plan["vmIds"]:
        name = "shutdown-computevm-" + vm_id.rsplit("/", 1)[-1]
        schedule_id = vm_id.split("/providers/")[0] + "/providers/Microsoft.DevTestLab/schedules/" + name
        assert_resource_absent(schedule_id)
        body = Path(path).parent / (name + ".json")
        payload = {"location": plan["location"], "tags": {"Project": PROJECT, "RunId": plan["runId"]},
                   "properties": {"status": "Enabled", "taskType": "ComputeVmShutdownTask",
                                  "dailyRecurrence": {"time": schedule_time}, "timeZoneId": "UTC",
                                  "targetResourceId": vm_id,
                                  "notificationSettings": {"status": "Disabled"}}}
        private_json(body, payload)
        # Azure may reject a future target. That is a blocker, never a reason to create an unguarded VM.
        az(["rest", "--method", "put", "--url", "https://management.azure.com" + schedule_id + "?api-version=2018-09-15",
            "--body", "@" + str(body), "-o", "none"])
        check = az(["rest", "--method", "get", "--url", "https://management.azure.com" + schedule_id + "?api-version=2018-09-15", "-o", "json"])
        assert_owned(check, plan, schedule_id)
        properties = check["properties"]
        if properties.get("status") != "Enabled" or properties.get("targetResourceId", "").lower() != vm_id.lower() or properties.get("dailyRecurrence", {}).get("time") != schedule_time:
            raise RuntimeError("Lab.ShutdownGuardNotVerified")
        plan["shutdownScheduleIds"].append(schedule_id)
        plan["createdResources"].append(schedule_id)
        private_json(path, plan)
    plan["shutdownGuardsVerified"] = True
    plan["shutdownEnforcement"] = "Configured; enforcement unproven"
    private_json(path, plan)


def begin_open_task_window(path):
    plan = load_plan(path)
    require_approval(plan, 'computeStage')
    if plan['approval'].get('openTaskDeallocationOnly') is not True or plan.get('computeAttempted'):
        raise RuntimeError('Lab.OpenTaskWindowNotAuthorized')
    plan['computeWindowStartedUtc'] = stamp(now())
    plan['deadlineUtc'] = stamp(now() + dt.timedelta(hours=4))
    plan['shutdownEnforcement'] = 'Independent timer explicitly waived by user; active supervised task only'
    private_json(path, plan)


def rebind_shutdown_guards(path):
    plan = load_plan(path)
    for schedule_id, vm_id in zip(plan["shutdownScheduleIds"], plan["vmIds"]):
        body = Path(path).parent / (schedule_id.rsplit('/', 1)[-1] + '.json')
        url = 'https://management.azure.com' + schedule_id + '?api-version=2018-09-15'
        az(['rest','--method','put','--url',url,'--body','@'+str(body),'-o','none'])
        check = az(['rest','--method','get','--url',url,'-o','json'])
        assert_owned(check, plan, schedule_id)
        properties = check['properties']
        if properties.get('status') != 'Enabled' or properties.get('targetResourceId','').lower() != vm_id.lower() or properties.get('dailyRecurrence',{}).get('time') != plan['shutdownTimeUtc']:
            raise RuntimeError('Lab.ShutdownRebindFailed')
    plan['shutdownReboundAfterCreation'] = True
    private_json(path, plan)


def cancel_and_settle(path):
    plan = load_plan(path)
    if not plan.get('computeAttempted') or plan.get('deploymentSettled'):
        return
    name = 'mpvbr-' + plan['runId']
    try:
        az(['deployment','group','cancel','-g',plan['resourceGroup'],'-n',name,'-o','none'])
    except RuntimeError:
        pass  # Still attempt bounded settlement and VM deallocation.
    remaining = (dt.datetime.fromisoformat(plan['deadlineUtc'].replace('Z','+00:00')) - now()).total_seconds()
    end = time.monotonic() + max(0, min(1800, remaining))
    while time.monotonic() < end:
        try:
            state = az(['deployment','group','show','-g',plan['resourceGroup'],'-n',name,'--query','properties.provisioningState','-o','tsv'],parse=False)
            operations = az(['deployment','operation','group','list','-g',plan['resourceGroup'],'-n',name,'-o','json'])
            pending = any(item.get('properties',{}).get('provisioningState') not in ('Succeeded','Failed','Canceled') for item in operations)
            if state in ('Succeeded','Failed','Canceled') and not pending:
                plan['deploymentSettled'] = True
                plan['deploymentTerminalState'] = state
                private_json(path, plan)
                return
        except RuntimeError:
            pass
        time.sleep(10)
    raise RuntimeError('Lab.DeploymentSettlementUnverified')


def compute_parameters(path, image_version, controller_ip):
    plan = load_plan(path)
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", image_version):
        raise RuntimeError("Lab.UnpinnedImage")
    import ipaddress
    address = ipaddress.ip_address(controller_ip)
    if address.version != 4 or not address.is_global:
        raise RuntimeError("Lab.InvalidControllerIp")
    secret_path = Path(path).parent / "credentials.json"
    if secret_path.exists():
        raise RuntimeError("Lab.CredentialsAlreadyExist")
    credentials = {name: secrets.token_urlsafe(36) + "aA1!" for name in ("server", "agent", "vbrService", "vbrReader", "encryption")}
    private_json(secret_path, credentials)
    parameters = {"location": plan["location"], "runId": plan["runId"], "suffix": plan["suffix"],
                  "imageVersion": image_version, "controllerIp": controller_ip,
                  "serverPassword": credentials["server"], "agentPassword": credentials["agent"]}
    parameter_file = Path(path).parent / "compute-parameters.json"
    private_json(parameter_file, {"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
                                  "contentVersion": "1.0.0.0", "parameters": {name: {"value": value} for name, value in parameters.items()}})
    plan["imageVersion"] = image_version
    plan["controllerIp"] = controller_ip
    private_json(path, plan)
    return parameter_file


def validate_compute(path):
    plan = load_plan(path)
    parameter_file = Path(path).parent / "compute-parameters.json"
    az(["deployment", "group", "validate", "-g", plan["resourceGroup"],
        "--template-file", str(ROOT / "archive/lab/azure/main.json"), "--parameters", "@" + str(parameter_file), "-o", "none"], timeout=300)
    plan["computeTemplateValidated"] = True
    private_json(path, plan)


def create_compute(path):
    plan = load_plan(path)
    require_approval(plan, "computeStage")
    open_task = plan['approval'].get('openTaskDeallocationOnly') is True
    if (not open_task and (not plan.get("shutdownGuardsVerified") or len(plan.get("shutdownScheduleIds", [])) != 2)) or not plan.get("computeTemplateValidated"):
        raise RuntimeError("Lab.ComputePrerequisiteMissing")
    verify_local_media()
    if plan.get("computeAttempted"):
        raise RuntimeError("Lab.ComputeAttemptCannotBeReplayed")
    base = plan["vmIds"][0].split('/providers/')[0] + '/providers/'
    prefix = 'mpvbr-' + plan['suffix']
    for vm_id in plan["vmIds"]:
        assert_resource_absent(vm_id)
    for resource_type, suffixes in (
        ('Microsoft.Network/virtualNetworks', ['vnet']),
        ('Microsoft.Network/networkSecurityGroups', ['server-nsg','agent-nsg']),
        ('Microsoft.Network/publicIPAddresses', ['server-egress','agent-egress']),
        ('Microsoft.Network/networkInterfaces', ['server-nic','agent-nic']),
        ('Microsoft.Compute/disks', ['repository']),
    ):
        for suffix in suffixes:
            assert_resource_absent(base + resource_type + '/' + prefix + '-' + suffix)
    deadline = dt.datetime.fromisoformat(plan["deadlineUtc"].replace("Z", "+00:00"))
    if deadline - now() < dt.timedelta(hours=3):
        raise RuntimeError("Lab.InsufficientLeaseRemaining")
    for schedule_id, vm_id in ([] if open_task else zip(plan["shutdownScheduleIds"], plan["vmIds"])):
        check = az(["rest", "--method", "get", "--url", "https://management.azure.com" + schedule_id + "?api-version=2018-09-15", "-o", "json"])
        assert_owned(check, plan, schedule_id)
        if check["properties"].get("status") != "Enabled" or check["properties"].get("targetResourceId", "").lower() != vm_id.lower() or check['properties'].get('dailyRecurrence',{}).get('time') != plan['shutdownTimeUtc']:
            raise RuntimeError("Lab.ShutdownGuardNotVerified")
    plan["computeAttempted"] = True
    private_json(path, plan)
    try:
        az(["deployment", "group", "create", "-g", plan["resourceGroup"], "-n", "mpvbr-" + plan["runId"],
            "--mode", "Incremental", "--template-file", str(ROOT / "archive/lab/azure/main.json"),
            "--parameters", "@" + str(Path(path).parent / "compute-parameters.json"), "-o", "none"], timeout=2400)
        plan['deploymentSettled'] = True
        plan['deploymentTerminalState'] = 'Succeeded'
        private_json(path, plan)
        for vm_id in plan["vmIds"]:
            resource = az(["vm", "show", "--ids", vm_id, "-o", "json"])
            assert_owned(resource, plan, vm_id)
            plan["createdResources"].append(vm_id)
            private_json(path, plan)
            storage = resource["storageProfile"]
            disk_ids = [storage["osDisk"]["managedDisk"]["id"]] + [d["managedDisk"]["id"] for d in storage.get("dataDisks", [])]
            for disk_id in disk_ids:
                # Only disks directly attested by an exact, tag-verified new VM.
                if not disk_id.lower().startswith(f"/subscriptions/{plan['subscription']}/resourcegroups/{plan['resourceGroup']}/providers/microsoft.compute/disks/".lower()):
                    raise RuntimeError("Lab.DiskScopeMismatch")
                az(["tag", "create", "--resource-id", disk_id, "--tags", "Project=" + PROJECT,
                    "RunId=" + plan["runId"], "Retention=DeallocatedIndefinitely", "-o", "none"])
                plan["createdResources"].append(disk_id)
                private_json(path, plan)
        if not open_task:
            rebind_shutdown_guards(path)
    except BaseException:
        ignore_cleanup_signals()
        try:
            cancel_and_settle(path)
        finally:
            deallocate(path)
        raise


def deallocate(path):
    plan = load_plan(path)
    outcomes = []
    remaining = (dt.datetime.fromisoformat(plan['deadlineUtc'].replace('Z','+00:00')) - now()).total_seconds() if plan.get('deadlineUtc') else 900
    end = time.monotonic() + max(0, min(900, remaining))
    for vm_id in plan["vmIds"]:
      while True:
        try:
            resource = az(["vm", "show", "--ids", vm_id, "-o", "json"])
            assert_owned(resource, plan, vm_id)
            az(["vm", "deallocate", "--ids", vm_id, "-o", "none"], timeout=600)
            view = az(["vm", "get-instance-view", "--ids", vm_id, "-o", "json"])
            states = [row["code"] for row in view["instanceView"]["statuses"]]
            if "PowerState/deallocated" not in states:
                raise RuntimeError("Lab.DeallocationNotVerified")
            outcomes.append({"id": vm_id, "deallocated": True})
            break
        except RuntimeError as error:
            if str(error) == "Lab.AzureFailure.ResourceNotFound":
                confirmed = not plan.get('computeAttempted') or plan.get('deploymentSettled') is True
                outcomes.append({"id": vm_id, "deallocated": confirmed, "notCreated": confirmed,
                                 "code": None if confirmed else 'Lab.PendingCreationNotSettled'})
                break
            if str(error) in ('Lab.AzureFailure.Conflict','Lab.AzureFailure.OperationNotAllowed','Lab.AzureFailure.AnotherOperationInProgress') and time.monotonic() < end:
                time.sleep(10)
                continue
            outcomes.append({"id": vm_id, "deallocated": False, "code": str(error)})
            break
    private_json(Path(path).parent / "deallocation.json", {"checkedUtc": stamp(now()), "vms": outcomes})
    if not all(row["deallocated"] for row in outcomes):
        raise RuntimeError("Lab.DeallocationIncomplete")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=["prepare", "shutdown-guards", "compute-parameters", "validate-compute", "create-compute", "deallocate"])
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--subscription")
    parser.add_argument("--resource-group")
    parser.add_argument("--image-version")
    parser.add_argument("--controller-ip")
    args = parser.parse_args()
    if args.phase == "prepare":
        print(prepare(args.subscription, args.resource_group))
    elif args.phase == "shutdown-guards":
        shutdown_schedules(args.manifest)
    elif args.phase == "compute-parameters":
        compute_parameters(args.manifest, args.image_version, args.controller_ip)
    elif args.phase == "validate-compute":
        validate_compute(args.manifest)
    elif args.phase == "create-compute":
        create_compute(args.manifest)
    else:
        deallocate(args.manifest)


if __name__ == "__main__":
    install_signal_handlers()
    try:
        main()
    except RuntimeError as error:
        raise SystemExit(str(error)) from None
