"""Single owned run: guarded provision, key-pinned SCP, guest execution, deallocation."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import signal
import subprocess
import time
import zipfile
import uuid

from azure_lab import ROOT, az, assert_owned, begin_open_task_window, cancel_and_settle, create_compute, deallocate, ignore_cleanup_signals, install_signal_handlers, load_plan, now, private_json, require_approval, shutdown_schedules, verify_local_media


def local(args, timeout):
    process = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
    try:
        output, error = process.communicate(timeout=timeout)
        if process.returncode:
            raise RuntimeError("Lab.LocalCommandFailed")
        return output
    except subprocess.TimeoutExpired:
        raise RuntimeError("Lab.LocalCommandTimeout") from None
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.communicate()


def budget_timeout(plan, requested):
    import datetime as dt
    deadline = dt.datetime.fromisoformat(plan['deadlineUtc'].replace('Z','+00:00'))
    reserve = plan.get('cleanupReserveSeconds',900)
    if not isinstance(reserve,int) or isinstance(reserve,bool) or reserve < 900 or reserve > 3600:
        raise RuntimeError('Lab.InvalidCleanupReserve')
    available = int((deadline - now()).total_seconds()) - reserve
    if available <= 0:
        raise RuntimeError('Lab.OperatingDeadlineReached')
    return min(requested, available)


def source_bundle(path, revision=''):
    plan = load_plan(path)
    folder = Path(path).parent
    bundle = folder / ("bundle" + revision + ".zip")
    if bundle.exists():
        raise RuntimeError("Lab.BundleAlreadyExists")
    required = [ROOT / "lab/guest/Install-Vbr.ps1", ROOT / "lab/guest/Seed-Vbr.ps1", ROOT / "lab/guest/Start-E2E.ps1"]
    if any(not entry.is_file() for entry in required):
        raise RuntimeError("Lab.GuestHarnessIncomplete")
    with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED) as archive:
        for name in ("helpers", "connectors", "tests", "catalog", "public", "docs"):
            for item in sorted((ROOT / name).rglob("*")):
                if item.is_file():
                    archive.write(item, "pack/" + item.relative_to(ROOT).as_posix())
        for name in ("maester-pack.json", "maester-pack.guide.json", "README.md", "LICENSE"):
            archive.write(ROOT / name, "pack/" + name)
        for item in sorted((ROOT / "lab/guest").glob("*.ps1")):
            archive.write(item, "guest/" + item.name)
        archive.write(ROOT / "lab/runtime-pins.json", "runtime-pins.json")
        versions = json.loads((ROOT / "qa/versions.json").read_text())
        archive.write(ROOT / "qa/versions.json", "versions.json")
        for name in ("Microsoft.Graph.Authentication", "Maester", "Pester"):
            pin = versions[name]
            package = ROOT / ".tools" / f"{name}-{pin['Version']}.nupkg"
            if hashlib.sha256(package.read_bytes()).hexdigest() != pin["Sha256"]:
                raise RuntimeError("Lab.RuntimePackageIntegrity")
            archive.write(package, "runtime/" + name + ".nupkg")
    os.chmod(bundle, 0o600)
    plan["sourceBundleSha256"] = hashlib.sha256(bundle.read_bytes()).hexdigest()
    private_json(path, plan)
    return bundle


def key_pair(path):
    folder = Path(path).parent
    key = folder / "controller_ed25519"
    if key.exists():
        raise RuntimeError("Lab.KeyAlreadyExists")
    local(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "mpvbr-lab", "-f", str(key)], 30)
    os.chmod(key, 0o600)
    public = key.with_suffix(".pub").read_text().strip()
    if not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]+={0,2} mpvbr-lab", public):
        raise RuntimeError("Lab.InvalidPublicKey")
    return key, public


def prune_completed_lab_commands(path, vm_id):
    plan = load_plan(path)
    assert_owned(az(['vm','show','--ids',vm_id,'-o','json']),plan,vm_id)
    base = 'https://management.azure.com' + vm_id + '/runCommands'
    listing = az(['rest','--method','get','--url',base+'?api-version=2024-03-01','-o','json'])
    commands = listing.get('value',[])
    if listing.get('nextLink') or len(commands)>25:raise RuntimeError('Lab.CommandInventoryUnbounded')
    if len(commands)<20:return
    hostname = vm_id.rsplit('/',1)[-1]
    binding = "-RunId '"+plan['runId']+"' -ExpectedHostname '"+hostname+"'"
    removed = 0
    for command in commands:
        name = command.get('name','')
        expected_id = vm_id+'/runCommands/'+name
        bootstrap = bool(re.fullmatch(r'mpvbr-ssh-(agent|vbr)-[a-f0-9]{8}',name))
        cleanup = bool(re.fullmatch(r'mpvbr-secret-cleanup-[a-f0-9]{8}',name))
        if not bootstrap and not cleanup:continue
        if command.get('id','').lower()!=expected_id.lower():continue
        result = az(['rest','--method','get','--url',base+'/'+name+'?api-version=2024-03-01&$expand=instanceView','-o','json'])
        if result.get('id','').lower()!=expected_id.lower():raise RuntimeError('Lab.CommandOwnershipMismatch')
        properties = result.get('properties',{})
        script = properties.get('source',{}).get('script','')
        if bootstrap and binding not in script:continue
        if cleanup:
            cleanup_binding = "$o=Get-Content C:/mpvbrstage/owner.json -Raw|ConvertFrom-Json; if($o.RunId -cne '"+plan['runId']+"')"
            if cleanup_binding not in script or 'Lab.CleanupOwnerMismatch' not in script or 'Write-Output CLEANUP_OK' not in script:continue
        if properties.get('instanceView',{}).get('executionState') not in ('Succeeded','Failed','TimedOut','Canceled'):continue
        private_json(Path(path).parent/('diagnostics/retired-'+name+'.json'),result)
        az(['rest','--method','delete','--url',base+'/'+name+'?api-version=2024-03-01','-o','none'],timeout=120)
        removed += 1
        if removed>=5:break


def bootstrap_ssh(path, vm_id, purpose, public):
    plan = load_plan(path)
    resource = az(["vm", "show", "--ids", vm_id, "-o", "json"])
    assert_owned(resource, plan, vm_id)
    end = time.monotonic() + budget_timeout(plan,900)
    while time.monotonic() < end:
        view = az(['vm','get-instance-view','--ids',vm_id,'-o','json'])
        statuses = view.get('instanceView',{}).get('vmAgent',{}).get('statuses',[])
        if any(item.get('code')=='ProvisioningState/succeeded' for item in statuses):
            break
        time.sleep(20)
    else:
        raise RuntimeError('Lab.GuestAgentNotReady')
    prune_completed_lab_commands(path,vm_id)
    hostname = vm_id.rsplit("/", 1)[-1]
    controller = " -ControllerIp '" + plan["controllerIp"] + "'" if purpose == "Vbr" else ""
    script = (ROOT / "lab/guest/Initialize-SshStage.ps1").read_text()
    prior=plan.get('previousOwnedPublicKey','')
    if prior and not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]+={0,2}( [A-Za-z0-9._@-]+)?",prior):raise RuntimeError('Lab.InvalidPriorPublicKey')
    prior_arg=" -PreviousOwnedPublicKey '"+prior+"'" if prior else ''
    script += f"\nInitialize-MpvbrSshStage -RunId '{plan['runId']}' -ExpectedHostname '{hostname}' -Purpose '{purpose}' -PublicKey '{public}' -DeadlineUtc '{plan['deadlineUtc']}'{controller}{prior_arg}\n"
    filename = Path(path).parent / ("bootstrap-" + purpose + ".ps1")
    filename.write_text(script)
    os.chmod(filename, 0o600)
    command_name = 'mpvbr-ssh-' + purpose.lower() + '-' + uuid.uuid4().hex[:8]
    az(['vm','run-command','create','--resource-group',plan['resourceGroup'],'--vm-name',hostname,
        '--name',command_name,'--location',plan['location'],'--script',script,'--async-execution','true','--timeout-in-seconds','1800','-o','none'],timeout=budget_timeout(plan,300))
    uri='https://management.azure.com'+vm_id+'/runCommands/'+command_name+'?api-version=2024-03-01&$expand=instanceView'
    end=time.monotonic()+budget_timeout(plan,1800)
    while True:
        result=az(['rest','--method','get','--url',uri,'-o','json'])
        private_json(Path(path).parent/('diagnostics/bootstrap-'+purpose+'.json'),result)
        instance=result.get('properties',{}).get('instanceView',{})
        if instance.get('executionState') in ('Succeeded','Failed','TimedOut','Canceled'):
            break
        if time.monotonic()>=end:raise RuntimeError('Lab.ManagedBootstrapDidNotFinish')
        time.sleep(20)
    if instance.get('executionState')!='Succeeded' or instance.get('exitCode')!=0:
        raise RuntimeError('Lab.ManagedBootstrapFailed')
    for message in [{'message':instance.get('output','')}]:
        for line in message.get("message", "").splitlines():
            if line.strip().startswith("{"):
                row = json.loads(line)
                if row.get("RunId") == plan["runId"] and row.get("Ready") is True:
                    key = " ".join(row["SshHostKey"].split()[:2])
                    if re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]+={0,2}", key):
                        return key
    raise RuntimeError("Lab.SshBootstrapNotVerified")


def server_address(plan):
    name = "mpvbr-" + plan["suffix"] + "-server-egress"
    resource = az(["network", "public-ip", "show", "-g", plan["resourceGroup"], "-n", name, "-o", "json"])
    expected = f"/subscriptions/{plan['subscription']}/resourceGroups/{plan['resourceGroup']}/providers/Microsoft.Network/publicIPAddresses/{name}"
    assert_owned(resource, plan, expected)
    import ipaddress
    address = ipaddress.ip_address(resource["ipAddress"])
    if address.version != 4 or not address.is_global:
        raise RuntimeError("Lab.InvalidServerAddress")
    return str(address)


def ssh_options(folder):
    return ["-i", str(folder / "controller_ed25519"), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", "UserKnownHostsFile=" + str(folder / "known_hosts"), "-o", "ConnectTimeout=20", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=4"]


def legacy_cleanup_script(run_id, public):
    if not re.fullmatch(r'[a-f0-9]{32}',run_id) or not re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/]+={0,2}( [A-Za-z0-9._@-]+)?',public):
        raise RuntimeError('Lab.InvalidCleanupBinding')
    return f"$ErrorActionPreference='Stop'; $o=Get-Content C:/mpvbrstage/owner.json -Raw|ConvertFrom-Json; if($o.RunId -cne '{run_id}'){{throw 'Lab.CleanupOwnerMismatch'}}; foreach($p in @('C:/mpvbrstage/control_key','C:/mpvbrstage/credentials.json','C:/mpvbrstage/agent-config.json')){{if(Test-Path $p){{Remove-Item $p -Force}};if(Test-Path $p){{throw 'Lab.SecretRemovalFailed'}}}}; $f='C:/ProgramData/ssh/administrators_authorized_keys'; if(Test-Path $f){{$remaining=@(Get-Content $f|Where-Object{{$_ -cne '{public}'}});Set-Content $f -Value $remaining -Encoding ascii;if(@(Get-Content $f|Where-Object{{$_ -ceq '{public}'}}).Count){{throw 'Lab.KeyAuthorizationRemovalFailed'}}}}; Write-Output CLEANUP_OK"


def cleanup_script(plan, vm_id, public, nonce):
    host=vm_id.rsplit('/',1)[-1]
    if vm_id not in plan['vmIds'] or not re.fullmatch(r'mpvbr-[sa][a-f0-9]{8}',host) or not re.fullmatch(r'[a-f0-9]{32}',nonce):
        raise RuntimeError('Lab.InvalidCleanupBinding')
    legacy=legacy_cleanup_script(plan['runId'],public)
    guard="; if($env:COMPUTERNAME -ine '"+host+"'){throw 'Lab.CleanupHostMismatch'}; if($o.Purpose -cne '"+('Vbr' if vm_id==plan['vmIds'][0] else 'Agent')+"'){throw 'Lab.CleanupPurposeMismatch'}"
    prefix,rest=legacy.split('; foreach($p',1)
    receipt="; [pscustomobject]@{Host=[string]$env:COMPUTERNAME;Purpose='"+('Vbr' if vm_id==plan['vmIds'][0] else 'Agent')+"';RunId='"+plan['runId']+"';Nonce='"+nonce+"';SecretsAbsent=$true;KeyAbsent=$true}|ConvertTo-Json -Compress; Write-Output CLEANUP_OK"
    # Prove absence again after mutation; the receipt is emitted only at the end.
    rest=rest.rsplit('; Write-Output CLEANUP_OK',1)[0]
    verify="; foreach($p in @('C:/mpvbrstage/control_key','C:/mpvbrstage/credentials.json','C:/mpvbrstage/agent-config.json')){if(Test-Path $p){throw 'Lab.SecretRemovalFailed'}}; if((Test-Path $f) -and @(Get-Content $f|Where-Object{$_ -ceq '"+public+"'}).Count){throw 'Lab.KeyAuthorizationRemovalFailed'}"
    return prefix+guard+'; foreach($p'+rest+verify+receipt


def cleanup_receipt(output, plan, vm_id, nonce):
    rows=[]
    for line in output.splitlines():
        if line.strip().startswith('{'):
            try: rows.append(json.loads(line))
            except (ValueError,TypeError): raise RuntimeError('Lab.GuestCredentialCleanupUnverified') from None
    host=vm_id.rsplit('/',1)[-1]
    if len(rows)!=1 or not isinstance(rows[0],dict) or not isinstance(rows[0].get('Host'),str) or rows[0]['Host'].lower()!=host.lower() or rows[0].get('Purpose')!=('Vbr' if vm_id==plan['vmIds'][0] else 'Agent') or rows[0].get('RunId')!=plan['runId'] or rows[0].get('Nonce')!=nonce or rows[0].get('SecretsAbsent') is not True or rows[0].get('KeyAbsent') is not True or 'CLEANUP_OK' not in output.splitlines():
        raise RuntimeError('Lab.GuestCredentialCleanupUnverified')
    return rows[0]


def settle_prior_cleanups(path):
    plan=load_plan(path)
    entries=plan.get('priorCleanupCommands',[])
    if not isinstance(entries,list) or len(entries)>2 or any(not isinstance(e,dict) or set(e)!={'vmId','name','script'} for e in entries):
        raise RuntimeError('Lab.InvalidPriorCleanupQueue')
    if not entries:return
    prior=plan.get('previousOwnedPublicKey','')
    if not re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/]+={0,2}( [A-Za-z0-9._@-]+)?',prior):raise RuntimeError('Lab.InvalidPriorPublicKey')
    seen=set()
    for entry in entries:
        vm,name,script=entry['vmId'],entry['name'],entry['script']
        match=re.match(r"^\$ErrorActionPreference='Stop'; \$o=Get-Content C:/mpvbrstage/owner.json -Raw\|ConvertFrom-Json; if\(\$o.RunId -cne '([a-f0-9]{32})'\)",script) if isinstance(script,str) else None
        old_run=match.group(1) if match else ''
        if (not isinstance(name,str) or not re.fullmatch(r'mpvbr-secret-cleanup-[a-f0-9]{8}',name) or
            vm not in plan['vmIds'] or old_run!=plan['runId'] or
            script!=legacy_cleanup_script(plan['runId'],prior) or (vm,name) in seen):
            raise RuntimeError('Lab.InvalidPriorCleanupQueue')
        seen.add((vm,name))
        assert_owned(az(['vm','show','--ids',vm,'-o','json'],timeout=30),plan,vm)
        ready_end=time.monotonic()+budget_timeout(plan,600)
        while True:
            view=az(['vm','get-instance-view','--ids',vm,'-o','json'],timeout=30).get('instanceView',{})
            running=any(s.get('code')=='PowerState/running' for s in view.get('statuses',[]))
            ready=any(s.get('code')=='ProvisioningState/succeeded' for s in view.get('vmAgent',{}).get('statuses',[]))
            if running and ready:break
            if time.monotonic()>=ready_end:raise RuntimeError('Lab.PriorCleanupGuestNotReady')
            time.sleep(5)
        # Azure returns default Pending views for retained commands while a VM
        # is deallocated. Enforce the full inventory gate only after guest readiness.
        listing=az(['rest','--method','get','--url','https://management.azure.com'+vm+'/runCommands?api-version=2024-03-01','-o','json'],timeout=30)
        commands=listing.get('value',[])
        if listing.get('nextLink') or len(commands)>25:raise RuntimeError('Lab.CommandInventoryUnbounded')
        allowed={e['name'] for e in entries if e['vmId']==vm}
        for command in commands:
            other=command.get('name','')
            if not other.startswith('mpvbr-') or other in allowed:continue
            other_id=vm+'/runCommands/'+other
            if command.get('id','').lower()!=other_id.lower():raise RuntimeError('Lab.CommandOwnershipMismatch')
            status=az(['rest','--method','get','--url','https://management.azure.com'+other_id+'?api-version=2024-03-01&$expand=instanceView','-o','json'],timeout=30)
            if status.get('id','').lower()!=other_id.lower() or status.get('properties',{}).get('instanceView',{}).get('executionState') not in ('Succeeded','Failed','TimedOut','Canceled'):
                raise RuntimeError('Lab.UnlistedNonTerminalCommand')
        expected=vm+'/runCommands/'+name
        url='https://management.azure.com'+expected+'?api-version=2024-03-01&$expand=instanceView'
        end=time.monotonic()+240
        while True:
            result=az(['rest','--method','get','--url',url,'-o','json'],timeout=30)
            private_json(Path(path).parent/('diagnostics/prior-'+name+'.json'),result)
            props=result.get('properties',{})
            if result.get('id','').lower()!=expected.lower() or props.get('source',{}).get('script')!=script:raise RuntimeError('Lab.PriorCleanupOwnershipMismatch')
            state=props.get('instanceView',{}).get('executionState')
            if state in ('Succeeded','Failed','TimedOut','Canceled'):
                instance=props['instanceView']
                if state!='Succeeded' or instance.get('exitCode')!=0 or 'CLEANUP_OK' not in instance.get('output','').splitlines():raise RuntimeError('Lab.PriorCleanupUnverified')
                break
            if time.monotonic()>=end:raise RuntimeError('Lab.PriorCleanupDidNotFinish')
            time.sleep(2)
        az(['rest','--method','delete','--url',url.split('?',1)[0]+'?api-version=2024-03-01','-o','none'],timeout=60)
        end=time.monotonic()+90
        while True:
            try:az(['rest','--method','get','--url',url,'-o','json'],timeout=30)
            except RuntimeError as error:
                if str(error) in ('Lab.AzureFailure.ResourceNotFound','Lab.AzureFailure.NotFound'):break
                raise
            if time.monotonic()>=end:raise RuntimeError('Lab.PriorCleanupDeleteUnverified')
            time.sleep(2)


def owned_install_receipt_matches(plan, evidence):
    return (evidence.get('Host','').lower()==plan['vmIds'][0].rsplit('/',1)[-1].lower()
            and evidence.get('Owner')==plan['runId']
            and evidence.get('ReceiptOwner')==plan['runId']
            and evidence.get('State')=='Success' and evidence.get('ServicePresent') is True)


def close_scp(path):
    plan = load_plan(path)
    name = "mpvbr-" + plan["suffix"] + "-server-nsg"
    expected = f"/subscriptions/{plan['subscription']}/resourceGroups/{plan['resourceGroup']}/providers/Microsoft.Network/networkSecurityGroups/{name}"
    resource = az(["network", "nsg", "show", "-g", plan["resourceGroup"], "-n", name, "-o", "json"])
    assert_owned(resource, plan, expected)
    az(["network", "nsg", "rule", "delete", "-g", plan["resourceGroup"], "--nsg-name", name, "-n", "TemporaryControllerSCP", "-o", "none"])


def reopen_owned_scp(path):
    plan=load_plan(path)
    name='mpvbr-'+plan['suffix']+'-server-nsg'
    resource=az(['network','nsg','show','-g',plan['resourceGroup'],'-n',name,'-o','json'])
    expected=f"/subscriptions/{plan['subscription']}/resourceGroups/{plan['resourceGroup']}/providers/Microsoft.Network/networkSecurityGroups/{name}"
    assert_owned(resource,plan,expected)
    az(['network','nsg','rule','create','-g',plan['resourceGroup'],'--nsg-name',name,'--name','TemporaryControllerSCP',
        '--priority','100','--direction','Inbound','--access','Allow','--protocol','Tcp',
        '--source-address-prefixes',plan['controllerIp']+'/32','--source-port-ranges','*',
        '--destination-address-prefixes','10.64.30.4/32','--destination-port-ranges','22','-o','none'])


def cleanup_guest_credentials(path, vm_id):
    plan=load_plan(path)
    record=az(['vm','show','--ids',vm_id,'-o','json'],timeout=30);assert_owned(record,plan,vm_id)
    view=az(['vm','get-instance-view','--ids',vm_id,'-o','json'],timeout=30)
    if 'PowerState/running' not in [x['code'] for x in view.get('instanceView',{}).get('statuses',[])]:
        return False  # Never allocate a VM implicitly for cleanup.
    public=(Path(path).parent/'controller_ed25519.pub').read_text().strip()
    if not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]+={0,2}( [A-Za-z0-9._@-]+)?",public):raise RuntimeError('Lab.InvalidCleanupPublicKey')
    nonce=secrets.token_hex(16)
    script=cleanup_script(plan,vm_id,public,nonce)
    name='mpvbr-secret-cleanup-'+uuid.uuid4().hex[:8]
    az(['vm','run-command','create','-g',plan['resourceGroup'],'--vm-name',vm_id.rsplit('/',1)[-1],
        '--name',name,'--location',plan['location'],'--script',script,'--async-execution','true',
        '--timeout-in-seconds','60','-o','none'],timeout=60)
    expected_id=vm_id+'/runCommands/'+name
    end=time.monotonic()+90  # Also bounded by cleanup_running_guests' shared alarm.
    while True:
        result=az(['rest','--method','get','--url','https://management.azure.com'+expected_id+'?api-version=2024-03-01&$expand=instanceView','-o','json'],timeout=30)
        properties=result.get('properties',{})
        if result.get('id','').lower()!=expected_id.lower() or properties.get('source',{}).get('script')!=script:
            raise RuntimeError('Lab.CleanupCommandOwnershipMismatch')
        instance=properties.get('instanceView',{})
        private_json(Path(path).parent/('diagnostics/'+name+'.json'),result)
        if instance.get('executionState') in ('Succeeded','Failed','TimedOut','Canceled'):
            if instance.get('executionState')!='Succeeded' or instance.get('exitCode')!=0:
                raise RuntimeError('Lab.GuestCredentialCleanupUnverified')
            cleanup_receipt(instance.get('output',''),plan,vm_id,nonce)
            return True
        if time.monotonic()>=end:raise RuntimeError('Lab.GuestCleanupDidNotFinish')
        time.sleep(2)


def cleanup_guest_credentials_ssh(path,vm_id):
    plan=load_plan(path)
    assert_owned(az(['vm','show','--ids',vm_id,'-o','json'],timeout=30),plan,vm_id)
    view=az(['vm','get-instance-view','--ids',vm_id,'-o','json'],timeout=30)
    if 'PowerState/running' not in [x.get('code') for x in view.get('instanceView',{}).get('statuses',[])]:return False
    folder=Path(path).parent
    address,key,agent=plan.get('verifiedServerAddress'),plan.get('serverHostKey'),plan.get('agentHostKey')
    if not isinstance(address,str) or not re.fullmatch(r'(?:[0-9]{1,3}\.){3}[0-9]{1,3}',address) or not isinstance(key,str) or not isinstance(agent,str):
        raise RuntimeError('Lab.CleanupSshPinMissing')
    import ipaddress
    if not ipaddress.ip_address(address).is_global or any(not re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/]+={0,2}',k) for k in (key,agent)):
        raise RuntimeError('Lab.CleanupSshPinInvalid')
    known=address+' '+key+'\n'
    agent_known='10.64.30.5 '+agent+'\n'
    server_file=folder/'known_hosts';agent_file=folder/'agent_known_hosts'
    if (not (folder/'controller_ed25519').is_file() or (folder/'controller_ed25519').is_symlink() or
        not server_file.is_file() or server_file.is_symlink() or not agent_file.is_file() or agent_file.is_symlink() or
        server_file.read_text()!=known or agent_file.read_text()!=agent_known):
        raise RuntimeError('Lab.CleanupSshPinMismatch')
    combined=folder/'cleanup_known_hosts'
    expected=known+agent_known
    if combined.exists() and (combined.is_symlink() or combined.read_text()!=expected):raise RuntimeError('Lab.CleanupSshPinMismatch')
    if not combined.exists():
        with combined.open('x') as stream:stream.write(expected)
        os.chmod(combined,0o600)
    keyfile=str(folder/'controller_ed25519')
    def options(hostfile):
        return ['-F','/dev/null','-o','IdentitiesOnly=yes','-i',keyfile,'-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',
                '-o','UserKnownHostsFile='+str(hostfile),'-o','ConnectTimeout=20','-o','ServerAliveInterval=15','-o','ServerAliveCountMax=1']
    public=(folder/'controller_ed25519.pub').read_text().strip()
    nonce=secrets.token_hex(16)
    script=cleanup_script(plan,vm_id,public,nonce)
    encoded=base64.b64encode(script.encode('utf-16le')).decode('ascii')
    command='powershell.exe -NoProfile -NonInteractive -EncodedCommand '+encoded
    if len(command)>7500:raise RuntimeError('Lab.CleanupSshCommandTooLong')
    args=['ssh',*options(combined)]
    if vm_id==plan['vmIds'][1]:
        proxy=shlex.join(['ssh',*options(server_file),'-W','%h:%p','opvbradmin@'+address])
        args+=['-o','ProxyCommand='+proxy,'opagent@10.64.30.5',command]
    else:args+=['opvbradmin@'+address,command]
    output=local(args,40)
    receipt=cleanup_receipt(output,plan,vm_id,nonce)
    private_json(folder/('diagnostics/ssh-cleanup-'+vm_id.rsplit('/',1)[-1]+'.json'),{'receipt':receipt,'transport':'PinnedSsh','agentForwarding':'VbrProxy' if vm_id==plan['vmIds'][1] else None})
    return True


def cleanup_running_guests(path):
    def cleanup_expired(signum, frame):
        raise TimeoutError('Lab.GuestCleanupBudgetExpired')
    previous = signal.signal(signal.SIGALRM,cleanup_expired)
    plan=load_plan(path)
    results = {vm:{'id':vm,'removed':False,'transport':None} for vm in plan['vmIds']}
    attempted=set()
    signal.alarm(360)  # Shared six-minute guest budget, not six minutes per VM.
    try:
        for vm in reversed(plan['vmIds']):
            attempted.add(vm)
            try:
                if cleanup_guest_credentials_ssh(path,vm):results[vm].update(removed=True,transport='PinnedSsh')
            except RuntimeError:pass
        for vm in plan['vmIds']:
            if results[vm]['removed']:continue
            try:
                if cleanup_guest_credentials(path,vm):results[vm].update(removed=True,transport='AzureRunCommand')
            except RuntimeError:pass
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM,previous)
        private_json(Path(path).parent/'guest-secret-cleanup.json',{'vms':list(results.values()),'complete':len(attempted)==len(results)})


def run(path, resume=False):
    plan = load_plan(path)
    require_approval(plan, "computeStage")
    folder = Path(path).parent
    bundle = source_bundle(path, '-repair-'+uuid.uuid4().hex[:8] if resume else '')
    if resume:
        key=folder/'controller_ed25519'; public=key.with_suffix('.pub').read_text().strip()
        derived=local(['ssh-keygen','-y','-f',str(key)],30).strip()
        if ' '.join(derived.split()[:2]) != ' '.join(public.split()[:2]):raise RuntimeError('Lab.RepairKeyMismatch')
        window=hashlib.sha256((plan['runId']+'|'+plan['computeWindowStartedUtc']+'|'+plan['deadlineUtc']).encode()).hexdigest()
        if plan['approval'].get('restartDeallocatedWindow')!=window:raise RuntimeError('Lab.RepairRestartApprovalMissing')
        if not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]+={0,2}( [A-Za-z0-9._@-]+)?",public):raise RuntimeError('Lab.InvalidRepairPublicKey')
        minimum = 1800 if plan.get('installationVerified') is True else 3600
        if budget_timeout(plan,14400)<minimum:raise RuntimeError('Lab.InsufficientRepairWindow')
    else:
        key, public = key_pair(path)
    license_files = list(ROOT.glob("*.lic"))
    if len(license_files) != 1:
        raise RuntimeError("Lab.ExpectedOneApprovedLicense")
    if resume:
        if not plan.get('computeAttempted'):raise RuntimeError('Lab.NoExistingRunToRepair')
    elif plan['approval'].get('openTaskDeallocationOnly') is True:
        begin_open_task_window(path)
    elif not plan.get("shutdownGuardsVerified"):
        shutdown_schedules(path)
    plan = load_plan(path)
    def operating_deadline(signum, frame):
        raise KeyboardInterrupt('Lab.OperatingDeadlineReached')
    signal.signal(signal.SIGALRM, operating_deadline)
    signal.alarm(budget_timeout(plan, 14400))
    started = False
    staged = False
    try:
        started = True
        if resume:
            reopen_owned_scp(path)
            for vm in plan['vmIds']:
                assert_owned(az(['vm','show','--ids',vm,'-o','json']),plan,vm)
                az(['vm','start','--ids',vm,'--no-wait','-o','none'],timeout=120)
        else:
            create_compute(path)
        plan = load_plan(path)
        settle_prior_cleanups(path)
        staged = True
        agent_key = bootstrap_ssh(path, plan["vmIds"][1], "Agent", public)
        host_key = bootstrap_ssh(path, plan["vmIds"][0], "Vbr", public)
        address = server_address(plan)
        (folder / "known_hosts").write_text(address + " " + host_key + "\n")
        (folder / "agent_known_hosts").write_text("10.64.30.5 " + agent_key + "\n")
        plan.update(verifiedServerAddress=address,serverHostKey=host_key,agentHostKey=agent_key)
        private_json(path,plan)
        config = {"runId": plan["runId"], "deadlineUtc": plan["deadlineUtc"], "suffix": plan["suffix"],
                  "bundleSha256": load_plan(path)["sourceBundleSha256"], "attemptId":uuid.uuid4().hex[:8], "agentHostname": plan["vmIds"][1].rsplit("/",1)[-1], "publicKey": public}
        import datetime as dt
        config['testDeadlineUtc'] = (dt.datetime.fromisoformat(plan['deadlineUtc'].replace('Z','+00:00'))-dt.timedelta(seconds=plan.get('cleanupReserveSeconds',900))).isoformat().replace('+00:00','Z')
        pin = plan.get('sdkCertificateSha256','')
        if pin and not re.fullmatch(r'[a-f0-9]{64}',pin):raise RuntimeError('Lab.InvalidSdkCertificatePin')
        if pin and plan['approval'].get('retainedSelfSignedSdkCertificate',{}).get('sha256') != pin:
            raise RuntimeError('Lab.SdkCertificateTrustApprovalMissing')
        config['sdkCertificateSha256'] = pin
        private_json(folder / "guest-config.json", config)
        destination = "opvbradmin@" + address + ":C:/mpvbrstage/"
        options = ssh_options(folder)
        reuse_installed = False
        if resume and plan.get('installationVerified') is True:
            command = 'powershell.exe -NoProfile -NonInteractive -Command "$ErrorActionPreference=\'Stop\'; $o=Get-Content C:/mpvbrstage/owner.json -Raw|ConvertFrom-Json; $r=Get-Content C:/mpvbrstage/install-status.json -Raw|ConvertFrom-Json; [pscustomobject]@{Host=[string]$env:COMPUTERNAME;Owner=[string]$o.RunId;ReceiptOwner=[string]$r.RunId;State=[string]$r.State;ServicePresent=[bool](Get-Service VeeamBackupSvc -ErrorAction SilentlyContinue)}|ConvertTo-Json -Compress"'
            try:
                evidence = json.loads(local(['ssh',*options,'opvbradmin@'+address,command],120))
                reuse_installed = owned_install_receipt_matches(plan,evidence)
                private_json(folder/'installed-repair-evidence.json',evidence)
            except (RuntimeError,ValueError):
                reuse_installed = False
        # Installed repairs do not consume installer media. Otherwise verify both ends.
        if not reuse_installed:
            local(["scp", "-B", *options, str(verify_local_media()), destination + "vbr.iso"], budget_timeout(plan,1800))
        local(["scp", "-B", *options, str(license_files[0]), destination + "license.lic"], 120)
        for source, target in ((bundle,"bundle.zip"),(folder / "credentials.json","credentials.json"),
                               (folder / "guest-config.json","guest-config.json"),(key,"control_key"),
                               (folder / "agent_known_hosts","agent_known_hosts")):
            local(["scp", "-B", *options, str(source), destination + target], 180)
        starter = (ROOT / "lab/guest/Start-E2E.ps1")
        local(["scp", "-B", *options, str(starter), destination + starter.name], 120)
        command = 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command ". C:/mpvbrstage/Start-E2E.ps1; Invoke-MpvbrE2EEntry"'
        output = local(["ssh", *options, "opvbradmin@" + address, command], budget_timeout(plan,9000))
        if '"RestartRequired"' in output or '"LogoffRequired"' in output:
            resource = az(["vm", "show", "--ids", plan["vmIds"][0], "-o", "json"])
            assert_owned(resource, plan, plan["vmIds"][0])
            view = az(["vm", "get-instance-view", "--ids", plan["vmIds"][0], "-o", "json"])
            if "PowerState/running" not in [item["code"] for item in view["instanceView"]["statuses"]]:
                raise RuntimeError("Lab.RebootWouldReallocateVm")
            az(["vm", "restart", "--ids", plan["vmIds"][0], "-o", "none"], timeout=600)
            bootstrap_ssh(path, plan["vmIds"][0], "Vbr", public)
            output = local(["ssh", *options, "opvbradmin@" + address, command], budget_timeout(plan,9000))
        # Store live output privately. Never print it into public logs/status files.
        (folder / "guest-output.txt").write_text(output)
        os.chmod(folder / "guest-output.txt", 0o600)
        bootstrap_ssh(path, plan["vmIds"][0], "Vbr", public)  # fresh bounded report-transfer lease
        remote_size = local(["ssh", *options, "opvbradmin@" + address,
                             'powershell.exe -NoProfile -NonInteractive -Command "(Get-Item C:/mpvbrstage/reports.zip).Length"'],120).strip()
        if not remote_size.isdigit() or int(remote_size) > 33554432:
            raise RuntimeError("Lab.ReportDownloadLimit")
        local(["scp", "-B", *options, "opvbradmin@" + address + ":C:/mpvbrstage/reports.zip", str(folder / "reports.zip")], 180)
        remote_hash = local(["ssh", *options, "opvbradmin@" + address,
                             'powershell.exe -NoProfile -NonInteractive -Command "(Get-FileHash C:/mpvbrstage/reports.zip -Algorithm SHA256).Hash"'],120).strip().lower()
        if not re.fullmatch(r"[a-f0-9]{64}", remote_hash) or hashlib.sha256((folder / "reports.zip").read_bytes()).hexdigest() != remote_hash:
            raise RuntimeError("Lab.ReportChecksumMismatch")
        with zipfile.ZipFile(folder / "reports.zip") as archive:
            total = sum(item.file_size for item in archive.infolist())
            if total > 33554432 or any(Path(item.filename).is_absolute() or ".." in Path(item.filename).parts for item in archive.infolist()):
                raise RuntimeError("Lab.UnsafeReportArchive")
            archive.extractall(folder / "reports")
        private_json(folder / "report-transfer.json", {"sha256": remote_hash,"verified":True,"bytes":(folder / "reports.zip").stat().st_size})
        report = json.loads((folder / "reports/run-status.json").read_text(encoding="utf-8-sig"))
        if report.get("State") != "Complete" or report.get("RunId") != plan["runId"]:
            raise RuntimeError("Lab.E2ENotComplete")
    finally:
        if started:
            signal.alarm(0)
            ignore_cleanup_signals()
            # Cleanup failure must not prevent attempting deallocation of both exact owned VMs.
            try:
                try:
                    cancel_and_settle(path)
                finally:
                    try:
                        if staged:cleanup_running_guests(path)
                    finally:
                        close_scp(path)
            finally:
                deallocate(path)


if __name__ == "__main__":
    install_signal_handlers()
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument('--resume',action='store_true')
    args = parser.parse_args()
    try:
        run(args.manifest,args.resume)
    except RuntimeError as error:
        raise SystemExit(str(error)) from None
