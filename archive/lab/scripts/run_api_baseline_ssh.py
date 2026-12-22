"""Single-use, supervised, API-only SSH assessment; no live operations on import.

The supervisor must independently recover a controller lost to SIGKILL or machine loss.
Never run this controller before the final security review and explicit authorization.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import datetime as dt
import gzip
import hashlib
import html
import ipaddress
import json
import os
from pathlib import Path
import re
import selectors
import signal
import subprocess
import time
import urllib.request
import urllib.parse
import uuid
import zipfile
import io

import run_api_baseline_assessment as shared

ROOT = Path(__file__).resolve().parents[3]
GUEST = ROOT / 'archive/lab/guest'
API = '2024-07-01'
NETWORK_API = '2024-05-01'
UTC = dt.timezone.utc


def fail(code):
    raise RuntimeError('Lab.ApiSsh.' + code)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def written(folder, name, payload):
    path = folder / name
    shared.secure_write(path, payload if isinstance(payload, bytes) else json.dumps(payload, separators=(',', ':')).encode())
    return path


def process(argv, *, timeout=90, input=None, limit=3_000_000):
    """Capture bounded output; timeout kills only the process group this task created."""
    p = subprocess.Popen(argv, stdin=subprocess.PIPE if input is not None else subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
                         env=dict(os.environ, AZURE_CORE_LOG_LEVEL='error', AZURE_LOGGING_LEVEL='error'))
    selector = selectors.DefaultSelector()
    captured = {p.stdout: bytearray(), p.stderr: bytearray()}
    deadline = time.monotonic() + timeout
    try:
        if input is not None:
            if len(input) > 3_000_000:
                fail('InputLimit')
            p.stdin.write(input)
            p.stdin.close()
        for stream in captured:
            selector.register(stream, selectors.EVENT_READ)
        while selector.get_map() and time.monotonic() < deadline:
            for key, _ in selector.select(min(5, max(0, deadline-time.monotonic()))):
                stream = key.fileobj
                piece = os.read(stream.fileno(), 4096)
                if not piece:
                    selector.unregister(stream)
                    continue
                captured[stream].extend(piece)
                if len(captured[stream]) > (limit if stream is p.stdout else 16384):
                    fail('OutputLimit')
        if selector.get_map():
            fail('ProcessTimeout')
        p.wait(timeout=max(0.1, deadline-time.monotonic()))
        if p.returncode:
            fail('ProcessFailed')  # Never expose stderr: CLI/SSH diagnostics can contain private data.
        return bytes(captured[p.stdout])
    except subprocess.TimeoutExpired:
        fail('ProcessTimeout')
    finally:
        selector.close()
        if p.poll() is None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(p.pid, signal.SIGKILL)
        p.wait()
        for stream in (p.stdout, p.stderr, p.stdin):
            if stream:
                stream.close()


class Azure:
    def __init__(self, folder, task, nonce):
        self.folder, self.task, self.nonce = folder, task, nonce
        self.started = self.nsg_attempted = self.bootstrap_attempted = False
        self.nsg_id = self.rule_id = self.rule = None
        self.private_ip = self.public_ip = None

    def cli(self, args, timeout=90):
        # No credential, private key, or ciphertext is ever an Azure CLI argument.
        output = process(['az', *args, '--only-show-errors', '-o', 'json'], timeout=timeout)
        try:
            return json.loads(output) if output.strip() else {}
        except ValueError:
            fail('AzureResponse')

    def get(self, resource, api=NETWORK_API):
        if not resource.lower().startswith('/subscriptions/' + shared.SUB.lower() + '/'):
            fail('AzureScope')
        return self.cli(['rest', '--method', 'get', '--url', 'https://management.azure.com'+resource+'?api-version='+api])

    def vm(self, resource):
        data = self.cli([
            'rest', '--method', 'get', '--url', 'https://management.azure.com'+resource+'?$expand=instanceView&api-version='+API])
        if (data.get('id', '').lower() != resource.lower() or data.get('name', '').lower() != resource.rsplit('/', 1)[-1].lower() or
            data.get('tags', {}).get('Project') != 'mp.vbr' or data.get('tags', {}).get('RunId') != shared.RUN or
            data.get('tags', {}).get('Owner') != 'UserApprovedLab'):
            fail('VmOwnership')
        power = next((x.get('code') for x in data.get('properties', {}).get('instanceView', {}).get('statuses', [])
                      if x.get('code', '').startswith('PowerState/')), None)
        return data, power

    def power(self, operation):
        if operation not in ('start', 'deallocate'):
            fail('PowerOperation')
        self.vm(shared.VBR)
        if operation == 'start' and self.vm(shared.AGENT)[1] != 'PowerState/deallocated':
            fail('AgentNotOff')
        if operation == 'start':
            self.started = True  # A POST timeout can still start the VM.
        self.cli(['rest', '--method', 'post', '--url', 'https://management.azure.com'+shared.VBR+'/'+operation+'?api-version='+API,
                  '--body', '{}'], timeout=300)

    def await_power(self, target):
        until = time.monotonic() + 600
        while time.monotonic() < until:
            if self.vm(shared.VBR)[1] == target and (target == 'PowerState/deallocated' or self.vm(shared.AGENT)[1] == 'PowerState/deallocated'):
                return
            time.sleep(10)
        fail('PowerUnverified')

    def network(self):
        vm, _ = self.vm(shared.VBR)
        refs = vm.get('properties', {}).get('networkProfile', {}).get('networkInterfaces', [])
        if len(refs) != 1 or not refs[0].get('id'):
            fail('NicScope')
        nic = self.get(refs[0]['id'])
        if nic.get('id', '').lower() != refs[0]['id'].lower():
            fail('NicIdentity')
        configs = nic.get('properties', {}).get('ipConfigurations', [])
        if len(configs) != 1:
            fail('IpConfiguration')
        cfg = configs[0].get('properties', {})
        self.private_ip = exact_ip(cfg.get('privateIPAddress'), public=False)
        public_ref = cfg.get('publicIPAddress', {}).get('id')
        if not public_ref:
            fail('NoPublicIp')
        self.public_ip = exact_ip(self.get(public_ref).get('properties', {}).get('ipAddress'), public=True)
        subnet_ref = cfg.get('subnet', {}).get('id')
        subnet = self.get(subnet_ref) if subnet_ref else {}
        refs = [x for x in (nic.get('properties', {}).get('networkSecurityGroup', {}).get('id'),
                             subnet.get('properties', {}).get('networkSecurityGroup', {}).get('id')) if x]
        if len(refs) != 1:
            # A second NSG requires a second separately owned rule; never assume it permits SSH.
            fail('NsgScope')
        self.nic_id = nic['id']
        for ref in refs:
            group = self.get(ref)
            if group.get('id', '').lower() != ref.lower():
                fail('NsgIdentity')
            rules = group.get('properties', {}).get('securityRules', [])
            defaults = group.get('properties', {}).get('defaultSecurityRules', [])
            for row in [*rules, *defaults]:
                if exposes_ssh(row, self.private_ip):
                    fail('ExistingPublicSsh')
        # Both NIC and subnet NSGs must be accounted for; only one may receive our rule.
        self.nsg_id = refs[0]
        group = self.get(self.nsg_id)
        used = {x.get('properties', {}).get('priority') for x in group.get('properties', {}).get('securityRules', [])}
        priority = next((x for x in range(2000, 3501) if x not in used), None)
        if priority is None:
            fail('NsgPriority')
        self.rule_id = self.nsg_id+'/securityRules/api-baseline-'+self.task
        self.rule = dict(properties=dict(priority=priority, direction='Inbound', access='Allow', protocol='Tcp',
            sourcePortRange='*', destinationPortRange='22', sourceAddressPrefix=self.controller_ip+'/32',
            destinationAddressPrefix=self.private_ip+'/32', description='api-baseline-'+self.task+'-'+self.nonce))
        # An existing name, even with matching contents, must never be overwritten.
        if any(x.get('name', '').lower() == 'api-baseline-'+self.task for x in group.get('properties', {}).get('securityRules', [])):
            fail('NsgNameCollision')

    def effective_groups(self):
        data = self.cli(['network','nic','list-effective-nsg','--ids',self.nic_id], timeout=180)
        groups = data.get('value', [])
        matching=[g for g in groups if g.get('networkSecurityGroup',{}).get('id','').lower()==self.nsg_id.lower()]
        if len(matching) != 1 or not 1 <= len(groups) <= 8:
            fail('EffectiveNsgScope')
        for group in groups:
            if group not in matching:
                manager=group.get('association',{}).get('networkManager',{}).get('id','')
                if not manager.lower().startswith('/subscriptions/'+shared.SUB.lower()+'/') or '/providers/microsoft.network/adminnetworksecuritygroups/' not in manager.lower():fail('EffectiveNsgScope')
            for row in group.get('effectiveSecurityRules', []):
                if exposes_ssh({'properties': row}, self.private_ip):fail('EffectivePublicSsh')

    def nsg_open(self):
        written(self.folder, 'nsg-intent.json', {'ruleId': self.rule_id, 'definition': self.rule, 'nonce': self.nonce})
        body = written(self.folder, 'nsg-request.json', self.rule)
        self.nsg_attempted = True
        self.cli(['rest', '--method', 'put', '--url', 'https://management.azure.com'+self.rule_id+'?api-version='+NETWORK_API,
                  '--body', '@'+str(body)], timeout=180)
        self.verify_nsg()

    def verify_nsg(self):
        until = time.monotonic() + 120
        while time.monotonic() < until:
            record = self.get(self.rule_id)
            if (record.get('id', '').lower() != self.rule_id.lower() or
                any(record.get('properties', {}).get(k) != v for k, v in self.rule['properties'].items())):
                fail('NsgRuleUnverified')
            if record['properties'].get('provisioningState') == 'Succeeded':
                return
            if record['properties'].get('provisioningState') not in ('Updating', 'Creating'):
                fail('NsgRuleUnverified')
            time.sleep(5)
        fail('NsgRuleUnverified')

    def nsg_close(self):
        if not self.nsg_attempted:
            return
        self.verify_nsg()  # Never delete a foreign rule, including if PUT timed out and someone replaced it.
        self.cli(['rest', '--method', 'delete', '--url', 'https://management.azure.com'+self.rule_id+'?api-version='+NETWORK_API])
        until = time.monotonic() + 120
        while time.monotonic() < until:
            group = self.get(self.nsg_id)
            if not any(x.get('id', '').lower() == self.rule_id.lower() for x in group.get('properties', {}).get('securityRules', [])):
                return
            time.sleep(5)
        fail('NsgRemovalUnverified')

    def legacy(self, source, cfg, action):
        """One legacy run-command invocation for OPEN and at most one cleanup fallback."""
        if action not in ('OPEN', 'CLEAN'):
            fail('LegacyAction')
        written(self.folder, 'guest-'+action.lower()+'-intent.json', {'taskId': self.task, 'nonce': self.nonce, 'action': action})
        body = {'commandId': 'RunPowerShellScript', 'script': source.splitlines(),
                'parameters': [{'name': 'ConfigBase64', 'value': base64.b64encode(json.dumps(cfg, separators=(',', ':')).encode()).decode()},
                               {'name': 'Action', 'value': action}]}
        request = written(self.folder, 'legacy-'+action.lower()+'.json', body)
        if action == 'OPEN':
            self.bootstrap_attempted = True
        script=written(self.folder,'bootstrap-'+action.lower()+'.ps1',source.encode())
        result = self.cli(['vm','run-command','invoke','--ids',shared.VBR,'--command-id','RunPowerShellScript',
                          '--scripts','@'+str(script),'--parameters',
                          'ConfigBase64='+body['parameters'][0]['value'],'Action='+action],timeout=600)
        outputs = [x.get('message', '') for x in result.get('value', []) if isinstance(x, dict)]
        records = []
        for text in outputs:
            for line in text.splitlines():
                try:
                    record = json.loads(line)
                except ValueError:
                    continue
                if isinstance(record, dict) and record.get('action') == action:
                    records.append(record)
        if len(records)==1 and records[0].get('state')=='FAILED':
            code=records[0].get('code','')
            if re.fullmatch(r'Lab\.ApiSsh\.[A-Za-z0-9.]{1,96}',code):
                written(self.folder,'bootstrap-failure-'+action.lower()+'.json',{'action':action,'code':code})
                fail('Bootstrap.'+code.removeprefix('Lab.ApiSsh.'))
        if (len(records) != 1 or records[0].get('taskId') != self.task or records[0].get('nonce') != self.nonce or
            records[0].get('runId') != shared.RUN or records[0].get('hostName', '').lower() != shared.HOST):
            fail('GuestReceipt')
        return records[0]


def exact_ip(value, *, public):
    try:
        ip = ipaddress.ip_address(value)
        if ip.version != 4 or ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast or (public and not ip.is_global):
            fail('IpScope')
        return str(ip)
    except ValueError:
        fail('IpScope')


def exposes_ssh(rule, private_ip):
    props = rule.get('properties', {})
    if (props.get('direction', '').lower() != 'inbound' or props.get('access', '').lower() not in ('allow','alwaysallow') or
       props.get('protocol', '').lower() not in ('tcp', '*', 'all')):
        return False
    ports = props.get('destinationPortRanges') or [props.get('destinationPortRange')]
    if not any(p == '*' or p == '22' or (isinstance(p, str) and '-' in p and p.split('-')[0].isdigit() and
               p.split('-')[1].isdigit() and int(p.split('-')[0]) <= 22 <= int(p.split('-')[1])) for p in ports):
        return False
    # Do not mistake a broad CIDR, ASG or alias destination for a non-target rule.
    # False positives block opening SSH; false negatives would expose the guest.
    sources = props.get('sourceAddressPrefixes') or [props.get('sourceAddressPrefix')]
    # VirtualNetwork default private routing is not public; other aliases/CIDRs are not assumed safe.
    trusted_private=[ipaddress.ip_network(x) for x in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')]
    for source in sources:
        if source in ('VirtualNetwork','AzureLoadBalancer'):continue
        try:
            network=ipaddress.ip_network(source,strict=False)
            if network.version==4 and any(network.subnet_of(x) for x in trusted_private):continue
        except (ValueError,TypeError):pass
        return True
    return False


def controller_ip():
    observed = []
    for url in ('https://api.ipify.org', 'https://ipv4.icanhazip.com'):
        with urllib.request.urlopen(url, timeout=12) as response:
            observed.append(exact_ip(response.read(64).decode().strip(), public=True))
    if len(set(observed)) != 1:
        fail('ControllerIpDisagreement')
    return observed[0]


def ssh_args(folder, ip):
    options = ['-F', '/dev/null', '-T', '-o', 'RequestTTY=no', '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes',
               '-o', 'PreferredAuthentications=publickey', '-o', 'PasswordAuthentication=no',
               '-o', 'KbdInteractiveAuthentication=no',
               '-o', 'StrictHostKeyChecking=yes', '-o', 'HostKeyAlgorithms=ssh-ed25519', '-o', 'UpdateHostKeys=no',
               '-o', 'ForwardAgent=no', '-o', 'ClearAllForwardings=yes', '-o', 'ControlMaster=no',
               '-o', 'PermitLocalCommand=no', '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=3',
               '-o', 'ConnectTimeout=15', '-o', 'UserKnownHostsFile='+str(folder/'known_hosts'),
               '-i', str(folder/'id_ed25519')]
    return ['ssh', *options, 'opvbradmin@'+ip]


def transfer(folder, ip, commands, timeout=180):
    if not isinstance(timeout,int) or not 30 <= timeout <= 7200:
        fail('TransferTimeout')
    batch = written(folder, 'sftp-'+uuid.uuid4().hex+'.txt', ('\n'.join(commands)+'\n').encode('ascii'))
    args = ssh_args(folder, ip)
    # SFTP shares pinned identity/trust options but does not use ssh's -T or trailing target syntax.
    options = args[1:-1]
    options = [x for x in options if x != '-T']
    process(['sftp', *options, '-b', str(batch), 'opvbradmin@'+ip], timeout=timeout, limit=16384)


def check_staged(folder, ip, task, metadata):
    prefix = 'C:/mpvbrstage/api-baseline-'+task+'/'
    commands = [('source.zip', 'bundleSha256'), ('child.ps1', 'childSha256'), ('bridge.ps1', 'bridgeSha256')]
    checks = ';'.join("if((Get-FileHash -LiteralPath '"+prefix+name+
                      "' -Algorithm SHA256).Hash -ine '"+metadata[field]+"'){exit 1}"
                      for name, field in commands)
    remote = 'C:\\mpvbrstage\\pwsh\\pwsh.exe -NoProfile -NonInteractive -Command "'+checks+'"'
    if len(remote) >= 1024:
        fail('HashCommandLength')
    process(ssh_args(folder, ip)+[remote], timeout=60, limit=1024)


def check_installer_activity(folder, ip, task, nonce):
    """Bounded task/owner-verified guest read. No paths or process command lines leave the VM."""
    script = written(folder, 'installer-activity.ps1', (GUEST/'Test-ApiBaselineInstallerActivity.ps1').read_bytes())
    remote = '/C:/mpvbrstage/api-baseline-'+task+'/installer-activity.ps1'
    transfer(folder, ip, ['put '+str(script)+' '+remote], timeout=45)
    command = ('C:\\mpvbrstage\\pwsh\\pwsh.exe -NoProfile -NonInteractive -File '
               'C:/mpvbrstage/api-baseline-'+task+'/installer-activity.ps1 '
               '-TaskFolder C:/mpvbrstage/api-baseline-'+task)
    output = process(ssh_args(folder, ip)+[command], timeout=60, limit=2048)
    try:
        record = json.loads(output)
    except ValueError:
        fail('InstallerActivityUnverified')
    fields = {'taskId','runId','nonce','hostName','windowsInstallerInProgress',
              'msiserverState','veeamSetupPresent','taskWorkerPresent','taskMediaAttached'}
    if (not isinstance(record, dict) or set(record) != fields or record['taskId'] != task or
        record['runId'] != shared.RUN or record['nonce'] != nonce or
        record['hostName'].lower() != shared.HOST or
        record['msiserverState'] not in ('Running','Stopped') or
        any(type(record[k]) is not bool for k in ('windowsInstallerInProgress','veeamSetupPresent',
                                                  'taskWorkerPresent','taskMediaAttached'))):
        fail('InstallerActivityUnverified')
    return record


def run_bridge(folder, ip, task, nonce, credential, source_ip, timeout_seconds=1500, allow_restore_warning=False):
    if type(timeout_seconds) is not int or not 30 <= timeout_seconds <= 10800:fail('BridgeDeadline')
    remote = 'C:/mpvbrstage/api-baseline-'+task
    command = 'C:\\mpvbrstage\\pwsh\\pwsh.exe -NoProfile -NonInteractive -File '+remote+'/bridge.ps1 -TaskFolder '+remote
    if len(command) > 1024:
        fail('CommandLength')
    args = ssh_args(folder, ip)+[command]
    proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    selector = selectors.DefaultSelector()
    buffers = {proc.stdout: bytearray(), proc.stderr: bytearray()}
    totals = {proc.stdout: 0, proc.stderr: 0}
    lines = []
    stage = 'KEY'
    key_until = time.monotonic() + 600  # Bounded preflight includes explicitly authorized service startup.
    until = time.monotonic() + timeout_seconds  # Actual SSH/child bound; never a VM shutdown lease.
    try:
        for stream in buffers:
            selector.register(stream, selectors.EVENT_READ)
        while selector.get_map() and time.monotonic() < until:
            if stage == 'KEY' and time.monotonic() >= key_until:
                fail('KeyTimeout')
            for key, _ in selector.select(min(5, max(0, until-time.monotonic()))):
                stream = key.fileobj
                data = os.read(stream.fileno(), 4096)
                if not data:
                    selector.unregister(stream)
                    continue
                buffers[stream].extend(data)
                totals[stream] += len(data)
                if totals[stream] > (3_000_000 if stream == proc.stdout else 16384):
                    fail('BridgeOutputLimit')
                if stream == proc.stdout:
                    while b'\n' in buffers[stream]:
                        line, _, remaining = buffers[stream].partition(b'\n')
                        buffers[stream] = bytearray(remaining)
                        if len(line) > 4096:
                            fail('BridgeLineLimit')
                        try:
                            row = json.loads(line)
                        except ValueError:
                            continue  # Bounded native progress output, not a protocol record.
                        if not isinstance(row,dict):
                            continue
                        if stage == 'KEY':
                            if row.get('clientIp') != source_ip:
                                fail('SshClientIp')
                            keyinfo = shared.validate_key(row, task, nonce)
                            ciphertext = shared.encrypt_credential(credential, keyinfo)
                            proc.stdin.write((ciphertext+'\n').encode('ascii'))
                            proc.stdin.flush();proc.stdin.close()
                            stage = 'RESULT'
                        elif (row.get('action') == 'RESULT' and row.get('taskId') == task and row.get('nonce') == nonce and
                              row.get('runId') == shared.RUN and row.get('hostName', '').lower() == shared.HOST):
                            if lines:
                                fail('BridgeReplay')
                            lines.append(row)
                        else:
                            fail('BridgeRecord')
            if proc.poll() is not None and not selector.get_map():
                break
        if time.monotonic() >= until:
            fail('BridgeTimeout')
        if proc.wait(timeout=5) or len(lines) != 1:
            error=buffers[proc.stderr].decode('utf-8',errors='replace').strip()
            if allow_restore_warning and len(lines)==1 and error=='Lab.ApiSsh.AnalyzerRestoreUnverified':
                written(folder,'bridge-post-result-warning.json',{'code':error})
                return lines[0]
            safe=error if re.fullmatch(r'Lab\.ApiSsh\.[A-Za-z0-9.]{1,96}',error) else 'Lab.ApiSsh.BridgeFailed'
            written(folder,'bridge-failure.json',{'stage':stage,'code':safe,'exitCode':proc.returncode})
            fail('BridgeFailed')
        return lines[0]
    finally:
        selector.close()
        if proc.poll() is None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()
        for stream in (proc.stdout, proc.stderr, proc.stdin):
            if stream:
                stream.close()


def canonical_native_export(value):
    """Normalize only Maester's omitted empty fields and internal skip records."""
    for test in value.get('Tests',[]):
        if test.get('Result') == 'Skipped' or test.get('ErrorRecord') in (None,[]):test.pop('ErrorRecord',None)
        detail=test.get('ResultDetail')
        if isinstance(detail,dict) and detail.get('RelatedObjects') in (None,[]):detail.pop('RelatedObjects',None)
    return value


def validate_connection_proof(proof, expected_id):
    required = dict(authenticationMethod='Password', apiRevision='1.3-rev3',
                     transportSecurity='Verified',
                     accessValidation='IdentityInventoryReadValidated', roleSource='ViewAllUsers',
                     adminOperationAccess='ReadValidated', vbrId=expected_id)
    if (not isinstance(proof, dict) or any(proof.get(k) != v for k, v in required.items()) or
        proof.get('automaticAccessDiscovery') is not True or proof.get('administratorReadsRestricted') is not False):
        fail('ConnectionProof')
    if (proof.get('roleValidation') not in ('DirectAssignmentMatched', 'Unavailable', 'InventoryIncomplete') or
        not isinstance(proof.get('origin'), str) or not re.fullmatch(r'https://'+re.escape(shared.HOST)+r'(?::(?:443|9419))?/', proof['origin'], re.I)):
        fail('ConnectionProof')
    roles = proof.get('assignedRoles')
    if (not isinstance(roles, list) or len(roles) > 50 or
        (proof['roleValidation'] != 'DirectAssignmentMatched' and roles)):
        fail('ConnectionProof')
    for role in roles:
        if (not isinstance(role, dict) or set(role) != {'name', 'id'} or
            not isinstance(role['name'], str) or not re.fullmatch(r"[\w .()/&,+:'-]{1,100}", role['name']) or
            not isinstance(role['id'], str) or not re.fullmatch(r'[a-f0-9-]{36}', role['id'])):
            fail('ConnectionProof')
        try:
            if str(uuid.UUID(role['id'])) != role['id']:fail('ConnectionProof')
        except ValueError:fail('ConnectionProof')
    for key in ('connectedAt', 'accessValidatedAt', 'adminOperationValidatedAt'):
        value = proof.get(key)
        if not isinstance(value, str) or len(value) > 40:
            fail('ConnectionProof')
        try:
            if dt.datetime.fromisoformat(value).tzinfo is None:fail('ConnectionProof')
        except ValueError:fail('ConnectionProof')
    if set(proof) != set(required) | {'automaticAccessDiscovery','administratorReadsRestricted','roleValidation','origin','assignedRoles','connectedAt','accessValidatedAt','adminOperationValidatedAt'}:
        fail('ConnectionProof')


def validate_reports(folder, result, credential, expected_vbr_id, include_environment_summary=False, require_topology=False):
    for value in (result['htmlName'], result['jsonName']):
        if not re.fullmatch(r'TestResults-[A-Za-z0-9_.-]+\.(html|json)', value) or '/' in value:
            fail('ReportName')
    receipt_bytes = (folder/'receipt.json').read_bytes()
    native_html = (folder/result['htmlName']).read_bytes()
    native_json = (folder/result['jsonName']).read_bytes()
    if any(len(x) > 10_000_000 for x in (native_html, native_json)) or len(receipt_bytes) > 200_000:
        fail('ReportSize')
    if (digest(receipt_bytes) != result.get('receiptSha256') or digest(native_html) != result.get('htmlSha256') or
        digest(native_json) != result.get('jsonSha256')):
        fail('ReportHash')
    receipt = json.loads(receipt_bytes)
    catalog = json.loads((ROOT/'pack/catalog/coverage.json').read_text())['Controls']
    expected = {r['TestId']: r.get('Execution') for r in catalog}
    placeholder_count = sum(v == 'AlwaysSkipped' for v in expected.values())
    source_ids = {p.name.removeprefix('Test.').removesuffix('.ps1')
                  for p in (ROOT/'pack/tests').glob('Test.MP.VBR.*.ps1')}
    if (len(expected) < 35 or len(expected) != len(catalog) or
            set(expected) != source_ids or placeholder_count != 7):
        fail('Catalog')
    if include_environment_summary:
        expected['MP.VBR.0001'] = 'AlwaysSkipped'  # Inventory is unscored.
        placeholder_count += 1
    if (receipt.get('taskId') != result['taskId'] or receipt.get('runId') != shared.RUN or
        receipt.get('engine') != '3.0.0' or receipt.get('testCount') != len(expected) or receipt.get('skippedCount') != placeholder_count or
        type(receipt.get('errorCount')) is not int or receipt['errorCount'] != 0 or
        receipt.get('expectedVbrId') != expected_vbr_id or receipt.get('actualVbrId') != expected_vbr_id or
        receipt.get('presentedCertificateSha256') != shared.PIN or
        receipt.get('certificateBypass') is not False or receipt.get('analyzerStarted') is not False or
        receipt.get('backupOrRestoreCommandsIssued') is not False or digest(native_html) != receipt.get('htmlSha256')):
        fail('ReceiptIntegrity')
    for field in ('connectProof', 'postRunProof'):
        validate_connection_proof(receipt.get(field), expected_vbr_id)
    if receipt['connectProof']['origin'] != receipt['postRunProof']['origin']:
        fail('ConnectionProof')
    outcomes = receipt.get('outcomes', [])
    if (len(outcomes) != len(expected) or {x['Id'] for x in outcomes} != set(expected) or
        any(x.get('Result') != 'Skipped' if expected[x['Id']] == 'AlwaysSkipped' else
            x.get('Result') not in (('Failed', 'Investigate', 'Skipped') if x['Id'] == 'MP.VBR.2011' else
                ('Passed', 'Failed') if x['Id'] == 'MP.VBR.4033' else ('Passed', 'Failed', 'Investigate')) for x in outcomes)):
        fail('Outcomes')
    dataset = shared.report_json_bytes(native_html)
    embedded = json.loads(dataset)
    if canonical_native_export(json.loads(native_json)) != canonical_native_export(embedded):
        fail('HtmlJsonMismatch')
    inventory_pages = []
    requested_pages = ['Environment Summary'] if include_environment_summary else []
    if require_topology:
        requested_pages.extend(('Environment Topology', 'Architecture Workshop'))
    for page in requested_pages:
        entries = [a for a in embedded.get('Attachments', []) if a.get('Name') == page]
        if (len(entries) != 1 or entries[0].get('TestId') != 'MP.VBR.0001' or entries[0].get('ContentType') != 'text/html'
                or not re.fullmatch('[a-f0-9]{32}', entries[0].get('Id', ''))):
            fail(page.replace(' ', ''))
        element = re.search(rb'id="maester-attachment-' + entries[0]['Id'].encode() + rb'"[^>]*>([A-Za-z0-9+/=]+)</script>', native_html)
        if not element:
            fail(page.replace(' ', ''))
        with gzip.GzipFile(fileobj=io.BytesIO(base64.b64decode(element[1], validate=True))) as stream:
            page_html = stream.read(10_000_001)
        if (len(page_html) > 10_000_000 or len(page_html) != entries[0].get('Size')
                or ('<h1>'+page+'</h1>').encode() not in page_html):
            fail(page.replace(' ', ''))
        inventory_pages.append(page_html)
        if page == 'Architecture Workshop':
            baseline = re.search(rb'id="baseline" hidden data-fingerprint="([a-f0-9]{64})">([A-Za-z0-9+/=]+)</div>', page_html)
            if not baseline:
                fail('WorkshopBaseline')
            snapshot = base64.b64decode(baseline[2], validate=True)
            if digest(snapshot).encode() != baseline[1] or not json.loads(snapshot).get('nodes'):
                fail('WorkshopBaseline')
            inventory_pages.append(snapshot)
    dataset_rows = embedded.get('Tests', [])
    if len(dataset_rows) != len(expected) or len({x.get('Id') for x in dataset_rows}) != len(expected) or {x.get('Id'): x.get('Result') for x in dataset_rows} != {
            x['Id']: x['Result'] for x in outcomes}:
        fail('Dataset')
    migration = next(x for x in dataset_rows if x['Id'] == 'MP.VBR.2011')
    if any(row.get('Result') == 'Error' for row in dataset_rows):fail('NativeErrors')
    if migration['Result'] == 'Skipped' and 'All assessed jobs use day-based retention' not in migration.get('ResultDetail', {}).get('TestResult', ''):
        fail('RetentionSkipEvidence')
    provenance = next(x for x in dataset_rows if x['Id'] == 'MP.VBR.4032').get('ResultDetail', {}).get('TestResult', '')
    if not isinstance(provenance, str):fail('ProvenanceMismatch')
    provenance = re.sub(r'\\([`*_{}\[\]()+.!|~\-:/])', r'\1', provenance)
    if re.search(r'^- (?:Requested restriction|Detected access mode):', provenance, re.M):
        fail('ProvenanceMismatch')
    labels = {'Authentication method':'Password','API revision':'1.3-rev3',
              'Transport security':'Verified','Server identity':expected_vbr_id,
               'Automatic access discovery':'Yes','Administrator reads restricted':'No',
              'Access validation':'IdentityInventoryReadValidated','Role source':'ViewAllUsers',
              'Administrator endpoint ViewAllUsers':'ReadValidated'}
    for label, value in labels.items():
        pattern = (r'^- '+re.escape(label)+r':\s*'+re.escape(value)+
                   (r'; GET access checked at:' if label.startswith('Administrator endpoint') else r'\s*$'))
        if not re.search(pattern, provenance, re.M | re.I if label == 'Server identity' else re.M):
            fail('ProvenanceMismatch')
    password = shared.read_approved_credential(credential)[1]
    utf16 = password.encode('utf-16-be')
    variants = {password.encode(), json.dumps(password, ensure_ascii=True)[1:-1].encode(),
                html.escape(password, quote=True).encode(),
                ''.join('\\u'+utf16[i:i+2].hex() for i in range(0, len(utf16), 2)).encode(),
                ''.join('\\u'+utf16[i:i+2].hex().upper() for i in range(0, len(utf16), 2)).encode()}
    if any(secret in content for secret in variants for content in (native_html, native_json, receipt_bytes, dataset, *inventory_pages)):
        fail('SecretInReport')
    return native_html, native_json, outcomes


def validate_upgrade_precheck(folder, result, credential):
    data=(folder/'maintenance-receipt.json').read_bytes()
    if len(data)>200000 or digest(data)!=result.get('receiptSha256'):
        fail('MaintenanceReceiptHash')
    receipt=json.loads(data)
    if (receipt.get('taskId')!=result['taskId'] or receipt.get('nonce')!=result['nonce'] or
        receipt.get('runId')!=shared.RUN or receipt.get('hostName','').lower()!=shared.HOST or
        receipt.get('operation')!='UpgradePrecheck' or receipt.get('state') not in ('READY','BLOCKED')):
        fail('MaintenanceReceiptIntegrity')
    checks=receipt.get('checks')
    required={'trustAndTls','restFacts','sessionsIdle','hostReadiness','loggingSafe','nativeAgentInventory'}
    task_file=folder/'task.json'
    if task_file.is_file() and json.loads(task_file.read_text()).get('authorizeAnalyzerQuiescence') is True:
        required.add('analyzerQuiesced')
    if (not isinstance(checks,dict) or set(checks)!=required or any(type(v) is not bool for v in checks.values()) or
        (receipt['state']=='READY' and (any(v is not True for v in checks.values()) or receipt.get('blockedReasons')!=[]))):
        fail('MaintenanceChecks')
    password=shared.read_approved_credential(credential)[1]
    if any(v in data for v in (password.encode(),json.dumps(password)[1:-1].encode(),html.escape(password).encode())):
        fail('SecretInMaintenanceReceipt')
    return receipt


def validate_upgrade_execution(folder, result, credential):
    data=(folder/'maintenance-receipt.json').read_bytes()
    if len(data)>200000 or digest(data)!=result.get('receiptSha256'):fail('UpgradeReceiptHash')
    r=json.loads(data)
    if (r.get('operation')!='UpgradeExecution' or r.get('taskId')!=result['taskId'] or r.get('nonce')!=result['nonce'] or
        r.get('runId')!=shared.RUN or r.get('hostName','').lower()!=shared.HOST or
        r.get('state') not in ('BLOCKED','PENDING','FAILED','SUCCEEDED','REBOOT_REQUIRED') or
        type(r.get('terminalSafeToDeallocate')) is not bool or type(r.get('pointOfNoReturn')) is not bool):fail('UpgradeReceiptIntegrity')
    if r['state']=='PENDING' and r['terminalSafeToDeallocate']:fail('UnsafePendingUpgrade')
    if r['state'] in ('SUCCEEDED','REBOOT_REQUIRED') and (not r['terminalSafeToDeallocate'] or not r.get('installerStarted') or not r['pointOfNoReturn']):fail('UpgradeSuccessEvidence')
    secret=shared.read_approved_credential(credential)[1]
    if any(v in data for v in (secret.encode(),json.dumps(secret)[1:-1].encode(),html.escape(secret).encode())):fail('SecretInUpgradeReceipt')
    return r


def retrieve_identity_reports(folder, status, ip, remote, credential):
    transfer(folder,ip,['get '+remote+'maintenance-receipt.json '+str(folder/'maintenance-receipt.json'),'get '+remote+'ssh-receipt.json '+str(folder/'ssh-receipt.json'),'-get '+remote+'app-ownership.json '+str(folder/'app-ownership.json')])
    if json.loads((folder/'ssh-receipt.json').read_text())!=status:fail('ReceiptReplay')
    data=(folder/'maintenance-receipt.json').read_bytes()
    if len(data)>200000 or digest(data)!=status.get('receiptSha256'):fail('IdentityReceiptHash')
    r=json.loads(data)
    if (r.get('operation')!='IdentityValidation' or r.get('taskId')!=status['taskId'] or r.get('nonce')!=status['nonce'] or r.get('runId')!=shared.RUN or r.get('hostName','').lower()!=shared.HOST):fail('IdentityReceiptIntegrity')
    if r.get('state')!='COMPLETED' or r.get('applicationRemoved') is not True or r.get('secretScanPassed') is not True:fail('IdentityValidationIncomplete')
    reports=r.get('reports',[])
    if len(reports)!=2 or {x.get('label') for x in reports}!={'admin','application'}:fail('IdentityReports')
    expected={c['TestId'] for c in json.loads((ROOT/'pack/catalog/coverage.json').read_text())['Controls']}
    for report in reports:
        label=report['label'];sub=folder/('report-'+label);sub.mkdir(mode=0o700)
        if report.get('folder')!='report-'+label or report.get('engine')!='3.0.0' or report.get('errorCount')!=0 or report.get('testCount')!=len(expected) or report.get('authMethod')!=('Password' if label=='admin' else 'Application'):fail('IdentityReportMetadata')
        for field in ('htmlName','jsonName'):
            if not re.fullmatch(r'TestResults-[A-Za-z0-9_.-]+\.'+('html' if field=='htmlName' else 'json'),report.get(field,'')):fail('ReportName')
        transfer(folder,ip,['get '+remote+report['folder']+'/'+report[field]+' '+str(sub/report[field]) for field in ('htmlName','jsonName')])
        h=(sub/report['htmlName']).read_bytes();j=(sub/report['jsonName']).read_bytes()
        if digest(h)!=report.get('htmlSha') or digest(j)!=report.get('jsonSha') or len(h)>10000000 or len(j)>10000000:fail('IdentityReportHash')
        export=json.loads(j)
        embedded=shared.report_json_bytes(h)
        if canonical_native_export(export)!=canonical_native_export(json.loads(embedded)):fail('HtmlJsonMismatch')
        if {t.get('Id') for t in export.get('Tests',[])}!=expected or len(export.get('Tests',[]))!=len(expected):fail('IdentityTestInventory')
        if any(t['Result']!='Skipped' for t in export['Tests'] if re.fullmatch(r'MP\.VBR\.501[0-6]',t['Id'])):fail('PlaceholderExecuted')
        if any(t['Result'] not in ('Passed','Failed','Investigate','Skipped') for t in export['Tests']):fail('IdentityNativeError')
        tests={t['Id']:t for t in export['Tests']}
        if any(tests['MP.VBR.'+i]['Result']!='Investigate' for i in ('4030','4031','4032')):fail('IdentityAdvisoryOutcome')
        if {x.get('id'):x.get('result') for x in report.get('outcomes',[])}!={k:t['Result'] for k,t in tests.items()} or len(report.get('outcomes',[]))!=len(expected):fail('IdentityOutcomeMismatch')
        provenance=tests['MP.VBR.4032'].get('ResultDetail',{}).get('TestResult','')
        provenance=re.sub(r'\\([`*_{}\[\]()+.!|~\-:/])',r'\1',provenance)
        method=re.search(r'^- Authentication method: (Application|Password)\s*$',provenance,re.M)
        server=re.search(r'^- Server identity: ([^\r\n]+)',provenance,re.M)
        if not method or method.group(1)!=report['authMethod'] or not server or not re.search(r'^- API revision: 1\.3-rev3\s*$',provenance,re.M) or not re.search(r'^- Transport security: Verified\s*$',provenance,re.M):fail('IdentityProvenanceMismatch')
        if label=='application' and server.group(1).strip()!='_Unknown_':fail('IdentityProvenanceMismatch')
        if label=='admin' and not re.fullmatch(r'[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}',server.group(1).strip(' `')):fail('IdentityProvenanceMismatch')
        password=shared.read_approved_credential(credential)[1]
        variants=(password,json.dumps(password)[1:-1],html.escape(password),urllib.parse.quote(password,safe=''),urllib.parse.quote_plus(password),base64.b64encode(password.encode()).decode())
        if any(v.encode() in payload for v in variants for payload in (h,j,embedded)):fail('SecretInReport')
        public=ROOT/'.tools/identity-auth-e2e'/r['taskId']/label;public.mkdir(parents=True,mode=0o700)
        written(public,'review-report.html',h);written(public,'review-report.json',j)
    return r


def launch(args, azure_factory=Azure):
    reuse_running = getattr(args,'reuse_running_vbr',False)
    if not all((args.supervised_waiver, args.authorize_ssh)) or bool(args.authorize_start_deallocate) == reuse_running:
        fail('ExplicitAuthorizationRequired')
    if not args.credential:
        fail('CredentialRequired')
    operation=getattr(args,'operation','Assessment')
    include_summary=getattr(args,'include_environment_summary',False)
    if (include_summary or reuse_running) and operation!='Assessment':fail('EnvironmentSummaryScope')
    if operation not in ('Assessment','UpgradePrecheck','UpgradeExecution','IdentityValidation') or (operation=='UpgradePrecheck' and not getattr(args,'authorize_upgrade_precheck',False)):
        fail('MaintenanceAuthorizationRequired')
    if operation=='UpgradeExecution' and not all((getattr(args,'authorize_upgrade',False),getattr(args,'accept_irreversible_upgrade',False),getattr(args,'authorize_analyzer_quiescence',False),getattr(args,'iso',None))):fail('UpgradeAuthorizationRequired')
    if operation=='IdentityValidation' and not getattr(args,'authorize_application_validation',False):fail('ApplicationValidationAuthorizationRequired')
    if operation in ('Assessment','IdentityValidation') and not re.fullmatch(r'[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}',getattr(args,'expected_vbr_id','') or ''):fail('InstallationIdentityRequired')
    if getattr(args,'authorize_analyzer_quiescence',False) and operation not in ('UpgradePrecheck','UpgradeExecution'):
        fail('AnalyzerOperationScope')
    reused_task=getattr(args,'reuse_staged_iso_task',None)
    if reused_task and (operation!='UpgradeExecution' or not re.fullmatch('[a-f0-9]{16}',reused_task)):fail('ReuseMediaScope')
    resume_task=getattr(args,'resume_prerequisites_task',None)
    if resume_task and (operation!='UpgradeExecution' or not reused_task or not re.fullmatch('[a-f0-9]{16}',resume_task)):fail('PrerequisiteContinuationScope')
    task, nonce = uuid.uuid4().hex[:16], uuid.uuid4().hex
    folder = shared.PRIVATE/('api-baseline-ssh-'+task)
    folder.mkdir(parents=True, mode=0o700, exist_ok=False)
    az = azure_factory(folder, task, nonce)
    problems = []
    cfg = None
    safe_to_deallocate=True
    installer_activity=None
    upgrade_receipt=None
    identity_may_remain=False
    try:
        # All local inputs must be validated before changing the VM/network.
        user, password = shared.read_approved_credential(args.credential)
        if Path(args.credential).name != 'rest-credentials.json' or len((user+'\n'+password).encode()) > 446:
            fail('CredentialScope')
        iso=None
        if operation=='UpgradeExecution':
            iso=Path(args.iso).resolve()
            if not iso.is_file() or iso.is_symlink() or iso.stat().st_size!=19515916288:fail('UpgradeMediaInput')
        bundle = shared.bundle_bytes(remote_assets=False,maintenance=operation=='UpgradeExecution')
        with zipfile.ZipFile(io.BytesIO(bundle)) as z:
            child = z.read('guest/Invoke-ApiBaselineAssessment.ps1')
        if operation=='UpgradePrecheck':
            child=(GUEST/'Invoke-VbrUpgradePrecheck.ps1').read_bytes()
        elif operation=='UpgradeExecution':
            child=(GUEST/'Invoke-VbrUpgrade.ps1').read_bytes()
        elif operation=='IdentityValidation':
            child=(GUEST/'Invoke-VbrIdentityValidation.ps1').read_bytes()
        bridge = (GUEST/'Invoke-ApiBaselineSshBridge.ps1').read_bytes()
        bootstrap = (GUEST/'Initialize-ApiBaselineSsh.ps1').read_text()
        required_vbr_power = 'PowerState/running' if reuse_running else 'PowerState/deallocated'
        if az.vm(shared.VBR)[1] != required_vbr_power or az.vm(shared.AGENT)[1] != 'PowerState/deallocated':
            fail('InitialPowerState')
        az.controller_ip = controller_ip()
        az.network()
        process(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'api-baseline-'+task+'-'+nonce,
                 '-f', str(folder/'id_ed25519')], timeout=30, limit=2048)
        os.chmod(folder/'id_ed25519', 0o600)
        pub = (folder/'id_ed25519.pub').read_text().strip()
        if not re.fullmatch('ssh-ed25519 [A-Za-z0-9+/]+={0,2} api-baseline-'+task+'-'+nonce, pub):
            fail('PublicKey')
        cfg = dict(taskId=task, runId=shared.RUN, hostName=shared.HOST, nonce=nonce,
                   controllerIp=az.controller_ip, privateIp=az.private_ip, publicKey=pub,
                   acceptExistingGuestFirewall=bool(getattr(args,'accept_existing_guest_firewall',False)))
        written(folder, 'authorization.json', {'taskId': task, 'runId': shared.RUN,
            'supervisedNoIndependentShutdownTimerWaiver': True, 'completionDriven': True,
            'existingGuestFirewallException':cfg['acceptExistingGuestFirewall'],
             'recovery': ('Leave the pre-existing VM running; remove only task-owned temporary access for '+shared.VBR if reuse_running else
                          'Upgrade: do NOT deallocate until a terminal worker receipt and absent installer processes are verified. Otherwise retain VM running and report. Target: '+shared.VBR if operation=='UpgradeExecution' else
                          'Verify exact VM ID and tags, deallocate ONLY '+shared.VBR),
             'controllerCrashCanLeaveVmRunning': True, 'reuseRunningVbr': reuse_running})
        written(folder, 'local-intent.json', {'taskId': task, 'nonce': nonce, 'vmId': shared.VBR,
            'nsgId': az.nsg_id, 'publicIp': az.public_ip, 'privateIp': az.private_ip})
        if not reuse_running:
            az.power('start')
        az.await_power('PowerState/running')
        az.effective_groups()
        result = az.legacy(bootstrap, cfg, 'OPEN')
        if result.get('journalState') != 'OPEN' or result.get('defaultShell', '').lower().rsplit('\\',1)[-1] not in (
                'cmd.exe','powershell.exe','pwsh.exe') or result.get('commandOption') not in ('/c','-c'):
            fail('BootstrapPolicy')
        hostkey = result.get('hostKey', '').split()
        if len(hostkey) < 2 or hostkey[0] != 'ssh-ed25519' or not re.fullmatch('[A-Za-z0-9+/]+={0,2}',hostkey[1]):
            fail('HostKey')
        written(folder, 'known_hosts', (az.public_ip+' '+hostkey[0]+' '+hostkey[1]+'\n').encode())
        az.nsg_open()
        # MaxDate is a parsed completion-only sentinel, never a shutdown or lifetime lease.
        meta = dict(taskId=task, runId=shared.RUN, hostName=shared.HOST, nonce=nonce,
             controllerIp=az.controller_ip, bundleSha256=digest(bundle), childSha256=digest(child),
             bridgeSha256=digest(bridge), certificateSha256=shared.PIN, deadlineUtc='9999-12-31T23:59:59+00:00',
             authorizeVeeamServices=bool(getattr(args,'authorize_veeam_services',False)),operation=operation,
             authorizeUpgradePrecheck=operation=='UpgradePrecheck',expectedAgentHostName=shared.AGENT.rsplit('/',1)[-1],
             authorizeAnalyzerQuiescence=bool(getattr(args,'authorize_analyzer_quiescence',False)),
             authorizeUpgrade=operation=='UpgradeExecution',acceptIrreversibleUpgrade=bool(getattr(args,'accept_irreversible_upgrade',False)),
             authorizePrerequisiteContinuation=bool(resume_task),prerequisiteTaskId=resume_task,
             authorizeApplicationValidation=operation=='IdentityValidation',sourceSha256=digest(child))
        if operation in ('IdentityValidation','Assessment'):
            meta['expectedVbrId']=args.expected_vbr_id.lower()
        if include_summary:
            meta['includeEnvironmentSummary']=True
        if operation=='IdentityValidation':
            meta['deadlineUtc']=(dt.datetime.now(dt.timezone.utc)+dt.timedelta(minutes=75)).isoformat()
        if operation=='UpgradeExecution':
            precheck=(GUEST/'Invoke-VbrUpgradePrecheck.ps1').read_bytes();worker=(GUEST/'Invoke-VbrUpgradeWorker.ps1').read_bytes()
            meta.update(precheckSha256=digest(precheck),workerSha256=digest(worker))
            written(folder,'precheck.ps1',precheck);written(folder,'worker.ps1',worker)
        written(folder, 'task.json', meta)
        written(folder, 'source.zip', bundle)
        written(folder, 'child.ps1', child)
        written(folder, 'bridge.ps1', bridge)
        remote = '/C:/mpvbrstage/api-baseline-'+task+'/'
        transfer(folder, az.public_ip, ['put '+str(folder/name)+' '+remote+target for name,target in (
            ('source.zip','source.zip'),('task.json','task.json'),('child.ps1','child.ps1'),('bridge.ps1','bridge.ps1'))])
        check_staged(folder, az.public_ip, task, meta)
        if operation=='UpgradeExecution':
            transfer(folder,az.public_ip,['put '+str(folder/'precheck.ps1')+' '+remote+'precheck.ps1','put '+str(folder/'worker.ps1')+' '+remote+'worker.ps1'])
            space=r'C:\mpvbrstage\pwsh\pwsh.exe -NoProfile -NonInteractive -Command "if((Get-PSDrive -Name C).Free -lt 37044092928){exit 1}"'
            process(ssh_args(folder,az.public_ip)+[space],timeout=30,limit=1024)
            if reused_task:
                old='C:/mpvbrstage/api-baseline-'+reused_task
                reuse_script="""$ErrorActionPreference='Stop';$old='OLD';$dest='DEST';$o=Get-Content ($old+'/task.json') -Raw|ConvertFrom-Json;$r=Get-Content ($old+'/maintenance-receipt.json') -Raw|ConvertFrom-Json;if($o.runId -cne 'RUN' -or $r.runId -cne $o.runId -or $o.taskId -cne 'TASK' -or $r.taskId -cne $o.taskId -or $r.nonce -cne $o.nonce -or $o.hostName -ine $env:COMPUTERNAME -or $r.pointOfNoReturn -ne $false -or $r.installerStarted -ne $false -or $r.terminalSafeToDeallocate -ne $true -or (Test-Path -LiteralPath $dest)){exit 1};if((Get-FileHash -LiteralPath ($old+'/upgrade.iso') -Algorithm SHA256).Hash -ine 'a5d5cf16d02899c4c3294eb881368f8c7ec09e9899ab5994d1a56d2853234ee3'){exit 1};Move-Item -LiteralPath ($old+'/upgrade.iso') -Destination $dest -ErrorAction Stop""".replace('OLD',old).replace('DEST','C:/mpvbrstage/api-baseline-'+task+'/upgrade.iso').replace('RUN',shared.RUN).replace('TASK',reused_task)
                if resume_task==reused_task:
                    reuse_script="""$ErrorActionPreference='Stop';$old='OLD';$dest='DEST';$o=Get-Content ($old+'/task.json') -Raw|ConvertFrom-Json;$r=Get-Content ($old+'/maintenance-receipt.json') -Raw|ConvertFrom-Json;$w=Get-Content ($old+'/worker-receipt.json') -Raw|ConvertFrom-Json;if($o.runId -cne 'RUN' -or $r.runId -cne $o.runId -or $o.taskId -cne 'TASK' -or $r.taskId -cne $o.taskId -or $r.nonce -cne $o.nonce -or $r.installerExitCode -ne 3010 -or $w.exitCode -ne 3010 -or $w.state -cne 'EXITED' -or $r.terminalSafeToDeallocate -ne $true -or (Test-Path -LiteralPath $dest)){exit 1};$results=@(Get-ChildItem -LiteralPath ($old+'/upgrade-logs') -Filter 'UnattendedInstallationResult*.xml' -File);if($results.Count -ne 1){exit 1};$x=[xml][IO.File]::ReadAllText($results[0].FullName);$events=@($x.unattendedInstallationResult.events.event);if(-not $events.Count -or @($events|Where-Object id -CNE '012').Count){exit 1};if((Get-Item 'C:/Program Files/Veeam/Backup and Replication/Backup/Veeam.Backup.Service.exe').VersionInfo.FileVersion -cne '13.1.2.57'){exit 1};if((Get-FileHash -LiteralPath ($old+'/upgrade.iso') -Algorithm SHA256).Hash -ine 'a5d5cf16d02899c4c3294eb881368f8c7ec09e9899ab5994d1a56d2853234ee3'){exit 1};Move-Item -LiteralPath ($old+'/upgrade.iso') -Destination $dest -ErrorAction Stop""".replace('OLD',old).replace('DEST','C:/mpvbrstage/api-baseline-'+task+'/upgrade.iso').replace('RUN',shared.RUN).replace('TASK',reused_task)
                reuse_file=written(folder,'reuse-media.ps1',reuse_script.encode())
                transfer(folder,az.public_ip,['put '+str(reuse_file)+' '+remote+'reuse-media.ps1'])
                reuse='C:\\mpvbrstage\\pwsh\\pwsh.exe -NoProfile -NonInteractive -File C:/mpvbrstage/api-baseline-'+task+'/reuse-media.ps1'
                process(ssh_args(folder,az.public_ip)+[reuse],timeout=900,limit=1024)
            else:
                transfer(folder,az.public_ip,['put '+str(iso)+' '+remote+'upgrade.iso'],timeout=7200)
        try:
            if operation=='UpgradeExecution':safe_to_deallocate=False
            if operation=='IdentityValidation':identity_may_remain=True
            status = run_bridge(folder, az.public_ip, task, nonce, args.credential, az.controller_ip,timeout_seconds=7200 if operation=='UpgradeExecution' else 4200 if operation=='IdentityValidation' else 1500,allow_restore_warning=operation=='UpgradeExecution')
        except BaseException:
            with contextlib.suppress(Exception):
                transfer(folder,az.public_ip,['-get '+remote+'failed.txt '+str(folder/'failed.txt'),'-get '+remote+'readiness-diagnostic.json '+str(folder/'readiness-diagnostic.json')])
            if operation=='IdentityValidation':
                with contextlib.suppress(Exception):
                    transfer(folder,az.public_ip,['-get '+remote+'app-ownership.json '+str(folder/'app-ownership.json'),'-get '+remote+'maintenance-receipt.json '+str(folder/'maintenance-receipt.json')])
                    journal=json.loads((folder/'app-ownership.json').read_text())
                    if journal.get('taskId')==task and journal.get('runId')==shared.RUN and journal.get('nonce')==nonce and journal.get('state')=='REMOVED':identity_may_remain=False
            raise
        if operation=='IdentityValidation':
            identity=retrieve_identity_reports(folder,status,az.public_ip,remote,args.credential)
            identity_may_remain=False
            written(folder,'result-summary.json',{'taskId':task,'operation':operation,'state':identity['state'],'applicationRemoved':identity['applicationRemoved']})
        elif operation in ('UpgradePrecheck','UpgradeExecution'):
            if status.get('operation')!=operation:fail('MaintenanceOperation')
            transfer(folder,az.public_ip,['get '+remote+'maintenance-receipt.json '+str(folder/'maintenance-receipt.json'),'get '+remote+'ssh-receipt.json '+str(folder/'ssh-receipt.json')])
            if json.loads((folder/'ssh-receipt.json').read_text()) != status:fail('ReceiptReplay')
            maintenance=validate_upgrade_precheck(folder,status,args.credential) if operation=='UpgradePrecheck' else validate_upgrade_execution(folder,status,args.credential)
            if operation=='UpgradeExecution':
                upgrade_receipt=maintenance;safe_to_deallocate=maintenance['terminalSafeToDeallocate']
                transfer(folder,az.public_ip,['-get '+remote+'precheck-receipt.json '+str(folder/'precheck-receipt.json'),'-get '+remote+'upgrade-journal.json '+str(folder/'upgrade-journal.json'),'-get '+remote+'worker-receipt.json '+str(folder/'worker-receipt.json'),'-get '+remote+'preupgrade-config.bco '+str(folder/'preupgrade-config.bco'),'-get '+remote+'analyzer-quiescence.json '+str(folder/'analyzer-quiescence.json')])
                if maintenance.get('backupSha256'):
                    if not re.fullmatch('[a-f0-9]{64}',maintenance['backupSha256']) or not (folder/'preupgrade-config.bco').is_file() or digest((folder/'preupgrade-config.bco').read_bytes())!=maintenance['backupSha256']:fail('UpgradeBackupCopyHash')
                if maintenance['state']=='REBOOT_REQUIRED' and safe_to_deallocate:
                    az.cli(['vm','restart','--ids',shared.VBR,'--only-show-errors']);az.await_power('PowerState/running')
                if maintenance['state'] in ('SUCCEEDED','REBOOT_REQUIRED') and safe_to_deallocate:
                    verify=r'''C:\mpvbrstage\pwsh\pwsh.exe -NoProfile -NonInteractive -Command "if((Get-Item 'C:/Program Files/Veeam/Backup and Replication/Backup/Veeam.Backup.Service.exe').VersionInfo.FileVersion -notmatch '^13\.2\.0\.193(?:\.|$)'){exit 1}"'''
                    ready_until=time.monotonic()+300
                    while True:
                        try:process(ssh_args(folder,az.public_ip)+[verify],timeout=60,limit=1024);break
                        except RuntimeError:
                            if time.monotonic()>=ready_until:raise
                            time.sleep(10)
                    quiescence=json.loads((folder/'analyzer-quiescence.json').read_text())
                    if quiescence.get('taskId')!=task or quiescence.get('nonce')!=nonce or quiescence.get('name')!='VeeamDataAnalyzerSvc':fail('AnalyzerRestoreIdentity')
                    if quiescence.get('initialState')=='Running' and quiescence.get('stopIssued') is True:
                        restore=r'''C:\mpvbrstage\pwsh\pwsh.exe -NoProfile -NonInteractive -Command "$s=Get-Service -Name VeeamDataAnalyzerSvc;if($s.Status -ne 'Running'){Start-Service -Name VeeamDataAnalyzerSvc -ErrorAction Stop};$s.WaitForStatus('Running',[timespan]::FromSeconds(90))"'''
                        process(ssh_args(folder,az.public_ip)+[restore],timeout=120,limit=1024)
            written(folder,'result-summary.json',{'taskId':task,'operation':operation,'state':maintenance['state']})
        else:
            for field in ('htmlName','jsonName'):
                if not re.fullmatch(r'TestResults-[A-Za-z0-9_.-]+\.'+('html' if field == 'htmlName' else 'json'),status.get(field,'')):
                    fail('ArtifactName')
            transfer(folder, az.public_ip, ['get '+remote+'receipt.json '+str(folder/'receipt.json'),
                'get '+remote+'ssh-receipt.json '+str(folder/'ssh-receipt.json'),
                'get '+remote+'reports/'+status['htmlName']+' '+str(folder/status['htmlName']),
                'get '+remote+'reports/'+status['jsonName']+' '+str(folder/status['jsonName'])])
            if json.loads((folder/'ssh-receipt.json').read_text()) != status:
                fail('ReceiptReplay')
            native_html, native_json, outcomes = validate_reports(folder, status, args.credential, args.expected_vbr_id.lower(), include_summary, require_topology=include_summary)
            written(folder, 'result-summary.json', {'taskId': task, 'testCount': len(outcomes),
                'skippedCount': sum(x['Result'] == 'Skipped' for x in outcomes),'errorCount':0})
    finally:
        handlers={sig:signal.signal(sig,signal.SIG_IGN) for sig in (signal.SIGINT,signal.SIGTERM,signal.SIGHUP)}
        if az.started:
            try:
                installer_activity=check_installer_activity(folder,az.public_ip,task,nonce)
                if any(installer_activity[k] for k in ('windowsInstallerInProgress','veeamSetupPresent',
                                                        'taskWorkerPresent','taskMediaAttached')):
                    safe_to_deallocate=False
                    problems.append('InstallerActivityPending')
            except BaseException:
                safe_to_deallocate=False
                problems.append('InstallerActivityUnverified')
        if identity_may_remain:
            with contextlib.suppress(Exception):
                journal=json.loads((folder/'app-ownership.json').read_text())
                if journal.get('taskId')==task and journal.get('runId')==shared.RUN and journal.get('nonce')==nonce and journal.get('state')=='REMOVED':identity_may_remain=False
        if identity_may_remain:problems.append('IdentityApplicationMayRemain')
        if az.bootstrap_attempted and cfg:
            try:
                # SSH cleanup first. Only a missing verified receipt authorizes one legacy fallback.
                clean = (GUEST/'Initialize-ApiBaselineSsh.ps1').read_text()
                encoded = base64.b64encode(json.dumps(cfg, separators=(',', ':')).encode()).decode()
                command = 'C:\\mpvbrstage\\pwsh\\pwsh.exe -NoProfile -NonInteractive -File C:/mpvbrstage/api-baseline-'+task+'/cleanup.ps1 -ConfigBase64 '+encoded+' -Action CLEAN'
                if len(command) > 1024:
                    fail('CleanupCommandLength')
                cleanup_file = written(folder, 'cleanup.ps1', clean.encode())
                try:
                    transfer(folder, az.public_ip, ['put '+str(cleanup_file)+' /C:/mpvbrstage/api-baseline-'+task+'/cleanup.ps1'])
                    output = process(ssh_args(folder, az.public_ip)+[command], timeout=120, limit=8192)
                    rows = [json.loads(line) for line in output.splitlines() if line.startswith(b'{')]
                    proof = next((x for x in rows if x.get('action') == 'CLEAN'), None)
                    if not proof or any(proof.get(k) is not True for k in ('secretsAbsent','keysAbsent','fwAbsent')) or proof.get('nonce') != nonce or proof.get('taskId') != task or proof.get('runId') != shared.RUN or proof.get('hostName','').lower() != shared.HOST:
                        fail('SshCleanupReceipt')
                except Exception:
                    proof = az.legacy(clean, cfg, 'CLEAN')
                    if any(proof.get(k) is not True for k in ('secretsAbsent','keysAbsent','fwAbsent')):
                        fail('FallbackCleanupReceipt')
            except BaseException:
                problems.append('GuestCleanupUnverified')
        try:
            az.nsg_close()
        except BaseException:
            problems.append('NsgCleanupUnverified')
        if az.started and safe_to_deallocate:
            try:
                az.power('deallocate');az.await_power('PowerState/deallocated')
            except BaseException:
                problems.append('VbrDeallocationUnverified')
        elif az.started:
            problems.append('InstallerPendingVmRetained')
        try:
            if az.vm(shared.AGENT)[1] != 'PowerState/deallocated':problems.append('AgentStateChanged')
        except BaseException:problems.append('AgentStateUnverified')
        key_removed=False
        try:
            for name in ('id_ed25519','id_ed25519.pub'):(folder/name).unlink(missing_ok=True)
            key_removed=not (folder/'id_ed25519').exists()
        except BaseException:problems.append('LocalKeyCleanupUnverified')
        written(folder, 'completion.json', {'taskId': task, 'issues': problems, 'agentNeverStarted': True,
             'stringsNotFullyWipable': True, 'localSshKeyRemoved':key_removed,'deallocationVerified': az.started and safe_to_deallocate and 'VbrDeallocationUnverified' not in problems,
             'powerPreserved': reuse_running,
            'installerMayBeRunning':not safe_to_deallocate,'installerActivity':installer_activity,
            'vmRetainedManualInterventionRequired':az.started and not safe_to_deallocate,
            'identityApplicationMayRemain':identity_may_remain})
        for sig,handler in handlers.items():signal.signal(sig,handler)
        if problems:
            fail('.'.join(problems))
    if operation in ('UpgradePrecheck','UpgradeExecution','IdentityValidation'):
        return folder
    report = ROOT/'.tools/api-baseline-e2e-ssh'/task
    report.mkdir(mode=0o700, parents=True, exist_ok=False)
    written(report, 'review-report.html', native_html)
    written(report, 'review-report.json', native_json)
    return folder


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lab-manifest', type=Path, required=True)
    parser.add_argument('--credential', type=Path, required=True)
    parser.add_argument('--authorize-start-deallocate', action='store_true')
    parser.add_argument('--reuse-running-vbr', action='store_true', help='Assessment only: require VBR already running and leave its power state unchanged')
    parser.add_argument('--supervised-waiver', action='store_true')
    parser.add_argument('--authorize-ssh', action='store_true')
    parser.add_argument('--include-environment-summary', action='store_true', help='Include and validate the unscored Environment Summary attachment in the SSH-delivered HTML report')
    parser.add_argument('--accept-existing-guest-firewall',action='store_true',help='Explicit user approval to preserve existing Windows firewall rules and enforce public SSH source restriction at the Azure NSG')
    parser.add_argument('--authorize-veeam-services',action='store_true',help='Explicit user approval to start existing Backup and REST services without changing startup settings')
    parser.add_argument('--operation',choices=('Assessment','UpgradePrecheck','UpgradeExecution','IdentityValidation'),default='Assessment')
    parser.add_argument('--authorize-upgrade-precheck',action='store_true',help='Explicit approval of read-only upgrade prerequisite inspection; never authorizes an installer launch')
    parser.add_argument('--authorize-analyzer-quiescence',action='store_true',help='Explicit approval to gracefully stop the verified Veeam Data Analyzer service for this precheck and restore its prior running state afterward')
    parser.add_argument('--authorize-upgrade',action='store_true')
    parser.add_argument('--accept-irreversible-upgrade',action='store_true')
    parser.add_argument('--iso',type=Path)
    parser.add_argument('--reuse-staged-iso-task',help='Move only verified task-owned media from a prior non-started upgrade attempt; no installer retry is authorized')
    parser.add_argument('--resume-prerequisites-task',help='Explicitly approved one-time continuation after a documented event-012 prerequisite reboot; must match the reused-media task')
    parser.add_argument('--authorize-application-validation',action='store_true')
    parser.add_argument('--expected-vbr-id',help='Approved installation GUID; required before Assessment or IdentityValidation VM changes')
    args = parser.parse_args(argv)
    shared.configure_lab(args.lab_manifest)
    previous={}
    def cancel(signum,frame):fail('ControllerCancelled')
    for sig in (signal.SIGTERM,signal.SIGHUP):previous[sig]=signal.signal(sig,cancel)
    try:folder = launch(args)
    finally:
        for sig,handler in previous.items():signal.signal(sig,handler)
    print('Private SSH API-only qualification completed:', folder.name.rsplit('-', 1)[-1])


if __name__ == '__main__':
    main()
