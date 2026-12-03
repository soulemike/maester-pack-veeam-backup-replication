"""Single-use, supervised, API-only SSH assessment; no live operations on import.

The supervisor must independently recover a controller lost to SIGKILL or machine loss.
Never run this controller before the final security review and explicit authorization.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import datetime as dt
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


def transfer(folder, ip, commands):
    batch = written(folder, 'sftp-'+uuid.uuid4().hex+'.txt', ('\n'.join(commands)+'\n').encode('ascii'))
    args = ssh_args(folder, ip)
    # SFTP shares pinned identity/trust options but does not use ssh's -T or trailing target syntax.
    options = args[1:-1]
    options = [x for x in options if x != '-T']
    process(['sftp', *options, '-b', str(batch), 'opvbradmin@'+ip], timeout=180, limit=16384)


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


def run_bridge(folder, ip, task, nonce, credential, source_ip):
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
    until = time.monotonic() + 1500  # Actual SSH/child upper bound; not a global VM deadline.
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


def validate_reports(folder, result, credential):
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
    if (receipt.get('taskId') != result['taskId'] or receipt.get('runId') != shared.RUN or
        receipt.get('engine') != '3.0.0' or receipt.get('testCount') != 31 or receipt.get('skippedCount') != 7 or
        receipt.get('certificateBypass') is not False or receipt.get('analyzerStarted') is not False or
        receipt.get('backupOrRestoreCommandsIssued') is not False or digest(native_html) != receipt.get('htmlSha256')):
        fail('ReceiptIntegrity')
    catalog = json.loads((ROOT/'pack/catalog/coverage.json').read_text())['Controls']
    expected = {r['TestId']: r.get('Execution') for r in catalog}
    if len(expected) != 31 or sum(v == 'AlwaysSkipped' for v in expected.values()) != 7:
        fail('Catalog')
    outcomes = receipt.get('outcomes', [])
    if (len(outcomes) != 31 or {x['Id'] for x in outcomes} != set(expected) or
        any(x.get('Result') != 'Skipped' if expected[x['Id']] == 'AlwaysSkipped' else
            x.get('Result') not in ('Passed', 'Failed', 'Investigate', 'Error') for x in outcomes)):
        fail('Outcomes')
    dataset = shared.report_json_bytes(native_html)
    if canonical_native_export(json.loads(native_json)) != canonical_native_export(json.loads(dataset)):
        fail('HtmlJsonMismatch')
    dataset_rows = json.loads(dataset).get('Tests', [])
    if len(dataset_rows) != 31 or len({x.get('Id') for x in dataset_rows}) != 31 or {x.get('Id'): x.get('Result') for x in dataset_rows} != {
            x['Id']: x['Result'] for x in outcomes}:
        fail('Dataset')
    password = shared.read_approved_credential(credential)[1]
    utf16 = password.encode('utf-16-be')
    variants = {password.encode(), json.dumps(password, ensure_ascii=True)[1:-1].encode(),
                html.escape(password, quote=True).encode(),
                ''.join('\\u'+utf16[i:i+2].hex() for i in range(0, len(utf16), 2)).encode(),
                ''.join('\\u'+utf16[i:i+2].hex().upper() for i in range(0, len(utf16), 2)).encode()}
    if any(secret in content for secret in variants for content in (native_html, native_json, receipt_bytes, dataset)):
        fail('SecretInReport')
    return native_html, native_json, outcomes


def launch(args, azure_factory=Azure):
    if not all((args.authorize_start_deallocate, args.supervised_waiver, args.authorize_ssh)):
        fail('ExplicitAuthorizationRequired')
    if not args.credential:
        fail('CredentialRequired')
    task, nonce = uuid.uuid4().hex[:16], uuid.uuid4().hex
    folder = shared.PRIVATE/('api-baseline-ssh-'+task)
    folder.mkdir(parents=True, mode=0o700, exist_ok=False)
    az = azure_factory(folder, task, nonce)
    problems = []
    cfg = None
    try:
        # All local inputs must be validated before changing the VM/network.
        user, password = shared.read_approved_credential(args.credential)
        if Path(args.credential).name != 'rest-credentials.json' or len((user+'\n'+password).encode()) > 446:
            fail('CredentialScope')
        bundle = shared.bundle_bytes(remote_assets=False)
        with zipfile.ZipFile(io.BytesIO(bundle)) as z:
            child = z.read('guest/Invoke-ApiBaselineAssessment.ps1')
        bridge = (GUEST/'Invoke-ApiBaselineSshBridge.ps1').read_bytes()
        bootstrap = (GUEST/'Initialize-ApiBaselineSsh.ps1').read_text()
        if az.vm(shared.VBR)[1] != 'PowerState/deallocated' or az.vm(shared.AGENT)[1] != 'PowerState/deallocated':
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
            'recovery': 'Verify exact VM ID and tags, deallocate ONLY '+shared.VBR,
            'controllerCrashCanLeaveVmRunning': True})
        written(folder, 'local-intent.json', {'taskId': task, 'nonce': nonce, 'vmId': shared.VBR,
            'nsgId': az.nsg_id, 'publicIp': az.public_ip, 'privateIp': az.private_ip})
        az.power('start');az.await_power('PowerState/running')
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
             authorizeVeeamServices=bool(getattr(args,'authorize_veeam_services',False)))
        written(folder, 'task.json', meta)
        written(folder, 'source.zip', bundle)
        written(folder, 'child.ps1', child)
        written(folder, 'bridge.ps1', bridge)
        remote = '/C:/mpvbrstage/api-baseline-'+task+'/'
        transfer(folder, az.public_ip, ['put '+str(folder/name)+' '+remote+target for name,target in (
            ('source.zip','source.zip'),('task.json','task.json'),('child.ps1','child.ps1'),('bridge.ps1','bridge.ps1'))])
        check_staged(folder, az.public_ip, task, meta)
        try:
            status = run_bridge(folder, az.public_ip, task, nonce, args.credential, az.controller_ip)
        except BaseException:
            with contextlib.suppress(Exception):
                transfer(folder,az.public_ip,['-get '+remote+'failed.txt '+str(folder/'failed.txt'),'-get '+remote+'readiness-diagnostic.json '+str(folder/'readiness-diagnostic.json')])
            raise
        for field in ('htmlName','jsonName'):
            if not re.fullmatch(r'TestResults-[A-Za-z0-9_.-]+\.'+('html' if field == 'htmlName' else 'json'),status.get(field,'')):
                fail('ArtifactName')
        transfer(folder, az.public_ip, ['get '+remote+'receipt.json '+str(folder/'receipt.json'),
            'get '+remote+'ssh-receipt.json '+str(folder/'ssh-receipt.json'),
            'get '+remote+'reports/'+status['htmlName']+' '+str(folder/status['htmlName']),
            'get '+remote+'reports/'+status['jsonName']+' '+str(folder/status['jsonName'])])
        if json.loads((folder/'ssh-receipt.json').read_text()) != status:
            fail('ReceiptReplay')
        native_html, native_json, outcomes = validate_reports(folder, status, args.credential)
        written(folder, 'result-summary.json', {'taskId': task, 'testCount': len(outcomes),
            'skippedCount': sum(x['Result'] == 'Skipped' for x in outcomes)})
    finally:
        handlers={sig:signal.signal(sig,signal.SIG_IGN) for sig in (signal.SIGINT,signal.SIGTERM,signal.SIGHUP)}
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
        if az.started:
            try:
                az.power('deallocate');az.await_power('PowerState/deallocated')
            except BaseException:
                problems.append('VbrDeallocationUnverified')
        try:
            if az.vm(shared.AGENT)[1] != 'PowerState/deallocated':problems.append('AgentStateChanged')
        except BaseException:problems.append('AgentStateUnverified')
        key_removed=False
        try:
            for name in ('id_ed25519','id_ed25519.pub'):(folder/name).unlink(missing_ok=True)
            key_removed=not (folder/'id_ed25519').exists()
        except BaseException:problems.append('LocalKeyCleanupUnverified')
        written(folder, 'completion.json', {'taskId': task, 'issues': problems, 'agentNeverStarted': True,
            'stringsNotFullyWipable': True, 'localSshKeyRemoved':key_removed,'deallocationVerified': az.started and 'VbrDeallocationUnverified' not in problems})
        for sig,handler in handlers.items():signal.signal(sig,handler)
        if problems:
            fail('.'.join(problems))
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
    parser.add_argument('--supervised-waiver', action='store_true')
    parser.add_argument('--authorize-ssh', action='store_true')
    parser.add_argument('--accept-existing-guest-firewall',action='store_true',help='Explicit user approval to preserve existing Windows firewall rules and enforce public SSH source restriction at the Azure NSG')
    parser.add_argument('--authorize-veeam-services',action='store_true',help='Explicit user approval to start existing Backup and REST services without changing startup settings')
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
