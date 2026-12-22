"""New, single-use retained window. Report-only guest; never invoke the E2E entry."""
from __future__ import annotations

import argparse
import base64
import contextlib
import datetime as dt
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import signal
import time
import uuid
import zipfile

import azure_lab as lab
import run_e2e as e2e

GUID = re.compile(r'^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$', re.I)


def read_scope(source):
    """Validate immutable approved scope without printing private evidence."""
    source = Path(source)
    private = lab.ROOT / '.private/e2e'
    if (source.is_symlink() or source.parent.is_symlink() or not source.is_dir() or
        not source.resolve().is_relative_to(private.resolve()) or source.parent.parent.resolve() != private.resolve() or
        not re.fullmatch('[a-f0-9]{32}', source.parent.name)):
        raise RuntimeError('Lab.RetainedSourceMismatch')
    old = lab.load_plan(source / 'manifest.json')
    scope = json.loads((source / 'full-scope.json').read_text())
    auth = json.loads((source / 'window-authorization.json').read_text())
    if (old['runId'] != source.parent.name or
        old['sdkCertificateSha256'] != old['approval']['retainedSelfSignedSdkCertificate']['sha256'] or
        not re.fullmatch('[0-9a-f]{64}', old['sdkCertificateSha256']) or
        old.get('cleanupReserveSeconds') != 1800 or old.get('priorCleanupCommands') != [] or
        scope.get('RunId') != old['runId'] or
        scope.get('ScopeVerified') is not True or scope.get('MultiComplete') is not True or
        auth.get('deadlineUtc') != old['deadlineUtc'] or
        any(auth.get(k) is not True for k in ('noBackupsOrRestoreRuns', 'noVbrConfigurationChanges', 'deallocateBothVmsAfterReport'))):
        raise RuntimeError('Lab.RetainedScopeNotApproved')
    for key, count in (('JobIds', 3), ('RepositoryIds', 3), ('BackupObjectIds', 2)):
        ids = scope.get(key)
        if not isinstance(ids, list) or len(ids) != count or any(not isinstance(x, str) or not GUID.fullmatch(x) for x in ids) or len(set(x.lower() for x in ids)) != count:
            raise RuntimeError('Lab.RetainedScopeInvalid')
    if len(scope.get('MachineIdentityProof', [])) != 2:
        raise RuntimeError('Lab.RetainedMachineProofMissing')
    for name in ('credentials.json', 'controller_ed25519.pub', 'known_hosts', 'agent_known_hosts',
                 'manifest.json', 'full-scope.json', 'window-authorization.json'):
        if not (source / name).is_file() or (source / name).is_symlink():
            raise RuntimeError('Lab.RetainedTrustMaterialMissing')
    return old, scope


def validate_service_policy(policy, scope):
    """A caller's explicit assessment policy; never infer classes from retention."""
    if policy is None:
        return ''
    if (not isinstance(policy, dict) or set(policy) != {'Classes'} or
        not isinstance(policy['Classes'], list) or len(policy['Classes']) != 2):
        raise RuntimeError('Lab.InvalidServiceClassPolicy')
    names = set()
    assigned = set()
    for row in policy['Classes']:
        if (not isinstance(row, dict) or set(row) != {'Name', 'MinimumRetentionDays', 'RequiredJobBackupDays', 'JobIds'} or
            row['Name'] not in ('Lab14Day', 'Lab28Day') or row['Name'] in names or
            type(row['MinimumRetentionDays']) is not int or
            row['MinimumRetentionDays'] != (14 if row['Name'] == 'Lab14Day' else 28) or
            not isinstance(row['RequiredJobBackupDays'], list) or
            not row['RequiredJobBackupDays'] or len(row['RequiredJobBackupDays']) > 7 or
            any(day not in ('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday') for day in row['RequiredJobBackupDays']) or
            len(set(row['RequiredJobBackupDays'])) != len(row['RequiredJobBackupDays']) or
            not isinstance(row['JobIds'], list) or not row['JobIds']):
            raise RuntimeError('Lab.InvalidServiceClassPolicy')
        names.add(row['Name'])
        for job in row['JobIds']:
            if not isinstance(job, str) or job.lower() not in {x.lower() for x in scope['JobIds']} or job.lower() in assigned:
                raise RuntimeError('Lab.InvalidServiceClassPolicy')
            assigned.add(job.lower())
    if assigned != {x.lower() for x in scope['JobIds']}:
        raise RuntimeError('Lab.InvalidServiceClassPolicy')
    return json.dumps(policy, separators=(',', ':'), sort_keys=True)


def report_bundle(path, revision=''):
    """Positive file allowlist; no installer/seed/E2E/backups or broad guest glob."""
    folder = Path(path).parent
    if revision and not re.fullmatch(r'-[a-f0-9]{8}', revision):
        raise RuntimeError('Lab.InvalidBundleRevision')
    bundle = folder / ('report-runtime' + revision + '.zip')
    if bundle.exists():
        raise RuntimeError('Lab.BundleAlreadyExists')
    pack = lab.PACK_ROOT
    files = [pack / x for x in ('maester-pack.json','maester-pack.guide.json','README.md','LICENSE','tests/suite.json',
                'connectors/Vbr.ps1','public/Get-VbrInventory.ps1','public/Invoke-VbrAssessment.ps1',
                'tests/inventory/Test.MP.VBR.0001.ps1','tests/inventory/Test.MP.VBR.0001.md')]
    for directory, glob_pattern in (('helpers','[0-9][0-9].*.ps1'),('tests','Test.MP.VBR.*.ps1'),('catalog','*.json')):
        files += sorted((pack / directory).glob(glob_pattern))
    files += sorted((pack / 'tests').glob('Test.MP.VBR.*.md'))
    files += sorted((pack / 'tests/frameworks').glob('*.json'))
    files += sorted((pack / 'docs').glob('*.md'))
    files += [pack / 'helpers/assets/veeam-backup-replication.svg', pack / 'helpers/assets/NOTICE.md',
              pack / 'helpers/assets/architecture-workshop.html', pack / 'helpers/assets/architecture-workshop.js',
              pack / 'assets/banner.png', pack / 'assets/banner.svg']
    files += [lab.ROOT / 'archive/lab/guest/Invoke-RetainedAssessment.ps1',
              lab.ROOT / 'archive/lab/guest/Invoke-NativeAssessment.ps1',
              lab.ROOT / 'archive/qa/versions.json']
    versions = json.loads((lab.ROOT / 'archive/qa/versions.json').read_text())
    if versions['Maester']['Version'] != '3.0.0':
        raise RuntimeError('Lab.GaRuntimeNotPinned')
    packages = []
    for name in ('Maester','Microsoft.Graph.Authentication','Pester'):
        entry = versions[name]
        package = lab.ROOT / '.tools' / f"{name}-{entry['Version']}.nupkg"
        if not package.is_file() or hashlib.sha256(package.read_bytes()).hexdigest() != entry['Sha256']:
            raise RuntimeError('Lab.RuntimePackageIntegrity')
        packages.append((package, 'runtime/' + name + '.nupkg'))
    if not files or any(not item.is_file() or item.is_symlink() for item in files):
        raise RuntimeError('Lab.ReportBundleIncomplete')
    with zipfile.ZipFile(bundle, 'x', zipfile.ZIP_DEFLATED) as archive:
        for item in files:
            if item.is_relative_to(pack):
                dest = 'pack/' + item.relative_to(pack).as_posix()
            elif item.parent == lab.ROOT / 'archive/lab/guest':
                dest = 'guest/' + item.name
            else:
                dest = 'versions.json'
            archive.write(item, dest)
        for item, dest in packages:
            archive.write(item, dest)
    os.chmod(bundle, 0o600)
    plan = lab.load_plan(path)
    plan['sourceBundleSha256'] = hashlib.sha256(bundle.read_bytes()).hexdigest()
    lab.private_json(path, plan)
    return bundle


def local_exact_bundle_preflight(bundle, path):
    """Install precisely the staged runtime/pack, in this private window only."""
    folder=Path(path).parent
    root=folder/('local-ga-preflight-'+bundle.stem)
    root.mkdir(mode=0o700)
    with zipfile.ZipFile(bundle) as archive:
        members=archive.infolist()
        if len(members)>250 or any(PurePosixPath(x.filename).is_absolute() or
            '..' in PurePosixPath(x.filename).parts for x in members):
            raise RuntimeError('Lab.UnsafePreflightBundle')
        archive.extractall(root)
    modules=root/'modules'
    for name in ('Microsoft.Graph.Authentication','Pester','Maester'):
        package=root/'runtime'/(name+'.nupkg')
        with zipfile.ZipFile(package) as archive:
            if any(PurePosixPath(x.filename).is_absolute() or '..' in PurePosixPath(x.filename).parts for x in archive.infolist()):
                raise RuntimeError('Lab.UnsafePreflightPackage')
            archive.extractall(modules/name)
    catalog=json.loads((root/'pack/catalog/coverage.json').read_text())
    expected_ids=[row['TestId'] for row in catalog['Controls']]
    actual_ids=[file.stem.removeprefix('Test.') for file in (root/'pack/tests').glob('Test.MP.VBR.*.ps1')]
    if not expected_ids or len(set(expected_ids))!=len(expected_ids) or set(expected_ids)!=set(actual_ids):
        raise RuntimeError('Lab.GaLocalInstallMismatch')
    expected_count=len(expected_ids)
    script=("$ErrorActionPreference='Stop';"
        f"Import-Module '{modules}/Microsoft.Graph.Authentication/Microsoft.Graph.Authentication.psd1' -Force;"
        f"Import-Module '{modules}/Pester/Pester.psd1' -Force;"
        f"Import-Module '{modules}/Maester/Maester.psd1' -Force;"
        "$env:MAESTER_DISABLE_TELEMETRY='1';"
        f"$env:MAESTER_PACK_HOME='{root}/installed';"
        f"Set-Location '{root}';Install-MtPack -Source '{root}/pack' -Scope Project -NonInteractive -AcceptRisk High -IncludeRecent|Out-Null;"
        "$version=[string](Get-Module Maester).Version;"
        f"$testCount=@(Get-ChildItem '{root}/pack/tests' -Filter 'Test.MP.VBR.*.ps1' -File).Count;"
        f"if($version -cne '3.0.0' -or $testCount -ne {expected_count}){{throw 'Lab.GaLocalInstallMismatch'}};"
        "[pscustomobject]@{State='Installed';Engine=$version;TestCount=$testCount}|ConvertTo-Json -Compress")
    output=e2e.local(['pwsh','-NoProfile','-NonInteractive','-Command',script],240,
                     diagnostic_path=folder/'local-ga-preflight-error.json')
    try:rows=[json.loads(line) for line in output.splitlines() if line.startswith('{')]
    except ValueError:rows=[]
    if len(rows)!=1 or rows[0]!={'State':'Installed','Engine':'3.0.0','TestCount':expected_count}:
        raise RuntimeError('Lab.GaLocalInstallMismatch')
    lab.private_json(folder/'local-ga-preflight-receipt.json',{'bundleSha256':hashlib.sha256(bundle.read_bytes()).hexdigest(),
        'engine':'3.0.0','tests':expected_count,'installed':True})


def new_window(source, policy=None, hours=2):
    if type(hours) is not int or not 0 < hours <= 2:
        raise RuntimeError('Lab.InvalidRetainedWindow')
    old, scope = read_scope(source)
    source = Path(source).resolve()
    policy_json = validate_service_policy(policy, scope)
    started = lab.now()
    window = source.parent / ('retained-assessment-' + started.strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8])
    window.mkdir(mode=0o700)
    # Preserve the inherited 4-hour manifest schema for existing lab helpers, but
    # replace its actual deadline with the strictly shorter new task lease.
    plan = dict(old)
    plan.update(computeWindowStartedUtc=lab.stamp(started), deadlineUtc=lab.stamp(started + dt.timedelta(hours=hours)),
                previousWindowDeadlineUtc=old['deadlineUtc'], taskDeadlineUtc=lab.stamp(started + dt.timedelta(hours=hours)),
                cleanupReserveSeconds=1800, retainedWindowHours=hours, retainedSource=str(source),
                sourceBundleSha256=None, previousOwnedPublicKey=(source / 'controller_ed25519.pub').read_text().strip())
    # Do not carry prior seeding, backup, table-refresh or restore approvals into
    # this new assessment. The historical 4-hour field is schema-only.
    plan['approval'] = {'retainedReportOnly': True,
                        'temporaryOwnedSshNsgFirewallKeyCommands': True,
                        'retainedRestCredentialsWithoutRotation': True,
                        'supervisedNoIndependentShutdownTimerWaiver': True,
                        'retainedSelfSignedSdkCertificate': old['approval']['retainedSelfSignedSdkCertificate']}
    plan['review'] = {'retainedReportOnly': True}
    plan['shutdownEnforcement'] = 'Supervised task deallocation only; no independent timer'
    plan['createdResources'] = []
    lab.private_json(window / 'manifest.json', plan)
    lab.private_json(window / 'scope.json', scope)
    lab.private_json(window / 'authorization.json', {
        'ownerRunId': old['runId'], 'certificateSha256': old['sdkCertificateSha256'],
        'sourceReport': str(source), 'startedUtc': plan['computeWindowStartedUtc'],
        'deadlineUtc': plan['deadlineUtc'], 'cleanupReserveSeconds': 1800,
        'temporaryOwnedSshNsgFirewallKeyCommandsApproved': True,
        'retainedRestCredentialsWithoutRotationApproved': True,
        'supervisedNoIndependentShutdownTimerWaiver': True,
        'supervisedNoIndependentShutdownTimerRisk': 'SIGKILL or supervisor loss can leave VMs running; supervised active task only',
        'noNewVmsDisksOrVbrMutations': True, 'deallocateBoth': True})
    # Only the two approved REST identities. No server/agent/encryption material
    # reaches a guest; the existing VBR account passwords are NOT rotated.
    credentials = json.loads((source / 'credentials.json').read_text())
    if any(not isinstance(credentials.get(k), str) or not credentials[k] for k in ('server', 'vbrReader')):
        raise RuntimeError('Lab.RetainedCredentialSubsetMissing')
    lab.private_json(window / 'rest-credentials.json', {'admin': credentials['server'], 'reader': credentials['vbrReader']})
    lab.private_json(window / 'assessment-policy.json', {'ServiceClassPolicyJson': policy_json})
    return window / 'manifest.json'


def verify_window(path):
    plan = lab.load_plan(path)
    source = Path(plan.get('retainedSource', ''))
    old, scope = read_scope(source)
    if (plan['vmIds'] != old['vmIds'] or plan['runId'] != old['runId'] or
        plan['sdkCertificateSha256'] != old['sdkCertificateSha256'] or
        any(plan.get('approval', {}).get(k) is not True for k in
            ('retainedReportOnly','temporaryOwnedSshNsgFirewallKeyCommands','retainedRestCredentialsWithoutRotation',
             'supervisedNoIndependentShutdownTimerWaiver')) or
        plan.get('previousWindowDeadlineUtc') != old['deadlineUtc'] or
        plan.get('cleanupReserveSeconds') != 1800 or
        plan.get('retainedWindowHours') not in (1, 2) or
        json.loads((path.parent / 'scope.json').read_text()) != scope):
        raise RuntimeError('Lab.RetainedWindowMismatch')
    policy = json.loads((path.parent / 'assessment-policy.json').read_text())
    authorization = json.loads((path.parent / 'authorization.json').read_text())
    if (authorization.get('ownerRunId') != old['runId'] or authorization.get('certificateSha256') != old['sdkCertificateSha256'] or
        authorization.get('deadlineUtc') != plan['deadlineUtc'] or authorization.get('cleanupReserveSeconds') != 1800 or
        any(authorization.get(k) is not True for k in ('temporaryOwnedSshNsgFirewallKeyCommandsApproved',
            'retainedRestCredentialsWithoutRotationApproved','supervisedNoIndependentShutdownTimerWaiver',
            'noNewVmsDisksOrVbrMutations','deallocateBoth')) or
        authorization.get('supervisedNoIndependentShutdownTimerRisk') !=
            'SIGKILL or supervisor loss can leave VMs running; supervised active task only'):
        raise RuntimeError('Lab.RetainedAuthorizationMismatch')
    text = policy.get('ServiceClassPolicyJson')
    if not isinstance(text, str) or text != (validate_service_policy(json.loads(text), scope) if text else ''):
        raise RuntimeError('Lab.InvalidServiceClassPolicy')
    start = dt.datetime.fromisoformat(plan['computeWindowStartedUtc'].replace('Z', '+00:00'))
    end = dt.datetime.fromisoformat(plan['deadlineUtc'].replace('Z', '+00:00'))
    if end <= lab.now() or end > start + dt.timedelta(hours=2) or plan.get('taskDeadlineUtc') != plan['deadlineUtc']:
        raise RuntimeError('Lab.RetainedDeadlineInvalid')
    return plan


def validate_complete_native_report(summary, catalog, test_ids):
    """Execution completeness, not all-green or a claim of core qualification."""
    try:
        ids = [entry['TestId'] for entry in catalog['Controls']]
        matrix = summary['AllControlMatrix']
        results = [(entry['Id'], entry['Result']) for entry in matrix]
    except (KeyError, TypeError, ValueError):
        raise RuntimeError('Lab.RetainedNativeReportIncomplete') from None
    if (summary.get('ErrorCode') is not None or summary.get('AllControlsExecuted') is not True or
        summary.get('NativeMaesterVersion') != '3.0.0' or summary.get('AllControlCount') != len(ids) or
        not ids or len(set(ids)) != len(ids) or len(test_ids) != len(ids) or set(ids) != set(test_ids) or
        len(results) != len(ids) or len({item[0] for item in results}) != len(ids) or
        {item[0] for item in results} != set(ids) or
        any(item[1] not in ('Passed','Failed','Investigate','Error') for item in results)):
        raise RuntimeError('Lab.RetainedNativeReportIncomplete')


def cleanup_retained_guests(path, attempt):
    """Only remove this window's guest REST subset and freshly authorized SSH key."""
    plan = lab.load_plan(path)
    public = (path.parent / 'controller_ed25519.pub').read_text().strip()
    if (not re.fullmatch('[a-f0-9]{8}', attempt) or
        not re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/]+={0,2}( [A-Za-z0-9._@-]+)?', public)):
        raise RuntimeError('Lab.RetainedCleanupBindingMissing')
    journal = path.parent / 'guest-stage.json'
    staging = json.loads(journal.read_text()) if journal.is_file() else {}
    if staging.get('attemptId') != attempt:
        staging = {}  # Missing/invalid journal never proves that staging was absent.
    attempts=staging.get('attemptIds',[])
    if (not isinstance(attempts,list) or not 1<=len(attempts)<=3 or attempts[0]!=attempt or
        len(set(attempts))!=len(attempts) or any(not isinstance(x,str) or not re.fullmatch('[a-f0-9]{8}',x) for x in attempts)):
        attempts=[attempt]  # Invalid journal cannot authorize additional removals.
    results = []
    for vm in plan['vmIds']:
        host = vm.rsplit('/', 1)[-1]
        purpose = 'Vbr' if vm == plan['vmIds'][0] else 'Agent'
        nonce = uuid.uuid4().hex
        name = 'mpvbr-retained-cleanup-' + uuid.uuid4().hex[:8]
        files=[f'C:/mpvbrstage/retained-{item}-credentials.json' for item in attempts]
        file_literals=','.join("'"+item+"'" for item in files)
        script = ("$ErrorActionPreference='Stop';$o=Get-Content C:/mpvbrstage/owner.json -Raw|ConvertFrom-Json;"
                  f"if($o.RunId -cne '{plan['runId']}' -or $o.Purpose -cne '{purpose}' -or $env:COMPUTERNAME -ine '{host}'){{throw 'guard'}};"
                   f"foreach($secret in @({file_literals})){{if(Test-Path -LiteralPath $secret){{Remove-Item -LiteralPath $secret -Force}};"
                   "if(Test-Path -LiteralPath $secret){throw 'secret'}};"
                  "$f='C:/ProgramData/ssh/administrators_authorized_keys';"
                  f"if(Test-Path $f){{$lines=@(Get-Content $f|Where-Object{{$_ -ceq '{public}'}});"
                  "if($lines.Count -gt 1){throw 'key'};"
                  f"$other=@(Get-Content $f|Where-Object{{$_ -cne '{public}' -and $_}});"
                  "if($other.Count){throw 'foreign-key'};"
                  "Set-Content $f -Value $other -Encoding ascii};"
                  f"if((Test-Path $f) -and @(Get-Content $f|Where-Object{{$_ -ceq '{public}'}}).Count){{throw 'key'}};"
                   f"& netsh.exe advfirewall firewall delete rule 'name=mpvbr-{plan['runId']}-private-ssh'|Out-Null;")
        if purpose == 'Vbr':
            script += f"& netsh.exe advfirewall firewall delete rule 'name=mpvbr-{plan['runId']}-scp'|Out-Null;"
        script += (f"[pscustomobject]@{{Host='{host}';Purpose='{purpose}';RunId='{plan['runId']}';Nonce='{nonce}';"
                   "SecretsAbsent=$true;KeyAbsent=$true}|ConvertTo-Json -Compress;Write-Output CLEANUP_OK")
        expected = vm + '/runCommands/' + name
        command_created_or_uncertain = False
        verified_terminal = False
        try:
            lab.assert_owned(lab.az(['vm', 'show', '--ids', vm, '-o', 'json'], timeout=30), plan, vm)
            no_stage = (staging.get('bootstrapAttempted', {}).get(vm) is False and
                        (vm != plan['vmIds'][0] or staging.get('credentialTransferAttempted') is False))
            view = lab.az(['vm', 'get-instance-view', '--ids', vm, '-o', 'json'], timeout=30)
            running = 'PowerState/running' in [row.get('code') for row in view.get('instanceView', {}).get('statuses', [])]
            if not running:
                results.append({'vmId': vm, 'removed': no_stage, 'notRunning': True,
                                'notStaged': no_stage, 'noStagingProven': no_stage,
                                'proof': 'guest-stage.json' if no_stage else None,
                                'code': None if no_stage else 'Lab.RetainedGuestNotRunning'})
                continue
            if no_stage:
                results.append({'vmId': vm, 'removed': True, 'notStaged': True, 'proof': 'guest-stage.json'})
                continue
            command_created_or_uncertain = True
            lab.private_json(path.parent / ('cleanup-command-' + host + '.json'),
                {'vmId': vm, 'commandId': expected, 'scriptSha256': hashlib.sha256(script.encode()).hexdigest(),
                 'state': 'CreateAttempted'})
            try:
                lab.az(['vm', 'run-command', 'create', '-g', plan['resourceGroup'], '--vm-name', host,
                    '--name', name, '--location', plan['location'], '--script', script,
                    '--async-execution', 'true', '--timeout-in-seconds', '90', '-o', 'none'], timeout=60)
            except RuntimeError:
                # Create may have succeeded server-side; settle this exact ID only.
                pass
            end = time.monotonic() + 130
            while True:
                result = lab.az(['rest', '--method', 'get', '--url',
                    'https://management.azure.com' + expected + '?api-version=2024-03-01&$expand=instanceView',
                    '-o', 'json'], timeout=30)
                props = result.get('properties', {})
                if result.get('id', '').lower() != expected.lower() or props.get('source', {}).get('script') != script:
                    raise RuntimeError('Lab.RetainedCleanupOwnershipMismatch')
                view = props.get('instanceView', {})
                state = view.get('executionState')
                if state in ('Succeeded', 'Failed', 'TimedOut', 'Canceled'):
                    verified_terminal = True
                    removed = False
                    if state == 'Succeeded' and view.get('exitCode') == 0:
                        try:
                            e2e.cleanup_receipt(view.get('output', ''), plan, vm, nonce)
                            removed = True
                        except RuntimeError:
                            pass
                    lab.az(['rest', '--method', 'delete', '--url',
                        'https://management.azure.com' + expected + '?api-version=2024-03-01', '-o', 'none'], timeout=60)
                    results.append({'vmId': vm, 'commandId': expected, 'removed': removed, 'commandRetired': True,
                                    'code': None if removed else 'Lab.RetainedCleanupUnverified'})
                    break
                if time.monotonic() >= end:
                    raise RuntimeError('Lab.RetainedCleanupTimeout')
                time.sleep(3)
        except (RuntimeError, TimeoutError) as exc:
            results.append({'vmId': vm, 'commandId': expected if command_created_or_uncertain else None,
                            'removed': False, 'commandTerminalVerified': verified_terminal,
                            'commandUnresolved': command_created_or_uncertain,
                            'code': str(exc) if str(exc).startswith('Lab.') else 'Lab.RetainedCleanupFailed'})
    lab.private_json(path.parent / 'guest-secret-cleanup.json', {'vms': results})
    if len(results) != 2 or any(not row['removed'] for row in results):
        raise RuntimeError('Lab.RetainedCleanupIncomplete')


def retire_retained_bootstraps(path):
    """Retire only this window's terminal bootstrap commands, never earlier ones."""
    plan = lab.load_plan(path)
    for vm, purpose in ((plan['vmIds'][1], 'Agent'), (plan['vmIds'][0], 'Vbr')):
        evidence = path.parent / 'diagnostics' / ('bootstrap-' + purpose + '.json')
        if not evidence.is_file():
            continue
        record = json.loads(evidence.read_text())
        expected_prefix = vm + '/runCommands/'
        command_id = record.get('id', '')
        name = command_id[len(expected_prefix):] if command_id.lower().startswith(expected_prefix.lower()) else ''
        source = record.get('properties', {}).get('source', {}).get('script', '')
        if (not re.fullmatch(r'mpvbr-ssh-(agent|vbr)-[a-f0-9]{8}', name) or
            f"-RunId '{plan['runId']}' -ExpectedHostname '{vm.rsplit('/',1)[-1]}'" not in source or
            record.get('properties', {}).get('instanceView', {}).get('executionState') not in
            ('Succeeded','Failed','TimedOut','Canceled')):
            raise RuntimeError('Lab.RetainedBootstrapRetirementMismatch')
        actual = lab.az(['rest','--method','get','--url','https://management.azure.com'+command_id+
            '?api-version=2024-03-01&$expand=instanceView','-o','json'],timeout=30)
        if (actual.get('id','').lower() != command_id.lower() or
            actual.get('properties',{}).get('source',{}).get('script') != source or
            actual.get('properties',{}).get('instanceView',{}).get('executionState') not in
            ('Succeeded','Failed','TimedOut','Canceled')):
            raise RuntimeError('Lab.RetainedBootstrapRetirementMismatch')
        lab.az(['rest','--method','delete','--url','https://management.azure.com'+command_id+
            '?api-version=2024-03-01','-o','none'],timeout=60)


def run(path):
    plan = verify_window(path)
    folder = path.parent
    lab.AZ_DIAGNOSTIC_PATH = folder / 'azure-last-error.json'
    # Persist replay marker before ANY VM start. The foreground supervisor owns both VMs.
    (folder / 'launch.started').open('x').close()
    started = False
    scp_open = False
    error = None
    def expired(signum, frame):
        raise KeyboardInterrupt('Lab.RetainedDeadlineReached')
    signal.signal(signal.SIGALRM, expired)
    signal.alarm(e2e.budget_timeout(plan, 5400))
    try:
        bundle = report_bundle(path)
        local_exact_bundle_preflight(bundle,path)
        key, public = e2e.key_pair(path)
        attempt = uuid.uuid4().hex[:8]
        staging = {'attemptId': attempt, 'attemptIds':[attempt], 'bootstrapAttempted': {vm: False for vm in plan['vmIds']},
                   'credentialTransferAttempted': False}
        lab.private_json(folder / 'guest-stage.json', staging)
        # Check the approved old trust pins before using new bootstrap credentials.
        for name, pin in (('known_hosts', 'serverHostKey'), ('agent_known_hosts', 'agentHostKey')):
            if plan[pin] not in (Path(plan['retainedSource']) / name).read_text():
                raise RuntimeError('Lab.RetainedHostPinMismatch')
        for vm in plan['vmIds']:
            lab.assert_owned(lab.az(['vm', 'show', '--ids', vm, '-o', 'json']), plan, vm)
            view = lab.az(['vm', 'get-instance-view', '--ids', vm, '-o', 'json'])
            if 'PowerState/deallocated' not in [x.get('code') for x in view.get('instanceView', {}).get('statuses', [])]:
                raise RuntimeError('Lab.RetainedVmNotDeallocated')
        started = True
        scp_open = True
        e2e.reopen_owned_scp(path)
        for vm in plan['vmIds']:
            lab.az(['vm', 'start', '--ids', vm, '--no-wait', '-o', 'none'], timeout=120)
        staging['bootstrapAttempted'][plan['vmIds'][1]] = True
        lab.private_json(folder / 'guest-stage.json', staging)
        agent_key = e2e.bootstrap_ssh(path, plan['vmIds'][1], 'Agent', public, prune=False)
        staging['bootstrapAttempted'][plan['vmIds'][0]] = True
        lab.private_json(folder / 'guest-stage.json', staging)
        server_key = e2e.bootstrap_ssh(path, plan['vmIds'][0], 'Vbr', public, prune=False)
        e2e.reject_unlisted_e2e_execution(path)
        if agent_key != plan['agentHostKey'] or server_key != plan['serverHostKey']:
            raise RuntimeError('Lab.RetainedHostKeyChanged')
        address = e2e.server_address(plan)
        (folder / 'known_hosts').write_text(address + ' ' + server_key + '\n')
        plan.update(verifiedServerAddress=address, serverHostKey=server_key, agentHostKey=agent_key)
        lab.private_json(path, plan)
        options = e2e.ssh_options(folder)
        remote = 'opvbradmin@' + address + ':C:/mpvbrstage/'
        def guest_diagnostics(current):
            """Bounded owned attempt logs, private only; never print their contents."""
            names = ['retained-'+current+'.stdout.log', 'retained-'+current+'.stderr.log']
            host = plan['vmIds'][0].rsplit('/', 1)[-1]
            script = ("$o=Get-Content C:/mpvbrstage/owner.json -Raw|ConvertFrom-Json;"
                      f"if($env:COMPUTERNAME -ine '{host}' -or $o.RunId -cne '{plan['runId']}' -or $o.Purpose -cne 'Vbr'){{throw 'guard'}};"
                      'foreach($n in @('+','.join("'"+name+"'" for name in names)+')){'
                      "$p='C:/mpvbrstage/'+$n;if((Test-Path -LiteralPath $p -PathType Leaf) -and "
                      "(Get-Item -LiteralPath $p).Length -le 32768){Write-Output $n}}")
            encoded = base64.b64encode(script.encode('utf-16le')).decode('ascii')
            found = e2e.local(['ssh', *options, 'opvbradmin@'+address,
                 'powershell.exe -NoProfile -NonInteractive -EncodedCommand '+encoded], 90).splitlines()
            if len(found) > 2 or len(set(found)) != len(found) or any(name not in names for name in found):
                raise RuntimeError('Lab.RetainedDiagnosticListInvalid')
            for name in found:
                target = folder / 'diagnostics' / name
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                e2e.local(['scp', '-B', *options, 'opvbradmin@'+address+':C:/mpvbrstage/'+name,str(target)], 90)
                os.chmod(target, 0o600)

        def assess_once(current, source_bundle):
            current_folder = folder / ('attempt-' + current)
            current_folder.mkdir(mode=0o700)
            config = {'runId': plan['runId'], 'suffix': plan['suffix'], 'attemptId': current,
                      'bundleSha256': hashlib.sha256(source_bundle.read_bytes()).hexdigest(),
                      'sdkCertificateSha256': plan['sdkCertificateSha256'], 'deadlineUtc': plan['deadlineUtc'],
                      'scope': json.loads((folder/'scope.json').read_text()),
                      'serviceClassPolicyJson': json.loads((folder/'assessment-policy.json').read_text())['ServiceClassPolicyJson'],
                      'reportOnly': True}
            lab.private_json(current_folder/'guest-config.json', config)
            for source, dest in ((source_bundle,'retained-'+current+'.zip'),
                                 (folder/'rest-credentials.json','retained-'+current+'-credentials.json'),
                                 (current_folder/'guest-config.json','retained-'+current+'.json'),
                                 (lab.ROOT/'archive/lab/guest/Invoke-RetainedAssessment.ps1','retained-'+current+'.ps1')):
                if dest == 'retained-'+current+'-credentials.json':
                    staging['credentialTransferAttempted'] = True
                    lab.private_json(folder/'guest-stage.json', staging)
                e2e.local(['scp','-B',*options,str(source),remote+dest],e2e.budget_timeout(plan,150))
            child_limit = e2e.budget_timeout(plan, 2000)
            stdout = 'C:/mpvbrstage/retained-'+current+'.stdout.log'
            stderr = 'C:/mpvbrstage/retained-'+current+'.stderr.log'
            wrapper = ("$ErrorActionPreference='Stop';$p=$null;try{"
                       f"$out='{stdout}';$err='{stderr}';"
                       "foreach($file in @($out,$err)){if(Test-Path $file){throw 'Lab.RetainedLogReplay'};"
                       "$null=New-Item -Path $file -ItemType File;"
                       "& icacls.exe $file /inheritance:r /grant:r '*S-1-5-32-544:F' '*S-1-5-18:F'|Out-Null;"
                       "if($LASTEXITCODE -ne 0){throw 'Lab.RetainedLogAclFailed'}};"
                       "$p=Start-Process -FilePath 'C:/mpvbrstage/pwsh/pwsh.exe' "
                       f"-ArgumentList '-NoProfile -NonInteractive -File C:/mpvbrstage/retained-{current}.ps1 {current}' "
                       "-RedirectStandardOutput $out -RedirectStandardError $err -NoNewWindow -PassThru;"
                       "$null=$p.Handle;"
                       f"if(-not $p.WaitForExit({child_limit*1000})){{throw 'Lab.RetainedGuestTimeout'}};"
                       "if((Get-Item $out).Length -gt 32768 -or (Get-Item $err).Length -gt 32768){throw 'Lab.RetainedLogLimit'};"
                       "$rows=@(Get-Content $out|Where-Object{$_ -match '^\\{'});"
                       "if($rows.Count -ne 1){throw 'Lab.RetainedGuestReceiptMissing'};"
                       "$row=$rows[0]|ConvertFrom-Json -ErrorAction Stop;"
                       "if($p.ExitCode -ne 0){"
                       "if($row.Code -cmatch '^Lab\\.[A-Za-z0-9.]+$'){"
                       "[pscustomobject]@{Code=$row.Code;Line=[int]$row.Line;Type=[string]$row.Type}|ConvertTo-Json -Compress};"
                       "throw 'Lab.RetainedGuestFailed'};"
                       f"if($row.RunId -cne '{plan['runId']}' -or $row.AttemptId -cne '{current}' -or $row.ReportReady -ne $true)"
                       "{throw 'Lab.RetainedGuestReceiptInvalid'};"
                       "[pscustomobject]@{RunId=$row.RunId;AttemptId=$row.AttemptId;ReportReady=$true;"
                       "CoreStatus=$row.CoreStatus;AllControlsExecuted=$row.AllControlsExecuted}|ConvertTo-Json -Compress"
                       "}catch{if($_.Exception.Message -cmatch '^Lab\\.[A-Za-z0-9.]+$'){"
                       "[pscustomobject]@{Code=$_.Exception.Message;Line=[int]$_.InvocationInfo.ScriptLineNumber;Type=$_.Exception.GetType().Name}|ConvertTo-Json -Compress};exit 1}"
                       "finally{if($p){if(-not $p.HasExited){$p.Kill($true);$null=$p.WaitForExit(5000)};$p.Dispose()}}")
            command = 'C:/mpvbrstage/pwsh/pwsh.exe -NoProfile -NonInteractive -EncodedCommand '+base64.b64encode(wrapper.encode('utf-16le')).decode('ascii')
            values = list(json.loads((folder/'rest-credentials.json').read_text()).values())
            try:
                output = e2e.local(['ssh',*options,'opvbradmin@'+address,command],child_limit+45,
                                   diagnostic_path=current_folder/'guest-command.json',redact_values=values)
                receipts = [json.loads(line) for line in output.splitlines() if line.strip().startswith('{')]
                if len(receipts)!=1 or receipts[0].get('RunId')!=plan['runId'] or receipts[0].get('AttemptId')!=current or receipts[0].get('ReportReady') is not True:
                    raise RuntimeError('Lab.RetainedReceiptInvalid')
                lab.private_json(current_folder/'receipt.json',receipts[0])
            except (RuntimeError, ValueError):
                try:guest_diagnostics(current)
                except RuntimeError:pass
                raise RuntimeError('Lab.RetainedGuestFailed') from None
            remote_zip='C:/mpvbrstage/retained-'+current+'-reports.zip'
            size=e2e.local(['ssh',*options,'opvbradmin@'+address,
                'powershell.exe -NoProfile -Command "(Get-Item '+remote_zip+').Length"'],60).strip()
            if not size.isdigit() or int(size)>33554432:raise RuntimeError('Lab.ReportDownloadLimit')
            target=current_folder/'reports.zip'
            e2e.local(['scp','-B',*options,'opvbradmin@'+address+':'+remote_zip,str(target)],120)
            digest=e2e.local(['ssh',*options,'opvbradmin@'+address,
                'powershell.exe -NoProfile -Command "(Get-FileHash '+remote_zip+' -Algorithm SHA256).Hash"'],60).strip().lower()
            if not re.fullmatch('[a-f0-9]{64}',digest) or hashlib.sha256(target.read_bytes()).hexdigest()!=digest:
                raise RuntimeError('Lab.ReportChecksumMismatch')
            report_root=current_folder/'reports'
            with zipfile.ZipFile(target) as archive:
                entries=archive.infolist();names=[PurePosixPath(x.filename.replace('\\','/')) for x in entries]
                if len(entries)>512 or sum(x.file_size for x in entries)>33554432 or any(n.is_absolute() or '..' in n.parts or ':' in str(n) for n in names) or len(set(names))!=len(names):
                    raise RuntimeError('Lab.UnsafeReportArchive')
                archive.extractall(report_root)
            exported_scope=json.loads((report_root/'scope.json').read_text(encoding='utf-8-sig'))
            summary=json.loads((report_root/'summary.json').read_text(encoding='utf-8-sig'))
            reader=json.loads((report_root/'reader-receipt.json').read_text(encoding='utf-8-sig'))
            runtime=json.loads((report_root/'runtime-receipt.json').read_text(encoding='utf-8-sig'))
            routes=json.loads((report_root/'rest-get-receipts.json').read_text(encoding='utf-8-sig'))
            approved=json.loads((folder/'scope.json').read_text())
            if (exported_scope.get('RunId')!=plan['runId'] or exported_scope.get('AttemptId')!=current or
                exported_scope.get('GlobalAssetCoverageClaimed') is not False or
                exported_scope.get('JobIds')!=approved['JobIds'] or exported_scope.get('RepositoryIds')!=approved['RepositoryIds'] or
                exported_scope.get('ProtectedObjectIds')!=approved['BackupObjectIds'] or
                summary.get('RunId')!=plan['runId'] or summary.get('Scenario')!='retained-'+current or
                summary.get('Policy',{}).get('RequiredRecoveryDays')!=14 or
                summary.get('ServiceClassPolicyConfigured') is not bool(json.loads((folder/'assessment-policy.json').read_text())['ServiceClassPolicyJson']) or
                reader.get('Profile')!='OperationalReader' or reader.get('Account')!='vbrread' or
                any(type(reader.get(field)) is not bool for field in ('Connected','Complete','JobIdsVisible','RepositoryIdsVisible','ProtectedObjectIdsVisible')) or
                runtime.get('Engine')!='3.0.0' or not isinstance(runtime.get('PowerShell'),str) or
                not re.fullmatch(r'\d+\.\d+\.\d+(?:\.[0-9]+)?(?:-[A-Za-z0-9.]+)?',runtime['PowerShell']) or
                not isinstance(routes,list) or len(routes)!=8 or
                any(row.get('Method')!='GET' or row.get('RequestedRevision')!='1.3-rev2' or
                    type(row.get('StatusCode')) is not int for row in routes) or
                'MP.VBR.3007' not in [x.get('Id') for x in summary.get('AllControlMatrix',[])]):
                raise RuntimeError('Lab.RetainedReportScopeMismatch')
            with zipfile.ZipFile(source_bundle) as source_archive:
                catalog=json.loads(source_archive.read('pack/catalog/coverage.json'))
                tests=[Path(name).name.removeprefix('Test.').removesuffix('.ps1') for name in source_archive.namelist()
                       if re.fullmatch(r'pack/tests/Test\.MP\.VBR\.[0-9]+\.ps1',name)]
            validate_complete_native_report(summary,catalog,tests)
            reader_matrix=reader.get('ReaderAllControlMatrix',[])
            if reader.get('ReaderReportComplete') is True:
                if (reader.get('ReaderAllControlsExecuted') is not True or not isinstance(reader_matrix,list) or
                    len(reader_matrix)!=len(catalog['Controls']) or {row.get('Id') for row in reader_matrix}!={row['TestId'] for row in catalog['Controls']} or
                    any(row.get('Result') not in ('Passed','Failed','Investigate','Error') for row in reader_matrix)):
                    raise RuntimeError('Lab.RetainedReaderReceiptInvalid')
            elif (reader.get('ReaderErrorCode') not in ('Lab.ReaderAssessmentIncomplete',) and
                  reader.get('ErrorCode') not in ('Lab.ReaderConnectionUnavailable',)):
                raise RuntimeError('Lab.RetainedReaderReceiptInvalid')
            lab.private_json(current_folder/'report-transfer.json',{'sha256':digest,'verified':True})
            lab.private_json(folder/'report-transfer.json',{'attemptId':current,'sha256':digest,'verified':True})

        for attempt_index in range(3):
            if attempt_index:
                attempt=uuid.uuid4().hex[:8]
                staging['attemptIds'].append(attempt)
                lab.private_json(folder/'guest-stage.json',staging)
                bundle=report_bundle(path,'-'+attempt)
                local_exact_bundle_preflight(bundle,path)
            try:
                assess_once(attempt,bundle)
            except RuntimeError as failure:
                code=str(failure)
                if code not in ('Lab.RetainedGuestFailed','Lab.RetainedReportScopeMismatch','Lab.RetainedNativeReportIncomplete'):
                    raise
                lab.private_json(folder/'controller-state.json',{'phase':'AwaitingOperator','failedAttempt':attempt,'errorCode':code,
                    'attemptsRemaining':2-attempt_index,'deadlineUtc':plan['deadlineUtc']})
                while True:
                    # Explicit task-owned action only; never retry blindly. SIGALRM
                    # and the 30-minute reserve bound this supervised waiting period.
                    e2e.budget_timeout(plan,1)
                    action_file=folder/('operator-action-'+attempt+'.json')
                    if action_file.is_file() and not action_file.is_symlink():
                        action=json.loads(action_file.read_text())
                        if action.get('failedAttempt')!=attempt or action.get('action') not in ('Retry','Abort'):
                            raise RuntimeError('Lab.RetainedActionInvalid')
                        action_file.rename(folder/('operator-action-'+attempt+'.consumed.json'))
                        if action['action']=='Abort':raise failure
                        if attempt_index==2 or e2e.budget_timeout(plan,1200)<600:
                            raise RuntimeError('Lab.RetainedRetryWindowInsufficient')
                        break
                    time.sleep(5)
                continue
            lab.private_json(folder/'controller-state.json',{'phase':'ReportVerified','attemptId':attempt})
            break
        else:
            raise RuntimeError('Lab.RetainedAttemptLimitReached')
    except BaseException as exc:
        error = exc
    finally:
        signal.alarm(0)
        if started:
            lab.ignore_cleanup_signals()
            try:
                try:
                    # Both guests receive only the fresh SSH authorization; never
                    # transfer a controller private key or Agent SSH configuration.
                    cleanup_retained_guests(path, staging['attemptId'])
                finally:
                    try:
                        retire_retained_bootstraps(path)
                    finally:
                        if scp_open:
                            e2e.close_scp(path)
            except BaseException as exc:
                if error is None:
                    error = exc
            finally:
                # Deallocation MUST be attempted even when guest cleanup or SCP closure fails.
                try:
                    lab.deallocate(path)
                except BaseException as exc:
                    error = exc
        lab.private_json(folder / 'completion.json', {'finishedUtc': lab.stamp(lab.now()),
            'result': 'Complete' if error is None else 'Incomplete', 'deallocationAttempted': started})
        lab.AZ_DIAGNOSTIC_PATH = None
    if error is not None:
        raise error


def publish_live_pointer(path):
    """One task-owned locator, with no VM, credential or evidence content."""
    pointer = lab.ROOT / '.tools/ga-retained-live-pointer.json'
    if pointer.is_symlink() or not pointer.parent.is_dir():
        raise RuntimeError('Lab.RetainedPointerUnsafe')
    if pointer.exists():
        prior=json.loads(pointer.read_text())
        previous=Path(prior.get('windowManifest',''))
        if (not previous.resolve().is_relative_to((lab.ROOT/'.private/e2e').resolve()) or
            not previous.is_file() or previous.name!='manifest.json'):
            raise RuntimeError('Lab.RetainedPointerUnsafe')
        proof=previous.parent/'deallocation.json'
        if not proof.is_file() or len(json.loads(proof.read_text()).get('vms',[]))!=2 or any(
            entry.get('deallocated') is not True for entry in json.loads(proof.read_text())['vms']):
            raise RuntimeError('Lab.PriorWindowNotDeallocated')
        lab.private_json(path.parent/'previous-live-pointer.json',prior)
    temporary=pointer.with_name(pointer.name+'.'+uuid.uuid4().hex+'.new')
    with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                           getattr(os, 'O_NOFOLLOW', 0), 0o600), 'w') as output:
        json.dump({'windowManifest': str(path.resolve()), 'windowDirectory': str(path.parent.resolve())}, output)
        output.write('\n')
        output.flush();os.fsync(output.fileno())
    os.replace(temporary,pointer)


if __name__ == '__main__':
    lab.install_signal_handlers()
    parser = argparse.ArgumentParser()
    parser.add_argument('phase', choices=('inspect', 'launch'))
    parser.add_argument('--source-window', type=Path, required=True)
    parser.add_argument('--service-class-policy', type=Path)
    parser.add_argument('--ga-reviewed-and-start-approved', action='store_true')
    args = parser.parse_args()
    if args.phase == 'inspect':
        read_scope(args.source_window)
        print('Retained source and scoped IDs valid; no VM operation performed.')
    elif args.ga_reviewed_and_start_approved:
        policy = None
        if args.service_class_policy:
            file = args.service_class_policy
            if (file.is_symlink() or not file.is_file() or
                not file.resolve().is_relative_to((lab.ROOT / '.private/e2e').resolve()) or
                file.stat().st_size > 4096):
                raise SystemExit('Lab.InvalidServiceClassPolicyPath')
            policy = json.loads(file.read_text())
        manifest = new_window(args.source_window, policy=policy)
        publish_live_pointer(manifest)
        folder = manifest.parent
        # The console receives no guest or Azure text, even on failure.
        with (folder / 'controller.stdout.log').open('x') as stdout, \
             (folder / 'controller.stderr.log').open('x') as stderr, \
             contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            os.chmod(folder / 'controller.stdout.log', 0o600)
            os.chmod(folder / 'controller.stderr.log', 0o600)
            try:
                run(manifest)
            except BaseException as error:
                code = str(error)
                if not re.fullmatch(r'Lab\.[A-Za-z0-9.]+', code):
                    code = 'Lab.RetainedExecutionFailed'
                lab.private_json(folder / 'launch-result.json', {'status': 'Incomplete', 'errorCode': code})
                raise SystemExit(1) from None
            lab.private_json(folder / 'launch-result.json', {'status': 'Complete'})
    else:
        raise SystemExit('Lab.ExplicitLaunchGateMissing')
