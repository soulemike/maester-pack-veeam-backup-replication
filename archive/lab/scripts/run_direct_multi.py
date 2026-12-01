"""One short SSH session: owned Veeam changes, live reports, then cleanup."""
from __future__ import annotations
import argparse
import datetime as dt
import hashlib
import json
import os
import re
from pathlib import Path, PurePosixPath
import signal
import time
import uuid
import zipfile
from concurrent.futures import ThreadPoolExecutor
import azure_lab as lab
import run_e2e as runner


def run(path):
    plan=lab.load_plan(path)
    lab.require_approval(plan,'computeStage')
    if (any(plan['approval'].get(key) is not True for key in ('directMultiAttempt','multiScopeCreate','multiScopeServerAgent')) or
        plan.get('cleanupReserveSeconds')!=1800):
        raise RuntimeError('Lab.DirectApprovalMissing')
    if (not re.fullmatch(r'[a-f0-9]{64}',plan.get('sdkCertificateSha256','')) or
        plan['approval'].get('retainedSelfSignedSdkCertificate',{}).get('sha256')!=plan.get('sdkCertificateSha256')):
        raise RuntimeError('Lab.SdkCertificateTrustApprovalMissing')
    folder=path.parent
    # Source packaging is preparation, not VM operation or report execution.
    bundle=runner.source_bundle(path,'-direct-'+uuid.uuid4().hex[:8])
    plan=lab.load_plan(path)
    public=(folder/'controller_ed25519.pub').read_text().strip()
    key=folder/'controller_ed25519'
    if ' '.join(runner.local(['ssh-keygen','-y','-f',str(key)],30).split()[:2])!=' '.join(public.split()[:2]):
        raise RuntimeError('Lab.RepairKeyMismatch')
    start=lab.now();task=start+dt.timedelta(minutes=55);guest=task-dt.timedelta(seconds=2100)
    if task>dt.datetime.fromisoformat(plan['deadlineUtc'].replace('Z','+00:00')):
        raise RuntimeError('Lab.DirectWindowInsufficient')
    with (folder/'direct-launch.started').open('x') as marker:marker.write(start.isoformat())
    plan.update(directStartedUtc=lab.stamp(start),taskDeadlineUtc=lab.stamp(task))
    lab.private_json(path,plan)
    def alarm(signum,frame):raise KeyboardInterrupt('Lab.DirectTaskDeadline')
    signal.signal(signal.SIGALRM,alarm);signal.alarm(25*60)
    staged=False;started=False;phase='startup'
    def progress(name):
        nonlocal phase
        phase=name;lab.private_json(folder/'controller-progress.json',{'phase':name,'utc':lab.stamp(lab.now()),'elapsedSeconds':round((lab.now()-start).total_seconds(),2)})
    try:
        started=True;runner.reopen_owned_scp(path)
        for vm in plan['vmIds']:
            lab.assert_owned(lab.az(['vm','show','--ids',vm,'-o','json']),plan,vm)
            lab.az(['vm','start','--ids',vm,'--no-wait','-o','none'],timeout=120)
        runner.settle_prior_cleanups(path)
        staged=True
        # Independent, lightweight onboarding on two distinct owned VMs.
        with ThreadPoolExecutor(max_workers=2) as pool:
            agent=pool.submit(runner.bootstrap_ssh,path,plan['vmIds'][1],'Agent',public)
            server=pool.submit(runner.bootstrap_ssh,path,plan['vmIds'][0],'Vbr',public)
            agent_key=agent.result();host_key=server.result()
        runner.reject_unlisted_e2e_execution(path)
        address=runner.server_address(plan)
        (folder/'known_hosts').write_text(address+' '+host_key+'\n')
        (folder/'agent_known_hosts').write_text('10.64.30.5 '+agent_key+'\n')
        plan.update(verifiedServerAddress=address,serverHostKey=host_key,agentHostKey=agent_key)
        lab.private_json(path,plan)
        progress('SSH verified; stage current pack')
        config={'runId':plan['runId'],'suffix':plan['suffix'],'attemptId':uuid.uuid4().hex[:8],
                'agentHostname':plan['vmIds'][1].rsplit('/',1)[-1],'deadlineUtc':plan['deadlineUtc'],
                'testDeadlineUtc':lab.stamp(guest-dt.timedelta(seconds=60)),'bundleSha256':plan['sourceBundleSha256'],
                'sdkCertificateSha256':plan['sdkCertificateSha256'],'targetedMultiOnly':True,
                'multiScopeAuthorized':True,'multiScopeServerAgentAuthorized':True,'directMultiAuthorized':True}
        pin=plan['approval'].get('retainedSelfSignedSdkCertificate',{}).get('sha256')
        if pin!=config['sdkCertificateSha256']:raise RuntimeError('Lab.SdkCertificateTrustApprovalMissing')
        lab.private_json(folder/'guest-config.json',config)
        options=runner.ssh_options(folder);destination='opvbradmin@'+address+':C:/mpvbrstage/'
        for source,target in [(bundle,'bundle.zip'),(folder/'credentials.json','credentials.json'),
                              (folder/'guest-config.json','guest-config.json'),(key,'control_key'),
                              (folder/'agent_known_hosts','agent_known_hosts'),
                              (lab.ROOT/'archive/lab/guest/Start-E2E.ps1','Start-E2E.ps1'),
                              (lab.ROOT/'archive/lab/guest/Invoke-DirectMulti.ps1','Invoke-DirectMulti.ps1')]:
            if lab.now()>=guest:raise RuntimeError('Lab.DirectGuestDeadline')
            runner.local(['scp','-B',*options,str(source),destination+target],120)
        progress('environment SDK operations, then native report assessments')
        remaining=int((guest-lab.now()).total_seconds())
        if remaining<600:raise RuntimeError('Lab.DirectGuestDeadline')
        values=list(json.loads((folder/'credentials.json').read_text()).values())
        command='C:/mpvbrstage/pwsh/pwsh.exe -NoProfile -NonInteractive -File C:/mpvbrstage/Invoke-DirectMulti.ps1'
        try:
            output=runner.local(['ssh',*options,'opvbradmin@'+address,command],remaining,
                                diagnostic_path=folder/'diagnostics/direct-command.json',redact_values=values)
            try:receipt=json.loads([line for line in output.splitlines() if line.strip().startswith('{')][-1])
            except (ValueError,IndexError):raise RuntimeError('Lab.DirectReceiptMismatch') from None
            if receipt.get('RunId')!=plan['runId'] or receipt.get('AttemptId')!=config['attemptId']:
                raise RuntimeError('Lab.DirectReceiptMismatch')
            lab.private_json(folder/'direct-receipt.json',receipt)
        except RuntimeError:
            progress('guest failure; preserve diagnostics')
            raise
        progress('report transfer')
        remote='C:/mpvbrstage/direct-'+config['attemptId']+'.zip'
        size=runner.local(['ssh',*options,'opvbradmin@'+address,
                          'powershell.exe -NoProfile -Command "(Get-Item '+remote+').Length"'],60).strip()
        if not size.isdigit() or int(size)>33554432:raise RuntimeError('Lab.ReportDownloadLimit')
        target=folder/'direct-reports.zip'
        runner.local(['scp','-B',*options,'opvbradmin@'+address+':'+remote,str(target)],120)
        digest=runner.local(['ssh',*options,'opvbradmin@'+address,
                            'powershell.exe -NoProfile -Command "(Get-FileHash '+remote+' -Algorithm SHA256).Hash"'],60).strip().lower()
        if hashlib.sha256(target.read_bytes()).hexdigest()!=digest:raise RuntimeError('Lab.ReportChecksumMismatch')
        with zipfile.ZipFile(target) as archive:
            entries=archive.infolist();seen=set()
            if len(entries)>512 or sum(x.file_size for x in entries)>33554432:raise RuntimeError('Lab.UnsafeReportArchive')
            for entry in entries:
                name=PurePosixPath(entry.filename.replace('\\','/'))
                if name.is_absolute() or '..' in name.parts or ':' in str(name) or str(name) in seen:raise RuntimeError('Lab.UnsafeReportArchive')
                seen.add(str(name))
            archive.extractall(folder/'reports')
        scope=json.loads((folder/'reports/scope.json').read_text(encoding='utf-8-sig'))
        if scope.get('RunId')!=config['runId'] or scope.get('AttemptId')!=config['attemptId'] or scope.get('BundleSha256')!=config['bundleSha256']:
            raise RuntimeError('Lab.DirectScopeMismatch')
        lab.private_json(folder/'report-transfer.json',{'verified':True,'sha256':digest,'multiComplete':scope['MultiComplete']})
        progress('reports copied; cleanup')
    finally:
        if started:
            signal.alarm(0);lab.ignore_cleanup_signals()
            try:
                try:
                    if staged:runner.cleanup_running_guests(path)
                finally:runner.close_scp(path)
            finally:lab.deallocate(path)
        lab.private_json(folder/'direct-finished.json',{'finishedUtc':lab.stamp(lab.now()),'lastPhase':phase,
                         'elapsedSeconds':round((lab.now()-start).total_seconds(),2),'taskDeadlineUtc':lab.stamp(task)})


if __name__=='__main__':
    lab.install_signal_handlers()
    parser=argparse.ArgumentParser();parser.add_argument('--manifest',type=Path,required=True)
    args=parser.parse_args()
    try:run(args.manifest)
    except RuntimeError as error:print(str(error));raise SystemExit(1)
