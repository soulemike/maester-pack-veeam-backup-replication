"""Single-use, API-only retained VBR assessment. No full-run entry point is imported.

Requires an already authenticated Azure CLI and an explicit supervised-window waiver.
SIGKILL or loss of this process cannot guarantee deallocation: operator supervision
and the recorded exact-ID recovery instruction are mandatory.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import gzip
import hashlib
import html as html_escape
import io
import json
import math
import os
from pathlib import Path
import re
import signal
import subprocess
import time
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[3]
RUN = '00000000000000000000000000000000'  # Offline fixture defaults only.
SUB = '00000000-0000-0000-0000-000000000000'
RG = 'approved-test-rg'
BASE = f'/subscriptions/{SUB}/resourceGroups/{RG}/providers/Microsoft.Compute/virtualMachines/'
VBR = BASE + 'mpvbr-s00000000'
AGENT = BASE + 'mpvbr-a00000000'
HOST = 'mpvbr-s00000000'
PIN = '0' * 64
LOCATION = 'westus3'
API = '2024-07-01'
PRIVATE = ROOT / '.private/e2e' / RUN
UTC = dt.timezone.utc
MAX_BUNDLE = 3_000_000
CHUNK = 18000
PULL = 1800


def fail(code):
    raise RuntimeError('Lab.ApiBaseline.' + code)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def configure_lab(path):
    """Read private approved coordinates; no real lab identity is published in code."""
    global RUN, SUB, RG, BASE, VBR, AGENT, HOST, PIN, PRIVATE, LOCATION
    path = Path(path)
    private_root = ROOT / '.private/e2e'
    if not path.is_file() or path.is_symlink() or not path.resolve().is_relative_to(private_root.resolve()):
        fail('ManifestPath')
    plan = json.loads(path.read_text())
    run, sub, rg = plan.get('runId'), plan.get('subscription'), plan.get('resourceGroup')
    location, pin = plan.get('location'), plan.get('sdkCertificateSha256')
    if (not isinstance(run, str) or not re.fullmatch('[a-f0-9]{32}', run) or run == '0' * 32 or
        not isinstance(sub, str) or not re.fullmatch('[a-fA-F0-9-]{36}', sub) or
        not isinstance(rg, str) or not re.fullmatch('[A-Za-z0-9_.()-]{1,90}', rg) or
        not isinstance(location, str) or not re.fullmatch('[a-z0-9]{1,64}', location) or
        not isinstance(pin, str) or not re.fullmatch('[a-f0-9]{64}', pin) or
        path.resolve().relative_to(private_root.resolve()).parts[0] != run or plan.get('suffix') != run[:8]):
        fail('ManifestIdentity')
    base = f'/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Compute/virtualMachines/'
    host = 'mpvbr-s' + run[:8]
    expected = [base + host, base + 'mpvbr-a' + run[:8]]
    if plan.get('vmIds') != expected:
        fail('ManifestVmScope')
    RUN, SUB, RG, BASE, VBR, AGENT, HOST, PIN, LOCATION = run, sub, rg, base, expected[0], expected[1], host, pin, location
    PRIVATE = private_root / run


def secure_write(path, data):
    path = Path(path)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data)


def bundle_bytes(remote_assets=True, maintenance=False):
    """Positive pack allowlist; no private files, installers or runtime downloads."""
    pack = ROOT / 'pack'
    files = [pack / x for x in ('maester-pack.json', 'maester-pack.guide.json', 'README.md',
             'LICENSE', 'tests/suite.json', 'connectors/Vbr.ps1',
             'public/Get-VbrInventory.ps1', 'public/Invoke-VbrAssessment.ps1',
             'tests/inventory/Test.MP.VBR.0001.ps1', 'tests/inventory/Test.MP.VBR.0001.md')]
    for directory, pattern in (('helpers', '*.ps1'), ('tests', 'Test.MP.VBR.*.ps1'),
                               ('tests', 'Test.MP.VBR.*.md'), ('catalog', '*.json'),
                               ('docs', '*.md'), ('tests/frameworks', '*')):
        files.extend(sorted((pack / directory).glob(pattern)))
    files.extend([pack / x for x in ('helpers/assets/veeam-backup-replication.svg',
                  'helpers/assets/NOTICE.md', 'helpers/assets/architecture-workshop.html',
                  'helpers/assets/architecture-workshop.js', 'assets/banner.png', 'assets/banner.svg')])
    guest = ROOT / 'archive/lab/guest/Invoke-ApiBaselineAssessment.ps1'
    files.append(guest)
    allowed_guest={'Invoke-ApiBaselineAssessment.ps1'}
    if maintenance:
        allowed_guest.update({'Invoke-VbrUpgradePrecheck.ps1','Invoke-VbrUpgrade.ps1','Invoke-VbrUpgradeWorker.ps1','Invoke-VbrIdentityValidation.ps1'})
        files.extend(ROOT/'archive/lab/guest'/name for name in sorted(allowed_guest) if name!='Invoke-ApiBaselineAssessment.ps1')
    versions = json.loads((ROOT / 'archive/qa/versions.json').read_text())
    hashes = {}
    for name, version in (('Maester', '3.0.0'), ('Pester', '5.7.1'),
                          ('Microsoft.Graph.Authentication', '2.27.0')):
        info = versions[name]
        if info['Version'] != version:
            fail('UnpinnedModules')
        pkg = ROOT / '.tools' / f'{name}-{version}.nupkg'
        if not pkg.is_file() or pkg.is_symlink() or sha(pkg.read_bytes()) != info['Sha256']:
            fail('PinnedPackageUnavailable')
        with zipfile.ZipFile(pkg) as archive:
            for member in archive.infolist():
                parts = member.filename.replace('\\', '/').split('/')
                if (not member.filename or member.filename.startswith('/') or '..' in parts or '\\' in member.filename or
                    member.external_attr >> 16 & 0o170000 == 0o120000):
                    fail('UnsafePackage')
                if member.is_dir():
                    continue
                # NuGet metadata is not a module; every actual extracted module file is pinned.
                if parts[0] in ('_rels', 'package') or member.filename == '[Content_Types].xml' or member.filename.endswith('.nuspec'):
                    continue
                if len(hashes) >= 3000:
                    fail('ModuleInventoryTooLarge')
                hashes[name + '/' + member.filename] = sha(archive.read(member))
        if name + '/' + name + '.psd1' not in hashes:
            fail('MissingModuleManifest')
    if not files or len(files) != len(set(files)):
        fail('BundleInventory')
    banner=pack/'assets/banner.png'
    asset_sources=[]
    if remote_assets:
        commit=subprocess.run(['git','rev-parse','HEAD'],cwd=ROOT,capture_output=True,text=True,check=True,timeout=15).stdout.strip()
        if not re.fullmatch('[a-f0-9]{40}',commit):fail('AssetCommitInvalid')
        published=subprocess.run(['git','show',commit+':pack/assets/banner.png'],cwd=ROOT,capture_output=True,check=True,timeout=15).stdout
        if sha(published)!=sha(banner.read_bytes()):fail('PublicAssetNotPublished')
        asset_sources=[{'path':'assets/banner.png','url':'https://raw.githubusercontent.com/soulemike/maester-pack-veeam-backup-replication/'+commit+'/pack/assets/banner.png','sha256':sha(published)}]
    output = io.BytesIO()
    with zipfile.ZipFile(output, 'w', zipfile.ZIP_DEFLATED) as archive:
        for file in files:
            if remote_assets and file==banner:continue
            if not file.is_file() or file.is_symlink() or file.stat().st_size > 1_000_000:
                fail('BundleFileInvalid')
            dest = 'pack/' + file.relative_to(pack).as_posix() if file.is_relative_to(pack) else 'guest/' + file.name
            if not (dest.startswith('pack/') or dest.startswith('guest/') and file.name in allowed_guest):
                fail('BundleEscape')
            archive.write(file, dest)
        archive.writestr('module-hashes.json', json.dumps(hashes, sort_keys=True))
        archive.writestr('remote-assets.json',json.dumps(asset_sources))
    if len(output.getvalue()) > MAX_BUNDLE:
        fail('BundleTooLarge')
    return output.getvalue()


def validate_key(response, task, nonce):
    identity(response, task, 'KEY')
    if response.get('nonce') != nonce:
        fail('KeyReplay')
    try:
        modulus = base64.b64decode(response['modulus'], validate=True)
        exponent = int.from_bytes(base64.b64decode(response['exponent'], validate=True), 'big')
    except (KeyError, ValueError, TypeError):
        fail('KeyInvalid')
    if len(modulus) != 512 or modulus[0] & 128 == 0 or exponent not in (65537,):
        fail('KeyInvalid')
    return {'modulus': response['modulus'], 'exponent': response['exponent']}


def identity(result, task, action, offset=None):
    if (not isinstance(result, dict) or result.get('taskId') != task or
        result.get('runId') != RUN or result.get('hostName', '').lower() != HOST or
        result.get('action') != action or (offset is not None and result.get('offset') != offset)):
        fail('ResponseIdentity')
    return result


def consume_chunk(result, task, offset, total, kind=None):
    identity(result, task, 'PULL', offset)
    if kind is not None and result.get('kind') != kind:
        fail('ChunkReplay')
    try:
        chunk = base64.b64decode(result['chunkBase64'], validate=True)
    except (ValueError, KeyError):
        fail('ChunkInvalid')
    if result.get('total') != total or len(chunk) != result.get('length') or not 0 < len(chunk) <= PULL or offset + len(chunk) > total:
        fail('ChunkInvalid')
    return chunk


def report_json_bytes(html):
    """Recover the pinned Maester HTML's embedded dataset for independent checks."""
    match = re.search(rb'<script[^>]*\bid="maester-report-data"[^>]*data-encoding="gzip\+base64"[^>]*>([^<]*)</script>', html)
    if not match:
        fail('ReportDatasetMissing')
    try:
        compressed = base64.b64decode(match.group(1), validate=True)
        with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as stream:
            raw = stream.read(10_000_001)
        if len(raw) > 10_000_000:
            fail('ReportDatasetTooLarge')
        json.loads(raw)
    except (ValueError, OSError, EOFError):
        fail('ReportDatasetInvalid')
    return raw


def reconstruct_report(payload, template_path, template_digest):
    """Restore byte-identical native HTML; never regenerate or modify result data."""
    template = Path(template_path).read_bytes()
    match = re.search(rb'(<script[^>]*\bid="maester-report-data"[^>]*>)([^<]*)(</script>)', template)
    if not match or not re.fullmatch(rb'[A-Za-z0-9+/=\r\n]+', payload):
        fail('ReportTemplateInvalid')
    canonical = template[:match.start(2)] + b'__MAESTER_DATA__' + template[match.end(2):]
    if sha(canonical) != template_digest:
        fail('ReportTemplateMismatch')
    return template[:match.start(2)] + payload + template[match.end(2):]


def validate_template(path):
    path=Path(path)
    if not path.is_file() or path.is_symlink() or path.stat().st_size > 2_000_000:
        fail('ReportTemplateInvalid')
    data=path.read_bytes()
    matches=list(re.finditer(rb'(<script[^>]*\bid="maester-report-data"[^>]*>)([^<]*)(</script>)',data))
    if len(matches)!=1:
        fail('ReportTemplateInvalid')
    item=matches[0]
    return sha(data[:item.start(2)]+b'__MAESTER_DATA__'+data[item.end(2):])


def read_approved_credential(path):
    """Current approved REST credentials only; never provisioning-password fallback."""
    path = Path(path)
    if not path.is_file() or path.is_symlink() or not path.resolve().is_relative_to(PRIVATE.resolve()):
        fail('CredentialPath')
    record = json.loads(path.read_text())
    if path.name == 'rest-credentials.json' and set(record) == {'admin', 'reader'}:
        user, password = HOST + r'\opvbradmin', record['admin']
    elif set(record) == {'username', 'password'}:
        user, password = record['username'], record['password']
    else:
        fail('CredentialScope')
    if not isinstance(user, str) or user.lower() != HOST + r'\opvbradmin' or not isinstance(password, str) or not password:
        fail('CredentialScope')
    return user, password


def encrypt_credential(path, key, pwsh='pwsh'):
    """No new plaintext file, argv/env secret, PowerShell transcript or command-line password."""
    user, password = read_approved_credential(path)
    plain = (user + '\n' + password).encode('utf-8')
    if len(plain) > 446:
        fail('OaepPayloadTooLong')
    script = r'''$ErrorActionPreference='Stop'
$inputJson=[Console]::In.ReadToEnd()
$doc=[Text.Json.JsonDocument]::Parse($inputJson)
try {
 $root=$doc.RootElement
 $bytes=[Convert]::FromBase64String($root.GetProperty('payload').GetString())
 $rsa=[Security.Cryptography.RSA]::Create()
 try {
  $parameters=[Security.Cryptography.RSAParameters]::new()
  $parameters.Modulus=[Convert]::FromBase64String($root.GetProperty('modulus').GetString())
  $parameters.Exponent=[Convert]::FromBase64String($root.GetProperty('exponent').GetString())
  $rsa.ImportParameters($parameters)
  [Console]::Out.Write([Convert]::ToBase64String($rsa.Encrypt($bytes,[Security.Cryptography.RSAEncryptionPadding]::OaepSHA256)))
 } finally { $rsa.Dispose(); [Array]::Clear($bytes,0,$bytes.Length) }
} finally { $doc.Dispose() }
'''
    payload = json.dumps({**key, 'payload': base64.b64encode(plain).decode()})
    # Strings inside Python/.NET cannot be guaranteed wiped; acknowledge in receipt.
    proc = subprocess.run([pwsh, '-NoProfile', '-NonInteractive', '-Command', script],
                          input=payload, text=True, capture_output=True, timeout=30, check=False)
    if proc.returncode or len(proc.stdout) > 900:
        fail('EncryptionFailed')
    try:
        encrypted = base64.b64decode(proc.stdout, validate=True)
    except ValueError:
        fail('EncryptionFailed')
    if len(encrypted) != 512:
        fail('EncryptionFailed')
    return proc.stdout


def source_script(task, nonce):
    """Constant source for all actions; only task/nonce literals differ per resource."""
    if not re.fullmatch('[0-9a-f]{16}', task) or not re.fullmatch('[0-9a-f]{32}', nonce):
        fail('TaskIdentity')
    return r'''param([string]$Action,[int]$ChunkOffset,[string]$MetaBase64,[string]$Ciphertext)
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
$taskId='TASK_LITERAL';$nonce='NONCE_LITERAL';$runId='RUN_LITERAL';$hostName='HOST_LITERAL'
$folder='C:/mpvbrstage/api-baseline-'+$taskId
function AssertOwner {
 $owner=Get-Content -LiteralPath 'C:/mpvbrstage/owner.json' -Raw|ConvertFrom-Json
 if($owner.RunId -cne $runId -or $owner.Purpose -cne 'Vbr' -or $env:COMPUTERNAME -ine $hostName){throw 'Lab.ApiBaselineOwner'}
}
function Reply($state,$fields){$out=@{taskId=$taskId;runId=$runId;hostName=$env:COMPUTERNAME;action=$Action;state=$state};foreach($key in $fields.Keys){$out[$key]=$fields[$key]};[Console]::Out.WriteLine(($out|ConvertTo-Json -Compress -Depth 8))}
function AssertTask {
 AssertOwner
 $t=Get-Content -LiteralPath (Join-Path $folder 'task.json') -Raw|ConvertFrom-Json
 if($t.taskId -cne $taskId -or $t.runId -cne $runId -or $t.hostName -ine $hostName -or $t.nonce -cne $nonce -or [DateTimeOffset]::UtcNow -ge [DateTimeOffset]::Parse($t.deadlineUtc)){throw 'Lab.ApiBaselineTask'}
 return $t
}
try {
 AssertOwner
 if($Action -ceq 'KEY'){
   $exe='C:/mpvbrstage/pwsh/pwsh.exe'
   if(-not(Test-Path -LiteralPath $exe)){throw 'Lab.ApiBaselinePwshMissing'}
   $version=& $exe -NoProfile -NonInteractive -Command '$PSVersionTable.PSVersion.ToString()'
   if($LASTEXITCODE -ne 0 -or [version]$version -lt [version]'7.4'){throw 'Lab.ApiBaselinePwshVersion'}
   $foundModules=$false
   foreach($candidate in @(Get-ChildItem -LiteralPath 'C:/mpvbrstage' -Directory -Filter 'retained-*')){
    if($candidate.Name -match '^retained-[a-f0-9]{8}$' -and (Test-Path -LiteralPath (Join-Path $candidate.FullName 'modules/Maester/Maester.psd1'))){$foundModules=$true;break}
   }
   if(-not $foundModules){throw 'Lab.ApiBaselinePinnedModulesUnavailable'}
   Add-Type -AssemblyName System.Security
  if(Test-Path -LiteralPath $folder){throw 'Lab.ApiBaselineReplay'}
  [IO.Directory]::CreateDirectory($folder)|Out-Null
  $acl=Get-Acl -LiteralPath $folder
  $acl.SetAccessRuleProtection($true,$false)
  foreach($account in @('NT AUTHORITY\SYSTEM','BUILTIN\Administrators')){
   $rule=[Security.AccessControl.FileSystemAccessRule]::new($account,'FullControl','ContainerInherit,ObjectInherit','None','Allow');$acl.AddAccessRule($rule)
  }
  Set-Acl -LiteralPath $folder -AclObject $acl
  [IO.File]::WriteAllText((Join-Path $folder 'key-owner.json'),(@{taskId=$taskId;runId=$runId;hostName=$hostName;nonce=$nonce}|ConvertTo-Json -Compress))
  $rsa=[Security.Cryptography.RSACryptoServiceProvider]::new(4096)
  try {
   $rsa.PersistKeyInCsp=$false
   $xml=[Text.Encoding]::UTF8.GetBytes($rsa.ToXmlString($true))
   try { $protected=[Security.Cryptography.ProtectedData]::Protect($xml,[Text.Encoding]::UTF8.GetBytes($taskId),[Security.Cryptography.DataProtectionScope]::CurrentUser);[IO.File]::WriteAllBytes((Join-Path $folder 'protected-key.bin'),$protected) }
   finally {[Array]::Clear($xml,0,$xml.Length)}
   $pub=$rsa.ExportParameters($false)
   Reply 'READY' @{nonce=$nonce;modulus=[Convert]::ToBase64String($pub.Modulus);exponent=[Convert]::ToBase64String($pub.Exponent)}
  } finally {$rsa.Dispose()}
  } elseif($Action -ceq 'CLEAN'){
   if(-not [IO.Directory]::Exists($folder)){Reply 'CLEAN' @{secretsAbsent=$true}}
   else {
   $marker=Get-Content -LiteralPath (Join-Path $folder 'key-owner.json') -Raw|ConvertFrom-Json
  if($marker.taskId -cne $taskId -or $marker.runId -cne $runId -or $marker.hostName -ine $hostName -or $marker.nonce -cne $nonce){throw 'Lab.ApiBaselineKeyOwner'}
  foreach($name in @('protected-key.bin','credential-cipher.txt')){$file=Join-Path $folder $name;if([IO.File]::Exists($file)){[IO.File]::Delete($file)}}
  $absent= -not([IO.File]::Exists((Join-Path $folder 'protected-key.bin'))) -and -not([IO.File]::Exists((Join-Path $folder 'credential-cipher.txt')))
  if(-not $absent){throw 'Lab.ApiBaselineCleanupFailed'}
   Reply 'CLEAN' @{secretsAbsent=$true}
   }
 } elseif($Action -ceq 'STAGE'){
   if(-not(Test-Path -LiteralPath (Join-Path $folder 'protected-key.bin'))){throw 'Lab.ApiBaselineNoKey'}
  $meta=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($MetaBase64))|ConvertFrom-Json
  if($meta.taskId -cne $taskId -or $meta.runId -cne $runId -or $meta.hostName -ine $hostName -or $meta.nonce -cne $nonce -or
     $meta.certificateSha256 -cne 'PIN_LITERAL' -or $meta.bundleSha256 -notmatch '^[a-f0-9]{64}$' -or
     [DateTimeOffset]::UtcNow -ge [DateTimeOffset]::Parse($meta.deadlineUtc)){throw 'Lab.ApiBaselineMetadata'}
  $metadataPath=Join-Path $folder 'task.json'
  if(Test-Path -LiteralPath $metadataPath){$old=Get-Content -LiteralPath $metadataPath -Raw|ConvertFrom-Json;if($old.nonce -cne $nonce -or $old.bundleSha256 -cne $meta.bundleSha256){throw 'Lab.ApiBaselineStageReplay'}}
  else {[IO.File]::WriteAllText($metadataPath,($meta|ConvertTo-Json -Compress))}
  $source=Join-Path $folder 'source.zip'
  $data=[Convert]::FromBase64String($Ciphertext)
  if($data.Length -gt 13500 -or $ChunkOffset -lt 0){throw 'Lab.ApiBaselineChunkSize'}
  $stream=[IO.File]::Open($source,[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::Write,[IO.FileShare]::None)
  try {if($stream.Length -ne $ChunkOffset){throw 'Lab.ApiBaselineOffset'};$stream.Position=$ChunkOffset;$stream.Write($data,0,$data.Length)}finally{$stream.Dispose()}
  Reply 'STAGED' @{offset=$ChunkOffset;length=$data.Length}
 } else {
  $t=AssertTask
  if($Action -ceq 'RUN'){
   $source=Join-Path $folder 'source.zip'
   if((Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -ine $t.bundleSha256){throw 'Lab.ApiBaselineBundleSha'}
   if(Test-Path -LiteralPath (Join-Path $folder 'bundle')){throw 'Lab.ApiBaselineRunReplay'}
   if($Ciphertext -notmatch '^[A-Za-z0-9+/]{680,684}={0,2}$'){throw 'Lab.ApiBaselineCipher'}
   [IO.File]::WriteAllText((Join-Path $folder 'credential-cipher.txt'),$Ciphertext)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
   $zip=[IO.Compression.ZipFile]::OpenRead($source)
   try { $entry=$zip.GetEntry('guest/Invoke-ApiBaselineAssessment.ps1');if(-not $entry){throw 'Lab.ApiBaselineGuestMissing'}
    $inputStream=$entry.Open();$target=[IO.File]::Create((Join-Path $folder 'child.ps1'))
    try{$inputStream.CopyTo($target)}finally{$target.Dispose();$inputStream.Dispose()}
   }finally{$zip.Dispose()}
   $readyUntil=[DateTimeOffset]::UtcNow.AddMinutes(10)
   while($true){
    $service=Get-Service -Name 'VeeamBackupRESTSvc' -ErrorAction SilentlyContinue
    if(-not $service -or $service.StartType -eq 'Disabled'){throw 'Lab.ApiBaselineRestServiceUnavailable'}
    if($service.Status -eq 'Running'){break}
    if([DateTimeOffset]::UtcNow -ge $readyUntil){throw 'Lab.ApiBaselineRestServiceTimeout'}
    Start-Sleep -Seconds 5
   }
    $exe='C:/mpvbrstage/pwsh/pwsh.exe';if(-not(Test-Path -LiteralPath $exe)){throw 'Lab.ApiBaselinePwshMissing'}
   $out=Join-Path $folder 'child.stdout.txt';$err=Join-Path $folder 'child.stderr.txt'
    $waitMs=[int][Math]::Min(1200000,([DateTimeOffset]::Parse($t.deadlineUtc)-[DateTimeOffset]::UtcNow).TotalMilliseconds-1800000)
    if($waitMs -le 0){throw 'Lab.ApiBaselineCleanupReserve'}
    $p=Start-Process -FilePath $exe -ArgumentList @('-NoProfile','-NonInteractive','-File',(Join-Path $folder 'child.ps1'),'-TaskFolder',$folder) -RedirectStandardOutput $out -RedirectStandardError $err -PassThru
    $null=$p.Handle
    try {if(-not $p.WaitForExit($waitMs)){throw 'Lab.ApiBaselineChildTimeout'};$p.Refresh();if($p.ExitCode -ne 0 -or -not(Test-Path -LiteralPath (Join-Path $folder 'completed.txt'))){throw 'Lab.ApiBaselineChildFailed'}}finally{if(-not $p.HasExited){& taskkill.exe /PID $p.Id /T /F *> $null;$null=$p.WaitForExit(30000)};$p.Dispose()}
   Reply 'READY' @{}
  } elseif($Action -ceq 'PULL'){
   if(-not(Test-Path -LiteralPath (Join-Path $folder 'completed.txt'))){throw 'Lab.ApiBaselineNotComplete'}
   $name=if($MetaBase64 -ceq 'receipt'){'receipt.json'}elseif($MetaBase64 -ceq 'report'){'report.html.gz'}else{throw 'Lab.ApiBaselinePullType'}
   $path=Join-Path $folder $name;$stream=[IO.File]::OpenRead($path)
   try {if($ChunkOffset -lt 0 -or $ChunkOffset -ge $stream.Length -or $stream.Length -gt 3000000){throw 'Lab.ApiBaselinePullOffset'}
    $length=[Math]::Min(1800,[int]($stream.Length-$ChunkOffset));$buf=[byte[]]::new($length);$stream.Position=$ChunkOffset
    $count=$stream.Read($buf,0,$length);if($count -ne $length){throw 'Lab.ApiBaselinePullShort'}
    Reply 'CHUNK' @{offset=$ChunkOffset;kind=$MetaBase64;length=$length;total=$stream.Length;chunkBase64=[Convert]::ToBase64String($buf)}
   }finally{$stream.Dispose()}
  } elseif($Action -ceq 'STATUS'){
   if(-not(Test-Path -LiteralPath (Join-Path $folder 'completed.txt'))){throw 'Lab.ApiBaselineNotComplete'}
   $receipt=Get-Content -LiteralPath (Join-Path $folder 'receipt.json') -Raw|ConvertFrom-Json
   $size=(Get-Item -LiteralPath (Join-Path $folder 'receipt.json')).Length
    Reply 'READY' @{receiptBytes=$size;gzipBytes=$receipt.gzipBytes;gzipSha256=$receipt.gzipSha256;htmlSha256=$receipt.htmlSha256;testCount=$receipt.testCount;templateSha256=$receipt.templateSha256;transport=$receipt.transport;receiptSha256=(Get-FileHash -LiteralPath (Join-Path $folder 'receipt.json') -Algorithm SHA256).Hash.ToLowerInvariant()}
  } else {throw 'Lab.ApiBaselineAction'}
 }
} catch { $code=if($_.Exception.Message -cmatch '^Lab\.[A-Za-z0-9.]{1,96}$'){$_.Exception.Message}else{'Lab.ApiBaselineGuestFailed'};Reply 'FAILED' @{code=$code;kind=$_.Exception.GetType().Name;line=$_.InvocationInfo.ScriptLineNumber};exit 1 }
'''.replace('TASK_LITERAL', task).replace('NONCE_LITERAL', nonce).replace('RUN_LITERAL', RUN).replace('HOST_LITERAL', HOST).replace('PIN_LITERAL', PIN)


class Azure:
    def __init__(self, folder, task, nonce, source):
        self.folder, self.task, self.nonce, self.source = folder, task, nonce, source
        self.resource = VBR + '/runCommands/mpvbr-api-' + task
        self.started = False
        self.created = False
        self.deadline = time.monotonic() + 7200
        self.observed_call_seconds = []

    def cli(self, args, timeout=90):
        env = dict(os.environ, AZURE_CORE_LOG_LEVEL='error', AZURE_LOGGING_LEVEL='error')
        args = list(args)
        if '--url' in args:
            index = args.index('--url') + 1
            if not args[index].startswith('/subscriptions/' + SUB + '/'):
                fail('AzureUrlScope')
            args[index] = 'https://management.azure.com' + args[index]
        try:
            proc = subprocess.run(['az', *args, '--only-show-errors', '-o', 'json'],
                                  capture_output=True, text=True, timeout=timeout, env=env)
        except subprocess.TimeoutExpired:
            fail('AzureTimeout')
        if proc.returncode:
            # CLI stderr/stdout may contain request bodies; never record either.
            fail('AzureCommandFailed')
        if not proc.stdout.strip():
            return {}  # ARM POST/DELETE may legitimately return HTTP 202/204 with no body.
        try:
            return json.loads(proc.stdout)
        except ValueError:
            fail('AzureResponseInvalid')

    def get(self, url):
        return self.cli(['rest', '--method', 'get', '--url', url], timeout=90)

    def require_new_command(self):
        inventory = self.get(VBR + '/runCommands?api-version=' + API)
        if not isinstance(inventory.get('value'), list) or len(inventory['value']) >= 20:
            fail('CommandInventoryLimit')
        url = 'https://management.azure.com' + self.resource + '?api-version=' + API
        try:
            proc = subprocess.run(['az', 'rest', '--method', 'get', '--url', url,
                                   '--only-show-errors', '-o', 'json'], capture_output=True,
                                  text=True, timeout=90,
                                  env=dict(os.environ, AZURE_CORE_LOG_LEVEL='error', AZURE_LOGGING_LEVEL='error'))
        except subprocess.TimeoutExpired:
            fail('CommandPreflightTimeout')
        # Never overwrite an existing managed command. Do not log CLI diagnostics.
        if proc.returncode == 0 or not re.search(r'\b(?:ResourceNotFound|NotFound|404)\b', proc.stderr):
            fail('CommandNameUnavailable')

    def vm(self, vm):
        result = self.get(vm + '?$expand=instanceView&api-version=' + API)
        if (result.get('id', '').lower() != vm.lower() or result.get('name', '').lower() != vm.rsplit('/', 1)[-1].lower() or
            result.get('tags', {}).get('Project') != 'mp.vbr' or result.get('tags', {}).get('RunId') != RUN or
            result.get('tags', {}).get('Owner') != 'UserApprovedLab' or
            result.get('tags', {}).get('Retention') != 'DeallocatedIndefinitely'):
            fail('VmOwnership')
        statuses = result.get('properties', {}).get('instanceView', {}).get('statuses', [])
        return next((x.get('code') for x in statuses if x.get('code', '').startswith('PowerState/')), None)

    def action(self, name, *, offset=0, meta='', cipher='', budget=5400):
        started_at = time.monotonic()
        if name != 'CLEAN' and time.monotonic() > self.deadline - 1800:
            fail('CleanupReserve')
        remaining = int(self.deadline - time.monotonic() - (0 if name == 'CLEAN' else 1800)) if math.isfinite(self.deadline) else budget+120
        budget = min(budget, remaining, 5400 if name == 'RUN' else 180)
        if budget <= 0:
            fail('CleanupReserve')
        payload = {'location': LOCATION, 'properties': {'source': {'script': self.source},
                   'asyncExecution': False, 'timeoutInSeconds': budget,
                   'parameters': [{'name': 'Action', 'value': name},
                                  {'name': 'ChunkOffset', 'value': str(offset)},
                                   {'name': 'MetaBase64', 'value': meta or 'none'}],
                   'protectedParameters': [{'name': 'Ciphertext', 'value': cipher or 'none'}]}}
        path = self.folder / ('request-' + uuid.uuid4().hex + '.json')
        secure_write(path, json.dumps(payload, separators=(',', ':')).encode())
        try:
            self.created = True  # A timed-out PUT may have created the resource.
            self.cli(['rest', '--method', 'put', '--url', self.resource + '?api-version=' + API,
                      '--body', '@' + str(path)], timeout=min(budget + 120, remaining))
        finally:
            path.unlink(missing_ok=True)
        until = min(self.deadline - (0 if name == 'CLEAN' else 1800), time.monotonic() + budget + 120)
        while time.monotonic() < until:
            result = self.get(self.resource + '?$expand=instanceView&api-version=' + API)
            props = result.get('properties', {})
            if result.get('id', '').lower() != self.resource.lower() or props.get('source', {}).get('script') != self.source:
                fail('CommandSourceMismatch')
            state = props.get('provisioningState')
            if state in ('Failed', 'Canceled'):
                fail('CommandFailed')
            view = props.get('instanceView', {})
            if state == 'Succeeded' and view.get('executionState') in ('Succeeded', 'Failed'):
                if view.get('executionState') != 'Succeeded' or view.get('exitCode') != 0:
                    try:
                        detail=json.loads(view.get('output','').strip().splitlines()[-1])
                        identity(detail,self.task,name,offset if name in ('STAGE','PULL') else None)
                        code=detail.get('code','')
                        if re.fullmatch(r'Lab\.[A-Za-z0-9.]{1,96}',code):
                            secure_write(self.folder/('failure-'+uuid.uuid4().hex+'.json'),json.dumps({'action':name,'code':code,'line':detail.get('line')}).encode())
                    except (ValueError,IndexError,RuntimeError):
                        pass
                    fail('GuestCommandFailed')
                output = view.get('output', '')
                if len(output) > 8192:
                    fail('OutputOverflow')
                try:
                    record = json.loads(output.strip().splitlines()[-1])
                except (ValueError, IndexError):
                    fail('GuestOutputInvalid')
                identity(record, self.task, name, offset if name in ('STAGE', 'PULL') else None)
                if record.get('state') == 'FAILED':
                    fail('GuestCommandFailed')
                self.observed_call_seconds.append(time.monotonic() - started_at)
                return record
            time.sleep(5)
        fail('CommandTimeout')

    def retire(self):
        if not self.created:
            return
        record = self.get(self.resource + '?$expand=instanceView&api-version=' + API)
        if (record.get('id', '').lower() != self.resource.lower() or
             record.get('properties', {}).get('source', {}).get('script') != self.source or
             record.get('properties', {}).get('provisioningState') not in ('Succeeded', 'Failed', 'Canceled') or
             record.get('properties', {}).get('instanceView', {}).get('executionState') not in ('Succeeded', 'Failed', 'Canceled', 'TimedOut')):
            fail('CommandRetirementUnverified')
        self.cli(['rest', '--method', 'delete', '--url', self.resource + '?api-version=' + API])

    def power(self, operation):
        if operation == 'deallocate':
            self.vm(VBR)
            self.vm(AGENT)
        if operation == 'start':
            self.started = True  # A timed-out POST may still have started the owned VM.
        self.cli(['rest', '--method', 'post', '--url', VBR + '/' + operation + '?api-version=' + API,
                  '--body', '{}'], timeout=300)

    def await_power(self, target, seconds=600):
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            if self.vm(VBR) == target and self.vm(AGENT) == 'PowerState/deallocated':
                return
            time.sleep(10)
        fail('PowerStateUnverified')


def pull(azure, task, kind, total, digest):
    if type(total) is not int or not 0 < total <= 3_000_000 or not re.fullmatch('[0-9a-f]{64}', digest):
        fail('TransferSize')
    if (total + PULL - 1) // PULL > 1500 or time.monotonic() + ((total + PULL - 1) // PULL) * 20 > azure.deadline - 1800:
        fail('TransferBudget')
    data = bytearray()
    while len(data) < total:
        offset = len(data)
        data.extend(consume_chunk(azure.action('PULL', offset=offset, meta=kind), task, offset, total, kind))
    if sha(data) != digest:
        fail('TransferChecksum')
    return bytes(data)


def launch(args, azure_factory=Azure):
    if not args.start_only_vbr or not args.supervised_waiver or not args.authorized_user:
        fail('ExplicitAuthorizationRequired')
    if args.credential is None:
        fail('CredentialRequired')
    task, nonce = uuid.uuid4().hex[:16], uuid.uuid4().hex
    folder = PRIVATE / ('api-baseline-' + dt.datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ') + '-' + task)
    folder.mkdir(mode=0o700, parents=True)
    source = source_script(task, nonce)
    az = azure_factory(folder, task, nonce, source)
    deadline = dt.datetime.now(UTC) + dt.timedelta(hours=2)
    completion_only=getattr(args,'completion_only',False)
    if completion_only:
        deadline=dt.datetime.max.replace(tzinfo=UTC)
        az.deadline=float('inf')
    inherited=getattr(args,'deadline_utc',None)
    if inherited:
        approved=dt.datetime.fromisoformat(inherited)
        if approved.tzinfo is None or approved > deadline or approved <= dt.datetime.now(UTC)+dt.timedelta(minutes=30):
            fail('ApprovedDeadlineInvalid')
        deadline=approved
        az.deadline=time.monotonic()+(deadline-dt.datetime.now(UTC)).total_seconds()
    authorization = {'runId': RUN, 'taskId': task, 'sourceVmId': VBR, 'agentVmId': AGENT,
                     'authorizedUser': args.authorized_user, 'startOnlyVbr': True,
                      'supervisedNoIndependentTimerWaiver': True,
                      'completionDrivenDeallocation':completion_only,
                     'risk': 'SIGKILL, controller crash, or supervisor loss may leave VBR running',
                     'approvedUtc': dt.datetime.now(UTC).isoformat(), 'deadlineUtc': deadline.isoformat(),
                     'recovery': 'Verify exact IDs and tags; deallocate ONLY ' + VBR}
    secure_write(folder / 'authorization.json', json.dumps(authorization).encode())
    problems = []
    key_attempted = False
    try:
        bundle = bundle_bytes()
        template_digest=validate_template(args.html_template)
        estimate = getattr(args, 'estimated_report_bytes', None)
        if type(estimate) is not int or not 0 < estimate <= 3_000_000:
            fail('ReportEstimateRequired')
        expected_calls = (len(bundle) + 13499) // 13500 + (estimate + PULL - 1) // PULL + 8
        if not completion_only and expected_calls * 20 + 600 + 1800 + 1800 > 7200:
            fail('EstimatedTransferBudget')
        catalog = json.loads((ROOT / 'pack/catalog/coverage.json').read_text())
        expected = [row['TestId'] for row in catalog['Controls']]
        skipped = [row['TestId'] for row in catalog['Controls'] if row.get('Execution') == 'AlwaysSkipped']
        if len(bundle) // 13500 + 120 > 180:  # reserve time for bounded managed-command round trips
            fail('StageBudget')
        user, password = read_approved_credential(args.credential)
        if len((user + '\n' + password).encode('utf-8')) > 446:
            fail('OaepPayloadTooLong')
        if az.vm(VBR) != 'PowerState/deallocated' or az.vm(AGENT) != 'PowerState/deallocated':
            fail('InitialPowerState')
        az.require_new_command()
        meta = dict(taskId=task, runId=RUN, hostName=HOST, nonce=nonce,
                    bundleSha256=sha(bundle), certificateSha256=PIN, deadlineUtc=deadline.isoformat())
        secure_write(folder / 'task-metadata.json', json.dumps(meta).encode())
        az.power('start')
        az.await_power('PowerState/running')
        key_attempted = True
        key = validate_key(az.action('KEY'), task, nonce)
        ciphertext = encrypt_credential(args.credential, key)
        encoded = base64.b64encode(bundle).decode()
        metadata = base64.b64encode(json.dumps(meta).encode()).decode()
        offset = 0
        for at in range(0, len(encoded), CHUNK):
            fragment = encoded[at:at + CHUNK]
            # Base64 independently encoded segments: byte offset, not encoded offset.
            piece = base64.b64decode(fragment)
            response = az.action('STAGE', offset=offset, meta=metadata, cipher=fragment)
            if response.get('length') != len(piece) or response.get('state') != 'STAGED':
                fail('StageReplay')
            offset += len(piece)
        if offset != len(bundle):
            fail('StageIncomplete')
        slowest = max([20, *getattr(az, 'observed_call_seconds', [])])
        remaining_calls = (estimate + PULL - 1) // PULL + 8
        if time.monotonic() + 1800 + remaining_calls * slowest > az.deadline - 1800:
            fail('ObservedTransferBudget')
        if az.action('RUN', cipher=ciphertext).get('state') != 'READY':
            fail('RunFailed')
        status = az.action('STATUS')
        if status.get('state') != 'READY' or status.get('testCount') != len(expected):
            fail('InventoryMismatch')
        if status.get('templateSha256') != template_digest:
            fail('ReportTemplateMismatch')
        receipt_bytes = pull(az, task, 'receipt', status.get('receiptBytes'), status.get('receiptSha256'))
        receipt = json.loads(receipt_bytes)
        if (receipt.get('taskId') != task or receipt.get('runId') != RUN or receipt.get('hostName', '').lower() != HOST or
            receipt.get('testCount') != len(expected) or receipt.get('skippedCount') != len(skipped) or receipt.get('engine') != '3.0.0' or
            receipt.get('certificateBypass') is not False or receipt.get('analyzerStarted') is not False or
            receipt.get('backupOrRestoreCommandsIssued') is not False or
            len(receipt.get('outcomes', [])) != len(expected)):
            fail('ReceiptInvalid')
        matrix = receipt['outcomes']
        ids = [row.get('Id') for row in matrix if isinstance(row, dict)]
        if len(ids) != len(expected) or len(set(ids)) != len(expected) or set(ids) != set(expected):
            fail('ReceiptInventory')
        for row in matrix:
            if row['Id'] in skipped:
                if row.get('Result') != 'Skipped':
                    fail('PlaceholderExecuted')
            elif row.get('Result') not in (('Failed', 'Investigate', 'Error', 'Skipped') if row['Id'] == 'MP.VBR.2011' else ('Passed', 'Failed', 'Investigate', 'Error')):
                fail('ActiveTestNotAssessed')
        archive = pull(az, task, 'report', status.get('gzipBytes'), status.get('gzipSha256'))
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(archive)) as stream:
                 transport_data = stream.read(10_000_001)
        except (OSError, EOFError):
            fail('ReportCorrupt')
        if len(transport_data) > 10_000_000 or status.get('transport') != 'EmbeddedData':
            fail('ReportTransportInvalid')
        html = reconstruct_report(transport_data, args.html_template, status.get('templateSha256'))
        if (len(html) > 10_000_000 or sha(html) != status.get('htmlSha256') or
            sha(html) != receipt.get('htmlSha256') or sha(archive) != receipt.get('gzipSha256') or
            len(archive) != receipt.get('gzipBytes')):
            fail('ReportChecksum')
        # No newly created plaintext credential file; avoid publishing matching secrets in reports.
        password_text = read_approved_credential(args.credential)[1]
        dataset = report_json_bytes(html)
        utf16=password_text.encode('utf-16-be')
        escaped_unicode=''.join('\\u'+utf16[i:i+2].hex() for i in range(0,len(utf16),2))
        escaped_unicode_upper=''.join('\\u'+utf16[i:i+2].hex().upper() for i in range(0,len(utf16),2))
        variants={password_text.encode(),json.dumps(password_text,ensure_ascii=True)[1:-1].encode(),
                  html_escape.escape(password_text,quote=True).encode(),escaped_unicode.encode(),escaped_unicode_upper.encode()}
        if any(secret in content for secret in variants for content in (html,receipt_bytes,dataset)):
            fail('SecretInReport')
        dataset_rows = json.loads(dataset).get('Tests', [])
        if {row.get('Id'): row.get('Result') for row in dataset_rows} != {row['Id']: row['Result'] for row in matrix}:
            fail('ReportDatasetInventory')
        secure_write(folder / 'receipt.json', receipt_bytes)
        secure_write(folder / 'report.html.gz', archive)
        secure_write(folder / 'review-report.html', html)
        secure_write(folder / 'review-report.json', dataset)
        tool_report = ROOT / '.tools/api-baseline-e2e' / task / 'review-report.html'
        if tool_report.is_symlink():
            fail('ReportTargetSymlink')
        tool_report.parent.mkdir(parents=True, mode=0o700, exist_ok=False)
        temp = tool_report.with_name('.review-report-' + task + '.html')
        secure_write(temp, html)
        os.replace(temp, tool_report)
        secure_write(tool_report.with_suffix('.json'), dataset)
        return folder
    finally:
        ignored = {}
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            ignored[sig] = signal.signal(sig, signal.SIG_IGN)
        if key_attempted:
            try:
                result = az.action('CLEAN', budget=180)
                if result.get('secretsAbsent') is not True:
                    fail('CleanupUnverified')
            except Exception:
                problems.append('GuestSecretCleanupUnverified')
        try:
            az.retire()
        except Exception:
            problems.append('CommandRetirementUnverified')
        if az.started:
            deallocated = False
            for _ in range(2):
                try:
                    az.power('deallocate')
                    az.await_power('PowerState/deallocated', seconds=450)
                    deallocated = True
                    break
                except Exception:
                    continue
            if not deallocated:
                problems.append('VbrDeallocationUnverified')
        secure_write(folder / 'completion.json', json.dumps({'taskId': task, 'issues': problems,
                     'pythonAndDotNetStringsNotFullyWipable': True, 'deallocationVerified': az.started and 'VbrDeallocationUnverified' not in problems,
                      'agentNeverStarted': True}).encode())
        for sig, handler in ignored.items():
            signal.signal(sig, handler)
        if problems:
            fail('.'.join(problems))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--credential', type=Path, help='Existing approved private JSON with username/password')
    parser.add_argument('--lab-manifest', type=Path, required=True, help='Private approved retained-lab manifest; coordinates are never embedded in source')
    parser.add_argument('--authorized-user', help='Explicit approving user identity')
    parser.add_argument('--start-only-vbr', action='store_true')
    parser.add_argument('--supervised-waiver', action='store_true')
    parser.add_argument('--estimated-report-bytes', type=int, help='Measured gzip size of the embedded native dataset payload with headroom, not the full HTML; required before VM start')
    parser.add_argument('--html-template', type=Path, required=True, help='Locally validated native Maester HTML template; host checksum must match')
    parser.add_argument('--deadline-utc', help='For a retry, retain the original approved operating-window deadline; never extend it')
    parser.add_argument('--completion-only',action='store_true',help='Explicit user approval of completion-driven deallocation with no global wall-clock deadline; per-operation and child timeouts remain bounded')
    args = parser.parse_args(argv)
    configure_lab(args.lab_manifest)
    old = {}
    def cancel(signum, frame):
        fail('ControllerCancelled')
    for sig in (signal.SIGTERM, signal.SIGHUP):
        old[sig] = signal.signal(sig, cancel)
    try:
        result = launch(args)
    finally:
        for sig, handler in old.items():
            signal.signal(sig, handler)
    print('Private qualification completed for task:', result.name.rsplit('-',1)[-1])


if __name__ == '__main__':
    main()
