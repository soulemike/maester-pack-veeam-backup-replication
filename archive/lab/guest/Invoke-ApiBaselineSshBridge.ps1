param([Parameter(Mandatory)][string]$TaskFolder)
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
function StopLab($code){throw ('Lab.ApiSsh.'+$code)}
function Digest($path){(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()}
function CheckOwner {
    $owner=Get-Content -LiteralPath 'C:/mpvbrstage/owner.json' -Raw|ConvertFrom-Json
    if($owner.RunId -cne $task.runId -or $owner.Purpose -cne 'Vbr' -or $env:COMPUTERNAME -ine $task.hostName){StopLab 'Owner'}
    $who=[Security.Principal.WindowsIdentity]::GetCurrent()
    $principal=[Security.Principal.WindowsPrincipal]::new($who)
    if(-not $principal.IsInRole([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')) -or
       $who.Name -ine ($env:COMPUTERNAME+'\opvbradmin')){StopLab 'Token'}
    if(($env:SSH_CLIENT -split '\s+')[0] -cne $task.controllerIp){StopLab 'SourceIp'}
    $j=Get-Content -LiteralPath (Join-Path $TaskFolder 'journal.json') -Raw|ConvertFrom-Json
    if($j.taskId -cne $task.taskId -or $j.nonce -cne $task.nonce -or $j.state -cne 'OPEN'){StopLab 'Journal'}
}
$rsa=$null;$secure=$null;$credential=$null;$clear=$null;$zip=$null;$analyzerQuiesced=$false;$analyzerName=$null;$analyzerRestoreFailure=$false
try{
    if($TaskFolder -cnotmatch '^C:[/\\]mpvbrstage[/\\]api-baseline-[a-f0-9]{16}$'){StopLab 'TaskPath'}
    $task=Get-Content -LiteralPath (Join-Path $TaskFolder 'task.json') -Raw|ConvertFrom-Json
    $operation=if($task.operation){$task.operation}else{'Assessment'}
    if($operation -cnotin @('Assessment','UpgradePrecheck','UpgradeExecution','IdentityValidation') -or ($operation -ceq 'UpgradePrecheck' -and $task.authorizeUpgradePrecheck -ne $true) -or
        ($operation -ceq 'IdentityValidation' -and $task.authorizeApplicationValidation -ne $true) -or
        ($operation -ceq 'UpgradeExecution' -and ($task.authorizeUpgrade -ne $true -or $task.acceptIrreversibleUpgrade -ne $true -or $task.authorizeAnalyzerQuiescence -ne $true))){StopLab 'OperationAuthorization'}
    if($task.taskId -cnotmatch '^[a-f0-9]{16}$' -or $task.nonce -cnotmatch '^[a-f0-9]{32}$' -or
        $TaskFolder.Replace('\','/') -cne ('C:/mpvbrstage/api-baseline-'+$task.taskId) -or
        $task.bundleSha256 -cnotmatch '^[a-f0-9]{64}$' -or $task.childSha256 -cnotmatch '^[a-f0-9]{64}$' -or
        $task.bridgeSha256 -cnotmatch '^[a-f0-9]{64}$'){StopLab 'Metadata'}
    if($operation -ceq 'Assessment' -and ($task.expectedVbrId -isnot [string] -or
        $task.expectedVbrId -cnotmatch '^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$')){StopLab 'ExpectedVbrId'}
    CheckOwner
    # Completion-driven lifecycle is supervised; the controller bounds this SSH process.
    $bridge=Join-Path $TaskFolder 'bridge.ps1';$child=Join-Path $TaskFolder 'child.ps1';$source=Join-Path $TaskFolder 'source.zip'
    if((Digest $bridge) -cne $task.bridgeSha256 -or (Digest $child) -cne $task.childSha256 -or
       (Digest $source) -cne $task.bundleSha256){StopLab 'StageHash'}
    Add-Type -AssemblyName System.IO.Compression.ZipFile
    $zip=[IO.Compression.ZipFile]::OpenRead($source)
    $entry=$zip.GetEntry('module-hashes.json')
    if(-not $entry -or $entry.Length -gt 300000){StopLab 'PinInventory'}
    $stream=$entry.Open();$reader=[IO.StreamReader]::new($stream)
    try{$pins=$reader.ReadToEnd()|ConvertFrom-Json -AsHashtable}finally{$reader.Dispose();$stream.Dispose()}
    $coverageEntry=$zip.GetEntry('pack/catalog/coverage.json')
    if(-not $coverageEntry -or $coverageEntry.Length -gt 1000000){StopLab 'TestInventory'}
    $coverageStream=$coverageEntry.Open();$coverageReader=[IO.StreamReader]::new($coverageStream)
    try{$coverage=$coverageReader.ReadToEnd()|ConvertFrom-Json}finally{$coverageReader.Dispose();$coverageStream.Dispose()}
    $expectedIds=@($coverage.Controls.TestId)
    $placeholderIds=@($coverage.Controls|Where-Object Execution -CEQ 'AlwaysSkipped'|ForEach-Object TestId)
    $sourceIds=@($zip.Entries|Where-Object{$_.FullName -cmatch '^pack/tests/Test\.MP\.VBR\.[0-9]{4}\.ps1$'}|ForEach-Object{$_.Name.Substring('Test.'.Length,$_.Name.Length-'Test.'.Length-'.ps1'.Length)})
    if($expectedIds.Count -lt 35 -or $expectedIds.Count -ne $sourceIds.Count -or
        @($expectedIds|Select-Object -Unique).Count -ne $expectedIds.Count -or
        @($sourceIds|Select-Object -Unique).Count -ne $sourceIds.Count -or
        @($sourceIds|Where-Object{$_ -cnotin $expectedIds}).Count -or
        $placeholderIds.Count -ne 7){StopLab 'TestInventory'}
    if($operation -ceq 'Assessment' -and $task.includeEnvironmentSummary -is [bool] -and $task.includeEnvironmentSummary){
        if(-not $zip.GetEntry('pack/tests/inventory/Test.MP.VBR.0001.ps1')){StopLab 'TestInventory'}
        $expectedIds+='MP.VBR.0001'
        $placeholderIds+='MP.VBR.0001'
    }
    if($pins.Count -lt 3 -or $pins.Count -gt 3000){StopLab 'PinInventory'}
    $matched=$false
    foreach($dir in @(Get-ChildItem -LiteralPath 'C:/mpvbrstage' -Directory -Filter 'retained-*')){
        if($dir.Name -cnotmatch '^retained-[a-f0-9]{8}$'){continue}
        $root=Join-Path $dir.FullName 'modules';$ok=$true
        foreach($relative in $pins.Keys){
            if($relative -cnotmatch '^(Maester|Pester|Microsoft\.Graph\.Authentication)/[A-Za-z0-9_.+/-]+$' -or $relative.Contains('..') -or
                $pins[$relative] -cnotmatch '^[a-f0-9]{64}$'){StopLab 'PinInventory'}
            $path=Join-Path $root $relative
            if(-not(Test-Path -LiteralPath $path -PathType Leaf) -or (Digest $path) -cne $pins[$relative]){$ok=$false;break}
        }
        if($ok){$matched=$true;break}
    }
    if(-not $matched){StopLab 'PinnedModules'}
    $servicePreparation=[collections.generic.List[object]]::new()
    if($task.authorizeVeeamServices -eq $true){
        foreach($name in @('VeeamBackupSvc','VeeamBackupRESTSvc')){
            $service=Get-Service -Name $name -ErrorAction Stop
            $initial=[string]$service.Status;$startIssued=$service.Status -eq 'Stopped'
            if($service.StartType -eq 'Disabled'){StopLab 'VeeamServiceDisabled'}
            if($service.Status -eq 'Stopped'){Start-Service -Name $name -ErrorAction Stop}
            elseif($service.Status -notin @('Running','StartPending')){StopLab 'VeeamServiceState'}
            $service.WaitForStatus('Running',[timespan]::FromMinutes(3))
            $servicePreparation.Add([pscustomobject]@{Name=$name;InitialState=$initial;FinalState=[string]$service.Status;StartIssued=$startIssued})
        }
    }
    [IO.File]::WriteAllText((Join-Path $TaskFolder 'service-preparation.json'),(@{taskId=$task.taskId;runId=$task.runId;nonce=$task.nonce;authorized=($task.authorizeVeeamServices -eq $true);services=$servicePreparation.ToArray()}|ConvertTo-Json -Depth 5 -Compress))
    if($task.authorizeAnalyzerQuiescence -eq $true){
        if($operation -cnotin @('UpgradePrecheck','UpgradeExecution')){StopLab 'AnalyzerOperationScope'}
        $matches=@(Get-CimInstance Win32_Service|Where-Object {$_.Name -ceq 'VeeamDataAnalyzerSvc' -or $_.DisplayName -ceq 'Veeam Data Analyzer Service'})
        if($matches.Count -ne 1){StopLab 'AnalyzerServiceIdentity'}
        $analyzer=$matches[0];$pathMatch=[regex]::Match($analyzer.PathName,'^\s*"([^"]+\.exe)"|^\s*(\S+\.exe)(?:\s|$)')
        if(-not $pathMatch.Success){StopLab 'AnalyzerBinaryIdentity'}
        $binary=if($pathMatch.Groups[1].Success){$pathMatch.Groups[1].Value}else{$pathMatch.Groups[2].Value}
        if(-not $binary.StartsWith('C:\Program Files\Veeam\',[StringComparison]::OrdinalIgnoreCase)){StopLab 'AnalyzerBinaryIdentity'}
        $signature=Get-AuthenticodeSignature -LiteralPath $binary
        if($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=Veeam'){StopLab 'AnalyzerBinarySignature'}
        $analyzerName=$analyzer.Name;$service=Get-Service -Name $analyzerName
        $quiescence=@{taskId=$task.taskId;runId=$task.runId;nonce=$task.nonce;name=$analyzerName;initialState=[string]$service.Status;startType=[string]$service.StartType;stopIssued=$false;restored=$false}
        [IO.File]::WriteAllText((Join-Path $TaskFolder 'analyzer-quiescence.json'),($quiescence|ConvertTo-Json -Compress))
        if($service.Status -notin @('Running','Stopped')){StopLab 'AnalyzerServiceState'}
    }
    $pin=Get-Content -LiteralPath 'C:/mpvbrlab/sdk-trust.json' -Raw|ConvertFrom-Json
    $seed=Get-Content -LiteralPath 'C:/mpvbrlab/seed.json' -Raw|ConvertFrom-Json
    if($pin.RunId -cne $task.runId -or $seed.RunId -cne $task.runId -or
        $pin.CertificateSha256 -ine $task.certificateSha256){StopLab 'Trust'}
    $cert=Get-Item -LiteralPath ('Cert:/LocalMachine/Root/'+$pin.Thumbprint)
    if([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($cert.RawData)).ToLowerInvariant() -cne $task.certificateSha256){StopLab 'Trust'}
    $origin=[uri]$seed.ServerUri
    if(-not $origin.IsAbsoluteUri -or $origin.Scheme -cne 'https' -or $origin.Host -ine $env:COMPUTERNAME -or
       $origin.Port -notin @(443,9419) -or $origin.AbsolutePath -cne '/' -or $origin.Query -or $origin.Fragment -or $origin.UserInfo){StopLab 'Origin'}
    $journalPath=Join-Path $TaskFolder 'journal.json'
    $journal=Get-Content -LiteralPath $journalPath -Raw|ConvertFrom-Json
    $journal.bridgePid=$PID;$journal.bridgeStartedUtc=(Get-CimInstance Win32_Process -Filter ('ProcessId='+$PID)).CreationDate.ToUniversalTime().ToString('o');$journal.bridgePath=$bridge
    [IO.File]::WriteAllText($journalPath,($journal|ConvertTo-Json -Compress))
    $rsa=[Security.Cryptography.RSA]::Create(4096)
    $pub=$rsa.ExportParameters($false)
    [Console]::Out.WriteLine((@{action='KEY';taskId=$task.taskId;runId=$task.runId;hostName=$env:COMPUTERNAME;nonce=$task.nonce;
            clientIp=$task.controllerIp;modulus=[Convert]::ToBase64String($pub.Modulus);exponent=[Convert]::ToBase64String($pub.Exponent)}|ConvertTo-Json -Compress))
    [Console]::Out.Flush()
    $wait=[Console]::In.ReadLineAsync()
    if(-not $wait.Wait([timespan]::FromSeconds(30))){StopLab 'CipherTimeout'}
    $line=$wait.GetAwaiter().GetResult()
    if($line -cnotmatch '^[A-Za-z0-9+/]{680,684}={0,2}$'){StopLab 'CipherFormat'}
    $cipher=[Convert]::FromBase64String($line)
    if($cipher.Length -ne 512){StopLab 'CipherLength'}
    $clear=$rsa.Decrypt($cipher,[Security.Cryptography.RSAEncryptionPadding]::OaepSHA256)
    $rsa.Dispose();$rsa=$null
    if($clear.Length -gt 446){StopLab 'PlainLength'}
    $parts=[Text.Encoding]::UTF8.GetString($clear).Split([char[]]@([char]10),2,[StringSplitOptions]::None)
    [Array]::Clear($clear,0,$clear.Length);$clear=$null
    if($parts.Count -ne 2 -or $parts[0] -ine ($env:COMPUTERNAME+'\opvbradmin') -or -not $parts[1]){StopLab 'CredentialScope'}
    $secure=[Security.SecureString]::new();foreach($character in $parts[1].ToCharArray()){$secure.AppendChar($character)}
    $secure.MakeReadOnly();$credential=[pscredential]::new($parts[0],$secure);$parts=$null
    $journal.state='RUNNING';[IO.File]::WriteAllText($journalPath,($journal|ConvertTo-Json -Compress))
    # Same process: no secret in child argv, environment or disk. SSH process timeout is enforced by controller.
    $global:LASTEXITCODE=0
    & $child -TaskFolder $TaskFolder -AssessmentCredential $credential
    if($LASTEXITCODE -ne 0 -or -not(Test-Path -LiteralPath (Join-Path $TaskFolder 'completed.txt'))){StopLab 'ChildFailed'}
    if($operation -cin @('UpgradePrecheck','UpgradeExecution','IdentityValidation')){
        $receiptPath=Join-Path $TaskFolder 'maintenance-receipt.json'
        $maintenance=Get-Content -LiteralPath $receiptPath -Raw|ConvertFrom-Json
        $allowedStates=if($operation -ceq 'UpgradeExecution'){@('BLOCKED','PENDING','FAILED','SUCCEEDED','REBOOT_REQUIRED')}elseif($operation -ceq 'IdentityValidation'){@('COMPLETED','FAILED')}else{@('READY','BLOCKED')}
        if($maintenance.taskId -cne $task.taskId -or $maintenance.runId -cne $task.runId -or $maintenance.nonce -cne $task.nonce -or $maintenance.operation -cne $operation -or $maintenance.state -cnotin $allowedStates){StopLab 'MaintenanceReceipt'}
        $status=@{action='RESULT';taskId=$task.taskId;runId=$task.runId;hostName=$env:COMPUTERNAME;nonce=$task.nonce;operation=$operation;receiptSha256=(Digest $receiptPath)}
        [IO.File]::WriteAllText((Join-Path $TaskFolder 'ssh-receipt.json'),($status|ConvertTo-Json -Compress))
        [Console]::Out.WriteLine(($status|ConvertTo-Json -Compress));[Console]::Out.Flush()
        return
    }
    $receipt=Get-Content -LiteralPath (Join-Path $TaskFolder 'receipt.json') -Raw|ConvertFrom-Json
    if($receipt.taskId -cne $task.taskId -or $receipt.runId -cne $task.runId -or $receipt.testCount -ne $expectedIds.Count -or $receipt.skippedCount -ne $placeholderIds.Count){StopLab 'Receipt'}
    $reports=Join-Path $TaskFolder 'reports'
    $html=@(Get-ChildItem -LiteralPath $reports -File -Filter 'TestResults-*.html')
    $json=@(Get-ChildItem -LiteralPath $reports -File -Filter 'TestResults-*.json')
    if($html.Count -ne 1 -or $json.Count -ne 1 -or $html[0].Length -gt 10000000 -or $json[0].Length -gt 10000000){StopLab 'NativeReport'}
    $status=@{action='RESULT';taskId=$task.taskId;runId=$task.runId;hostName=$env:COMPUTERNAME;nonce=$task.nonce;
        htmlName=$html[0].Name;jsonName=$json[0].Name;htmlSha256=(Digest $html[0].FullName);jsonSha256=(Digest $json[0].FullName);
        receiptSha256=(Digest (Join-Path $TaskFolder 'receipt.json'));testCount=$expectedIds.Count;skippedCount=$placeholderIds.Count}
    [IO.File]::WriteAllText((Join-Path $TaskFolder 'ssh-receipt.json'),($status|ConvertTo-Json -Compress))
    [Console]::Out.WriteLine(($status|ConvertTo-Json -Compress));[Console]::Out.Flush()
}catch{
    $code=if($_.Exception.Message -cmatch '^Lab\.ApiSsh\.[A-Za-z0-9.]+$'){$_.Exception.Message}else{'Lab.ApiSsh.BridgeFailed'}
    [Console]::Error.WriteLine($code);exit 1
}finally{
    if($task -and $task.authorizeAnalyzerQuiescence -eq $true){
        try{
            $path=Join-Path $TaskFolder 'analyzer-quiescence.json'
            if([IO.File]::Exists($path)){
                $observed=Get-Content -LiteralPath $path -Raw|ConvertFrom-Json
                if($observed.taskId -cne $task.taskId -or $observed.runId -cne $task.runId -or $observed.nonce -cne $task.nonce -or $observed.name -cne $analyzerName){StopLab 'AnalyzerRestoreIdentity'}
                if($observed.stopIssued -eq $true -and $observed.initialState -ceq 'Running'){$analyzerQuiesced=$true;$quiescence=$observed}
            }
        }catch{$analyzerRestoreFailure=$true}
    }
    $restorePermitted=$true
    if($task -and $task.operation -ceq 'UpgradeExecution'){
        $restorePermitted=$false
        try{
            $terminal=Get-Content -LiteralPath (Join-Path $TaskFolder 'maintenance-receipt.json') -Raw|ConvertFrom-Json
            $restorePermitted=$terminal.operation -ceq 'UpgradeExecution' -and $terminal.taskId -ceq $task.taskId -and $terminal.nonce -ceq $task.nonce -and $terminal.terminalSafeToDeallocate -eq $true
            if($restorePermitted -and $terminal.state -ceq 'REBOOT_REQUIRED'){
                $restorePermitted=$false
                $quiescence|Add-Member -NotePropertyName restoreDeferred -NotePropertyValue 'RequiredReboot' -Force
                [IO.File]::WriteAllText((Join-Path $TaskFolder 'analyzer-quiescence.json'),($quiescence|ConvertTo-Json -Compress))
            }
        }catch{}
    }
    if($analyzerQuiesced -and $restorePermitted){
        try{
            Start-Service -Name $analyzerName -ErrorAction Stop
            (Get-Service -Name $analyzerName).WaitForStatus('Running',[timespan]::FromSeconds(90))
            $quiescence.restored=$true
            [IO.File]::WriteAllText((Join-Path $TaskFolder 'analyzer-quiescence.json'),($quiescence|ConvertTo-Json -Compress))
        }catch{[Console]::Error.WriteLine('Lab.ApiSsh.AnalyzerRestoreUnverified');$analyzerRestoreFailure=$true}
    }
    if($clear){[Array]::Clear($clear,0,$clear.Length)}
    if($rsa){$rsa.Dispose()};if($zip){$zip.Dispose()}
    $credential=$null
    if($secure){$secure.Dispose()}
    if($analyzerRestoreFailure){exit 1}
}
