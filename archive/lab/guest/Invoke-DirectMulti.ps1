# Short, explicit SSH workflow. Existing installation and original backup are reused.
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$config=Get-Content C:/mpvbrstage/guest-config.json -Raw|ConvertFrom-Json
$owner=Get-Content C:/mpvbrstage/owner.json -Raw|ConvertFrom-Json
if($owner.RunId -cne $config.runId -or $owner.Purpose -cne 'Vbr' -or $env:COMPUTERNAME -ine ('mpvbr-s'+$config.suffix) -or
   $config.directMultiAuthorized -isnot [bool] -or -not $config.directMultiAuthorized){throw 'Lab.DirectOwnerMismatch'}
$deadline=([datetime]$config.testDeadlineUtc).ToUniversalTime()
if([datetime]::UtcNow -ge $deadline){throw 'Lab.DirectDeadline'}
$attempt=$config.attemptId
if([string]$attempt -cnotmatch '^[a-f0-9]{8}$'){throw 'Lab.DirectAttemptInvalid'}
$export='C:/mpvbrstage/direct-export-'+$attempt
if(Test-Path $export){throw 'Lab.DirectReplay'}
New-Item $export -ItemType Directory|Out-Null
$complete=$false;$envResult=-1;$scope=$null;$seed=$null;$secrets=$null;$phases=@()
try {
. C:/mpvbrstage/Start-E2E.ps1
Initialize-MpvbrRuntime $config
. C:/mpvbrstage/bundle/guest/Initialize-Windows.ps1
. C:/mpvbrstage/bundle/guest/Seed-Vbr.ps1
. C:/mpvbrstage/bundle/guest/Seed-MultiScope.ps1
$secrets=Get-Content C:/mpvbrstage/credentials.json -Raw|ConvertFrom-Json
Set-LocalUser -Name opvbradmin -Password (ConvertTo-SecureString $secrets.server -AsPlainText -Force)
$receipt=Get-Content C:/mpvbrstage/install-status.json -Raw|ConvertFrom-Json
if($receipt.RunId -cne $config.runId -or $receipt.State -cne 'Success'){throw 'Lab.DirectInstallReceiptMismatch'}
$readinessEnd=[datetime]::UtcNow.AddSeconds(120)
if($deadline -lt $readinessEnd){$readinessEnd=$deadline}
Wait-MpvbrSdkServices -RunId $config.runId -DeadlineUtc $readinessEnd
$seed=Get-Content C:/mpvbrlab/seed.json -Raw|ConvertFrom-Json
if($seed.RunId -cne $config.runId -or $seed.RetentionUnit -cne 'Days'){throw 'Lab.DirectSeedMismatch'}
$null=Get-MpvbrLabGuid $seed 'JobId';$null=Get-MpvbrLabGuid $seed 'RepositoryId'
Set-MpvbrLabAcl -Path $export
foreach($file in @('multi-scope.json','multi-progress.json','multi-sdk-inspection.json','multi-schema-fields.json')){
    $source='C:/mpvbrlab/'+$file
    if(Test-Path $source){Move-Item $source ('C:/mpvbrstage/prior-'+$attempt+'-'+$file)}
}
if(Test-Path C:/mpvbrstage/multi-seed-failure.json){Move-Item C:/mpvbrstage/multi-seed-failure.json ('C:/mpvbrstage/prior-'+$attempt+'-multi-seed-failure.json')}
function Invoke-OwnedPhase {
    param([string]$Name,[string]$Body,[int]$LimitSeconds,[int]$ReserveSeconds=60)
    $start=[datetime]::UtcNow
    $remaining=[int]($deadline-$start).TotalSeconds-$ReserveSeconds
    if($remaining -lt 30){throw 'Lab.DirectDeadline'}
    $limit=[math]::Min($LimitSeconds,$remaining)
    $script='C:/mpvbrstage/direct-'+$attempt+'-'+$Name+'.ps1'
    $stdout=$script+'.stdout';$stderr=$script+'.stderr'
    foreach($file in @($script,$stdout,$stderr)){if(Test-Path $file){throw 'Lab.DirectReplay'}}
    $Body|Set-Content $script -Encoding utf8
    foreach($file in @($script,$stdout,$stderr)){
        if(-not(Test-Path $file)){New-Item $file -ItemType File|Out-Null}
        Set-MpvbrLabAcl -Path $file -File
    }
    $child=$null;$timedOut=$false
    try{
        $child=Start-Process C:/mpvbrstage/pwsh/pwsh.exe -ArgumentList @('-NoProfile','-NonInteractive','-File',$script) -RedirectStandardOutput $stdout -RedirectStandardError $stderr -NoNewWindow -PassThru
        $null=$child.Handle
        if(-not $child.WaitForExit($limit*1000)){$timedOut=$true;$child.Kill($true);if(-not $child.WaitForExit(5000)){throw 'Lab.DirectChildTerminationFailed'}}
        $exitCode=if($timedOut){124}else{[int]$child.ExitCode}
        $script:phases+=@([pscustomobject]@{Phase=$Name;StartedUtc=$start.ToString('o');DurationSeconds=[math]::Round(([datetime]::UtcNow-$start).TotalSeconds,2);ExitCode=$exitCode;TimedOut=$timedOut})
        $script:phases|ConvertTo-Json -Depth 4|Set-Content ($export+'/phases.json') -Encoding utf8
        return $exitCode
    }finally{
        if($child){if(-not $child.HasExited){$child.Kill($true);$null=$child.WaitForExit(5000)};$child.Dispose()}
    }
}
$environmentBody=@'
$ErrorActionPreference='Stop'
$config=Get-Content C:/mpvbrstage/guest-config.json -Raw|ConvertFrom-Json
. C:/mpvbrstage/bundle/guest/Initialize-Windows.ps1
. C:/mpvbrstage/bundle/guest/Seed-Vbr.ps1
. C:/mpvbrstage/bundle/guest/Seed-MultiScope.ps1
Seed-MpvbrMultiScope -RunId $config.runId -DeadlineUtc ([datetime]'__ENV_DEADLINE__') -SdkCertificateSha256 $config.sdkCertificateSha256|Out-Null
'@
$envLimit=[math]::Min(480,[int]($deadline-[datetime]::UtcNow).TotalSeconds-330)
if($envLimit -ge 240){
    $environmentDeadline=[datetime]::UtcNow.AddSeconds($envLimit-30).ToString('o')
    $envResult=Invoke-OwnedPhase -Name environment -Body ($environmentBody.Replace('__ENV_DEADLINE__',$environmentDeadline)) -LimitSeconds $envLimit -ReserveSeconds 330
}else{
    $envResult=125
    $phases+=@([pscustomobject]@{Phase='environment';ExitCode=125;Skipped=$true;Reason='Insufficient time after reserving reports and packaging'})
    $phases|ConvertTo-Json -Depth 4|Set-Content ($export+'/phases.json') -Encoding utf8
}
# Assess the actual retained scope even if deployment stopped partway through.
$jobs=@([string]$seed.JobId);$repos=@([string]$seed.RepositoryId);$objects=@($seed.BackupObjectIds)
$complete=$false
if($envResult -eq 0){
    $multi=Get-Content C:/mpvbrlab/multi-scope.json -Raw|ConvertFrom-Json
    if($multi.RunId -cne $config.runId -or $multi.OriginalJobId -ine $seed.JobId -or $multi.OriginalRepositoryId -ine $seed.RepositoryId -or @($multi.ActualMachineIdentityProof).Count -ne 2 -or @($multi.JobIds).Count -ne 3 -or @($multi.RepositoryIds).Count -lt 2 -or @($multi.BackupObjectIds).Count -lt 2){throw 'Lab.DirectMultiProofMismatch'}
    $jobs=@($multi.JobIds);$repos=@($multi.RepositoryIds);$objects=@($multi.BackupObjectIds);$complete=$true
}elseif(Test-Path C:/mpvbrlab/multi-objects.json){
    $journal=Get-MpvbrMultiJournal -RunId $config.runId
    $client=New-MpvbrLabRestClient
    try{
        $session=Get-MpvbrLabRestSession -Client $client -ServerPassword $secrets.server
        $liveJobs=@(Get-MpvbrLabRestCollection -Client $client -Origin $session.Origin -Token $session.Token -Path /api/v1/jobs -DeadlineUtc $deadline)
        $liveRepos=@(Get-MpvbrLabRestCollection -Client $client -Origin $session.Origin -Token $session.Token -Path /api/v1/backupInfrastructure/repositories -DeadlineUtc $deadline)
        foreach($item in $journal.Jobs){$match=@($liveJobs|Where-Object{[string]$_.id -ieq [string]$item.Id -and [string]$_.name -ceq [string]$item.Name});if($match.Count -ne 1){throw 'Lab.DirectJournalInventoryMismatch'};$jobs+=@([string]$item.Id)}
        foreach($item in $journal.Repositories){$match=@($liveRepos|Where-Object{[string]$_.id -ieq [string]$item.Id -and [string]$_.name -ceq [string]$item.Name});if($match.Count -ne 1){throw 'Lab.DirectJournalInventoryMismatch'};$repos+=@([string]$item.Id)}
    }finally{$client.Dispose()}
}
$scope=@{RunId=$config.runId;AttemptId=$attempt;BundleSha256=$config.bundleSha256;ScopeVerified=$true;MultiComplete=$complete;EnvironmentExitCode=$envResult;JobIds=@($jobs|Select-Object -Unique);RepositoryIds=@($repos|Select-Object -Unique);BackupObjectIds=@($objects|Select-Object -Unique)}
$scope|ConvertTo-Json -Depth 6|Set-Content ($export+'/scope.json') -Encoding utf8
$scope|ConvertTo-Json -Depth 6|Set-Content ('C:/mpvbrstage/direct-scope-'+$attempt+'.json') -Encoding utf8
$reportBody=@'
$ErrorActionPreference='Stop'
$config=Get-Content C:/mpvbrstage/guest-config.json -Raw|ConvertFrom-Json
$scope=Get-Content ('C:/mpvbrstage/direct-scope-'+$config.attemptId+'.json') -Raw|ConvertFrom-Json
$seed=Get-Content C:/mpvbrlab/seed.json -Raw|ConvertFrom-Json
$secrets=Get-Content C:/mpvbrstage/credentials.json -Raw|ConvertFrom-Json
Import-Module C:/mpvbrstage/modules/Microsoft.Graph.Authentication/Microsoft.Graph.Authentication.psd1
Import-Module C:/mpvbrstage/modules/Maester/Maester.psd1
$execution='C:/mpvbrlab/execution/'+$config.bundleSha256
$env:MAESTER_PACK_HOME=$execution+'/packs';$env:MAESTER_DISABLE_TELEMETRY='1'
New-Item $execution -ItemType Directory -Force|Out-Null;Set-Location $execution
if(-not(Test-Path maester-packs.lock.json)){Install-MtPack -Source C:/mpvbrstage/bundle/pack -Scope Project -NonInteractive -AcceptRisk High -IncludeRecent|Out-Null}
. C:/mpvbrstage/bundle/guest/Initialize-Windows.ps1
. C:/mpvbrstage/bundle/guest/Invoke-NativeAssessment.ps1
$credential=[pscredential]::new(($env:COMPUTERNAME+'\vbrsvc'),(ConvertTo-SecureString $secrets.vbrService -AsPlainText -Force))
$overrides=if('__SCENARIO__' -eq 'direct-mixed'){@{MinimumRetentionDays=21}}else{@{}}
Invoke-MpvbrLabNativeAssessment -PackFolder C:/mpvbrstage/bundle/pack -Credential $credential -ServerUri $seed.ServerUri -ExpectedJobIds $scope.JobIds -ExpectedRepositoryIds $scope.RepositoryIds -ExpectedProtectedObjectIds $scope.BackupObjectIds -RunId $config.runId -ExpectedWorkload AgentWindows -RetentionUnit Days -Scenario ('__SCENARIO__-'+$config.attemptId) -ThresholdOverrides $overrides|Out-Null
'@
$scenarios=@('direct-baseline')
if($complete){$scenarios+=@('direct-mixed','direct-restored')}
foreach($scenario in $scenarios){
    if(($deadline-[datetime]::UtcNow).TotalSeconds -lt 150){break}
    $null=Invoke-OwnedPhase -Name $scenario -Body ($reportBody.Replace('__SCENARIO__',$scenario)) -LimitSeconds 90
    $folder='C:/mpvbrlab/reports/'+$config.runId+'-'+$scenario+'-'+$attempt
    if(Test-Path $folder){Copy-Item $folder $export -Recurse}
}
}catch{
    $message=[string]$_.Exception.Message
    if($secrets){foreach($value in $secrets.PSObject.Properties.Value){if($value -is [string] -and $value){$message=$message.Replace($value,'[REDACTED]')}}}
    if($message.Length -gt 4096){$message=$message.Substring(0,4096)}
    @{Code=if($_.Exception.Message -match '^Lab\.[A-Za-z0-9.]+$'){$_.Exception.Message}else{'Lab.DirectGuestFailure'};Message=$message;Line=$_.InvocationInfo.ScriptLineNumber}|ConvertTo-Json|Set-Content ($export+'/failure.json') -Encoding utf8
}finally{
if(-not $scope){
    $scope=@{RunId=$config.runId;AttemptId=$attempt;BundleSha256=$config.bundleSha256;MultiComplete=$false;EnvironmentExitCode=$envResult;ScopeVerified=$false;JobIds=@();RepositoryIds=@();BackupObjectIds=@()}
    $scope|ConvertTo-Json -Depth 6|Set-Content ($export+'/scope.json') -Encoding utf8
}
foreach($file in @('multi-objects.json','multi-progress.json','multi-scope.json','multi-sdk-inspection.json','multi-schema-fields.json')){
    $source='C:/mpvbrlab/'+$file;if(Test-Path $source){Copy-Item $source $export}
}
if(Test-Path C:/mpvbrstage/multi-seed-failure.json){Copy-Item C:/mpvbrstage/multi-seed-failure.json $export}
Compress-Archive -Path ($export+'/*') -DestinationPath ('C:/mpvbrstage/direct-'+$attempt+'.zip') -CompressionLevel Optimal
[pscustomobject]@{RunId=$config.runId;AttemptId=$attempt;MultiComplete=$complete;EnvironmentExitCode=$envResult}|ConvertTo-Json -Compress
}
