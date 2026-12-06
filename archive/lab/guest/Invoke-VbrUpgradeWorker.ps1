# Detached, single-use installer supervisor. Never receives or reads a credential.
param([Parameter(Mandatory)][string]$TaskFolder)
$TaskFolder=[IO.Path]::GetFullPath($TaskFolder)
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
function Fail([string]$Code){throw ('Lab.UpgradeWorker.'+$Code)}
function Small([string]$Path){
    $stream=[IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete));$reader=$null
    try{if($stream.Length -gt 65536){Fail 'Input'};$reader=[IO.StreamReader]::new($stream,[Text.Encoding]::UTF8);return $reader.ReadToEnd()}finally{if($reader){$reader.Dispose()};$stream.Dispose()}
}
function Hash([string]$Path){(Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()}
function Save([object]$Value){
    $dest=Join-Path $TaskFolder 'worker-receipt.json';$tmp=$dest+'.tmp'
    [IO.File]::WriteAllText($tmp,($Value|ConvertTo-Json -Depth 6 -Compress),[Text.UTF8Encoding]::new($false))
    for($attempt=0;$attempt -lt 5;$attempt++){
        try{[IO.File]::Move($tmp,$dest,$true);return}catch{if($attempt -eq 4){throw};[Threading.Thread]::Sleep(100)}
    }
}
$installer=$null;$record=$null
try{
    if($TaskFolder -cnotmatch '^C:[/\\]mpvbrstage[/\\]api-baseline-[a-f0-9]{16}$'){Fail 'TaskPath'}
    $task=Small (Join-Path $TaskFolder 'task.json')|ConvertFrom-Json
    $journal=Small (Join-Path $TaskFolder 'upgrade-journal.json')|ConvertFrom-Json
    if($task.taskId -cnotmatch '^[a-f0-9]{16}$' -or $task.nonce -cnotmatch '^[a-f0-9]{32}$' -or
        $TaskFolder.Replace('\','/') -cne ('C:/mpvbrstage/api-baseline-'+$task.taskId) -or
        $task.operation -cne 'UpgradeExecution' -or $task.authorizeUpgrade -ne $true -or
        $task.acceptIrreversibleUpgrade -ne $true -or $task.authorizeAnalyzerQuiescence -ne $true -or
        $journal.state -cne 'POINT_OF_NO_RETURN' -or $journal.taskId -cne $task.taskId -or
        $journal.runId -cne $task.runId -or $journal.nonce -cne $task.nonce){Fail 'Authorization'}
    if($task.workerSha256 -cnotmatch '^[a-f0-9]{64}$' -or
        (Hash $PSCommandPath) -cne $task.workerSha256){Fail 'WorkerHash'}
    $owner=Small 'C:/mpvbrstage/owner.json'|ConvertFrom-Json
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    $principal=[Security.Principal.WindowsPrincipal]::new($identity)
    if($owner.RunId -cne $task.runId -or $owner.Purpose -cne 'Vbr' -or
        $task.hostName -ine $env:COMPUTERNAME -or $identity.Name -ine ($env:COMPUTERNAME+'\opvbradmin') -or
        -not $principal.IsInRole([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))){Fail 'Identity'}
    $self=Get-CimInstance Win32_Process -Filter ('ProcessId='+$PID) -ErrorAction Stop
    $record=[ordered]@{taskId=$task.taskId;runId=$task.runId;nonce=$task.nonce;workerPid=$PID;
        workerCreationUtc=$self.CreationDate.ToUniversalTime().ToString('o');state='STARTING';
        installerStarted=$false;installerPid=$null;installerCreationUtc=$null;startedUtc=$null;exitCode=$null}
    # Exclusive creation; even a crashed supervisor must never trigger a second launch.
    $marker=Join-Path $TaskFolder 'installer-launch-once.marker'
    $stream=[IO.File]::Open($marker,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    $stream.Dispose()
    Save $record
    $iso=Join-Path $TaskFolder 'upgrade.iso';$image=Get-DiskImage -ImagePath $iso -ErrorAction Stop
    if(-not $image.Attached){Fail 'MediaNotMounted'}
    if(([IO.FileInfo]::new($iso)).Length -ne 19515916288L -or
        (Hash $iso) -cne 'a5d5cf16d02899c4c3294eb881368f8c7ec09e9899ab5994d1a56d2853234ee3'){Fail 'MediaChanged'}
    $volume=@($image|Get-Volume -ErrorAction Stop)
    if($volume.Count -ne 1 -or -not $volume[0].DriveLetter){Fail 'Volume'}
    $exe=([string]$volume[0].DriveLetter)+':\Setup\Silent\Veeam.Silent.Install.exe'
    $signed=Get-AuthenticodeSignature -LiteralPath $exe -ErrorAction Stop
    if($signed.Status -ne 'Valid' -or $signed.SignerCertificate.Subject -notmatch 'O=Veeam'){Fail 'Signature'}
    $answer=Join-Path $TaskFolder 'upgrade-answer.xml'
    if($journal.answerSha256 -cnotmatch '^[a-f0-9]{64}$' -or
        -not [IO.File]::Exists($answer) -or (Hash $answer) -cne $journal.answerSha256){Fail 'Answer'}
    $log=Join-Path $TaskFolder 'upgrade-logs'
    [IO.Directory]::CreateDirectory($log)|Out-Null
    $start=[Diagnostics.ProcessStartInfo]::new($exe)
    foreach($arg in @('/AnswerFile',$answer,'/LogFolder',$log,'/SkipNetworkLogonErrors')){[void]$start.ArgumentList.Add($arg)}
    $start.UseShellExecute=$false;$start.CreateNoWindow=$true
    $installer=[Diagnostics.Process]::Start($start)
    if(-not $installer){Fail 'Launch'}
    $record.installerStarted=$true;$record.installerPid=$installer.Id
    $record.startedUtc=[DateTimeOffset]::UtcNow.ToString('o')
    $running=Get-CimInstance Win32_Process -Filter ('ProcessId='+$installer.Id) -ErrorAction SilentlyContinue
    if($running){$record.installerCreationUtc=$running.CreationDate.ToUniversalTime().ToString('o')}
    $record.state='RUNNING';Save $record
    if(-not $installer.WaitForExit(3600000)){$record.state='PENDING';Save $record;return}
    $record.exitCode=$installer.ExitCode
    $record.state='EXITED';Save $record
}catch{
    # Missing receipt, incomplete identity or an exception is not proof of a terminal installer.
    if($record){try{$record.state=if($record.installerStarted){'PENDING'}else{'NOT_STARTED'};Save $record}catch{}}
    elseif($task -and $task.taskId -cmatch '^[a-f0-9]{16}$' -and $task.nonce -cmatch '^[a-f0-9]{32}$' -and
        $TaskFolder.Replace('\','/') -ceq ('C:/mpvbrstage/api-baseline-'+$task.taskId)){
        try{
            $self=Get-CimInstance Win32_Process -Filter ('ProcessId='+$PID) -ErrorAction Stop
            Save ([ordered]@{taskId=$task.taskId;runId=$task.runId;nonce=$task.nonce;workerPid=$PID;workerCreationUtc=$self.CreationDate.ToUniversalTime().ToString('o');state='NOT_STARTED';installerStarted=$false;installerPid=$null;exitCode=$null})
        }catch{}
    }
}finally{if($installer){$installer.Dispose()}}
