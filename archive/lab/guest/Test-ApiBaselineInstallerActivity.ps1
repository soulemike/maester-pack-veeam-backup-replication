param([Parameter(Mandatory)][string]$TaskFolder)
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
try {
    if($TaskFolder -cnotmatch '^C:[/\\]mpvbrstage[/\\]api-baseline-[a-f0-9]{16}$'){throw 'Scope'}
    $task=Get-Content -LiteralPath (Join-Path $TaskFolder 'task.json') -Raw|ConvertFrom-Json
    $owner=Get-Content -LiteralPath 'C:/mpvbrstage/owner.json' -Raw|ConvertFrom-Json
    if($task.taskId -cne $TaskFolder.Substring($TaskFolder.Length-16) -or $task.nonce -cnotmatch '^[a-f0-9]{32}$' -or
        $task.runId -cne $owner.RunId -or $owner.Purpose -cne 'Vbr' -or $task.hostName -ine $env:COMPUTERNAME -or
        ($env:SSH_CLIENT -split '\s+')[0] -cne $task.controllerIp){throw 'Owner'}
    $key='HKLM:/SOFTWARE/Microsoft/Windows/CurrentVersion/Installer/InProgress'
    $inProgress=Test-Path -LiteralPath $key -ErrorAction Stop
    $service=Get-Service -Name msiserver -ErrorAction Stop
    $processes=@(Get-CimInstance Win32_Process -ErrorAction Stop)
    $setup=@($processes|Where-Object { $_.Name -like 'Veeam*Setup*' -or $_.Name -ieq 'Veeam.Silent.Install.exe' }).Count -gt 0
    $worker=$false
    foreach($process in $processes){
        if($process.Name -notin @('pwsh.exe','powershell.exe')){continue}
        if($process.CommandLine -isnot [string] -or [string]::IsNullOrWhiteSpace($process.CommandLine)){throw 'WorkerInspection'}
        if($process.CommandLine -notmatch '(?i)C:[/\\]mpvbrstage[/\\]api-baseline-([a-f0-9]{16})[/\\]worker\.ps1(?=["''\s]|$)'){continue}
        $workerId=$Matches[1]
        $workerTask=Get-Content -LiteralPath ('C:/mpvbrstage/api-baseline-'+$workerId+'/task.json') -Raw -ErrorAction Stop|ConvertFrom-Json
        if($workerTask.taskId -cne $workerId -or $workerTask.runId -cne $task.runId -or
            $workerTask.nonce -cnotmatch '^[a-f0-9]{32}$'){throw 'WorkerOwner'}
        $worker=$true
    }
    # Query only existing task-owned media by its required ImagePath parameter.
    $folders=@(Get-ChildItem -LiteralPath 'C:/mpvbrstage' -Directory -Filter 'api-baseline-*' -ErrorAction Stop)
    if($folders.Count -gt 128){throw 'MediaInventoryLimit'}
    $attached=$false
    foreach($folder in $folders){
        if($folder.Name -cnotmatch '^api-baseline-([a-f0-9]{16})$'){continue}
        $otherId=$Matches[1];$otherFolder=$folder.FullName
        $image=Join-Path $otherFolder 'upgrade.iso'
        if(-not (Test-Path -LiteralPath $image -PathType Leaf -ErrorAction Stop)){continue}
        if(($folder.Attributes -band [IO.FileAttributes]::ReparsePoint) -or ((Get-Item -LiteralPath $image -ErrorAction Stop).Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'MediaScope'}
        $other=Get-Content -LiteralPath (Join-Path $otherFolder 'task.json') -Raw -ErrorAction Stop|ConvertFrom-Json
        if($other.taskId -cne $otherId -or $other.runId -cne $task.runId -or $other.nonce -cnotmatch '^[a-f0-9]{32}$'){throw 'MediaOwner'}
        $disk=Get-DiskImage -ImagePath $image -ErrorAction Stop
        if($disk.Attached){$attached=$true}
    }
    @{taskId=$task.taskId;runId=$task.runId;nonce=$task.nonce;hostName=$env:COMPUTERNAME
        windowsInstallerInProgress=[bool]$inProgress;msiserverState=[string]$service.Status
        veeamSetupPresent=[bool]$setup;taskWorkerPresent=[bool]$worker;taskMediaAttached=[bool]$attached
    }|ConvertTo-Json -Compress -Depth 3
}catch{
    # An incomplete check is unsafe. Never serialize exceptions or potentially sensitive process data.
    [Console]::Error.WriteLine('Lab.ApiSsh.InstallerActivityUnverified');exit 1
}
