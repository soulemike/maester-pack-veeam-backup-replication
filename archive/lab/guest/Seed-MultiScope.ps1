# Functions only. Dot-source Seed-Vbr.ps1 first; never alter the original seed.
function Assert-MpvbrMultiSource {
    param([string]$Actual,[string]$Expected)
    if ($Actual -cne $Expected -or $Actual -cnotmatch '^C:\\mpvbr-multi-data\\(?:Agent|Vbr)$') {
        throw 'Lab.MultiSourceScopeMismatch'
    }
}

function Set-MpvbrMultiProgress {
    param([string]$RunId,[string]$Stage)
    Assert-MpvbrSeedOwner -RunId $RunId
    @{RunId=$RunId;Stage=$Stage;Utc=[datetime]::UtcNow.ToString('o')} | ConvertTo-Json |
        Set-Content -LiteralPath 'C:\mpvbrlab\multi-progress.json' -Encoding utf8
}

function Assert-MpvbrMultiCommand {
    param([string]$Name,[string[]]$Parameters)
    $command = Get-Command $Name -ErrorAction Stop
    foreach ($parameter in $Parameters) {
        if (-not $command.Parameters.ContainsKey($parameter)) { throw 'Lab.MultiSdkSchemaUnsupported' }
    }
    return $command
}

function Save-MpvbrMultiSdkShape {
    param([string]$RunId,[ValidateSet('Deployment','Group','DiscoveredComputer','SelectedFiles','ComputerBackupJob')][string]$Phase,$Object)
    Assert-MpvbrSeedOwner -RunId $RunId
    $path='C:\mpvbrlab\multi-shape-'+$Phase+'.json'
    if(Test-Path -LiteralPath $path){
        $previous=Get-Content -LiteralPath $path -Raw|ConvertFrom-Json
        if($previous.RunId -cne $RunId){throw 'Lab.MultiShapeEvidenceUnowned'}
    }
    @{RunId=$RunId;Phase=$Phase;CapturedUtc=[datetime]::UtcNow.ToString('o');Type=$Object.GetType().FullName;
        Fields=@($Object.PSObject.Properties.Name|Where-Object{$_ -notmatch '(?i)password|secret|token|serial|licensekey'}|Select-Object -First 200)}|
        ConvertTo-Json -Depth 4|Set-Content -LiteralPath $path -Encoding utf8
}

function Get-MpvbrMultiLicenseCapacity {
    param($Summary)
    $valid=@()
    foreach($pair in @(@('UsedInstancesNumber','LicensedInstancesNumber'),@('InstancesUsed','InstancesLicensed'))){
        $up=$Summary.PSObject.Properties[$pair[0]];$tp=$Summary.PSObject.Properties[$pair[1]]
        $u=if($up){$up.Value}else{$null};$t=if($tp){$tp.Value}else{$null}
        if($null -eq $u -and $null -eq $t){continue}
        $numeric=($u -is [int] -or $u -is [long] -or $u -is [double] -or $u -is [decimal]) -and ($t -is [int] -or $t -is [long] -or $t -is [double] -or $t -is [decimal])
        if(-not $numeric -or [double]::IsNaN([double]$u) -or [double]::IsInfinity([double]$u) -or [double]::IsNaN([double]$t) -or [double]::IsInfinity([double]$t) -or $u -lt 0 -or $t -lt 0 -or $u%1 -ne 0 -or $t%1 -ne 0 -or $u -gt $t){throw 'Lab.MultiLicenseCapacityUnverified'}
        $valid+=@([pscustomobject]@{Used=[double]$u;Licensed=[double]$t})
    }
    if(-not $valid.Count -or @($valid|Where-Object{$_.Used -ne $valid[0].Used -or $_.Licensed -ne $valid[0].Licensed}).Count -or $valid[0].Licensed-$valid[0].Used -lt 1){throw 'Lab.MultiLicenseCapacityUnverified'}
    return $valid[0]
}

function Save-MpvbrMultiJournal {
    param($Journal)
    Assert-MpvbrSeedOwner -RunId $Journal.RunId
    $path='C:\mpvbrlab\multi-objects.json'
    $temporary=$path+'.'+[guid]::NewGuid().ToString('N')+'.tmp'
    try {
        $Journal | ConvertTo-Json -Depth 12 -ErrorAction Stop | Set-Content -LiteralPath $temporary -Encoding utf8 -ErrorAction Stop
        Move-Item -LiteralPath $temporary -Destination $path -Force -ErrorAction Stop
    } finally { Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue }
}

function Get-MpvbrMultiJournal {
    param([string]$RunId)
    $path='C:\mpvbrlab\multi-objects.json'
    if (-not (Test-Path -LiteralPath $path)) {
        return [pscustomobject]@{ RunId=$RunId; Repositories=@(); Jobs=@(); Credential=$null; Group=$null; Sources=@() }
    }
    $journal=Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    if ($journal.RunId -cne $RunId -or $null -eq $journal.Repositories -or $null -eq $journal.Jobs -or $null -eq $journal.Sources) {
        throw 'Lab.MultiJournalInvalid'
    }
    foreach ($entry in @($journal.Repositories)+@($journal.Jobs)) { $null=Get-MpvbrLabGuid $entry 'Id' }
    if ($journal.Credential) { $null=Get-MpvbrLabGuid $journal.Credential 'Id' }
    if ($journal.Group) { $null=Get-MpvbrLabGuid $journal.Group 'Id' }
    return $journal
}

function Assert-MpvbrMultiFolder {
    param([string]$Path,[string]$RunId,[string]$Purpose)
    if ($Path -cnotin @('R:\mpvbr-multi-repo','C:\mpvbr-multi-repo','C:\mpvbr-multi-data\Vbr')) { throw 'Lab.MultiFolderOutsideScope' }
    if ($Path -ceq 'C:\mpvbr-multi-data\Vbr') {
        $root='C:\mpvbr-multi-data'; $rootMarker=Join-Path $root '.mpvbr-owner.json'
        if (Test-Path -LiteralPath $root) {
            if (-not (Test-Path -LiteralPath $rootMarker -PathType Leaf)) { throw 'Lab.MultiFolderUnowned' }
            $rootOwner=Get-Content -LiteralPath $rootMarker -Raw | ConvertFrom-Json
            if ($rootOwner.RunId -cne $RunId -or $rootOwner.Purpose -cne 'VbrDataRoot' -or $rootOwner.Path -cne $root) { throw 'Lab.MultiFolderUnowned' }
        } else {
            New-Item -Path $root -ItemType Directory -ErrorAction Stop | Out-Null
            @{RunId=$RunId;Purpose='VbrDataRoot';Path=$root} | ConvertTo-Json | Set-Content -LiteralPath $rootMarker -Encoding utf8
        }
        Set-MpvbrLabAcl -Path $root
        Set-MpvbrLabAcl -Path $rootMarker -File
    }
    $marker=Join-Path $Path '.mpvbr-owner.json'
    if (Test-Path -LiteralPath $Path) {
        if (-not (Test-Path -LiteralPath $Path -PathType Container) -or -not (Test-Path -LiteralPath $marker -PathType Leaf)) { throw 'Lab.MultiFolderUnowned' }
        $owner=Get-Content -LiteralPath $marker -Raw | ConvertFrom-Json
        if ($owner.RunId -cne $RunId -or $owner.Purpose -cne $Purpose -or $owner.Path -cne $Path) { throw 'Lab.MultiFolderUnowned' }
    } else {
        New-Item -Path $Path -ItemType Directory -ErrorAction Stop | Out-Null
        @{ RunId=$RunId; Purpose=$Purpose; Path=$Path } | ConvertTo-Json | Set-Content -LiteralPath $marker -Encoding utf8 -ErrorAction Stop
    }
    Set-MpvbrLabAcl -Path $Path
    Set-MpvbrLabAcl -Path $marker -File
}

function Assert-MpvbrMultiRepositoryDisk {
    param([string]$RunId,[string]$OriginalRepositoryId)
    $owner=Get-Content -LiteralPath 'C:\mpvbrlab\owner.json' -Raw | ConvertFrom-Json
    $parts=@(Get-Partition -DriveLetter R -ErrorAction Stop)
    if ($parts.Count -ne 1 -or $owner.DataDiskUniqueId -cne (Get-Disk -Number $parts[0].DiskNumber -ErrorAction Stop).UniqueId -or
        (Get-Volume -DriveLetter R -ErrorAction Stop).FileSystemLabel -cne 'mpvbrrepo') { throw 'Lab.MultiRepositoryDiskUnowned' }
    $original=@(Get-VBRBackupRepository -ErrorAction Stop | Where-Object { [string]$_.Id -ieq $OriginalRepositoryId })
    if ($original.Count -ne 1 -or ([string]$original[0].Path).TrimEnd('\') -ine 'R:\VbrRepo') { throw 'Lab.MultiOriginalRepositoryMismatch' }
}

function Assert-MpvbrMultiDeploymentOptions {
    param($Options)
    foreach ($field in @('InstallAgent','InstallDriver','RebootIfRequired')) {
        $value=Get-MpvbrLabProperty $Options $field
        if ($value -isnot [bool] -or $value -ne ($field -ceq 'InstallAgent')) { throw 'Lab.MultiDeploymentOptionsUnsafe' }
    }
    $upgradeProperty=$Options.PSObject.Properties['UpgradeAutomatically']
    $upgrade=if($upgradeProperty){$upgradeProperty.Value}else{$null}
    if ($null -ne $upgrade -and ($upgrade -isnot [bool] -or $upgrade)) { throw 'Lab.MultiDeploymentOptionsUnsafe' }
}

function Assert-MpvbrMultiReadiness {
    param($Computer,[string]$Ip,[datetime]$RescanStartedUtc)
    if (@($Computer.IPAddress) -notcontains $Ip -or [string]$Computer.State -cne 'Online' -or
        [string]$Computer.AgentStatus -cne 'Installed' -or -not [string]$Computer.AgentVersion -or
        $Computer.LastConnected -isnot [datetime] -or $Computer.LastConnected.ToUniversalTime() -lt $RescanStartedUtc.AddSeconds(-2) -or
        (Get-MpvbrLabProperty $Computer 'RebootRequired') -isnot [bool] -or $Computer.RebootRequired) {
        throw 'Lab.MultiAgentNotReady'
    }
    $null=Get-MpvbrLabGuid $Computer 'ObjectID'
}

function New-MpvbrMultiData {
    param([string]$RunId,[string]$AgentHostname,[datetime]$DeadlineUtc)
    Assert-MpvbrSeedDeadline -DeadlineUtc $DeadlineUtc
    $remote=@'
$ErrorActionPreference='Stop'
$run='__RUN__'; $hostName='__HOST__'; $path='C:\mpvbr-multi-data\Agent'
try {
 $owner=Get-Content -LiteralPath 'C:\mpvbrlab\owner.json' -Raw|ConvertFrom-Json
 if($owner.RunId -cne $run -or $owner.Purpose -cne 'Agent' -or $env:COMPUTERNAME -ine $hostName){throw 'Lab.MultiRemoteOwnerMismatch'}
 $root='C:\mpvbr-multi-data';$rootMarker=Join-Path $root '.mpvbr-owner.json'
 if(Test-Path -LiteralPath $root){
  $rootOwner=Get-Content -LiteralPath $rootMarker -Raw|ConvertFrom-Json
  if($rootOwner.RunId -cne $run -or $rootOwner.Purpose -cne 'AgentDataRoot' -or $rootOwner.Path -cne $root){throw 'Lab.MultiRemoteFolderUnowned'}
 }else{
  New-Item -Path $root -ItemType Directory -ErrorAction Stop|Out-Null
  @{RunId=$run;Purpose='AgentDataRoot';Path=$root}|ConvertTo-Json|Set-Content -LiteralPath $rootMarker -Encoding utf8
 }
 if(Test-Path -LiteralPath $path){
  $marker=Get-Content -LiteralPath (Join-Path $path '.mpvbr-owner.json') -Raw|ConvertFrom-Json
  if($marker.RunId -cne $run -or $marker.Purpose -cne 'AgentData' -or $marker.Path -cne $path){throw 'Lab.MultiRemoteFolderUnowned'}
 }else{
  New-Item -Path $path -ItemType Directory -ErrorAction Stop|Out-Null
  @{RunId=$run;Purpose='AgentData';Path=$path}|ConvertTo-Json|Set-Content -LiteralPath (Join-Path $path '.mpvbr-owner.json') -Encoding utf8
 }
 $file=Join-Path $path 'sample.txt'
 if(Test-Path -LiteralPath $file){if((Get-Content -LiteralPath $file -TotalCount 1) -cne ('mpvbr data '+$run+' Agent')){throw 'Lab.MultiRemoteFileUnowned'}}
 else{('mpvbr data '+$run+' Agent'+"`n"+('A'*204800))|Set-Content -LiteralPath $file -Encoding ascii}
 @{RunId=$run;Hostname=$env:COMPUTERNAME;Path=$path;Purpose='AgentData'}|ConvertTo-Json -Compress
}catch{throw 'Lab.MultiRemoteDataFailed'}
'@
    $remote=$remote.Replace('__RUN__',$RunId).Replace('__HOST__',$AgentHostname)
    $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($remote))
    $options=@('-i','C:/mpvbrstage/control_key','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',
        '-o','UserKnownHostsFile=C:/mpvbrstage/agent_known_hosts','-o','ConnectTimeout=20',
        '-o','ServerAliveInterval=5','-o','ServerAliveCountMax=2')
    $stamp=[guid]::NewGuid().ToString('N')
    $stdout='C:\mpvbrstage\multi-ssh-'+$stamp+'-out.log'
    $stderr='C:\mpvbrstage\multi-ssh-'+$stamp+'-err.log'
    $child=$null
    try {
        foreach($file in @($stdout,$stderr)){
            if(Test-Path -LiteralPath $file){throw 'Lab.MultiRemoteLogCollision'}
            New-Item -Path $file -ItemType File -ErrorAction Stop|Out-Null
            Set-MpvbrLabAcl -Path $file -File
        }
        $sshArgs=@($options)+@('opagent@10.64.30.5',('powershell.exe -NoProfile -NonInteractive -EncodedCommand '+$encoded))
        $child=Start-Process -FilePath 'ssh.exe' -ArgumentList $sshArgs -PassThru -NoNewWindow -RedirectStandardOutput $stdout -RedirectStandardError $stderr -ErrorAction Stop
        $null=$child.Handle
        $remaining=[int][math]::Floor(($DeadlineUtc.ToUniversalTime()-[datetime]::UtcNow).TotalMilliseconds)
        if($remaining -le 0){throw 'Lab.MultiRemoteDataTimeout'}
        if(-not $child.WaitForExit([math]::Min(120000,$remaining))){
            $child.Kill($true)
            $child.WaitForExit(5000)|Out-Null
            throw 'Lab.MultiRemoteDataTimeout'
        }
        if($child.ExitCode -ne 0 -or (Get-Item -LiteralPath $stdout).Length -gt 65536 -or (Get-Item -LiteralPath $stderr).Length -gt 65536){throw 'Lab.MultiRemoteDataFailed'}
        $response=@(Get-Content -LiteralPath $stdout -ErrorAction Stop)
        if($response.Count -ne 1){throw 'Lab.MultiRemoteDataFailed'}
    } finally {
        if($child){
            if(-not $child.HasExited){$child.Kill($true);$child.WaitForExit(5000)|Out-Null}
            $child.Dispose()
        }
        foreach($file in @($stdout,$stderr)){Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue}
    }
    try { $proof=$response[0] | ConvertFrom-Json -ErrorAction Stop } catch { throw 'Lab.MultiRemoteDataFailed' }
    if ($proof.RunId -cne $RunId -or $proof.Hostname -ine $AgentHostname -or $proof.Path -cne 'C:\mpvbr-multi-data\Agent' -or $proof.Purpose -cne 'AgentData') {
        throw 'Lab.MultiRemoteDataFailed'
    }
    return $proof
}

function Get-MpvbrMultiBackupObjects {
    param($Client,[string]$Origin,[string]$Token,[string]$JobId,[string[]]$ExpectedNames,[datetime]$DeadlineUtc)
    $backups=@(Get-MpvbrLabRestCollection -Client $Client -Origin $Origin -Token $Token -Path '/api/v1/backups' -DeadlineUtc $DeadlineUtc |
        Where-Object { [string]$_.jobId -ieq $JobId })
    if (-not $backups.Count) { throw 'Lab.MultiBackupMissing' }
    $found=@(foreach ($backup in $backups) {
        $id=Get-MpvbrLabGuid $backup 'id'
        Get-MpvbrLabRestCollection -Client $Client -Origin $Origin -Token $Token -Path ('/api/v1/backups/'+$id+'/objects') -DeadlineUtc $DeadlineUtc
    })
    if (-not $found.Count) { throw 'Lab.MultiBackupObjectsMissing' }
    foreach ($entry in $found) {
        $name=[string](Get-MpvbrLabProperty $entry 'name')
        if ($ExpectedNames -inotcontains $name) { throw 'Lab.MultiBackupMachineUnverified' }
        $null=Get-MpvbrLabGuid $entry 'id'
    }
    return @($found | ForEach-Object { [pscustomobject]@{ Id=[string]$_.id; Name=[string]$_.name } } | Sort-Object Id -Unique)
}

function Assert-MpvbrMultiJobPolicy {
    param($Detail,[string]$JobId,[string]$Name,[int]$Days)
    if([string]$Detail.id -ine $JobId -or [string]$Detail.name -cne $Name -or [string]$Detail.type -cne 'WindowsAgentBackup'){throw 'Lab.MultiBackupPolicyUnverified'}
    $retention=$Detail.storage.retentionPolicy
    $encrypted=$Detail.storage.advancedSettings.storageData.encryption.isEnabled
    if([string]$retention.type -cne 'Days' -or ($retention.quantity -isnot [int] -and $retention.quantity -isnot [long]) -or $retention.quantity -ne $Days -or $encrypted -isnot [bool] -or -not $encrypted){throw 'Lab.MultiBackupPolicyUnverified'}
}

function Seed-MpvbrMultiScope {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$RunId,[Parameter(Mandatory)][datetime]$DeadlineUtc,
          [Parameter(Mandatory)][string]$SdkCertificateSha256)
    Assert-MpvbrSeedOwner -RunId $RunId
    Assert-MpvbrSeedDeadline -DeadlineUtc $DeadlineUtc
    if ($PSVersionTable.PSVersion -lt [version]'7.6' -or $SdkCertificateSha256 -cnotmatch '^[a-f0-9]{64}$') { throw 'Lab.MultiSdkPrerequisite' }
    $config=Get-Content -LiteralPath 'C:\mpvbrstage\guest-config.json' -Raw | ConvertFrom-Json
    if($config.multiScopeAuthorized -isnot [bool] -or -not $config.multiScopeAuthorized -or $config.multiScopeServerAgentAuthorized -isnot [bool] -or -not $config.multiScopeServerAgentAuthorized){throw 'Lab.MultiCreationNotAuthorized'}
    $seed=Get-Content -LiteralPath 'C:\mpvbrlab\seed.json' -Raw | ConvertFrom-Json
    $original=Get-Content -LiteralPath 'C:\mpvbrlab\agent-credential.json' -Raw | ConvertFrom-Json
    if ($config.runId -cne $RunId -or $seed.RunId -cne $RunId -or $seed.RetentionUnit -cne 'Days' -or
        @($seed.BackupObjectIds).Count -lt 1 -or $original.RunId -cne $RunId -or
        $original.AgentIp -cne '10.64.30.5' -or $original.ProtectionGroupId -eq $null) { throw 'Lab.MultiOriginalSeedMismatch' }
    $suffix=$RunId.Replace('-','').Substring(0,8).ToLowerInvariant()
    $agentHost='mpvbr-a'+$suffix; $serverHost='mpvbr-s'+$suffix
    if ($env:COMPUTERNAME -ine $serverHost -or $config.agentHostname -cne $agentHost) { throw 'Lab.MultiHostMismatch' }
    $identity=Get-LocalUser -Name opvbradmin -ErrorAction Stop
    if (-not $identity.SID.Value.EndsWith('-500')) { throw 'Lab.MultiSelfDeployRequiresRid500' }
    $commands=@{
        'Add-VBRBackupRepository'=@('Name','Server','Folder','Type');
        'New-VBRSelectedFilesBackupOptions'=@('OSPlatform','BackupSelectedFiles','SelectedFiles');
        'Add-VBRComputerBackupJob'=@('Name','OSPlatform','Type','Mode','BackupObject','BackupType','SelectedFilesOptions','BackupRepository','RetentionPolicy','RetentionType','StorageOptions','ScheduleOptions','EnableSchedule');
        'New-VBRProtectionGroupDeploymentOptions'=@('InstallAgent','InstallDriver','RebootIfRequired');
        'Add-VBRProtectionGroup'=@('Name','Container','DeploymentOptions');
        'Add-VBRCredentials'=@('Credential','Type','Description')
        'Start-VBRComputerBackupJob'=@('Job','RunAsync')
    }
    $secrets=Get-Content -LiteralPath 'C:\mpvbrstage\credentials.json' -Raw | ConvertFrom-Json
    $env:PSModulePath=[Environment]::GetEnvironmentVariable('PSModulePath','Machine')+';'+[Environment]::GetEnvironmentVariable('PSModulePath','User')
    Import-Module Veeam.Backup.PowerShell -ErrorAction Stop
    Wait-MpvbrSdkServices -RunId $RunId -DeadlineUtc $DeadlineUtc
    Initialize-MpvbrSdkTrust -RunId $RunId -ExpectedCertificateSha256 $SdkCertificateSha256
    $sdkCredential=[pscredential]::new(($serverHost+'\opvbradmin'),(ConvertTo-SecureString $secrets.server -AsPlainText -Force))
    $client=$null
    try {
        Connect-VBRServer -Server $serverHost -Port 443 -Credential $sdkCredential -ErrorAction Stop | Out-Null
        $contract=@{}
        foreach ($name in $commands.Keys) {
            $cmd=Get-Command $name -ErrorAction Stop
            $contract[$name]=@($cmd.Parameters.Keys)
        }
        $instance=Get-VBRInstanceLicenseSummary -License (Get-VBRInstalledLicense -ErrorAction Stop) -ErrorAction Stop
        $retentionParameter=(Get-Command Add-VBRComputerBackupJob).Parameters['RetentionType'].ParameterType
        $retentionNames=if($retentionParameter.IsEnum){@([enum]::GetNames($retentionParameter))}else{@()}
        $numbers=@{}
        foreach($p in $instance.PSObject.Properties){if($p.Value -is [int] -or $p.Value -is [long] -or $p.Value -is [double] -or $p.Value -is [decimal]){$numbers[$p.Name]=$p.Value}}
        $dryFiles=New-VBRSelectedFilesBackupOptions -OSPlatform Windows -BackupSelectedFiles -SelectedFiles @('C:\mpvbr-multi-data\Vbr') -ErrorAction Stop
        @{RunId=$RunId;Commands=$contract;LicenseSummaryFields=@($instance.PSObject.Properties.Name | Where-Object {$_ -notmatch '(?i)key|serial|password|secret|token|content|data|file'});LicenseCounts=$numbers;SelectedFilesOptionFields=@($dryFiles.PSObject.Properties.Name);RetentionParameterType=$retentionParameter.FullName;RetentionEnumNames=$retentionNames;AdministratorSid=[string]$identity.SID} |
            ConvertTo-Json -Depth 5 | Set-Content 'C:\mpvbrlab\multi-sdk-inspection.json' -Encoding utf8
        foreach ($name in $commands.Keys) { $null=Assert-MpvbrMultiCommand -Name $name -Parameters $commands[$name] }
        $jobCommand=Get-Command Add-VBRComputerBackupJob
        $retentionType=$jobCommand.Parameters['RetentionType'].ParameterType
        if (-not $retentionType.IsEnum -or [enum]::GetNames($retentionType) -cnotcontains 'RestoreDays') { throw 'Lab.MultiRetentionSchemaUnsupported' }
        Assert-MpvbrMultiRepositoryDisk -RunId $RunId -OriginalRepositoryId $seed.RepositoryId
        $journal=Get-MpvbrMultiJournal -RunId $RunId
        $key=@(Get-VBREncryptionKey -ErrorAction Stop | Where-Object Description -CEQ ('mpvbr-'+$suffix+'-key'))
        if ($key.Count -ne 1) { throw 'Lab.MultiEncryptionKeyMissing' }
        $null=Get-MpvbrLabGuid $key[0] 'Id'
        $groups=@(Get-VBRProtectionGroup -ErrorAction Stop | Where-Object Name -CEQ ('mpvbr-'+$suffix+'-pg'))
        $cred=@(Get-VBRCredentials -ErrorAction Stop | Where-Object { [string]$_.Id -ieq [string]$original.CredentialId })
        if ($groups.Count -ne 1 -or (Get-MpvbrLabGuid $groups[0] 'Id') -ne (Get-MpvbrLabGuid $original 'ProtectionGroupId') -or
            $cred.Count -ne 1 -or (Get-MpvbrLabGuid $cred[0] 'Id') -ne (Get-MpvbrLabGuid $original 'CredentialId')) { throw 'Lab.MultiOriginalGroupMismatch' }
        $null=Assert-MpvbrLabAgentGroupBinding -Group $groups[0] -GroupName ('mpvbr-'+$suffix+'-pg') -CredentialId (Get-MpvbrLabGuid $cred[0] 'Id') -Username ($agentHost+'\opagent') -AgentIp '10.64.30.5'
        # Unknown license summary shapes must not be interpreted as unlimited capacity.
        $license=Get-VBRInstalledLicense -ErrorAction Stop
        $capacity=Get-VBRInstanceLicenseSummary -License $license -ErrorAction Stop
        @{RunId=$RunId; LicenseSummaryFields=@($capacity.PSObject.Properties.Name | Where-Object { $_ -notmatch '(?i)key|serial|password|secret|token|content|data|file' });
            SelectedFilesCommandParameters=@((Get-Command New-VBRSelectedFilesBackupOptions).Parameters.Keys);
            ComputerJobCommandParameters=@($jobCommand.Parameters.Keys);
            DeploymentCommandParameters=@((Get-Command New-VBRProtectionGroupDeploymentOptions).Parameters.Keys)} |
            ConvertTo-Json -Depth 4 | Set-Content -LiteralPath 'C:\mpvbrlab\multi-schema-fields.json' -Encoding utf8
        Set-MpvbrMultiProgress -RunId $RunId -Stage 'License'
        $null=Get-MpvbrMultiLicenseCapacity $capacity
        Set-MpvbrMultiProgress -RunId $RunId -Stage 'SourceAgent'
        $sourceAgent=New-MpvbrMultiData -RunId $RunId -AgentHostname $agentHost -DeadlineUtc $DeadlineUtc
        Assert-MpvbrMultiFolder -Path 'C:\mpvbr-multi-data\Vbr' -RunId $RunId -Purpose VbrData
        $vbrFile='C:\mpvbr-multi-data\Vbr\sample.txt'
        if (Test-Path -LiteralPath $vbrFile) {
            if ((Get-Content -LiteralPath $vbrFile -TotalCount 1) -cne ('mpvbr data '+$RunId+' Vbr')) { throw 'Lab.MultiVbrFileUnowned' }
        } else { ('mpvbr data '+$RunId+' Vbr'+"`n"+('V'*204800)) | Set-Content -LiteralPath $vbrFile -Encoding ascii }
        $journal.Sources=@([pscustomobject]@{Host=$agentHost;Ip='10.64.30.5';Path=$sourceAgent.Path},[pscustomobject]@{Host=$serverHost;Ip='10.64.30.4';Path='C:\mpvbr-multi-data\Vbr'})
        Save-MpvbrMultiJournal $journal
        $repoSpecs=@(@{Name='mpvbr-'+$suffix+'-multi-r';Path='R:\mpvbr-multi-repo'})
        $volumeC=Get-Volume -DriveLetter C -ErrorAction Stop
        $freeC=$volumeC.SizeRemaining/1GB
        $capacityMixSkipped=$freeC -lt 30 -or $volumeC.Size -le 0 -or 100*$volumeC.SizeRemaining/$volumeC.Size -lt 20
        if ($capacityMixSkipped -and @($journal.Repositories | Where-Object Name -CEQ ('mpvbr-'+$suffix+'-multi-c')).Count) {
            throw 'Lab.MultiExistingCRepositoryCapacityLow'
        }
        if (-not $capacityMixSkipped) { $repoSpecs+=@{Name='mpvbr-'+$suffix+'-multi-c';Path='C:\mpvbr-multi-repo'} }
        $repository=@{}
        Set-MpvbrMultiProgress -RunId $RunId -Stage 'Repositories'
        foreach ($spec in $repoSpecs) {
            Assert-MpvbrSeedDeadline $DeadlineUtc
            Assert-MpvbrMultiFolder -Path $spec.Path -RunId $RunId -Purpose Repository
            $matching=@(Get-VBRBackupRepository -ErrorAction Stop | Where-Object Name -CEQ $spec.Name)
            $prior=@($journal.Repositories | Where-Object Name -CEQ $spec.Name)
            if ($matching.Count -gt 1 -or $prior.Count -gt 1 -or ($matching.Count -ne $prior.Count -and $matching.Count -ne 0)) { throw 'Lab.MultiRepositoryUnjournaled' }
            if ($matching.Count -eq 0) {
                if ($prior.Count) { throw 'Lab.MultiRepositoryMissing' }
                $item=Add-VBRBackupRepository -Name $spec.Name -Server (Get-VBRLocalhost) -Folder $spec.Path -Type WinLocal -ErrorAction Stop
                $id=Get-MpvbrLabGuid $item 'Id'
                $journal.Repositories=@($journal.Repositories)+@([pscustomobject]@{Name=$spec.Name;Path=$spec.Path;Id=$id.ToString()})
                Save-MpvbrMultiJournal $journal
            } else { $item=$matching[0] }
            if ($prior.Count -eq 1 -and (Get-MpvbrLabGuid $item 'Id') -ne (Get-MpvbrLabGuid $prior[0] 'Id')) { throw 'Lab.MultiRepositoryIdMismatch' }
            if (([string]$item.Path).TrimEnd('\') -ine $spec.Path) { throw 'Lab.MultiRepositoryPathMismatch' }
            $repository[$spec.Name]=$item
        }
        $groupName='mpvbr-'+$suffix+'-multi-vbr-pg'
        Set-MpvbrMultiProgress -RunId $RunId -Stage 'ServerAgentDeployment'
        $username=$serverHost+'\opvbradmin'
        $matchingCred=@(Get-VBRCredentials -ErrorAction Stop | Where-Object { $_.Username -ieq $username })
        if ($matchingCred.Count -gt 1 -or ($matchingCred.Count -eq 1 -and -not $journal.Credential)) { throw 'Lab.MultiCredentialUnjournaled' }
        if (-not $matchingCred.Count) {
            if ($journal.Credential) { throw 'Lab.MultiCredentialMissing' }
            $new=Add-VBRCredentials -Credential $sdkCredential -Type Windows -Description ('mpvbr run '+$RunId) -ErrorAction Stop
            $id=Get-MpvbrLabGuid $new 'Id'
            $journal.Credential=[pscustomobject]@{Id=$id.ToString();Username=$username;Description=('mpvbr run '+$RunId)}
            Save-MpvbrMultiJournal $journal
            $matchingCred=@($new)
        }
        if ($matchingCred.Count -ne 1 -or (Get-MpvbrLabGuid $matchingCred[0] 'Id') -ne (Get-MpvbrLabGuid $journal.Credential 'Id') -or
            [string]$matchingCred[0].Description -cne ('mpvbr run '+$RunId)) { throw 'Lab.MultiCredentialIdMismatch' }
        $deployArgs=@{InstallAgent=$true;InstallDriver=$false;RebootIfRequired=$false;ErrorAction='Stop'}
        if((Get-Command New-VBRProtectionGroupDeploymentOptions).Parameters.ContainsKey('UpgradeAutomatically')){$deployArgs.UpgradeAutomatically=$false}
        $deployment=New-VBRProtectionGroupDeploymentOptions @deployArgs
        Save-MpvbrMultiSdkShape -RunId $RunId -Phase Deployment -Object $deployment
        Assert-MpvbrMultiDeploymentOptions $deployment
        $vbrGroups=@(Get-VBRProtectionGroup -ErrorAction Stop | Where-Object Name -CEQ $groupName)
        if ($vbrGroups.Count -gt 1 -or ($vbrGroups.Count -eq 1 -and -not $journal.Group)) { throw 'Lab.MultiGroupUnjournaled' }
        if (-not $vbrGroups.Count) {
            if ($journal.Group) { throw 'Lab.MultiGroupMissing' }
            $computer=New-VBRIndividualComputerCustomCredentials -HostName '10.64.30.4' -Credentials $matchingCred[0] -ErrorAction Stop
            $container=New-VBRIndividualComputerContainer -CustomCredentials @($computer) -ErrorAction Stop
            $group=Add-VBRProtectionGroup -Name $groupName -Container $container -DeploymentOptions $deployment -ErrorAction Stop
            $id=Get-MpvbrLabGuid $group 'Id'
            $journal.Group=[pscustomobject]@{Id=$id.ToString();Name=$groupName;Ip='10.64.30.4';CredentialId=[string]$journal.Credential.Id}
            Save-MpvbrMultiJournal $journal
        } else { $group=$vbrGroups[0] }
        if ((Get-MpvbrLabGuid $group 'Id') -ne (Get-MpvbrLabGuid $journal.Group 'Id') -or
            (Assert-MpvbrLabAgentGroupBinding -Group $group -GroupName $groupName -CredentialId (Get-MpvbrLabGuid $journal.Credential 'Id') -Username $username -AgentIp '10.64.30.4') -ne (Get-MpvbrLabGuid $journal.Group 'Id')) { throw 'Lab.MultiGroupIdMismatch' }
        Save-MpvbrMultiSdkShape -RunId $RunId -Phase Group -Object $group
        Assert-MpvbrMultiDeploymentOptions (Get-MpvbrLabProperty $group 'DeploymentOptions')
        $setter=Get-Command Set-VBRCredentials -ErrorAction Stop
        if(-not $setter.Parameters.ContainsKey('Password') -or $setter.Parameters['Password'].ParameterType -ne [string]){throw 'Lab.MultiCredentialSetterUnsupported'}
        Set-VBRCredentials -Credential $matchingCred[0] -Password ([string]$secrets.server) -ErrorAction Stop | Out-Null
        $rescanUtc=[datetime]::UtcNow
        Rescan-VBREntity -Entity $group -ErrorAction Stop | Out-Null
        $end=$rescanUtc.AddSeconds(300)
        if ($DeadlineUtc.ToUniversalTime() -lt $end) { $end=$DeadlineUtc.ToUniversalTime() }
        $discovered=@()
        do {
            Assert-MpvbrSeedDeadline $DeadlineUtc
            $discovered=@(Get-VBRDiscoveredComputer -ProtectionGroup $group -ErrorAction Stop | Where-Object { @($_.IPAddress) -contains '10.64.30.4' })
            if ($discovered.Count -gt 1) { throw 'Lab.MultiDiscoveryAmbiguous' }
            if ($discovered.Count -eq 1 -and [string]$discovered[0].AgentStatus -ceq 'Installed' -and [string]$discovered[0].State -ceq 'Online') { break }
            Start-Sleep -Seconds 5
        } while ([datetime]::UtcNow -lt $end)
        if ($discovered.Count -ne 1) { throw 'Lab.MultiDiscoveryTimeout' }
        Save-MpvbrMultiSdkShape -RunId $RunId -Phase DiscoveredComputer -Object $discovered[0]
        Assert-MpvbrMultiReadiness -Computer $discovered[0] -Ip '10.64.30.4' -RescanStartedUtc $rescanUtc
        Wait-MpvbrSdkServices -RunId $RunId -DeadlineUtc $DeadlineUtc
        Disconnect-VBRServer -ErrorAction SilentlyContinue | Out-Null
        Assert-MpvbrSdkTls -Hostname $serverHost -ExpectedCertificateSha256 $SdkCertificateSha256
        Connect-VBRServer -Server $serverHost -Port 443 -Credential $sdkCredential -ErrorAction Stop | Out-Null
        $serverGroup=@(Get-VBRProtectionGroup -ErrorAction Stop | Where-Object { [string]$_.Id -ieq [string]$journal.Group.Id })
        $originalGroup=@(Get-VBRProtectionGroup -ErrorAction Stop | Where-Object { [string]$_.Id -ieq [string]$original.ProtectionGroupId })
        if ($serverGroup.Count -ne 1 -or $originalGroup.Count -ne 1 -or
            (Assert-MpvbrLabAgentGroupBinding -Group $serverGroup[0] -GroupName $groupName -CredentialId (Get-MpvbrLabGuid $journal.Credential 'Id') -Username $username -AgentIp '10.64.30.4') -ne (Get-MpvbrLabGuid $journal.Group 'Id') -or
            (Assert-MpvbrLabAgentGroupBinding -Group $originalGroup[0] -GroupName ('mpvbr-'+$suffix+'-pg') -CredentialId (Get-MpvbrLabGuid $original 'CredentialId') -Username ($agentHost+'\opagent') -AgentIp '10.64.30.5') -ne (Get-MpvbrLabGuid $original 'ProtectionGroupId')) { throw 'Lab.MultiPostDeployGroupMismatch' }
        $group=$serverGroup[0]; $groups=@($originalGroup[0])
        $agentDiscovered=@(Get-VBRDiscoveredComputer -ProtectionGroup $groups[0] -ErrorAction Stop | Where-Object { @($_.IPAddress) -contains '10.64.30.5' })
        if ($agentDiscovered.Count -ne 1 -or [string]$agentDiscovered[0].State -cne 'Online' -or [string]$agentDiscovered[0].AgentStatus -cne 'Installed') { throw 'Lab.MultiOriginalAgentNotReady' }
        $agentObjectId=Get-MpvbrLabGuid $agentDiscovered[0] 'ObjectID'
        if($agentObjectId -eq (Get-MpvbrLabGuid $discovered[0] 'ObjectID')){throw 'Lab.MultiMachineScopeUnverified'}
        $specs=@(@{Name='mpvbr-'+$suffix+'-multi-agent';Group=$groups[0];Repo=$repository['mpvbr-'+$suffix+'-multi-r'];Path='C:\mpvbr-multi-data\Agent';Host=$agentHost;Ip='10.64.30.5';Days=14},
            @{Name='mpvbr-'+$suffix+'-multi-vbr';Group=$group;Repo=$repository['mpvbr-'+$suffix+'-multi-r'];Path='C:\mpvbr-multi-data\Vbr';Host=$serverHost;Ip='10.64.30.4';Days=28})
        $client=New-MpvbrLabRestClient
        Set-MpvbrMultiProgress -RunId $RunId -Stage 'SelectedBackups'
        $evidence=@(); $objects=@(); $machine=@()
        foreach ($spec in $specs) {
            Assert-MpvbrSeedDeadline $DeadlineUtc
            $options=New-VBRSelectedFilesBackupOptions -OSPlatform Windows -BackupSelectedFiles -SelectedFiles @($spec.Path) -ErrorAction Stop
            Save-MpvbrMultiSdkShape -RunId $RunId -Phase SelectedFiles -Object $options
            $selected=@(Get-MpvbrLabProperty $options 'SelectedFiles')
            if ($selected.Count -ne 1) { throw 'Lab.MultiSourceScopeMismatch' }
            Assert-MpvbrMultiSource -Actual ([string]$selected[0]) -Expected $spec.Path
            $matching=@(Get-VBRComputerBackupJob -ErrorAction Stop | Where-Object Name -CEQ $spec.Name)
            $prior=@($journal.Jobs | Where-Object Name -CEQ $spec.Name)
            if ($matching.Count -gt 1 -or ($matching.Count -eq 1 -and $prior.Count -ne 1)) { throw 'Lab.MultiJobUnjournaled' }
            if (-not $matching.Count) {
                if ($prior.Count) { throw 'Lab.MultiJobMissing' }
                $storage=New-VBRStorageOptions -CompressionLevel Optimal -StorageOptimizationType LocalTarget -EnableEncryption -EncryptionKey $key[0] -ErrorAction Stop
                $daily=New-VBRDailyOptions -Type Everyday -Period '02:00' -ErrorAction Stop
                $schedule=New-VBRServerScheduleOptions -Type Daily -DailyOptions $daily -ErrorAction Stop
                $job=Add-VBRComputerBackupJob -OSPlatform Windows -Type Server -Mode ManagedByBackupServer -Name $spec.Name -BackupObject $spec.Group `
                    -BackupType SelectedFiles -SelectedFilesOptions $options -BackupRepository $spec.Repo -RetentionPolicy $spec.Days `
                    -RetentionType RestoreDays -StorageOptions $storage -ScheduleOptions $schedule -EnableSchedule -ErrorAction Stop
                $id=Get-MpvbrLabGuid $job 'Id'
                $journal.Jobs=@($journal.Jobs)+@([pscustomobject]@{Name=$spec.Name;Id=$id.ToString();Path=$spec.Path;RepositoryId=[string]$spec.Repo.Id;GroupId=[string]$spec.Group.Id;Days=$spec.Days})
                Save-MpvbrMultiJournal $journal
            } else { $job=$matching[0] }
            $bound=@($journal.Jobs | Where-Object Name -CEQ $spec.Name)
            if ($bound.Count -ne 1 -or (Get-MpvbrLabGuid $job 'Id') -ne (Get-MpvbrLabGuid $bound[0] 'Id') -or
                $bound[0].Path -cne $spec.Path -or [string]$bound[0].RepositoryId -ine [string]$spec.Repo.Id -or
                [string]$bound[0].GroupId -ine [string]$spec.Group.Id -or $bound[0].Days -ne $spec.Days) { throw 'Lab.MultiJobBindingMismatch' }
            $readback=@(Get-VBRComputerBackupJob -ErrorAction Stop | Where-Object { [string]$_.Id -ieq [string]$job.Id })
            if ($readback.Count -ne 1) { throw 'Lab.MultiJobReadbackMissing' }
            Save-MpvbrMultiSdkShape -RunId $RunId -Phase ComputerBackupJob -Object $readback[0]
            $liveOptions=Get-MpvbrLabProperty $readback[0] 'SelectedFilesOptions'
            $livePaths=@(Get-MpvbrLabProperty $liveOptions 'SelectedFiles')
            if ($livePaths.Count -ne 1) { throw 'Lab.MultiSourceScopeMismatch' }
            Assert-MpvbrMultiSource -Actual ([string]$livePaths[0]) -Expected $spec.Path
            Assert-MpvbrSeedDeadline $DeadlineUtc
            $session=Get-MpvbrLabRestSession -Client $client -ServerPassword $secrets.server
            $detail=Invoke-MpvbrLabRest -Client $client -Origin $session.Origin -Token $session.Token -Method GET -Path ('/api/v1/jobs/'+[string]$job.Id)
            Assert-MpvbrMultiJobPolicy $detail ([string]$job.Id) $spec.Name $spec.Days
            $started=[datetime]::UtcNow
            Start-VBRComputerBackupJob -Job $readback[0] -RunAsync -ErrorAction Stop | Out-Null
            do {
                Assert-MpvbrSeedDeadline $DeadlineUtc
                $latest=@(Get-VBRComputerBackupJobSession -Name $spec.Name -ErrorAction Stop | Sort-Object CreationTime -Descending | Select-Object -First 1)
                if($latest.Count -eq 1 -and [string]$latest[0].State -ceq 'Stopped' -and $latest[0].CreationTime.ToUniversalTime() -ge $started.AddSeconds(-2)){break}
                Start-Sleep -Seconds 5
            } while([datetime]::UtcNow -lt $DeadlineUtc.ToUniversalTime())
            if ($latest.Count -ne 1 -or [string]$latest[0].State -cne 'Stopped') { throw 'Lab.MultiBackupSessionMissing' }
            Assert-MpvbrBackupSession -Session $latest[0] -ExpectedJobId (Get-MpvbrLabGuid $job 'Id') -StartedUtc $started
            $session=Get-MpvbrLabRestSession -Client $client -ServerPassword $secrets.server
            $proof=Get-MpvbrLabBackupEvidence -Client $client -Origin $session.Origin -Token $session.Token -JobName $spec.Name -DeadlineUtc $DeadlineUtc
            if ($proof.JobId -ine [string]$job.Id -or $proof.RetentionUnit -cne 'Days') { throw 'Lab.MultiRetentionUnverified' }
            $detail=Invoke-MpvbrLabRest -Client $client -Origin $session.Origin -Token $session.Token -Method GET -Path ('/api/v1/jobs/'+$proof.JobId)
            Assert-MpvbrMultiJobPolicy $detail ([string]$job.Id) $spec.Name $spec.Days
            $names=Get-MpvbrMultiBackupObjects -Client $client -Origin $session.Origin -Token $session.Token -JobId $proof.JobId -ExpectedNames @($spec.Host,$spec.Ip) -DeadlineUtc $DeadlineUtc
            $objects+=@($names | ForEach-Object { $_.Id })
            $machine+=@([pscustomobject]@{JobId=$proof.JobId;Host=$spec.Host;Ip=$spec.Ip;BackupObjects=@($names);DiscoveredId=if($spec.Ip -eq '10.64.30.4'){[string]$discovered[0].ObjectID}else{[string]$agentDiscovered[0].ObjectID}})
            $evidence+=@([pscustomobject]@{JobId=$proof.JobId;Name=$spec.Name;RepositoryId=[string]$spec.Repo.Id;SourcePath=$spec.Path;RetentionUnit='Days';RetentionQuantity=$spec.Days;Encrypted=$true;ObjectIds=@($names | ForEach-Object { $_.Id })})
        }
        $repositoryIds=@($seed.RepositoryId)+@($repoSpecs | ForEach-Object { [string]$repository[$_.Name].Id })
        $objectIds=@($seed.BackupObjectIds)+@($objects) | Sort-Object -Unique
        if (@($objectIds).Count -lt 2 -or @($machine | Select-Object -ExpandProperty Host -Unique).Count -ne 2 -or
            @($machine[0].BackupObjects).Count -lt 1 -or @($machine[1].BackupObjects).Count -lt 1 -or
            @($machine[1].BackupObjects | Where-Object { $_.Id -in @($machine[0].BackupObjects | ForEach-Object Id) }).Count) {
            throw 'Lab.MultiMachineScopeUnverified'
        }
        $capacityMixedThresholdGB=$null
        if (-not $capacityMixSkipped) {
            $rFree=[math]::Floor((Get-Volume -DriveLetter R -ErrorAction Stop).SizeRemaining/1GB)
            $cFree=[math]::Floor((Get-Volume -DriveLetter C -ErrorAction Stop).SizeRemaining/1GB)
            if ([math]::Abs($rFree-$cFree) -ge 10) {
                $candidate=[int][math]::Floor(($rFree+$cFree)/2)
                if ($candidate -gt 20 -and $candidate -le 100000 -and $candidate -gt [math]::Min($rFree,$cFree) -and
                    $candidate -le [math]::Max($rFree,$cFree)) { $capacityMixedThresholdGB=$candidate }
            }
        }
        $result=[pscustomobject]@{RunId=$RunId;JobIds=@($seed.JobId)+@($evidence | ForEach-Object JobId);
            RepositoryIds=$repositoryIds;BackupObjectIds=@($objectIds);RetentionUnit='Days';
            PerJob=@($evidence);ActualMachineIdentityProof=@($machine);CapacityMixSkipped=($null -eq $capacityMixedThresholdGB);
            CapacityMixedThresholdGB=$capacityMixedThresholdGB;
            OriginalJobId=$seed.JobId;OriginalRepositoryId=$seed.RepositoryId;OriginalRetentionUnit=$seed.RetentionUnit;
            SourcePaths=@($journal.Sources);CompletedUtc=[datetime]::UtcNow.ToString('o') }
        $result | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath 'C:\mpvbrlab\multi-scope.json' -Encoding utf8 -ErrorAction Stop
        Set-MpvbrMultiProgress -RunId $RunId -Stage 'Complete'
        return $result
    } catch {
        $message=[string]$_.Exception.Message
        foreach($value in $secrets.PSObject.Properties.Value){if($value -is [string] -and $value){$message=$message.Replace($value,'[REDACTED]')}}
        $message=[regex]::Replace($message,'(?im)(password|token|secret|licensekey)\s*[:=]\s*[^\r\n]+','$1=[REDACTED]')
        if($message.Length -gt 4096){$message=$message.Substring(0,4096)}
        @{Code=if($_.Exception.Message -match '^Lab\.[A-Za-z0-9.]+$'){$_.Exception.Message}else{'Lab.MultiSeedFailure'};Message=$message;Line=$_.InvocationInfo.ScriptLineNumber;Type=$_.Exception.GetType().FullName}|ConvertTo-Json|Set-Content 'C:\mpvbrstage\multi-seed-failure.json' -Encoding utf8
        throw 'Lab.MultiSeedFailure'
    } finally {
        if ($client) { $client.Dispose() }
        Disconnect-VBRServer -ErrorAction SilentlyContinue | Out-Null
    }
}
