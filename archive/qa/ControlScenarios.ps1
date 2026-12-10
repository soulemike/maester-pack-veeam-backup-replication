function Get-VbrControlScenario {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('1001','1002','1003','2001','2002','2003','2010','2011','2012','2013','2014','2015','2016','3001','3002','3003','3004','3005','3006','3007','4001','4010','4011','4020','4030','4031','4032','4033')][string]$Control,
        [Parameter(Mandatory)][ValidateSet('Pass','Fail','Investigate')][string]$Outcome
    )
    # Each invocation owns fresh data; neither the source fixture nor another scenario is mutated.
    $now = [DateTimeOffset]::UtcNow
    $jobId = '11111111-1111-1111-1111-111111111111'
    $objectId = '22222222-2222-2222-2222-222222222222'
    $backupId = '33333333-3333-3333-3333-333333333333'
    $repositoryId = '44444444-4444-4444-4444-444444444444'
    $sessionId = '66666666-6666-6666-6666-666666666666'
    $job = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'fixtures/agent-windows.json') -Raw | ConvertFrom-Json
    $job | Add-Member -NotePropertyName name -NotePropertyValue 'Synthetic backup job' -Force
    $secondJobId = '99999999-9999-9999-9999-999999999999'
    $jobsById = $null
    if ($Control -eq '2014') {
        $job.type = 'VSphereBackup'
        $job | Add-Member -NotePropertyName virtualMachines -NotePropertyValue ([pscustomobject]@{
            includes = @([pscustomobject]@{platform='VSphere';type='Tag';hostName='vcenter.example';name='Synthetic tag';objectId='tag-12'})
            excludes = [pscustomobject]@{vms=@();disks=@()} }) -Force
        if ($Outcome -eq 'Fail') { $job.virtualMachines.includes[0].type = 'VirtualMachine' }
        if ($Outcome -eq 'Investigate') { $job.virtualMachines.includes[0].type = 'Multitag' }
    }
    if ($Control -eq '2015') {
        $second = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'fixtures/agent-windows.json') -Raw | ConvertFrom-Json
        $second.id = $secondJobId; $second.name = 'Synthetic standard job'
        $jobsById = @{ $jobId = $job; $secondJobId = $second }
    }
    $config = [pscustomobject]@{
        isEnabled = $true; restorePointsToKeep = 14; encryption = [pscustomobject]@{ isEnabled = $true }
        schedule = [pscustomobject]@{ isEnabled = $true; daily = [pscustomobject]@{ isEnabled = $true; dailyKind = 'Everyday' } }
        lastSuccessfulBackup = [pscustomobject]@{ lastSuccessfulTime = $now.AddHours(-2).ToString('o') }
    }
    $repo = [pscustomobject]@{ id = $repositoryId; isOnline = $true; isOutOfDate = $false; capacityGB = 100; freeGB = 25 }
    $backup = [pscustomobject]@{ id = $backupId; jobId = $jobId }
    $point = [pscustomobject]@{ id='88888888-8888-8888-8888-888888888888'; backupId = $backupId; creationTime = $now.AddHours(-2).ToString('o') }
    $session = [pscustomobject]@{ id = $sessionId; originalSessionId = $sessionId; jobId = $jobId
        name = 'Synthetic backup session'
        sessionType = 'BackupJob'; creationTime = $now.AddHours(-3).ToString('o')
        endTime = $now.AddHours(-2).ToString('o'); state = 'Stopped'; result = [pscustomobject]@{ result = 'Success'; isCanceled = $false } }
    $server = [pscustomobject]@{ vbrId = '55555555-5555-5555-5555-555555555555'; buildVersion = '13.1.2.57' }
    $analyzer = [pscustomobject]@{ id='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'; sessionType='SecurityComplianceAnalyzer'
        state='Stopped'; creationTime=$now.AddHours(-3).ToString('o'); endTime=$now.AddHours(-2).ToString('o')
        result=[pscustomobject]@{result='Success';isCanceled=$false} }
    $findingStatus=if($Control -eq '4020' -and $Outcome -eq 'Fail'){'Violation'}else{'OK'}
    $finding=[ordered]@{id='bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';bestPractice='Synthetic Windows setting'
        status=$findingStatus;note='PRIVATE_FINDING_NOTE_SENTINEL'}
    $bestPractices=[ordered]@{items=@($finding)}
    $role=[ordered]@{id='dddddddd-dddd-dddd-dddd-dddddddddddd';name='Backup Viewer';isBuiltIn=$true}
    $users=@([ordered]@{id='cccccccc-cccc-cccc-cccc-cccccccccccc';name='EXAMPLE\synthetic-reader';type='InternalUser';roles=@($role);isServiceAccount=$true;mfaEnabled=$false;password='PRIVATE_IDENTITY_PASSWORD_SENTINEL'})
    $applications=@([ordered]@{id='eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee';clientId='urn:veeam:oauth:client:synthetic-app';name='Synthetic application';owner='EXAMPLE\synthetic-admin';roles=@($role);creationTime=$now.AddHours(-2).ToString('o');secretDetails=@{creationTime=$now.AddHours(-1).ToString('o');expirationTime=$now.AddHours(2).ToString('o')};secret='PRIVATE_APPLICATION_SECRET_SENTINEL'})
    if($Control -eq '4030' -and $Outcome -eq 'Fail'){$users[0].mfaEnabled='false'}
    if($Control -eq '4030' -and $Outcome -eq 'Investigate'){$users[0].type='Unknown'}
    if($Control -eq '4031' -and $Outcome -eq 'Fail'){$applications[0].secretDetails.expirationTime=$now.AddHours(-3).ToString('o')}
    if($Control -eq '4031' -and $Outcome -eq 'Investigate'){$applications[0].owner=$null}
    if($Control -eq '4020' -and $Outcome -eq 'Investigate'){$bestPractices.items=@($finding,([ordered]@{id=$finding.id;bestPractice='Different name';status='Suppressed';note='SECRET_OTHER_NOTE'}))}
    $policy = @{ ExpectedJobIds = @($jobId); ExpectedRepositoryIds = @($repositoryId)
        ExpectedProtectedObjectIds = @($objectId); ClassifiedApplicationJobIds = @($jobId)
        MinimumVersion = [version]'13.1.2.57'; MinimumServerBuild = '13.1.2.57'
        MinimumConfigurationBackupRestorePoints = 14; MaximumConfigurationBackupAgeHours = 48
        MinimumRetentionDays = 14; MinimumRestorePoints = 14; MaximumRestorePointAgeHours = 26
        MaximumRunningSessionHours = 12; MinimumFreeSpacePercent = 15; MinimumFreeSpaceGB = 20
        WarningHandling = 'Investigate'; MaximumSecurityAnalyzerAgeHours=48 }
    $policy.MinimumAvailableRestorePoints=14;$policy.RequiredRecoveryDays=14
    if ($Control -eq '2016') {
        $policy.CatchAllJobName = $job.name
        $policy.CatchAllJobId = $jobId
        $policy.ExpectedJobIds = @()
        if ($Outcome -eq 'Fail') { $job.isDisabled = $true }
        if ($Outcome -eq 'Investigate') { $job.storage.retentionPolicy.type = 'RestorePoints' }
    }
    if ($Control -eq '2014') { $policy.PreferredVmwareAssignment = 'Tags' }
    if ($Control -eq '2015') {
        $policy.ExpectedJobIds = @($jobId,$secondJobId)
        $policy.ServiceClassPolicyJson = (@{Classes=@(
            @{Name='Priority';MinimumRetentionDays=14;RequiredJobBackupDays=@('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday');JobIds=@($jobId)},
            @{Name='Standard';MinimumRetentionDays=7;RequiredJobBackupDays=@('Monday','Wednesday','Friday');JobIds=@($secondJobId)}
        )} | ConvertTo-Json -Depth 7 -Compress)
        if ($Outcome -eq 'Fail') { $job.storage.retentionPolicy.quantity = 13 }
        if ($Outcome -eq 'Investigate') { $job.storage.retentionPolicy.type = 'RestorePoints' }
    }
    $history=@($point)
    if($Control -in @('3006','3007')){
        $history=@($point)+@(1..13|ForEach-Object{[pscustomobject]@{id=[guid]::NewGuid().ToString();backupId=$backupId;creationTime=([DateTimeOffset]::new($now.UtcDateTime.Date,[TimeSpan]::Zero)).AddDays(-$_).AddHours(12).ToString('o')}})
        if($Control -eq '3007'){$policy.RequiredRecoveryDays=3}
        if($Outcome -eq 'Fail'){
            if($Control -eq '3006'){$history=@($history|Select-Object -First 13)}
            else{$missing=$now.UtcDateTime.Date.AddDays(-2);$history=@($history|Where-Object{([DateTimeOffset]$_.creationTime).UtcDateTime.Date -ne $missing})}
        }
        if($Outcome -eq 'Investigate'){$history[0].creationTime=$now.AddHours(1).ToString('o')}
    }

    if ($Outcome -ne 'Pass') {
        switch ($Control) {
            '1001' { $server.buildVersion = if ($Outcome -eq 'Fail') { '13.1.2.56' } else { $null } }
            '1003' { $analyzer.result.result = if ($Outcome -eq 'Fail') { 'Failed' } else { 'None' } }
            '1002' { $repo.isOnline = if ($Outcome -eq 'Fail') { $false } else { $null } }
            '2001' { $config.isEnabled = if ($Outcome -eq 'Fail') { $false } else { $null } }
            '2002' { $config.restorePointsToKeep = if ($Outcome -eq 'Fail') { 13 } else { $null } }
            '2003' { $config.schedule.daily.dailyKind = if ($Outcome -eq 'Fail') { 'WeekDays' } else { $null } }
            '2010' { $job.storage.retentionPolicy.quantity = if ($Outcome -eq 'Fail') { 13 } else { $null } }
            '2011' {
                $job.storage.retentionPolicy.type = if ($Outcome -eq 'Fail') { 'RestorePoints' } else { $null }
                $job.storage.retentionPolicy.quantity = if ($Outcome -eq 'Fail') { 90 } else { $null }
            }
            '2012' { $job.schedule.runAutomatically = if ($Outcome -eq 'Fail') { $false } else { $null } }
            '2013' { $job.storage.advancedSettings.backupHealth.isEnabled = if ($Outcome -eq 'Fail') { $false } else { $null } }
            '3001' {
                if ($Outcome -eq 'Fail') { $point.creationTime = $now.AddHours(-27).ToString('o') }
                else { $point.backupId = '77777777-7777-7777-7777-777777777777' }
            }
            '3002' { $session.result.result = if ($Outcome -eq 'Fail') { 'Failed' } else { 'Unknown' } }
            '3003' {
                $session.state = if ($Outcome -eq 'Fail') { 'Working' } else { 'Unrecognized' }
                $session.endTime = $null
                $session.creationTime = $now.AddHours($(if ($Outcome -eq 'Fail') { -13 } else { -2 })).ToString('o')
            }
            '3004' { $repo.freeGB = if ($Outcome -eq 'Fail') { 10 } else { $null } }
            '3005' {
                $config.lastSuccessfulBackup.lastSuccessfulTime = if ($Outcome -eq 'Fail') {
                    $now.AddHours(-49).ToString('o')
                } else { $now.AddHours(-2).ToString('yyyy-MM-ddTHH:mm:ss') }
            }
            '4001' { $config.encryption.isEnabled = if ($Outcome -eq 'Fail') { $false } else { $null } }
            '4010' { $job.storage.advancedSettings.storageData.encryption.isEnabled = if ($Outcome -eq 'Fail') { $false } else { $null } }
            '4011' { $job.guestProcessing.appAwareProcessing.isEnabled = if ($Outcome -eq 'Fail') { $false } else { $null } }
        }
    }
    if ($Control -eq '3003' -and $Outcome -eq 'Pass') { $session.state = 'Working'; $session.endTime = $null }
    $operations = @{
        GetServerInfo = $server; GetConfigBackupOptions = $config
        GetAllRepositories = @([pscustomobject]@{id=$repositoryId;name='Synthetic repository'})
        GetAllBackupObjects = @([pscustomobject]@{id=$objectId;name='Synthetic protected computer'})
        GetAllRepositoriesStates = @($repo); GetAllJobs = @([pscustomobject]@{ id = $jobId; name = $job.name; type = $job.type })
        GetJob = $job; GetAllBackups = @($backup); GetBackupObjectRestorePointsWithFiltering = $history
        GetAllSessions = @($session); GetSecurityAnalyzerSession=$analyzer;GetBestPracticesComplianceResult=$bestPractices
        ViewAllUsers=$users;ViewAllApplications=$applications
    }
    if ($Control -eq '2015') { $operations.GetAllJobs = @([pscustomobject]@{id=$jobId;type=$job.type;name=$job.name},[pscustomobject]@{id=$secondJobId;type=$second.type;name=$second.name}) }
    $scenario = [pscustomobject]@{ Control = $Control; Id = "MP.VBR.$Control"; Outcome = $Outcome
        ExpectedStatus = $(if ($Control -eq '4033' -and $Outcome -eq 'Investigate') { 'Fail' } elseif ($Control -eq '2011' -and $Outcome -eq 'Pass') { 'Skipped' } elseif ($Control -in @('4011','4030','4031','4032') -or ($Control -eq '4020' -and $Outcome -eq 'Pass')) { 'Investigate' } else { $Outcome }); Policy = $policy; Operations = $operations
        JobId = $jobId; ObjectId = $objectId; RepositoryId = $repositoryId; AcquiredAt = $now }
    if ($jobsById) { $scenario | Add-Member -NotePropertyName JobsById -NotePropertyValue $jobsById }
    if ($Control -eq '4033') {
        $cert = [pscustomobject]@{ PublicKeyOid='2.16.840.1.101.3.4.3.17'; PublicKeyParametersAbsent=$true
            PublicKeyBytes=1312; PublicKeyUnusedBits=0; SignatureOid='2.16.840.1.101.3.4.3.17'
            TbsSignatureOid='2.16.840.1.101.3.4.3.17'; SignatureParametersAbsent=$true
            SignatureBytes=2420; SignatureUnusedBits=0; StructureValid=$true; FingerprintSha256=('a'*64) }
        $pqc = [pscustomobject]@{ AcquiredAt=$now.ToString('o'); EndpointLabel='https://synthetic.invalid:443'
            TransportSecurity='Verified'; ObservationSucceeded=$true; FailureCode='None'; TlsProtocol='Tls13'
            CipherSuiteId=4866; CipherSuiteName='TLS_AES_256_GCM_SHA384'; ClientOfferedGroups=@(4588)
            ClientCapabilitiesVerified=$true; KeyExchangeGroupId=4588; KeyExchangeGroupName='X25519MLKEM768'
            FreshHandshake=$true; AuthenticatedPeer=$true; ValidatedPath=@($cert); LeafFingerprintSha256=('a'*64)
            RevocationProvenance='EnvironmentPolicyNotIndependentlyVerified' }
        if ($Outcome -eq 'Fail') { $pqc.KeyExchangeGroupId=29; $pqc.KeyExchangeGroupName='X25519' }
        if ($Outcome -eq 'Investigate') { $pqc.ObservationSucceeded=$false; $pqc.FailureCode='ObservationUnavailable'; $pqc.ClientCapabilitiesVerified=$false }
        $scenario | Add-Member -NotePropertyName PqcEvidence -NotePropertyValue $pqc
    }
    return $scenario
}
