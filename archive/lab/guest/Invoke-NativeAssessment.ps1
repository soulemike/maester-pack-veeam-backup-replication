# Function-only entry point. Parent installs a reviewed, hash-verified Maester pack and
# establishes OS trust for the private VBR TLS certificate before calling this function.
function Get-MpvbrNativeVerdict {
    param([Parameter(Mandatory)]$NativeResult, [Parameter(Mandatory)][string[]]$RequiredIds)
    $rows = @($NativeResult.Tests)
    $matrix = foreach ($id in $RequiredIds) {
        $match = @($rows | Where-Object { $_.Id -ceq $id })
        $result = if ($match.Count -eq 1 -and $match[0].Result -cin @('Passed','Failed','Investigate','Error','Skipped','NotRun')) {
            [string]$match[0].Result
        } else { 'MissingOrAmbiguous' }
        [pscustomobject]@{ Id = $id; Result = $result }
    }
    $failures = @($matrix | Where-Object Result -CNE 'Passed')
    [pscustomobject]@{ Status = if ($failures.Count) { 'Failed' } else { 'Passed' }
        ExpectedCount = $RequiredIds.Count; PassedCount = $RequiredIds.Count - $failures.Count
        FailureCount = $failures.Count; ControlMatrix = @($matrix)
        FailureMarkers = @($failures | ForEach-Object { "$($_.Id):$($_.Result)" }) }
}

function Get-MpvbrNativeThresholdOverrides {
    param([hashtable]$ThresholdOverrides)
    $result = @{}
    if ($null -eq $ThresholdOverrides) { return $result }
    foreach ($key in $ThresholdOverrides.Keys) {
        if ($key -cnotin @('MinimumRetentionDays','MinimumFreeSpaceGB','MinimumAvailableRestorePoints','RequiredRecoveryDays')) { throw 'Lab.InvalidThresholdOverride' }
        $value = $ThresholdOverrides[$key]
        $minimum=if($key -ceq 'RequiredRecoveryDays'){0}else{1}
        $maximum=if($key -ceq 'RequiredRecoveryDays'){365}elseif($key -ceq 'MinimumFreeSpaceGB'){100000}else{9999}
        if ($value -isnot [int] -or $value -lt $minimum -or $value -gt $maximum) {
            throw 'Lab.InvalidThresholdOverride'
        }
        $result[$key] = $value
    }
    return $result
}

function Invoke-MpvbrLabNativeAssessment {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$PackFolder,
          [Parameter(Mandatory)][pscredential]$Credential,
          [Parameter(Mandatory)][uri]$ServerUri,
          [Parameter(Mandatory)][string[]]$ExpectedJobIds,
          [Parameter(Mandatory)][string[]]$ExpectedRepositoryIds,
          [Parameter(Mandatory)][string[]]$ExpectedProtectedObjectIds,
          [Parameter(Mandatory)][ValidatePattern('^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{8}-(?:[a-fA-F0-9]{4}-){3}[a-fA-F0-9]{12})$')][string]$RunId,
          [Parameter(Mandatory)][ValidateSet('AgentWindows','AgentLinux','VMware','HyperV')][string]$ExpectedWorkload,
          [Parameter(Mandatory)][ValidateSet('Days','RestorePoints')][string]$RetentionUnit,
          [ValidatePattern('^[a-z0-9-]{1,32}$')][string]$Scenario = 'baseline',
           [string[]]$ClassifiedApplicationJobIds = @(),
            [hashtable]$ThresholdOverrides,
            [string]$ServiceClassPolicyJson = '')
    $validatedOverrides = Get-MpvbrNativeThresholdOverrides -ThresholdOverrides $ThresholdOverrides
    if($ServiceClassPolicyJson){
        if($ServiceClassPolicyJson.Length -gt 4096){throw 'Lab.InvalidServiceClassPolicy'}
        try{$servicePolicy=ConvertFrom-Json -InputObject $ServiceClassPolicyJson -ErrorAction Stop}
        catch{throw 'Lab.InvalidServiceClassPolicy'}
        $classes=@($servicePolicy.Classes)
        $names=@($classes|ForEach-Object{$_.Name})
        $allJobs=@($classes|ForEach-Object{@($_.JobIds)})
        $days=@('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday')
        if(@($servicePolicy.PSObject.Properties.Name).Count -ne 1 -or $classes.Count -ne 2 -or
           @($names|Sort-Object -Unique).Count -ne 2 -or @($names|Where-Object{$_ -cnotin @('Lab14Day','Lab28Day')}).Count -or
           @($allJobs|Sort-Object -Unique).Count -ne @($ExpectedJobIds).Count -or
           @($allJobs|Where-Object{$_ -notin $ExpectedJobIds}).Count){throw 'Lab.InvalidServiceClassPolicy'}
        foreach($class in $classes){
            if(@($class.PSObject.Properties.Name).Count -ne 4 -or
               $class.MinimumRetentionDays -ne $(if($class.Name -ceq 'Lab14Day'){14}else{28}) -or
               @($class.JobIds).Count -lt 1 -or @($class.RequiredJobBackupDays).Count -lt 1 -or
               @($class.RequiredJobBackupDays).Count -gt 7 -or
               @($class.RequiredJobBackupDays|Sort-Object -Unique).Count -ne @($class.RequiredJobBackupDays).Count -or
               @($class.RequiredJobBackupDays|Where-Object{$_ -cnotin $days}).Count){throw 'Lab.InvalidServiceClassPolicy'}
        }
    }
    if ($env:COMPUTERNAME -notmatch '^mpvbr-[a-z0-9-]+$' -or
        -not (Test-Path -LiteralPath 'C:\mpvbrlab\owner.json' -PathType Leaf) -or
        (Get-Content -LiteralPath 'C:\mpvbrlab\owner.json' -Raw | ConvertFrom-Json).RunId -cne $RunId -or
        (Get-Content -LiteralPath 'C:\mpvbrlab\owner.json' -Raw | ConvertFrom-Json).Purpose -cne 'Vbr') {
        throw 'Lab.InvalidOwner'
    }
    if (-not $ServerUri.IsAbsoluteUri -or $ServerUri.Scheme -cne 'https' -or
        $ServerUri.UserInfo -or $ServerUri.AbsolutePath -ne '/' -or $ServerUri.Query -or $ServerUri.Fragment -or
        $ServerUri.Port -notin @(443,9419)) { throw 'Lab.InvalidServerOrigin' }
    foreach ($ids in @($ExpectedJobIds,$ExpectedRepositoryIds,$ExpectedProtectedObjectIds)) {
        if (-not $ids -or $ids.Count -eq 0 -or @($ids | Where-Object { $_ -notmatch '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$' }).Count) {
            throw 'Lab.InvalidExpectedInventory'
        }
    }
    $manifest = Join-Path $PackFolder 'maester-pack.json'
    $entry = Join-Path $PackFolder 'public/Invoke-VbrAssessment.ps1'
    if (-not (Test-Path -LiteralPath $manifest -PathType Leaf) -or -not (Test-Path -LiteralPath $entry -PathType Leaf)) {
        throw 'Lab.MissingInstalledPack'
    }
    $metadata = Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json
    if ($metadata.Id -cne 'soulemike.veeam-backup-replication' -or $metadata.Code -cne 'VBR') { throw 'Lab.InvalidPack' }
    $required = @('MP.VBR.2001','MP.VBR.2002','MP.VBR.2003','MP.VBR.3005','MP.VBR.4001',
        'MP.VBR.4010','MP.VBR.3001','MP.VBR.3002','MP.VBR.3004')
    $required += $(if ($RetentionUnit -eq 'Days') { 'MP.VBR.2010' } else { 'MP.VBR.2011' })
    # Always execute the complete shipped pack. The core qualifier remains separate:
    # opposite retention units and unclassified application scope must not be forced green.
    $allIds = @(Get-ChildItem -LiteralPath (Join-Path $PackFolder 'tests') -Filter 'Test.MP.VBR.*.ps1' -File |
        ForEach-Object { $_.BaseName.Substring('Test.'.Length) } | Sort-Object)
    $classifiedIds=@((Get-Content -LiteralPath (Join-Path $PackFolder 'catalog/coverage.json') -Raw|ConvertFrom-Json).Controls.TestId)
    if ($allIds.Count -ne $classifiedIds.Count -or @($classifiedIds|Select-Object -Unique).Count -ne $classifiedIds.Count -or
        @($classifiedIds|Where-Object{$_ -cnotin $allIds}).Count -or @($required|Where-Object{$_ -cnotin $allIds}).Count) { throw 'Lab.InvalidControlInventory' }
    $reportRoot = 'C:\mpvbrlab\reports'
    if (-not (Test-Path -LiteralPath $reportRoot)) { New-Item -Path $reportRoot -ItemType Directory -ErrorAction Stop | Out-Null }
    Set-MpvbrLabAcl -Path $reportRoot
    $output = Join-Path $reportRoot ($RunId + '-' + $Scenario)
    if (Test-Path -LiteralPath $output) { throw 'Lab.ReportAlreadyExists' }
    New-Item -Path $output -ItemType Directory -ErrorAction Stop | Out-Null
    Set-MpvbrLabAcl -Path $output
    $started = [DateTimeOffset]::UtcNow
    $verdict = $null
    $errorCode = $null
    try {
        # Never bind a PSCredential into a persisted GlobalSettings value.
        Connect-Maester -Service VBR.RestApi -ServiceSetting @{
            Server = $ServerUri; Credential = $Credential
            Profile = 'ComprehensiveAdministrator'; AllowAdministrator = $true
        } -ErrorAction Stop | Out-Null
        . $entry
        $config = @{ GlobalSettings = @{
            'VBR.Server' = $ServerUri.AbsoluteUri
            'VBR.ServiceClassPolicyJson' = $ServiceClassPolicyJson
            'VBR.ExpectedJobIds' = @($ExpectedJobIds)
            'VBR.ExpectedRepositoryIds' = @($ExpectedRepositoryIds)
            'VBR.ExpectedProtectedObjectIds' = @($ExpectedProtectedObjectIds)
            'VBR.ClassifiedApplicationJobIds' = @($ClassifiedApplicationJobIds)
            'VBR.MinimumConfigurationBackupRestorePoints' = 14
            'VBR.MinimumRetentionDays' = 14; 'VBR.MinimumRestorePoints' = 14
            'VBR.MinimumAvailableRestorePoints' = 14; 'VBR.RequiredRecoveryDays' = 14
            'VBR.MaximumRestorePointAgeHours' = 26; 'VBR.MaximumConfigurationBackupAgeHours' = 48
        } }
        foreach ($key in $validatedOverrides.Keys) {
            $config.GlobalSettings['VBR.'+$key] = $validatedOverrides[$key]
        }
        $native = Invoke-VbrAssessment -TestId $allIds -Config $config -OutputFolder $output -PassThru -ErrorAction Stop
        $verdict = Get-MpvbrNativeVerdict -NativeResult $native -RequiredIds $required
        $allVerdict = Get-MpvbrNativeVerdict -NativeResult $native -RequiredIds $allIds
    } catch {
        # Exception text, target objects, and inner exceptions can contain secrets.
        $errorCode = if ($_.Exception.Message -match '^VBR\.[A-Za-z0-9.]+$') { $_.Exception.Message } else { 'Lab.AssessmentFailed' }
        $verdict = Get-MpvbrNativeVerdict -NativeResult ([pscustomobject]@{ Tests = @() }) -RequiredIds $required
        $allVerdict = Get-MpvbrNativeVerdict -NativeResult ([pscustomobject]@{ Tests = @() }) -RequiredIds $allIds
    } finally {
        try { Disconnect-Maester -ErrorAction Stop | Out-Null } catch { }
    }
    $summary = [pscustomobject]@{
        RunId = $RunId; Scenario = $Scenario; Status = $verdict.Status; LiveVerified = ($verdict.Status -eq 'Passed' -and $null -eq $errorCode)
        StartedUtc = $started.ToString('o'); FinishedUtc = [DateTimeOffset]::UtcNow.ToString('o')
        NativeMaesterVersion = [string](Get-Module Maester).Version
        PackVersion = [string]$metadata.Version
        PackManifestSha256 = (Get-FileHash -LiteralPath $manifest -Algorithm SHA256).Hash.ToLowerInvariant()
        ExpectedWorkload = $ExpectedWorkload; RetentionUnit = $RetentionUnit
        Policy = @{ MinimumRetentionDays = $(if ($validatedOverrides.ContainsKey('MinimumRetentionDays')) { $validatedOverrides.MinimumRetentionDays } else { 14 }); MinimumRestorePoints = 14
            MinimumAvailableRestorePoints = $(if($validatedOverrides.ContainsKey('MinimumAvailableRestorePoints')){$validatedOverrides.MinimumAvailableRestorePoints}else{14})
            RequiredRecoveryDays = $(if($validatedOverrides.ContainsKey('RequiredRecoveryDays')){$validatedOverrides.RequiredRecoveryDays}else{14})
            MinimumConfigurationBackupRestorePoints = 14; MaximumRestorePointAgeHours = 26
            MaximumConfigurationBackupAgeHours = 48; MinimumFreeSpaceGB = $(if ($validatedOverrides.ContainsKey('MinimumFreeSpaceGB')) { $validatedOverrides.MinimumFreeSpaceGB } else { 20 }) }
        VerificationThresholdOverrides = $validatedOverrides
        ServiceClassPolicyConfigured = [bool]$ServiceClassPolicyJson
        ServiceClassPolicyNote = 'Explicit assessment-only classes for approved selected jobs; never a VBR configuration change or organizational classification claim.'
        VerificationThresholdNote = 'Validation-only limits; threshold overrides change assessment policy, not VBR job, repository, or server settings.'
        ExpectedJobCount = $ExpectedJobIds.Count; ExpectedRepositoryCount = $ExpectedRepositoryIds.Count
        ExpectedProtectedObjectCount = $ExpectedProtectedObjectIds.Count
        ExpectedCount = $verdict.ExpectedCount; PassedCount = $verdict.PassedCount
        FailureCount = $verdict.FailureCount; ControlMatrix = $verdict.ControlMatrix
        FailureMarkers = $verdict.FailureMarkers; ErrorCode = $errorCode
        AllControlCount = $allVerdict.ExpectedCount; AllControlMatrix = $allVerdict.ControlMatrix
        AllControlsExecuted = (@($allVerdict.ControlMatrix | Where-Object { $_.Result -notin @('Passed','Failed','Investigate','Error') }).Count -eq 0)
        QualificationScope = 'Required core controls only; AllControlMatrix records the complete assessment without claiming full-pack qualification.'
    }
    $summary | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $output 'summary.json') -Encoding utf8 -ErrorAction Stop
    # Native HTML/JSON is private live evidence, not sanitized publication material.
    Set-MpvbrLabAcl -Path (Join-Path $output 'summary.json') -File
    return $summary
}
