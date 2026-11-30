# Verdicts are pure data until the native wrapper maps them to Maester outcomes.
function New-VbrVerdict {
    param([ValidateSet('Pass','Fail','Investigate')][string]$Status, [string]$Reason,
        [object[]]$ObjectIds = @(), $Measured = $null, $Threshold = $null, $AcquiredAt = $null)
    return [pscustomobject]@{ Status = $Status; Reason = $Reason; ObjectIds = @($ObjectIds)
        Measured = $Measured; Threshold = $Threshold; AcquiredAt = $AcquiredAt
        EvidenceType = 'DocSchemaContract'; Baseline = 'VBR.v0.1' }
}

function Test-VbrRequiredScheduleDays {
    param([string[]]$Days)
    $week = @('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday')
    if ($null -eq $Days -or $Days.Count -lt 1 -or $Days.Count -gt 7) { return $false }
    $seen = [collections.generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($day in $Days) {
        if ($day -cnotin $week -or -not $seen.Add($day)) { return $false }
    }
    return $true
}

function Test-VbrInventory {
    param([string[]]$ExpectedIds, [object[]]$Actual, [string]$IdProperty = 'Id')
    if (-not $ExpectedIds -or $ExpectedIds.Count -eq 0) { return (New-VbrVerdict Investigate 'Expected inventory is not configured.') }
    $seen = [collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $Actual) {
        $id = Get-VbrField $item @($IdProperty)
        if (-not (Test-VbrGuid $id) -or -not $seen.Add($id)) { return (New-VbrVerdict Investigate 'Inventory contains an invalid or duplicate identifier.') }
    }
    $missing = @($ExpectedIds | Where-Object { -not (Test-VbrGuid $_) -or -not $seen.Contains($_) })
    if ($missing.Count) { return (New-VbrVerdict Investigate 'Expected inventory is not fully visible.' $missing) }
    return (New-VbrVerdict Pass 'Expected inventory is visible.' $ExpectedIds)
}

function Test-VbrJobPolicy {
    param([object[]]$Jobs, [string[]]$ExpectedJobIds, [ValidateSet('Days','RestorePoints','Encryption','Daily','Health','ApplicationAware')]$Check,
        [int]$Minimum = 14, [string[]]$ClassifiedJobIds = @(),
        [string[]]$RequiredDays = @('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday'))
    if ($Check -eq 'Daily' -and -not (Test-VbrRequiredScheduleDays $RequiredDays)) {
        return (New-VbrVerdict Investigate 'Required job schedule days are invalid or duplicated.')
    }
    $inventory = Test-VbrInventory $ExpectedJobIds $Jobs
    if ($inventory.Status -ne 'Pass') { return $inventory }
    $fail = @(); $unknown = @(); $measured = @(); $unitMismatch = @(); $missingClassification = @(); $unknownCapability = @()
    $target = if ($Check -in @('Days','RestorePoints')) { $Minimum } elseif ($Check -eq 'Daily') { @($RequiredDays) } else { $true }
    foreach ($id in $ExpectedJobIds) {
        $job = @($Jobs | Where-Object { $_.Id -eq $id })[0]
        switch ($Check) {
            'Days' { $value = $job.Retention; $needed = 'Days' }
            'RestorePoints' { $value = $job.Retention; $needed = 'RestorePoints' }
            'Encryption' { $value = $job.Encryption }
            'Daily' { $value = $job.Daily }
            'Health' { $value = $job.Health }
            'ApplicationAware' { $value = $job.ApplicationAware }
        }
        if ($Check -eq 'ApplicationAware') {
            $classified = $id -in $ClassifiedJobIds
            $measured += [pscustomobject]@{Id=$id;Value=$value.Value;Classified=$classified}
            if ($job.Family -eq 'Unknown') { $unknown += $id; $unknownCapability += $id }
            elseif ($value.State -eq 'Supported' -and $value.Value -eq $false) { $fail += $id }
            elseif ($value.State -ne 'Supported') { $unknown += $id; $unknownCapability += $id }
            elseif (-not $classified) { $unknown += $id; $missingClassification += $id }
            continue
        }
        if ($job.Family -eq 'Unknown') { $unknown += $id; continue }
        if ($Check -eq 'Daily') {
            $scheduleDays = Get-VbrField $job @('ScheduleDays')
            $actualDays = if ($null -ne $scheduleDays -and $scheduleDays.State -eq 'Supported') { @($scheduleDays.Days) } else { @() }
            $measured += [pscustomobject]@{ Id = $id; Value = $value.Value; ScheduledDays = $actualDays
                Automatic = $job.Automatic.Value; Disabled = $job.Disabled.Value }
            if (($value.State -eq 'Supported' -and -not $value.Value) -or
                ($job.Disabled.State -eq 'Supported' -and $job.Disabled.Value) -or
                ($job.Automatic.State -eq 'Supported' -and -not $job.Automatic.Value)) { $fail += $id; continue }
            if ($value.State -ne 'Supported' -or $job.Automatic.State -ne 'Supported' -or
                $job.Disabled.State -ne 'Supported' -or $null -eq $scheduleDays -or
                $scheduleDays.State -ne 'Supported') { $unknown += $id; continue }
            if (@($RequiredDays | Where-Object { $_ -cnotin $actualDays }).Count) { $fail += $id }
            continue
        }
        if ($Check -in @('Days','RestorePoints')) {
            if ($value.State -ne 'Supported') { $unknown += $id; continue }
            $measured += [pscustomobject]@{ Id = $id; Value = $value.Value; Unit = $value.Unit }
            if ($value.Unit -cne $needed) { $unknown += $id; $unitMismatch += $id; continue }
            if ($value.Value -lt $Minimum) { $fail += $id }
        } else {
            if ($value.State -ne 'Supported') { $unknown += $id; continue }
            $measurement = [pscustomobject]@{ Id = $id; Value = $value.Value }
            $measured += $measurement
            if (-not $value.Value) { $fail += $id }
        }
    }
    if ($fail.Count) {
        $reason = if ($Check -eq 'ApplicationAware') { 'Application-aware processing is disabled for an expected job.' } else { 'Configured job protection is below policy.' }
        if ($unitMismatch.Count) { $reason += ' Other jobs use a different retention unit from policy.' }
        if ($missingClassification.Count) { $reason += ' Other jobs are missing application classification.' }
        if ($unknownCapability.Count) { $reason += ' Other application-aware capabilities are unknown.' }
        return (New-VbrVerdict Fail "$reason Unresolved objects=$($unknown.Count)." @($fail + $unknown) $measured $target)
    }
    if ($unknown.Count) {
        $reason = if ($unitMismatch.Count) { 'Retention is reported in a different unit from policy; days and restore points cannot be equated.' }
            elseif ($missingClassification.Count -and $unknownCapability.Count) { 'Application classification is missing and other application-aware capabilities are unknown.' }
            elseif ($missingClassification.Count) { 'Application classification is missing for an expected job.' }
            elseif ($unknownCapability.Count) { 'Application-aware capability is unknown for an expected job.' }
            else { 'Job capability or classification is unknown; no clean result is justified.' }
        return (New-VbrVerdict Investigate $reason $unknown $measured $target)
    }
    return (New-VbrVerdict Pass 'Expected jobs meet the configured policy.' $ExpectedJobIds $measured $target)
}

function Get-VbrAssessmentEvidence {
    param([Parameter(Mandatory)][string]$OperationId, [hashtable]$Parameters = @{}, [switch]$BypassCache)
    $envelope = Invoke-VbrRestRequest -OperationId $OperationId -Parameters $Parameters -BypassCache:$BypassCache
    if ($null -eq $envelope -or $envelope.Complete -isnot [bool] -or -not $envelope.Complete -or
        $envelope.ApiRevision -cne '1.3-rev2' -or $null -eq $envelope.Data -or
        $null -eq (Get-VbrTimestamp $envelope.AcquiredAt) -or $null -eq (Get-VbrTimestamp $envelope.CompletedAt)) {
        throw 'VBR.CollectionIncomplete'
    }
    return $envelope
}

function Get-VbrExpectedJobs {
    param([string[]]$ExpectedJobIds)
    $list = Get-VbrAssessmentEvidence 'GetAllJobs'
    $actual = @($list.Data)
    $inventory = Test-VbrInventory $ExpectedJobIds $actual 'id'
    if ($inventory.Status -ne 'Pass') { return [pscustomobject]@{ Verdict = $inventory; Jobs = @() } }
    $jobs = @()
    foreach ($id in $ExpectedJobIds) {
        $detail = Get-VbrAssessmentEvidence 'GetJob' @{ id = $id }
        if ($detail.Data -is [array] -or (Get-VbrField $detail.Data @('id')) -ne $id) {
            return [pscustomobject]@{ Verdict = (New-VbrVerdict Investigate 'Job detail does not match expected identifier.' @($id)); Jobs = @() }
        }
        $jobs += ConvertTo-VbrJobCapability $detail.Data $detail.AcquiredAt
    }
    return [pscustomobject]@{ Verdict = $inventory; Jobs = $jobs }
}

function Test-VbrRepositoryPolicy {
    param([object[]]$States, [string[]]$ExpectedRepositoryIds, [ValidateSet('Online','Capacity')]$Check,
        [double]$MinimumFreeSpacePercent = 15, [double]$MinimumFreeSpaceGB = 20)
    $inventory = Test-VbrInventory $ExpectedRepositoryIds $States 'id'
    if ($inventory.Status -ne 'Pass') { return $inventory }
    $fail = @(); $unknown = @(); $measured = @()
    foreach ($id in $ExpectedRepositoryIds) {
        $repo = @($States | Where-Object { $_.id -eq $id })[0]
        $online = Get-VbrTypedBoolean (Get-VbrField $repo @('isOnline'))
        $outdated = Get-VbrTypedBoolean (Get-VbrField $repo @('isOutOfDate'))
        $row = [pscustomobject]@{ Id = $id; Online = $online.Value; OutOfDate = $outdated.Value }
        $badState = ($online.State -eq 'Supported' -and $online.Value -eq $false) -or
            ($outdated.State -eq 'Supported' -and $outdated.Value -eq $true)
        $unresolved = $online.State -ne 'Supported' -or $outdated.State -ne 'Supported'
        if ($Check -eq 'Capacity') {
            $capacity = Get-VbrTypedNumber (Get-VbrField $repo @('capacityGB'))
            $free = Get-VbrTypedNumber (Get-VbrField $repo @('freeGB'))
            $validCapacity = $capacity.State -eq 'Supported' -and $free.State -eq 'Supported' -and
                $capacity.Value -gt 0 -and $free.Value -le $capacity.Value
            $row | Add-Member -NotePropertyName FreeGB -NotePropertyValue $(if ($validCapacity) { $free.Value } else { $null })
            $row | Add-Member -NotePropertyName FreePercent -NotePropertyValue $(if ($validCapacity) { 100 * $free.Value / $capacity.Value } else { $null })
            if (-not $validCapacity) { $unresolved = $true }
            elseif ($free.Value -lt $MinimumFreeSpaceGB -or $row.FreePercent -lt $MinimumFreeSpacePercent) { $badState = $true }
        }
        $measured += $row
        if ($badState) { $fail += $id }
        if ($unresolved) { $unknown += $id }
    }
    if ($fail.Count) { return (New-VbrVerdict Fail "Repository does not meet policy; unresolved objects=$($unknown.Count)." @($fail + $unknown | Select-Object -Unique) $measured) }
    if ($unknown.Count) { return (New-VbrVerdict Investigate 'Repository state or capacity is unknown.' $unknown $measured) }
    return (New-VbrVerdict Pass 'Expected repositories meet policy.' $ExpectedRepositoryIds $measured)
}

function Test-VbrConfigurationBackup {
    param($Options, [ValidateSet('Enabled','Retention','Schedule','Encryption','Freshness')]$Check,
        [int]$MinimumRestorePoints = 14, [double]$MaximumAgeHours = 48, [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow,
        [string[]]$RequiredDays = @('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday'))
    switch ($Check) {
        'Enabled' { $v = Get-VbrTypedBoolean (Get-VbrField $Options @('isEnabled')); $target = $true }
        'Encryption' { $v = Get-VbrTypedBoolean (Get-VbrField $Options @('encryption','isEnabled')); $target = $true }
        'Retention' { $v = Get-VbrTypedNumber (Get-VbrField $Options @('restorePointsToKeep')); $target = $MinimumRestorePoints }
        'Schedule' {
            if (-not (Test-VbrRequiredScheduleDays $RequiredDays)) {
                return (New-VbrVerdict Investigate 'Required configuration-backup schedule days are invalid or duplicated.')
            }
            $enabled = Get-VbrTypedBoolean (Get-VbrField $Options @('schedule','isEnabled'))
            $daily = Get-VbrTypedBoolean (Get-VbrField $Options @('schedule','daily','isEnabled'))
            $scheduleDays = Get-VbrScheduleDays (Get-VbrField $Options @('schedule','daily'))
            $actualDays = if ($scheduleDays.State -eq 'Supported') { @($scheduleDays.Days) } else { @() }
            $measured = [pscustomobject]@{ Enabled = $enabled.Value; DailyEnabled = $daily.Value; ScheduledDays = $actualDays }
            if (($enabled.State -eq 'Supported' -and $enabled.Value -eq $false) -or
                ($daily.State -eq 'Supported' -and $daily.Value -eq $false)) {
                return (New-VbrVerdict Fail 'Configuration backup scheduling or its day-based schedule is not enabled.' @() $measured $RequiredDays)
            }
            if ($enabled.State -ne 'Supported' -or $daily.State -ne 'Supported') {
                return (New-VbrVerdict Investigate 'Configuration backup schedule enablement is not verifiable.' @() $measured $RequiredDays)
            }
            if ($scheduleDays.State -ne 'Supported') {
                return (New-VbrVerdict Investigate 'Configuration backup schedule days are unknown or malformed.' @() $measured $RequiredDays)
            }
            if (@($RequiredDays | Where-Object { $_ -cnotin $actualDays }).Count) {
                return (New-VbrVerdict Fail 'Configuration backup schedule does not cover required days.' @() $measured $RequiredDays)
            }
            return (New-VbrVerdict Pass 'Configuration backup schedule covers required days.' @() $measured $RequiredDays)
        }
        'Freshness' {
            $stamp = Get-VbrTimestamp (Get-VbrField $Options @('lastSuccessfulBackup','lastSuccessfulTime'))
            if ($null -eq $stamp) { return (New-VbrVerdict Investigate 'Configuration backup success time is missing or has an invalid time offset.') }
            if ($stamp -gt $Now) { return (New-VbrVerdict Investigate 'Configuration backup success time is in the future; check clock synchronization.' @() ([pscustomobject]@{ObservedTime=$stamp}) $MaximumAgeHours) }
            $age = ($Now - $stamp).TotalHours
            if ($age -gt $MaximumAgeHours) { return (New-VbrVerdict Fail 'Configuration backup last success is too old.' @() $age $MaximumAgeHours $stamp) }
            return (New-VbrVerdict Pass 'Configuration backup last success is within policy.' @() $age $MaximumAgeHours $stamp)
        }
    }
    if ($v.State -ne 'Supported') { return (New-VbrVerdict Investigate 'Configuration backup setting is unknown.') }
    if ($Check -eq 'Retention' -and $v.Value % 1 -ne 0) { return (New-VbrVerdict Investigate 'Configuration backup retention count is not a whole number.' @() $v.Value $target) }
    if ($v.Value -lt $target) { return (New-VbrVerdict Fail 'Configuration backup setting is below policy.' @() $v.Value $target) }
    return (New-VbrVerdict Pass 'Configuration backup setting meets policy.' @() $v.Value $target)
}

function Test-VbrServerBuild {
    param($Server, [version]$MinimumVersion = '13.1.2.57')
    $build = Get-VbrField $Server @('buildVersion')
    if ($build -isnot [string] -or $build -cnotmatch '^\d+\.\d+\.\d+\.\d+$') { return (New-VbrVerdict Investigate 'Server build version is unknown.') }
    $parsed = $null
    if (-not [version]::TryParse($build, [ref]$parsed)) { return (New-VbrVerdict Investigate 'Server build version is unknown.') }
    if ($parsed.Major -ne 13 -or $parsed.Minor -ne 1) { return (New-VbrVerdict Investigate 'Server is outside the current VBR 13.1 qualification target.' @() $build) }
    if ($parsed -lt $MinimumVersion) { return (New-VbrVerdict Fail 'Server build is below approved minimum.' @() $build "$MinimumVersion") }
    return (New-VbrVerdict Pass 'Server build meets approved minimum.' @() $build "$MinimumVersion")
}

function Test-VbrRestorePointFreshness {
    param([object[]]$Backups, [hashtable]$PointsByObject, [string[]]$ExpectedJobIds,
        [string[]]$ExpectedProtectedObjectIds, [double]$MaximumAgeHours = 26,
        [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow)
    if (-not $ExpectedJobIds -or -not $ExpectedProtectedObjectIds) {
        return (New-VbrVerdict Investigate 'Expected job and protected-object inventories are both required.')
    }
    $linked = @($Backups | Where-Object { (Get-VbrField $_ @('jobId')) -in $ExpectedJobIds })
    $inventory = Test-VbrInventory $ExpectedJobIds @($linked | Group-Object jobId | ForEach-Object { $_.Group[0] }) 'jobId'
    if ($inventory.Status -ne 'Pass') { return $inventory }
    if (@($linked | Where-Object { -not (Test-VbrGuid $_.id) }).Count) {
        return (New-VbrVerdict Investigate 'Backup correlation identifier is invalid.')
    }
    $unknown = @(); $stale = @(); $measured = @(); $coveredJobs = @()
    foreach ($objectId in $ExpectedProtectedObjectIds) {
        if (-not (Test-VbrGuid $objectId)) { $unknown += $objectId; continue }
        # Object identity comes from the registered object-scoped route, not an
        # invented backupObjectId property in the restore-point response model.
        $candidates = @($PointsByObject[$objectId] | Where-Object {
            $backupId = Get-VbrField $_ @('backupId')
            @($linked | Where-Object { $_.id -eq $backupId }).Count -gt 0
        })
        if ($candidates.Count -eq 0) { $unknown += $objectId; continue }
        $times = @()
        foreach ($point in $candidates) {
            $time = Get-VbrTimestamp (Get-VbrField $point @('creationTime'))
            if ($null -eq $time -or $time -gt $Now) { $unknown += $objectId; break }
            $times += $time
            $coveredJobs += @($linked | Where-Object { $_.id -eq $point.backupId } | ForEach-Object { $_.jobId })
        }
        if ($objectId -in $unknown) { continue }
        $latest = @($times | Sort-Object -Descending)[0]
        $age = ($Now - $latest).TotalHours
        $jobIds = @($candidates | ForEach-Object { $point = $_; $linked | Where-Object { $_.id -eq $point.backupId } | ForEach-Object { $_.jobId } } | Select-Object -Unique)
        $measured += [pscustomobject]@{ JobIds = $jobIds; Id = $objectId; AgeHours = $age; PointTime = $latest }
        if ($age -gt $MaximumAgeHours) { $stale += $objectId }
    }
    if ($stale.Count) { return (New-VbrVerdict Fail "Protected objects have stale restore points; unresolved objects=$($unknown.Count)." @($stale + $unknown) $measured $MaximumAgeHours) }
    if (@($ExpectedJobIds | Where-Object { $_ -notin $coveredJobs }).Count) {
        return (New-VbrVerdict Investigate 'At least one expected job has no correlated expected-object restore-point evidence.' @() $measured $MaximumAgeHours)
    }
    if ($unknown.Count) { return (New-VbrVerdict Investigate 'Protected-object correlation or timestamp is incomplete.' $unknown $measured $MaximumAgeHours) }
    return (New-VbrVerdict Pass 'Each expected protected object has a recent correlated restore point.' $ExpectedProtectedObjectIds $measured $MaximumAgeHours)
}

function Test-VbrSessionPolicy {
    param([object[]]$Sessions, [string[]]$ExpectedJobIds, [ValidateSet('Outcome','Running')]$Check,
        [double]$MaximumRunningSessionHours = 12, [ValidateSet('Investigate','Fail')][string]$WarningHandling = 'Investigate',
        [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow)
    if (-not $ExpectedJobIds) { return (New-VbrVerdict Investigate 'Expected job inventory is not configured.') }
    $unknown = @(); $failed = @(); $warnings = @(); $measured = @(); $missingHistory = @(); $canceledJobs = @(); $failedResults = @()
    foreach ($jobId in $ExpectedJobIds) {
        if (-not (Test-VbrGuid $jobId)) { $unknown += $jobId; continue }
        $jobSessions = @($Sessions | Where-Object { (Get-VbrField $_ @('jobId')) -eq $jobId })
        if ($jobSessions.Count -eq 0) { $unknown += $jobId; $missingHistory += $jobId; continue }
        $parsed = @()
        foreach ($session in $jobSessions) {
            $sessionId = Get-VbrField $session @('id')
            $created = Get-VbrTimestamp (Get-VbrField $session @('creationTime'))
            $state = Get-VbrField $session @('state')
            $kind = Get-VbrField $session @('sessionType')
            $original = Get-VbrField $session @('originalSessionId')
            $canceled = Get-VbrField $session @('result','isCanceled')
            if ($null -ne $canceled -and $canceled -isnot [bool]) { $unknown += $jobId; break }
            if (-not (Test-VbrGuid $sessionId) -or $null -eq $created -or $created -gt $Now -or
                $state -notin @('Stopped','Starting','Stopping','Working','Pausing','Resuming','WaitingTape','Idle','Postprocessing','WaitingRepository','WaitingSlot','ActionRequired') -or
                $kind -notin @('BackupJob','AgentBackup') -or ($null -ne $original -and -not (Test-VbrGuid $original))) {
                $unknown += $jobId; break
            }
            $end = Get-VbrTimestamp (Get-VbrField $session @('endTime'))
            if ($state -eq 'Stopped' -and ($null -eq $end -or $end -lt $created -or $end -gt $Now)) { $unknown += $jobId; break }
            $parsed += [pscustomobject]@{ Id = $sessionId; Chain = $(if ($original) { $original } else { $sessionId })
                Created = $created; End = $end; State = $state; Canceled = $canceled; Result = $(Get-VbrField $session @('result','result')) }
        }
        if ($jobId -in $unknown) { continue }
        if (@($parsed | Group-Object Id | Where-Object Count -gt 1).Count -or
            @($parsed | Where-Object { $_.Chain -ne $_.Id -and $_.Chain -notin @($parsed.Id) }).Count) {
            $unknown += $jobId; continue
        }
        if ($Check -eq 'Running') {
            foreach ($s in $parsed) {
                if ($s.State -eq 'Stopped') { continue }
                $age = ($Now - $s.Created).TotalHours
                $measured += [pscustomobject]@{ Id = $jobId; SessionId = $s.Id; RunningHours = $age }
                if ($age -gt $MaximumRunningSessionHours) { $failed += $jobId }
            }
            continue
        }
        # Order by start of the original chain, not the last retry's creation time.
        $chains = @($parsed | Group-Object Chain)
        $latest = @($chains | Sort-Object { ($_.Group | Sort-Object Created | Select-Object -First 1).Created } -Descending)[0]
        $chain = @($latest.Group | Sort-Object Created -Descending)
        $terminal = @($chain | Where-Object { $_.State -eq 'Stopped' })
        if ($terminal.Count -eq 0 -or $chain[0].State -ne 'Stopped' -or
            ($chain.Count -gt 1 -and $chain[0].Created -eq $chain[1].Created)) { $unknown += $jobId; continue }
        $last = $chain[0]
        if ($last.Canceled) { $failed += $jobId; $canceledJobs += $jobId }
        $safeResult = if ($last.Result -cin @('Success','Failed','Warning')) { $last.Result } else { 'Unknown' }
        $measured += [pscustomobject]@{ Id = $jobId; SessionId = $last.Id; Result = $safeResult; EndTime = $last.End; Canceled = $last.Canceled }
        switch -CaseSensitive ($last.Result) {
            'Success' { }
            'Failed' { $failed += $jobId; $failedResults += $jobId }
            'Warning' { $warnings += $jobId }
            default { $unknown += $jobId }
        }
    }
    if ($failed.Count -or ($warnings.Count -and $WarningHandling -eq 'Fail')) {
        $threshold = if ($Check -eq 'Running') { $MaximumRunningSessionHours } else { $null }
        $reason = if ($Check -eq 'Running') { 'Active backup session exceeds the running threshold.' }
            elseif ($canceledJobs.Count -and $failedResults.Count) { 'Latest terminal sessions include canceled and failed outcomes.' }
            elseif ($canceledJobs.Count) { 'Latest terminal session was canceled.' }
            elseif ($failedResults.Count) { 'Latest terminal session failed.' }
            else { 'Latest terminal session has warnings and warning policy requires failure.' }
        if ($Check -eq 'Outcome' -and $warnings.Count -and $WarningHandling -eq 'Fail' -and $failed.Count) {
            $reason += ' Warning policy also requires failure for warning outcomes.'
        }
        return (New-VbrVerdict Fail "$reason Unresolved jobs=$($unknown.Count)." @($failed + $warnings + $unknown | Select-Object -Unique) $measured $threshold)
    }
    if ($unknown.Count) {
        $reason = if ($missingHistory.Count) { 'Expected job has no visible session history; other session chains or results may also be ambiguous.' }
            else { 'Session chain, result or inventory is ambiguous.' }
        return (New-VbrVerdict Investigate $reason $unknown $measured)
    }
    if ($warnings.Count) { return (New-VbrVerdict Investigate 'Latest terminal session has warnings.' $warnings $measured) }
    if ($Check -eq 'Running' -and $measured.Count -eq 0) { return (New-VbrVerdict Pass 'No active backup sessions were found in the visible expected-job history.' $ExpectedJobIds) }
    return (New-VbrVerdict Pass 'Expected job sessions meet policy.' $ExpectedJobIds $measured)
}

function Complete-VbrNativeResult {
    param($Verdict)
    # Never include arbitrary API text, user names, notes, or connection secrets in results.
    $detail = ConvertTo-VbrVerdictMarkdown -Verdict $Verdict
    if ($Verdict.Status -eq 'Investigate') { Add-MtTestResultDetail -Investigate -Result $detail; return $null }
    Add-MtTestResultDetail -Result $detail
    return ($Verdict.Status -eq 'Pass')
}

function Get-VbrRecordNames {
    param([object[]]$Records, [string[]]$ExpectedIds)
    $names = @{}
    $wanted = [collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($id in $ExpectedIds) { if (Test-VbrGuid $id) { $null = $wanted.Add($id) } }
    $seen = [collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $duplicates = [collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($record in $Records) {
        $id = Get-VbrField $record @('id')
        if (-not (Test-VbrGuid $id) -or -not $wanted.Contains($id)) { continue }
        if (-not $seen.Add($id)) { $null = $duplicates.Add($id); $names.Remove($id); continue }
        $name = Get-VbrField $record @('name')
        if ($name -is [string] -and -not $duplicates.Contains($id)) { $names[$id] = $name }
    }
    return $names
}

function Get-VbrDisplayNames {
    param([string]$OperationId, [string[]]$ExpectedIds)
    # Display enrichment cannot turn an otherwise known state into a failure.
    # The registered transport still validates scope, completeness and bounds.
    try {
        $evidence = Get-VbrAssessmentEvidence $OperationId
        return (Get-VbrRecordNames -Records @($evidence.Data) -ExpectedIds $ExpectedIds)
    } catch { return @{} }
}

function Invoke-VbrNativeControl {
    param([string]$Control, [hashtable]$Policy = @{})
    try {
        $jobs = $null
        $displayNames = @{}
        $sessions = @()
        $defaults = @{ MinimumVersion = [version]'13.1.2.57'; MinimumConfigurationBackupRestorePoints = 14
            MaximumConfigurationBackupAgeHours = 48; ExpectedRepositoryIds = @(); ExpectedJobIds = @()
            MinimumFreeSpacePercent = 15; MinimumFreeSpaceGB = 20; MinimumRetentionDays = 14
            MinimumRestorePoints = 14; ClassifiedApplicationJobIds = @(); ExpectedProtectedObjectIds = @()
            MaximumRestorePointAgeHours = 26; MaximumRunningSessionHours = 12; WarningHandling = 'Investigate'
            RequiredConfigurationBackupDays = @('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday')
            RequiredJobBackupDays = @('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday') }
        foreach ($name in $defaults.Keys) { if (-not $Policy.ContainsKey($name)) { $Policy[$name] = $defaults[$name] } }
        switch ($Control) {
            '1001' { $data = Get-VbrAssessmentEvidence 'GetServerInfo'; $v = Test-VbrServerBuild $data.Data $Policy.MinimumVersion }
            { $_ -in @('2001','2002','2003','3005','4001') } {
                $data = Get-VbrAssessmentEvidence 'GetConfigBackupOptions'
                $check = @{ '2001'='Enabled'; '2002'='Retention'; '2003'='Schedule'; '3005'='Freshness'; '4001'='Encryption' }[$Control]
                if ($check -eq 'Schedule') {
                    $v = Test-VbrConfigurationBackup $data.Data $check $Policy.MinimumConfigurationBackupRestorePoints $Policy.MaximumConfigurationBackupAgeHours -RequiredDays $Policy.RequiredConfigurationBackupDays
                } else {
                    $v = Test-VbrConfigurationBackup $data.Data $check $Policy.MinimumConfigurationBackupRestorePoints $Policy.MaximumConfigurationBackupAgeHours
                }
            }
            { $_ -in @('1002','3004') } {
                $data = Get-VbrAssessmentEvidence 'GetAllRepositoriesStates'
                $check = if ($Control -eq '1002') { 'Online' } else { 'Capacity' }
                $v = Test-VbrRepositoryPolicy @($data.Data) $Policy.ExpectedRepositoryIds $check $Policy.MinimumFreeSpacePercent $Policy.MinimumFreeSpaceGB
                $displayNames = Get-VbrDisplayNames 'GetAllRepositories' $Policy.ExpectedRepositoryIds
            }
            { $_ -in @('3001','3002','3003') } {
                $jobs = Get-VbrExpectedJobs $Policy.ExpectedJobIds
                if ($jobs.Verdict.Status -ne 'Pass') { $v = $jobs.Verdict; break }
                if ($Control -eq '3001') {
                    $backups = Get-VbrAssessmentEvidence 'GetAllBackups'
                    $points = @{}
                    foreach ($objectId in $Policy.ExpectedProtectedObjectIds) {
                        $objectPoints = Get-VbrAssessmentEvidence 'GetBackupObjectRestorePointsWithFiltering' @{ id = $objectId } -BypassCache
                        $points[$objectId] = @($objectPoints.Data)
                    }
                    $v = Test-VbrRestorePointFreshness @($backups.Data) $points $Policy.ExpectedJobIds $Policy.ExpectedProtectedObjectIds $Policy.MaximumRestorePointAgeHours
                    $displayNames = Get-VbrDisplayNames 'GetAllBackupObjects' $Policy.ExpectedProtectedObjectIds
                } else {
                    $sessions = @()
                    foreach ($jobId in $Policy.ExpectedJobIds) {
                        $jobSessions = Get-VbrAssessmentEvidence 'GetAllSessions' @{ jobIdFilter = $jobId } -BypassCache
                        if (@($jobSessions.Data | Where-Object { $_.jobId -ne $jobId }).Count) { throw 'VBR.UnexpectedFilterScope' }
                        $sessions += @($jobSessions.Data)
                    }
                    $check = if ($Control -eq '3002') { 'Outcome' } else { 'Running' }
                    $v = Test-VbrSessionPolicy $sessions $Policy.ExpectedJobIds $check $Policy.MaximumRunningSessionHours $Policy.WarningHandling
                }
            }
            { $_ -in @('2010','2011','2012','2013','4010','4011') } {
                $jobs = Get-VbrExpectedJobs $Policy.ExpectedJobIds
                if ($jobs.Verdict.Status -ne 'Pass') { $v = $jobs.Verdict; break }
                $check = @{ '2010'='Days'; '2011'='RestorePoints'; '2012'='Daily'; '2013'='Health'; '4010'='Encryption'; '4011'='ApplicationAware' }[$Control]
                $minimum = if ($check -eq 'Days') { $Policy.MinimumRetentionDays } else { $Policy.MinimumRestorePoints }
                if ($check -eq 'Daily') {
                    $v = Test-VbrJobPolicy $jobs.Jobs $Policy.ExpectedJobIds $check $minimum $Policy.ClassifiedApplicationJobIds -RequiredDays $Policy.RequiredJobBackupDays
                } else {
                    $v = Test-VbrJobPolicy $jobs.Jobs $Policy.ExpectedJobIds $check $minimum $Policy.ClassifiedApplicationJobIds
                }
            }
            default { throw 'VBR.ControlNotImplemented' }
        }
        $v | Add-Member -NotePropertyName PolicyDescription -NotePropertyValue (Get-VbrControlPolicyText -Control $Control -Policy $Policy) -Force
        $v | Add-Member -NotePropertyName Control -NotePropertyValue $Control -Force
        $v | Add-Member -NotePropertyName Policy -NotePropertyValue $Policy -Force
        $jobNames = @{}
        if ($jobs) {
            foreach ($job in $jobs.Jobs) {
                if ((Test-VbrGuid $job.Id) -and $job.Id -in $Policy.ExpectedJobIds -and $job.Name -is [string]) { $jobNames[$job.Id] = $job.Name }
            }
        }
        foreach ($id in $jobNames.Keys) { $displayNames[$id] = $jobNames[$id] }
        if ($sessions.Count) {
            $sessionNames = Get-VbrRecordNames -Records $sessions -ExpectedIds @($v.Measured | ForEach-Object { Get-VbrField $_ @('SessionId') })
            foreach ($id in $sessionNames.Keys) { $displayNames[$id] = $sessionNames[$id] }
        }
        $v | Add-Member -NotePropertyName JobNames -NotePropertyValue $displayNames -Force
        return (Complete-VbrNativeResult $v)
    } catch {
        if ($_.Exception.Message -eq 'VBR.AdminProfileRequired') {
            $v = New-VbrVerdict Investigate 'Administrator profile is required; no request was sent.'
            $v | Add-Member -NotePropertyName Control -NotePropertyValue $Control
            $v | Add-Member -NotePropertyName PolicyDescription -NotePropertyValue (Get-VbrControlPolicyText -Control $Control -Policy $Policy)
            Add-MtTestResultDetail -Investigate -Result (ConvertTo-VbrVerdictMarkdown $v)
            return $null
        }
        $code = $_.Exception.Message
        if ($code -match '^VBR\.[A-Za-z0-9.]+$') { throw "VBR.AssessmentError: $code" }
        throw 'VBR.AssessmentError: collection or evaluation failed.'
    }
}
