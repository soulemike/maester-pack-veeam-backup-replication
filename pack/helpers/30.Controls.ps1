# Verdicts are pure data until the native wrapper maps them to Maester outcomes.
function New-VbrVerdict {
    param([ValidateSet('Pass','Fail','Investigate','Skipped')][string]$Status, [string]$Reason,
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
    param([object[]]$Jobs, [string[]]$ExpectedJobIds, [ValidateSet('Days','RestorePoints','DayRetentionMode','Encryption','Daily','Health','ApplicationAware')]$Check,
        [int]$Minimum = 14, [string[]]$ClassifiedJobIds = @(),
        [string[]]$RequiredDays = @('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday'))
    if ($Check -eq 'Daily' -and -not (Test-VbrRequiredScheduleDays $RequiredDays)) {
        return (New-VbrVerdict Investigate 'Required job schedule days are invalid or duplicated.')
    }
    $inventory = Test-VbrInventory $ExpectedJobIds $Jobs
    if ($inventory.Status -ne 'Pass') { return $inventory }
    $fail = @(); $unknown = @(); $measured = @(); $unitMismatch = @(); $missingClassification = @(); $unknownCapability = @(); $legacyRetention = @()
    $target = if ($Check -in @('Days','RestorePoints')) { $Minimum } elseif ($Check -eq 'Daily') { @($RequiredDays) } elseif ($Check -eq 'DayRetentionMode') { $null } else { $true }
    foreach ($id in $ExpectedJobIds) {
        $job = @($Jobs | Where-Object { $_.Id -eq $id })[0]
        switch ($Check) {
            'Days' { $value = $job.Retention; $needed = 'Days' }
            'RestorePoints' { $value = $job.Retention; $needed = 'RestorePoints' }
            'DayRetentionMode' { $value = $job.Retention }
            'Encryption' { $value = $job.Encryption }
            'Daily' { $value = $job.Daily }
            'Health' { $value = $job.Health }
            'ApplicationAware' { $value = $job.ApplicationAware }
        }
        if ($Check -eq 'ApplicationAware') {
            $classified = $id -in $ClassifiedJobIds
            $observed = if ($job.Family -ne 'Unknown' -and $value.State -eq 'Supported') { $value.Value } else { $null }
            $measured += [pscustomobject]@{Id=$id;Value=$observed;Classified=$classified;ItemStatus='Investigate'}
            if ($job.Family -eq 'Unknown' -or $value.State -ne 'Supported') { $unknownCapability += $id }
            if (-not $classified) { $missingClassification += $id }
            continue
        }
        if ($job.Family -eq 'Unknown') { $unknown += $id; $measured += [pscustomobject]@{Id=$id;ItemStatus='Investigate'}; continue }
        if ($Check -eq 'Daily') {
            $scheduleDays = Get-VbrField $job @('ScheduleDays')
            $actualDays = if ($null -ne $scheduleDays -and $scheduleDays.State -eq 'Supported') { @($scheduleDays.Days) } else { @() }
            $disabled = ($value.State -eq 'Supported' -and -not $value.Value) -or
                ($job.Disabled.State -eq 'Supported' -and $job.Disabled.Value) -or
                ($job.Automatic.State -eq 'Supported' -and -not $job.Automatic.Value)
            $unverifiable = $value.State -ne 'Supported' -or $job.Automatic.State -ne 'Supported' -or
                $job.Disabled.State -ne 'Supported' -or $null -eq $scheduleDays -or
                $scheduleDays.State -ne 'Supported'
            $missingDays = @($RequiredDays | Where-Object { $_ -cnotin $actualDays }).Count -gt 0
            $itemStatus = if ($disabled) { 'Fail' } elseif ($unverifiable) { 'Investigate' }
                elseif ($missingDays) { 'Fail' } else { 'Pass' }
            $measured += [pscustomobject]@{ Id = $id; Value = $value.Value; ScheduledDays = $actualDays
                Automatic = $job.Automatic.Value; Disabled = $job.Disabled.Value; ItemStatus = $itemStatus }
            if ($disabled) { $fail += $id; continue }
            if ($unverifiable) { $unknown += $id; continue }
            if ($missingDays) { $fail += $id }
            continue
        }
        if ($Check -in @('Days','DayRetentionMode') -and $value.Unit -ceq 'RestorePoints') {
            $fail += $id; $legacyRetention += $id
            $measured += [pscustomobject]@{Id=$id;Value=$value.Value;Unit=$value.Unit;ItemStatus='Fail'}
            continue
        }
        if ($Check -eq 'DayRetentionMode') {
            $itemStatus = if ($value.Unit -ceq 'Days') { 'Pass' } else { 'Investigate' }
            $measured += [pscustomobject]@{Id=$id;Value=$value.Value;Unit=$value.Unit;ItemStatus=$itemStatus}
            if ($itemStatus -eq 'Investigate') { $unknown += $id }
            continue
        }
        if ($Check -in @('Days','RestorePoints')) {
            if ($value.State -ne 'Supported') { $unknown += $id; $measured += [pscustomobject]@{Id=$id;Value=$null;Unit=$value.Unit;ItemStatus='Investigate'}; continue }
            $itemStatus = if ($value.Unit -cne $needed) { 'Investigate' }
                elseif ($value.Value -lt $Minimum) { 'Fail' } else { 'Pass' }
            $measured += [pscustomobject]@{ Id = $id; Value = $value.Value; Unit = $value.Unit; ItemStatus = $itemStatus }
            if ($value.Unit -cne $needed) { $unknown += $id; $unitMismatch += $id; continue }
            if ($value.Value -lt $Minimum) { $fail += $id }
        } else {
            if ($value.State -ne 'Supported') { $unknown += $id; $measured += [pscustomobject]@{Id=$id;Value=$null;ItemStatus='Investigate'}; continue }
            $measurement = [pscustomobject]@{ Id = $id; Value = $value.Value; ItemStatus = $(if ($value.Value) { 'Pass' } else { 'Fail' }) }
            $measured += $measurement
            if (-not $value.Value) { $fail += $id }
        }
    }
    if ($Check -eq 'ApplicationAware') {
        return (New-VbrVerdict Investigate 'Advisory review: verify whether application-aware processing is appropriate for known SQL Server or Active Directory workloads; it is not a requirement for every job. Classification and workload applicability are not inferred from job names, operating systems or families.' $ExpectedJobIds $measured $null)
    }
    if ($fail.Count) {
        $reason = if ($legacyRetention.Count) { 'Restore-point-based jobs must be upgraded to day-based retention. Review the approved retention period and migration procedure; quantities are not converted between units.' } else { 'Configured job protection is below policy.' }
        if ($unitMismatch.Count) { $reason += ' Other jobs use a different retention unit from policy.' }
        if ($missingClassification.Count) { $reason += ' Other jobs are missing application classification.' }
        if ($unknownCapability.Count) { $reason += ' Other application-aware capabilities are unknown.' }
        return (New-VbrVerdict Fail "$reason Unresolved objects=$($unknown.Count)." @($fail + $unknown) $measured $target)
    }
    if ($unknown.Count) {
        $reason = if ($unitMismatch.Count) { 'Retention is reported in a different unit from policy; days and restore points cannot be equated.' }
            else { 'Job capability or classification is unknown; no clean result is justified.' }
        return (New-VbrVerdict Investigate $reason $unknown $measured $target)
    }
    if ($Check -eq 'DayRetentionMode') {
        return (New-VbrVerdict Skipped 'All assessed jobs use day-based retention; the legacy restore-point retention check is not applicable. Minimum days are assessed by MP.VBR.2010.' $ExpectedJobIds $measured)
    }
    return (New-VbrVerdict Pass 'Expected jobs meet the configured policy.' $ExpectedJobIds $measured $target)
}

function Get-VbrAssessmentEvidence {
    param([Parameter(Mandatory)][string]$OperationId, [hashtable]$Parameters = @{}, [switch]$BypassCache)
    $timeout = 60
    if ($script:VbrControlBudget) {
        $budget = $script:VbrControlBudget
        $remaining = ($budget.Deadline - [DateTimeOffset]::UtcNow).TotalSeconds
        if ($remaining -le 0) { throw 'VBR.ControlDeadlineExceeded' }
        if ($budget.Calls -ge 256) { throw 'VBR.CollectionLimit' }
        $budget.Calls++
        $timeout = [int][Math]::Max(1, [Math]::Min(60, [Math]::Ceiling($remaining)))
    }
    if ($script:VbrControlBudget) {
        $envelope = Invoke-VbrRestRequest -OperationId $OperationId -Parameters $Parameters -BypassCache:$BypassCache `
            -TimeoutSeconds $timeout -CancellationToken $script:VbrControlBudget.Cancellation.Token
    } else {
        $envelope = Invoke-VbrRestRequest -OperationId $OperationId -Parameters $Parameters -BypassCache:$BypassCache -TimeoutSeconds $timeout
    }
    if (-not $script:VbrOperations -or -not $script:VbrOperations.ContainsKey($OperationId)) { Initialize-VbrCatalog }
    $expectedRevision = $script:VbrOperations[$OperationId].Revision
    if ($null -eq $envelope -or $envelope.Complete -isnot [bool] -or -not $envelope.Complete -or
        $envelope.ApiRevision -cne $expectedRevision -or $null -eq $envelope.Data -or
        $null -eq (Get-VbrTimestamp $envelope.AcquiredAt) -or $null -eq (Get-VbrTimestamp $envelope.CompletedAt)) {
        throw 'VBR.CollectionIncomplete'
    }
    return $envelope
}

function Get-VbrExpectedJobs {
    param([string[]]$ExpectedJobIds, $JobList = $null, [switch]$VerifyListType)
    $list = if ($null -ne $JobList) { $JobList } else { Get-VbrAssessmentEvidence 'GetAllJobs' }
    $actual = @($list.Data)
    $inventory = Test-VbrInventory $ExpectedJobIds $actual 'id'
    if ($inventory.Status -ne 'Pass') { return [pscustomobject]@{ Verdict = $inventory; Jobs = @() } }
    $jobs = @()
    foreach ($id in $ExpectedJobIds) {
        $detail = Get-VbrAssessmentEvidence 'GetJob' @{ id = $id }
        if ($detail.Data -is [array] -or (Get-VbrField $detail.Data @('id')) -ne $id) {
            return [pscustomobject]@{ Verdict = (New-VbrVerdict Investigate 'Job detail does not match expected identifier.' @($id)); Jobs = @() }
        }
        if ($VerifyListType) {
            $listing = @($actual | Where-Object { (Get-VbrField $_ @('id')) -eq $id })[0]
            if ((Get-VbrField $detail.Data @('type')) -cne (Get-VbrField $listing @('type'))) {
                return [pscustomobject]@{ Verdict = (New-VbrVerdict Investigate 'Job list and detail type disagree.' @($id)); Jobs = @() }
            }
        }
        $jobs += ConvertTo-VbrJobCapability $detail.Data $detail.AcquiredAt
    }
    return [pscustomobject]@{ Verdict = $inventory; Jobs = $jobs }
}

function Get-VbrDesignatedCatchAllJob {
    param([string]$JobId, [string]$JobName)
    if (-not $JobId -and -not $JobName) {
        return [pscustomobject]@{ Verdict = (New-VbrVerdict Investigate 'Designate a catch-all job by ID or exact name before collecting job evidence.'); Jobs = @() }
    }
    if ($JobId -and (-not (Test-VbrGuid $JobId) -or
        $JobId -cnotmatch '\A[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\z')) {
        return [pscustomobject]@{ Verdict = (New-VbrVerdict Investigate 'Designated catch-all job ID is invalid.'); Jobs = @() }
    }
    if ($JobName -and -not (Test-VbrSafeSelectorText $JobName)) {
        return [pscustomobject]@{ Verdict = (New-VbrVerdict Investigate 'Designated catch-all job name is invalid.'); Jobs = @() }
    }
    $list = Get-VbrAssessmentEvidence 'GetAllJobs'
    $visible = @($list.Data)
    $seen = [collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in $visible) {
        $id = Get-VbrField $entry @('id')
        if (-not (Test-VbrGuid $id) -or -not $seen.Add(([guid]$id).ToString('D'))) {
            return [pscustomobject]@{ Verdict = (New-VbrVerdict Investigate 'Visible job inventory has an invalid or duplicate identifier.'); Jobs = @() }
        }
    }
    $byId = if ($JobId) { @($visible | Where-Object { [string]::Equals((Get-VbrField $_ @('id')), $JobId, [StringComparison]::OrdinalIgnoreCase) }) } else { @() }
    $byName = if ($JobName) { @($visible | Where-Object { [string]::Equals((Get-VbrField $_ @('name')), $JobName, [StringComparison]::OrdinalIgnoreCase) }) } else { @() }
    if (($JobId -and $byId.Count -ne 1) -or ($JobName -and $byName.Count -ne 1) -or
        ($JobId -and $JobName -and -not [string]::Equals((Get-VbrField $byId[0] @('id')), (Get-VbrField $byName[0] @('id')), [StringComparison]::OrdinalIgnoreCase))) {
        return [pscustomobject]@{ Verdict = (New-VbrVerdict Investigate 'Designated catch-all job is missing, ambiguous or selectors disagree.'); Jobs = @() }
    }
    $selected = if ($JobId) { $byId[0] } else { $byName[0] }
    $canonical = ([guid](Get-VbrField $selected @('id'))).ToString('D')
    $detail = Get-VbrAssessmentEvidence 'GetJob' @{ id = $canonical }
    if ($detail.Data -is [array] -or -not (Test-VbrGuid (Get-VbrField $detail.Data @('id'))) -or
        ([guid](Get-VbrField $detail.Data @('id'))).ToString('D') -cne $canonical -or
        ($JobName -and -not [string]::Equals((Get-VbrField $detail.Data @('name')), $JobName, [StringComparison]::OrdinalIgnoreCase))) {
        return [pscustomobject]@{ Verdict = (New-VbrVerdict Investigate 'Designated catch-all job detail identity changed or does not match.'); Jobs = @() }
    }
    return [pscustomobject]@{ Verdict = $null; Jobs = @((ConvertTo-VbrJobCapability $detail.Data $detail.AcquiredAt)) }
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
        $row | Add-Member -NotePropertyName ItemStatus -NotePropertyValue $(if ($badState) { 'Fail' } elseif ($unresolved) { 'Investigate' } else { 'Pass' })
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
    if ($parsed.Major -ne 13 -or $parsed.Minor -notin @(1,2)) { return (New-VbrVerdict Investigate 'Server is outside the supported VBR 13.1 and 13.2 product families.' @() $build) }
    $familyMinimum = if ($parsed.Minor -eq 2) { [version]'13.2.0.193' } else { [version]'13.1.2.57' }
    $requiredMinimum = if ($MinimumVersion -gt $familyMinimum) { $MinimumVersion } else { $familyMinimum }
    if ($parsed -lt $requiredMinimum) { return (New-VbrVerdict Fail 'Server build is below the supported family or approved site minimum.' @() $build "$requiredMinimum") }
    return (New-VbrVerdict Pass 'Server build meets the supported family and approved site minimum; this is not full feature qualification.' @() $build "$requiredMinimum")
}

function Test-VbrRestorePointFreshness {
    param([object[]]$Backups, [hashtable]$PointsByObject, [string[]]$ExpectedJobIds,
        [string[]]$ExpectedProtectedObjectIds, [double]$MaximumAgeHours = 26,
        [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow)
    if (-not $ExpectedJobIds -or -not $ExpectedProtectedObjectIds) {
        return (New-VbrVerdict Investigate 'Expected job and protected-object inventories are both required.')
    }
    $linked = @($Backups | Where-Object { (Get-VbrField $_ @('jobId')) -in $ExpectedJobIds })
    # Parsed REST records are dictionaries. Named-property grouping does not read
    # dictionary keys and otherwise collapses all backups into one empty group.
    $inventory = Test-VbrInventory $ExpectedJobIds @($linked | Group-Object { Get-VbrField $_ @('jobId') } | ForEach-Object { $_.Group[0] }) 'jobId'
    if ($inventory.Status -ne 'Pass') { return $inventory }
    if (@($linked | Where-Object { -not (Test-VbrGuid $_.id) }).Count) {
        return (New-VbrVerdict Investigate 'Backup correlation identifier is invalid.')
    }
    $unknown = @(); $stale = @(); $measured = @(); $coveredJobs = @()
    foreach ($objectId in $ExpectedProtectedObjectIds) {
        if (-not (Test-VbrGuid $objectId)) { $unknown += $objectId; $measured += [pscustomobject]@{Id=$objectId;ItemStatus='Investigate'}; continue }
        # Object identity comes from the registered object-scoped route, not an
        # invented backupObjectId property in the restore-point response model.
        $candidates = @($PointsByObject[$objectId] | Where-Object {
            $backupId = Get-VbrField $_ @('backupId')
            @($linked | Where-Object { $_.id -eq $backupId }).Count -gt 0
        })
        if ($candidates.Count -eq 0) { $unknown += $objectId; $measured += [pscustomobject]@{Id=$objectId;ItemStatus='Investigate'}; continue }
        $jobIds = @($candidates | ForEach-Object { $point = $_; $linked | Where-Object { $_.id -eq $point.backupId } | ForEach-Object { $_.jobId } } | Select-Object -Unique)
        $times = @()
        foreach ($point in $candidates) {
            $time = Get-VbrTimestamp (Get-VbrField $point @('creationTime'))
            if ($null -eq $time -or $time -gt $Now) { $unknown += $objectId; break }
            $times += $time
            $coveredJobs += @($linked | Where-Object { $_.id -eq $point.backupId } | ForEach-Object { $_.jobId })
        }
        if ($objectId -in $unknown) {
            $measured += [pscustomobject]@{JobIds=$jobIds;Id=$objectId;ItemStatus='Investigate'}
            continue
        }
        $latest = @($times | Sort-Object -Descending)[0]
        $age = ($Now - $latest).TotalHours
        $measured += [pscustomobject]@{ JobIds = $jobIds; Id = $objectId; AgeHours = $age; PointTime = $latest
            ItemStatus = $(if ($age -gt $MaximumAgeHours) { 'Fail' } else { 'Pass' }) }
        if ($age -gt $MaximumAgeHours) { $stale += $objectId }
    }
    if ($stale.Count) { return (New-VbrVerdict Fail "Protected objects have stale restore points; unresolved objects=$($unknown.Count)." @($stale + $unknown) $measured $MaximumAgeHours) }
    if (@($ExpectedJobIds | Where-Object { $_ -notin $coveredJobs }).Count) {
        return (New-VbrVerdict Investigate 'At least one expected job has no correlated expected-object restore-point evidence.' @() $measured $MaximumAgeHours)
    }
    if ($unknown.Count) { return (New-VbrVerdict Investigate 'Protected-object correlation or timestamp is incomplete.' $unknown $measured $MaximumAgeHours) }
    return (New-VbrVerdict Pass 'Each expected protected object has a recent correlated restore point.' $ExpectedProtectedObjectIds $measured $MaximumAgeHours)
}

function Get-VbrProtectedObjectScope {
    param([string[]]$ExpectedProtectedObjectIds)
    $ids = [collections.generic.List[string]]::new()
    $seen = [collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    if ($null -eq $ExpectedProtectedObjectIds -or $ExpectedProtectedObjectIds.Count -eq 0) {
        return [pscustomobject]@{ Verdict = (New-VbrVerdict Investigate 'Protected-object scope must contain 1 to 100 valid identifiers.'); Ids = @() }
    }
    foreach ($id in $ExpectedProtectedObjectIds) {
        if (-not (Test-VbrGuid $id)) {
            return [pscustomobject]@{ Verdict = (New-VbrVerdict Investigate 'Protected-object scope contains an invalid identifier.'); Ids = @() }
        }
        $normalized = ([guid]$id).ToString('D')
        if ($seen.Add($normalized)) { $ids.Add($normalized) }
        if ($ids.Count -gt 100) {
            return [pscustomobject]@{ Verdict = (New-VbrVerdict Investigate 'Protected-object scope exceeds 100 unique identifiers.'); Ids = @() }
        }
    }
    return [pscustomobject]@{ Verdict = $null; Ids = @($ids.ToArray()) }
}

function Test-VbrRestorePointHistory {
    param([object[]]$Backups, [hashtable]$PointsByObject, [string[]]$ExpectedJobIds,
        [string[]]$ExpectedProtectedObjectIds, [ValidateSet('Count','Daily')][string]$Check,
        $MinimumAvailableRestorePoints = 14, $RequiredRecoveryDays = 14,
        [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow)
    $scope = Get-VbrProtectedObjectScope $ExpectedProtectedObjectIds
    if ($scope.Verdict) { return $scope.Verdict }
    $jobs = [collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    if (-not $ExpectedJobIds) { return (New-VbrVerdict Investigate 'Expected job inventory is not configured.') }
    foreach ($id in $ExpectedJobIds) {
        if (-not (Test-VbrGuid $id)) { return (New-VbrVerdict Investigate 'Expected job inventory contains an invalid identifier.') }
        $null = $jobs.Add(([guid]$id).ToString('D'))
    }
    $limit = if ($Check -eq 'Count') { Get-VbrTypedNumber $MinimumAvailableRestorePoints } else { Get-VbrTypedNumber $RequiredRecoveryDays }
    if ($limit.State -ne 'Supported' -or $limit.Value % 1 -ne 0 -or
        ($Check -eq 'Count' -and ($limit.Value -lt 1 -or $limit.Value -gt 9999)) -or
        ($Check -eq 'Daily' -and ($limit.Value -lt 1 -or $limit.Value -gt 365))) {
        return (New-VbrVerdict Investigate 'Actual restore-point history threshold is not configured or is invalid.')
    }
    $required = [int]$limit.Value
    $today = [DateTimeOffset]::new($Now.UtcDateTime.Date, [TimeSpan]::Zero)
    $start = if ($Check -eq 'Daily') { $today.AddDays(-$required) } else { $null }
    $end = if ($Check -eq 'Daily') { $today.AddDays(-1) } else { $null }
    $threshold = if ($Check -eq 'Daily') {
        [pscustomobject]@{ RequiredDayCount = $required; WindowStart = $start; WindowEnd = $end }
    } else { $required }
    $backupJobs = [collections.generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
    $seenBackups = [collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $poisonedBackups = [collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($backup in $Backups) {
        $backupId = Get-VbrField $backup @('id'); $jobId = Get-VbrField $backup @('jobId')
        if(-not(Test-VbrGuid $backupId)){continue}
        $backupId=([guid]$backupId).ToString('D')
        if(-not $seenBackups.Add($backupId) -or -not(Test-VbrGuid $jobId)){
            $null=$poisonedBackups.Add($backupId);$null=$backupJobs.Remove($backupId);continue
        }
        $backupJobs[$backupId]=([guid]$jobId).ToString('D')
    }
    $coveredJobs = [collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $measured = @(); $failed = @(); $unknown = @()
    foreach ($objectId in $scope.Ids) {
        $histories = @{}; $unassignable = $false
        $seenPoints = [collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        # A missing object entry cannot establish an empty, complete history.
        if ($null -eq $PointsByObject -or -not $PointsByObject.ContainsKey($objectId) -or $null -eq $PointsByObject[$objectId]) { $unassignable = $true }
        $objectPoints=if($null -ne $PointsByObject -and $PointsByObject.ContainsKey($objectId)){@($PointsByObject[$objectId])}else{@()}
        foreach ($point in $objectPoints) {
            if ($null -eq $point) { $unassignable = $true; continue }
            $pointId = Get-VbrField $point @('id')
            $backupId = Get-VbrField $point @('backupId')
            if (-not (Test-VbrGuid $backupId)) { $unassignable = $true; continue }
            $backupId=([guid]$backupId).ToString('D')
            if ($poisonedBackups.Contains($backupId) -or -not $backupJobs.ContainsKey($backupId)) { $unassignable = $true; continue }
            $jobId = $backupJobs[$backupId]
            if (-not $jobs.Contains($jobId)) { continue }
            if (-not $histories.ContainsKey($jobId)) {
                $histories[$jobId] = [pscustomobject]@{ JobId = $jobId; Points = [collections.generic.List[object]]::new(); Unknown = $false }
            }
            $history = $histories[$jobId]
            if(Test-VbrGuid $pointId){if(-not $seenPoints.Add(([guid]$pointId).ToString('D'))){$unassignable=$true}}
            $stamp = Get-VbrTimestamp (Get-VbrField $point @('creationTime'))
            if (-not (Test-VbrGuid $pointId) -or $null -eq $stamp -or $stamp -gt $Now) {
                $history.Unknown = $true; continue
            }
            $history.Points.Add([pscustomobject]@{ Id = ([guid]$pointId).ToString('D'); Time = $stamp })
            $null = $coveredJobs.Add($jobId)
        }
        if ($unassignable) {
            # A duplicated identity cannot be safely attributed to a clean history.
            foreach ($history in $histories.Values) { $history.Unknown = $true }
        }
        $counts = [collections.generic.List[object]]::new(); $passing = [collections.generic.List[object]]::new(); $clean = [collections.generic.List[object]]::new()
        foreach ($jobId in @($histories.Keys | Sort-Object)) {
            $history = $histories[$jobId]
            $days = [collections.generic.HashSet[string]]::new([StringComparer]::Ordinal)
            foreach ($point in $history.Points) {
                $date = $point.Time.UtcDateTime.Date
                if ($Check -eq 'Daily' -and $date -ge $start.UtcDateTime.Date -and $date -lt $today.UtcDateTime.Date) {
                    $null = $days.Add($date.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture))
                }
            }
            $count = $history.Points.Count
            $covered = if ($Check -eq 'Daily') { $days.Count } else { $null }
            $status = if ($history.Unknown) { 'Investigate' }
                elseif (($Check -eq 'Count' -and $count -ge $required) -or ($Check -eq 'Daily' -and $covered -eq $required)) { 'Pass' }
                else { 'Fail' }
            $row = [pscustomobject]@{ JobId = $jobId; PointCount = $(if ($history.Unknown) { $null } else { $count });
                CoveredDayCount = $(if ($history.Unknown) { $null } else { $covered }); ItemStatus = $status }
            $counts.Add($row)
            if ($status -eq 'Pass') { $passing.Add($row) }
            if ($status -ne 'Investigate') { $clean.Add($row) }
        }
        $rank = { if ($Check -eq 'Daily') { $_.CoveredDayCount } else { $_.PointCount } }
        $best = if ($passing.Count) { @($passing | Sort-Object -Property @{Expression=$rank;Descending=$true},JobId)[0] }
            elseif ($clean.Count) { @($clean | Sort-Object -Property @{Expression=$rank;Descending=$true},JobId)[0] }
            else { $null }
        $status = if ($unassignable) { 'Investigate' }
            elseif ($passing.Count) { 'Pass' }
            elseif (@($counts | Where-Object ItemStatus -eq 'Investigate').Count -or -not $clean.Count) { 'Investigate' }
            else { 'Fail' }
        $measured += [pscustomobject]@{ Id = $objectId; JobIds = @($histories.Keys | Sort-Object); BestJobId = $(if ($best -and -not $unassignable) { $best.JobId } else { $null });
            AvailablePointCount = $(if ($best -and -not $unassignable) { $best.PointCount } else { $null });
            CoveredDayCount = $(if ($best -and -not $unassignable) { $best.CoveredDayCount } else { $null });
            RequiredDayCount = $(if ($Check -eq 'Daily') { $required } else { $null });
            WindowStart = $start; WindowEnd = $end; HistoryCounts = $counts.ToArray(); ItemStatus = $status }
        if ($status -eq 'Fail') { $failed += $objectId }
        if ($status -eq 'Investigate') { $unknown += $objectId }
    }
    $reason = if ($Check -eq 'Count') { 'Listed restore-point counts' } else { 'Listed restore-point UTC dates' }
    $reason += ' are not restore-verified.'
    if ($failed.Count) {
        return (New-VbrVerdict Fail "$reason At least one protected object has a clean history below policy; unresolved objects=$($unknown.Count)." @($failed + $unknown) $measured $threshold)
    }
    if ($unknown.Count -or @($jobs | Where-Object { -not $coveredJobs.Contains($_) }).Count) {
        return (New-VbrVerdict Investigate "$reason Expected-job or protected-object history is incomplete." $unknown $measured $threshold)
    }
    return (New-VbrVerdict Pass "$reason Each protected object meets policy in one expected-job history." $scope.Ids $measured $threshold)
}

function Test-VbrSessionPolicy {
    param([object[]]$Sessions, [string[]]$ExpectedJobIds, [ValidateSet('Outcome','Running')]$Check,
        [double]$MaximumRunningSessionHours = 12, [ValidateSet('Investigate','Fail')][string]$WarningHandling = 'Investigate',
        [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow)
    if (-not $ExpectedJobIds) { return (New-VbrVerdict Investigate 'Expected job inventory is not configured.') }
    $unknown = @(); $failed = @(); $warnings = @(); $measured = @(); $missingHistory = @(); $canceledJobs = @(); $failedResults = @()
    foreach ($jobId in $ExpectedJobIds) {
        if (-not (Test-VbrGuid $jobId)) { $unknown += $jobId; $measured += [pscustomobject]@{Id=$jobId;ItemStatus='Investigate'}; continue }
        $jobSessions = @($Sessions | Where-Object { (Get-VbrField $_ @('jobId')) -eq $jobId })
        if ($jobSessions.Count -eq 0) { $unknown += $jobId; $missingHistory += $jobId; $measured += [pscustomobject]@{Id=$jobId;ItemStatus='Investigate'}; continue }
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
        if ($jobId -in $unknown) { $measured += [pscustomobject]@{Id=$jobId;ItemStatus='Investigate'}; continue }
        if (@($parsed | Group-Object Id | Where-Object Count -gt 1).Count -or
            @($parsed | Where-Object { $_.Chain -ne $_.Id -and $_.Chain -notin @($parsed.Id) }).Count) {
            $unknown += $jobId; $measured += [pscustomobject]@{Id=$jobId;ItemStatus='Investigate'}; continue
        }
        if ($Check -eq 'Running') {
            $active = $false
            foreach ($s in $parsed) {
                if ($s.State -eq 'Stopped') { continue }
                $active = $true
                $age = ($Now - $s.Created).TotalHours
                $measured += [pscustomobject]@{ Id = $jobId; SessionId = $s.Id; RunningHours = $age
                    ItemStatus = $(if ($age -gt $MaximumRunningSessionHours) { 'Fail' } else { 'Pass' }) }
                if ($age -gt $MaximumRunningSessionHours) { $failed += $jobId }
            }
            if (-not $active) { $measured += [pscustomobject]@{Id=$jobId;NoActiveSessions=$true;ItemStatus='Pass'} }
            continue
        }
        # Order by start of the original chain, not the last retry's creation time.
        $chains = @($parsed | Group-Object Chain)
        $latest = @($chains | Sort-Object { ($_.Group | Sort-Object Created | Select-Object -First 1).Created } -Descending)[0]
        $chain = @($latest.Group | Sort-Object Created -Descending)
        $terminal = @($chain | Where-Object { $_.State -eq 'Stopped' })
        if ($terminal.Count -eq 0 -or $chain[0].State -ne 'Stopped' -or
            ($chain.Count -gt 1 -and $chain[0].Created -eq $chain[1].Created)) {
            $unknown += $jobId; $measured += [pscustomobject]@{Id=$jobId;ItemStatus='Investigate'}; continue
        }
        $last = $chain[0]
        if ($last.Canceled) { $failed += $jobId; $canceledJobs += $jobId }
        $safeResult = if ($last.Result -cin @('Success','Failed','Warning')) { $last.Result } else { 'Unknown' }
        $itemStatus = if ($last.Canceled -or $last.Result -ceq 'Failed' -or
            ($last.Result -ceq 'Warning' -and $WarningHandling -eq 'Fail')) { 'Fail' }
            elseif ($last.Result -ceq 'Success' -and $last.Canceled -is [bool] -and -not $last.Canceled) { 'Pass' } else { 'Investigate' }
        $measured += [pscustomobject]@{ Id = $jobId; SessionId = $last.Id; Result = $safeResult; EndTime = $last.End
            Canceled = $last.Canceled; ItemStatus = $itemStatus }
        switch -CaseSensitive ($last.Result) {
            'Success' { if ($null -eq $last.Canceled) { $unknown += $jobId } }
            'Failed' { $failed += $jobId; $failedResults += $jobId }
            'Warning' { $warnings += $jobId }
            default { $unknown += $jobId }
        }
    }
    if ($failed.Count -or ($warnings.Count -and $WarningHandling -eq 'Fail')) {
        $threshold = if ($Check -eq 'Running') { $MaximumRunningSessionHours } else { $null }
        $reason = if ($Check -eq 'Running') { 'Active backup session exceeds the running threshold.' }
            elseif ($canceledJobs.Count -and $failedResults.Count) { 'Latest backup results include canceled and failed backups.' }
            elseif ($canceledJobs.Count) { 'Latest backup was canceled.' }
            elseif ($failedResults.Count) { 'Latest backup failed.' }
            else { 'Latest backup completed with warnings and warning policy requires failure.' }
        if ($Check -eq 'Outcome' -and $warnings.Count -and $WarningHandling -eq 'Fail' -and $failed.Count) {
            $reason += ' Warning policy also requires failure for warning outcomes.'
        }
        return (New-VbrVerdict Fail "$reason Unresolved jobs=$($unknown.Count)." @($failed + $warnings + $unknown | Select-Object -Unique) $measured $threshold)
    }
    if ($unknown.Count) {
        $reason = if ($Check -eq 'Outcome') {
            if ($missingHistory.Count) { 'An enabled job has no visible backup result; other backup results may also be ambiguous.' }
            else { 'Latest backup result, cancellation status, or retry history is ambiguous.' }
        } elseif ($missingHistory.Count) { 'Expected job has no visible session history; other session chains or results may also be ambiguous.' }
            else { 'Session chain, result or inventory is ambiguous.' }
        return (New-VbrVerdict Investigate $reason $unknown $measured)
    }
    if ($warnings.Count) { return (New-VbrVerdict Investigate 'Latest backup completed with warnings.' $warnings $measured) }
    if ($Check -eq 'Running' -and @($measured | Where-Object { -not $_.NoActiveSessions }).Count -eq 0) {
        return (New-VbrVerdict Pass 'No active backup sessions were found in the visible expected-job history.' $ExpectedJobIds $measured)
    }
    return (New-VbrVerdict Pass $(if ($Check -eq 'Outcome') { 'Latest backup result is successful for each assessed enabled job.' } else { 'Expected job sessions meet policy.' }) $ExpectedJobIds $measured)
}

function Complete-VbrNativeResult {
    param($Verdict)
    # Never include arbitrary API text, notes, or connection secrets. Identity-review
    # controls may show explicitly normalized names in the private assessment report.
    $detail = ConvertTo-VbrVerdictMarkdown -Verdict $Verdict
    if ($Verdict.Status -eq 'Skipped') { Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $Verdict.Reason -Result $detail; return $null }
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

function Get-VbrProtectedObjectDisplayNames {
    param([object[]]$Backups,[string[]]$ExpectedJobIds,[string[]]$ExpectedObjectIds)
    $names=Get-VbrDisplayNames 'GetAllBackupObjects' $ExpectedObjectIds
    $missing=@($ExpectedObjectIds|Where-Object{(Test-VbrGuid $_) -and -not $names.ContainsKey($_)})
    $seen=[collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $requests=0
    foreach($backup in $Backups){
        if(-not $missing.Count -or $requests -ge 32){break}
        $id=Get-VbrField $backup @('id');$jobId=Get-VbrField $backup @('jobId')
        if(-not(Test-VbrGuid $id) -or $jobId -notin $ExpectedJobIds -or -not $seen.Add($id)){continue}
        $requests++
        try{
            $evidence=Get-VbrAssessmentEvidence 'GetBackupObjects' @{id=$id}
            $found=Get-VbrRecordNames -Records @($evidence.Data) -ExpectedIds $missing
            foreach($objectId in $found.Keys){$names[$objectId]=$found[$objectId]}
            $missing=@($missing|Where-Object{-not $names.ContainsKey($_)})
        }catch{
            # Name enrichment is display-only and cannot alter a known verdict.
        }
    }
    return $names
}

function Invoke-VbrNativeControl {
    param([string]$Control, [hashtable]$Policy = @{})
    if ($script:VbrControlBudget) { throw 'VBR.NestedAssessmentUnsupported' }
    $controlCancellation = [System.Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds(300))
    $script:VbrControlBudget = @{ Calls = 0; Deadline = [DateTimeOffset]::UtcNow.AddSeconds(300); Cancellation = $controlCancellation }
    try {
        $Policy = @{} + $Policy
        $mode = if ($Policy.ContainsKey('ScopeMode')) { $Policy.ScopeMode } else { 'Explicit' }
        if ($mode -isnot [string] -or $mode -notin @('All','Explicit')) { $mode = $null }
        if ($mode) { $mode = if ($mode -ieq 'All') { 'All' } else { 'Explicit' } }
        $Policy.ScopeMode = $mode
        $jobs = $null
        $objectScope = $null; $backups = $null; $v = $null
        $displayNames = @{}
        $sessions = @()
        $scopeEvidence = $null; $scopeAxis = $null; $jobList = $null; $autoJobs = $false; $autoObjects = $false
        $defaults = @{ MinimumVersion = [version]'13.1.2.57'; MinimumConfigurationBackupRestorePoints = 14
            MaximumConfigurationBackupAgeHours = 48; ExpectedRepositoryIds = @(); ExpectedJobIds = @()
            MinimumFreeSpacePercent = 15; MinimumFreeSpaceGB = 20; MinimumRetentionDays = 14
            MinimumRestorePoints = 14; ClassifiedApplicationJobIds = @(); ExpectedProtectedObjectIds = @()
            MaximumRestorePointAgeHours = 26; MinimumAvailableRestorePoints = 14; RequiredRecoveryDays = 14
             MaximumRunningSessionHours = 12; MaximumSecurityAnalyzerAgeHours = 48; WarningHandling = 'Investigate'
             RequiredConfigurationBackupDays = @('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday')
             RequiredJobBackupDays = @('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday')
              PreferredVmwareAssignment = 'Unconfigured'; PreferredHypervisorAssignment = ''; ServiceClassPolicyJson = ''
              CatchAllJobId = ''; CatchAllJobName = '' }
        foreach ($name in $defaults.Keys) { if (-not $Policy.ContainsKey($name)) { $Policy[$name] = $defaults[$name] } }
        if (-not $mode) { $v = if ($Control -eq '4033') { New-VbrVerdict Fail 'Endpoint PQ readiness cannot be established with invalid assessment settings.' } else { New-VbrVerdict Investigate 'Scope mode must be All or Explicit.' } }
        else {
        switch ($Control) {
            '4030' {
                $data = Get-VbrAssessmentEvidence 'ViewAllUsers' -BypassCache
                $v = Test-VbrIdentityInventory -Items @($data.Data) -Kind Users -AcquiredAt (Get-VbrTimestamp $data.AcquiredAt)
            }
            '4031' {
                if ($script:VbrSession.SupportsApiRevision3 -isnot [bool] -or $script:VbrSession.SupportsApiRevision3 -ne $true) {
                    $v = New-VbrVerdict Investigate 'Applications review requires REST API 1.3-rev3 (VBR 13.2.0.193 or later); support was not established for this connection. No request was sent.'; break
                }
                $data = Get-VbrAssessmentEvidence 'ViewAllApplications' -BypassCache
                $v = Test-VbrIdentityInventory -Items @($data.Data) -Kind Applications -AcquiredAt (Get-VbrTimestamp $data.AcquiredAt)
            }
            '4032' { $v = Test-VbrRunAuthenticationReview -Description (Get-VbrConnectionDescription) }
            '4033' { $v = Test-VbrPqcEndpointReadiness -Evidence (Get-VbrPqcEndpointEvidence) }
            '1003' {
                if ($Policy.MaximumSecurityAnalyzerAgeHours -isnot [int] -or $Policy.MaximumSecurityAnalyzerAgeHours -le 0) {
                    $v = New-VbrVerdict Investigate 'Security Analyzer age policy must be a positive whole number; no request was sent.'; break
                }
                $data = Get-VbrAnalyzerRunEvidence
                $v = Test-VbrAnalyzerHealth $data.Data $Policy.MaximumSecurityAnalyzerAgeHours $Policy.WarningHandling
            }
            '4020' {
                $before = Get-VbrAnalyzerRunEvidence
                try { $findings = Get-VbrAssessmentEvidence 'GetBestPracticesComplianceResult' -BypassCache }
                catch {
                    if ($_.Exception.Message -cne 'VBR.IncompleteSchema') { throw }
                    $v = New-VbrVerdict Investigate 'The Security Analyzer best-practices response did not contain a usable findings list. No clean result was inferred. Review the analyzer findings in the Veeam console.'
                    break
                }
                $after = Get-VbrAnalyzerRunEvidence
                $v = Test-VbrAnalyzerFindings $before.Data $findings.Data $after.Data -RetrievedAt (Get-VbrTimestamp $findings.AcquiredAt)
            }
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
                if ($mode -eq 'Explicit' -and -not $Policy.ExpectedRepositoryIds.Count) {
                    $v = New-VbrVerdict Investigate 'Expected repository inventory is not configured.'; break
                }
                $data = Get-VbrAssessmentEvidence 'GetAllRepositoriesStates'
                if ($mode -eq 'All' -and -not $Policy.ExpectedRepositoryIds.Count) {
                    $Policy.ExpectedRepositoryIds = @(Get-VbrScopeIds @($data.Data))
                    $scopeEvidence = [pscustomobject]@{ Ids=$Policy.ExpectedRepositoryIds; AcquiredAt=$data.AcquiredAt }; $scopeAxis='repository state records'
                    if(-not $Policy.ExpectedRepositoryIds.Count){$v=New-VbrVerdict Investigate 'No repository state records are visible.';break}
                }
                $check = if ($Control -eq '1002') { 'Online' } else { 'Capacity' }
                $v = Test-VbrRepositoryPolicy @($data.Data) $Policy.ExpectedRepositoryIds $check $Policy.MinimumFreeSpacePercent $Policy.MinimumFreeSpaceGB
                $displayNames = Get-VbrDisplayNames 'GetAllRepositories' $Policy.ExpectedRepositoryIds
            }
            { $_ -in @('3001','3002','3003','3006','3007') } {
                if ($Control -in @('3001','3006','3007')) {
                    $autoObjects = $mode -eq 'All' -and -not $Policy.ExpectedProtectedObjectIds.Count
                    if (-not $autoObjects) {
                        $scope = Get-VbrProtectedObjectScope $Policy.ExpectedProtectedObjectIds
                        if ($scope.Verdict) { $v = $scope.Verdict; break }
                        $Policy.ExpectedProtectedObjectIds = $scope.Ids
                    }
                    if ($Control -eq '3007') {
                        $days = Get-VbrTypedNumber $Policy.RequiredRecoveryDays
                        if ($days.State -eq 'Supported' -and $days.Value -eq 0) {
                            $v = New-VbrVerdict Investigate 'Required UTC-date lookback is not configured (0 days); restore-point history was not collected.'
                            break
                        }
                        if ($days.State -ne 'Supported' -or $days.Value % 1 -ne 0 -or $days.Value -lt 1 -or $days.Value -gt 365) {
                            $v = New-VbrVerdict Investigate 'Required UTC-date lookback is invalid; restore-point history was not collected.'
                            break
                        }
                    }
                }
                if ($mode -eq 'Explicit' -and -not $Policy.ExpectedJobIds.Count) {
                    $v = New-VbrVerdict Investigate 'Expected job inventory is not configured.'; break
                }
                $autoJobs = $mode -eq 'All' -and -not $Policy.ExpectedJobIds.Count
                if ($autoJobs) {
                    $scopeEvidence = Get-VbrAutoJobScope; $scopeAxis='supported backup jobs'
                    $Policy.ExpectedJobIds = @($scopeEvidence.Ids); $jobList = $scopeEvidence.List
                    if (-not $Policy.ExpectedJobIds.Count) { $v = New-VbrVerdict Investigate 'No supported backup jobs are visible.'; break }
                }
                if ($Control -in @('3001','3006','3007') -and ($autoObjects -or ($autoJobs -and $Policy.ExpectedProtectedObjectIds.Count))) {
                    $objectScope = Get-VbrAutoObjectScope $Policy.ExpectedJobIds $Policy.ExpectedProtectedObjectIds -AutoJobs:$autoJobs -JobList $jobList
                    if ($null -eq $jobList) { $jobList = $objectScope.JobList }
                    if ($autoObjects) { $Policy.ExpectedProtectedObjectIds = @($objectScope.ObjectIds) }
                    if ($autoJobs -and -not $autoObjects) { $Policy.ExpectedJobIds = @($objectScope.QualifiedJobIds) }
                    if ($autoObjects -or $autoJobs) { $jobScope = $scopeEvidence; $scopeEvidence = $objectScope
                        $scopeAxis = if ($autoObjects) { 'protected objects in supported-job backups' } else { 'jobs correlated to explicitly selected objects' }
                        $disclosedIds = if ($autoObjects) { $Policy.ExpectedProtectedObjectIds } else { $Policy.ExpectedJobIds }
                        $scopeEvidence | Add-Member -NotePropertyName Ids -NotePropertyValue $disclosedIds
                        $scopeEvidence | Add-Member -NotePropertyName AcquiredAt -NotePropertyValue $objectScope.Backups.AcquiredAt
                        if ($jobScope) {
                            $scopeEvidence | Add-Member -NotePropertyName Excluded -NotePropertyValue $jobScope.Excluded
                            $scopeEvidence | Add-Member -NotePropertyName VisibleCount -NotePropertyValue $jobScope.VisibleCount
                        }
                    }
                    if (-not $Policy.ExpectedProtectedObjectIds.Count -or -not $Policy.ExpectedJobIds.Count) {
                        $v = New-VbrVerdict Investigate 'No correlated protected objects or qualified jobs are visible.'; break
                    }
                }
                if ($Control -eq '3002' -and $null -eq $jobList) { $jobList = Get-VbrAssessmentEvidence 'GetAllJobs' }
                $jobs = Get-VbrExpectedJobs $Policy.ExpectedJobIds $jobList -VerifyListType:$autoJobs
                if ($jobs.Verdict.Status -ne 'Pass') { $v = $jobs.Verdict; break }
                $unknownEnablement = @()
                if ($Control -eq '3002') {
                    $enabledIds = @(); $disabledJobs = @()
                    foreach ($job in $jobs.Jobs) {
                        if ($job.Disabled.State -ne 'Supported') { $unknownEnablement += $job.Id }
                        elseif ($job.Disabled.Value) {
                            $disabledJobs += [pscustomobject]@{Id=$job.Id;TypeToken=$job.JobType;Reason='Disabled';Name=$job.Name}
                        } else { $enabledIds += $job.Id }
                    }
                    $Policy.ExpectedJobIds = @($enabledIds + $unknownEnablement)
                    if (-not $scopeEvidence) {
                        $scopeEvidence = [pscustomobject]@{ Ids=$Policy.ExpectedJobIds; Excluded=$disabledJobs
                            VisibleCount=@($jobList.Data).Count; AcquiredAt=$jobList.AcquiredAt }
                    } else {
                        $scopeEvidence.Ids = $Policy.ExpectedJobIds
                        $scopeEvidence.Excluded = @($scopeEvidence.Excluded) + $disabledJobs
                    }
                    $scopeAxis = if($autoJobs){'enabled supported backup jobs (unknown enablement retained for review)'}else{'explicitly selected enabled backup jobs (unknown enablement retained for review)'}
                }
                if ($Control -in @('3001','3006','3007')) {
                    $backups = if ($objectScope) { $objectScope.Backups } else { Get-VbrAssessmentEvidence 'GetAllBackups' }
                    $evaluationJobs = $Policy.ExpectedJobIds
                    if ($objectScope -and $autoObjects) {
                        $evaluationJobs = @($Policy.ExpectedJobIds | Where-Object { $_ -notin $objectScope.MissingBackupJobIds })
                        if (-not $evaluationJobs.Count) { $v=New-VbrVerdict Investigate 'No supported job has a visible backup.'; break }
                    }
                    $points = @{}
                    $collectedPoints = 0
                    foreach ($objectId in $Policy.ExpectedProtectedObjectIds) {
                        $objectPoints = Get-VbrAssessmentEvidence 'GetBackupObjectRestorePointsWithFiltering' @{ id = $objectId } -BypassCache
                        $collectedPoints += @($objectPoints.Data).Count
                        if($collectedPoints -gt 100000){throw 'VBR.CollectionLimit'}
                        $points[$objectId] = @($objectPoints.Data)
                    }
                    if ($Control -eq '3001') {
                        $v = Test-VbrRestorePointFreshness @($backups.Data) $points $evaluationJobs $Policy.ExpectedProtectedObjectIds $Policy.MaximumRestorePointAgeHours
                    } else {
                        $check = if ($Control -eq '3006') { 'Count' } else { 'Daily' }
                        $v = Test-VbrRestorePointHistory @($backups.Data) $points $evaluationJobs $Policy.ExpectedProtectedObjectIds $check `
                            $Policy.MinimumAvailableRestorePoints $Policy.RequiredRecoveryDays
                    }
                    if ($autoObjects -or $autoJobs -and $objectScope) {
                        $displayNames = $objectScope.Names
                        $missingJobs = @($objectScope.MissingBackupJobIds)
                        if ($missingJobs.Count) {
                            $v.Measured = @($v.Measured) + @($missingJobs | ForEach-Object { [pscustomobject]@{Id=$_;ItemStatus='Investigate';ScopeIssue='No visible backup for supported job'} })
                            $v.ObjectIds = @($v.ObjectIds) + $missingJobs
                            if ($v.Status -eq 'Pass') { $v.Status='Investigate'; $v.Reason='Supported jobs have no visible backup; point history is incomplete.' }
                        }
                    } else { $displayNames = Get-VbrProtectedObjectDisplayNames @($backups.Data) $Policy.ExpectedJobIds $Policy.ExpectedProtectedObjectIds }
                } else {
                    $sessions = @()
                    $sessionCount = 0; $sessionBytes = [long]0
                    foreach ($jobId in $(if ($Control -eq '3002') { $enabledIds } else { $Policy.ExpectedJobIds })) {
                        $jobSessions = Get-VbrAssessmentEvidence 'GetAllSessions' @{ jobIdFilter = $jobId } -BypassCache
                        if (@($jobSessions.Data | Where-Object { $_.jobId -ne $jobId }).Count) { throw 'VBR.UnexpectedFilterScope' }
                        $sessionCount += @($jobSessions.Data).Count
                        if ($sessionCount -gt 100000) { throw 'VBR.CollectionLimit' }
                        $bytes = Get-VbrField $jobSessions @('ResponseBytes')
                        if ($bytes -isnot [ValueType] -or $bytes -is [bool] -or $bytes -lt 0) {
                            $bytes = [Text.Encoding]::UTF8.GetByteCount((ConvertTo-Json -InputObject @($jobSessions.Data) -Depth 64 -Compress))
                        }
                        $sessionBytes += [long]$bytes
                        if ($sessionCount -gt 100000 -or $sessionBytes -gt 33554432) { throw 'VBR.CollectionLimit' }
                        $sessions += @($jobSessions.Data)
                    }
                    $check = if ($Control -eq '3002') { 'Outcome' } else { 'Running' }
                    if ($Control -eq '3002' -and -not $enabledIds.Count) {
                        $v = New-VbrVerdict Investigate 'No verified enabled supported backup jobs have a latest backup result to assess.'
                    } else {
                        $evaluationIds = if ($Control -eq '3002') { $enabledIds } else { $Policy.ExpectedJobIds }
                        $v = Test-VbrSessionPolicy $sessions $evaluationIds $check $Policy.MaximumRunningSessionHours $Policy.WarningHandling
                    }
                    if ($Control -eq '3002') {
                        foreach ($row in @($v.Measured)) {
                            if ($null -ne $row) { $row | Add-Member -NotePropertyName Enabled -NotePropertyValue $true -Force }
                        }
                    }
                    if ($Control -eq '3002' -and $unknownEnablement.Count) {
                        $v.Measured = @($v.Measured | Where-Object { $null -ne $_ }) + @($unknownEnablement | ForEach-Object { [pscustomobject]@{Id=$_;ItemStatus='Investigate';Enabled=$null} })
                        $v.ObjectIds = @($v.ObjectIds) + $unknownEnablement
                        $unknownReason='{0} selected job(s) have unknown enablement; their backup results were not assessed.' -f $unknownEnablement.Count
                        if ($v.Status -eq 'Pass') { $v.Status='Investigate'; $v.Reason=$unknownReason }
                        else { $v.Reason=$v.Reason.TrimEnd('.')+'. '+$unknownReason }
                    }
                }
            }
            { $_ -in @('2010','2011','2012','2013','4010','4011') } {
                if ($mode -eq 'Explicit' -and -not $Policy.ExpectedJobIds.Count) { $v=New-VbrVerdict Investigate 'Expected job inventory is not configured.'; break }
                $autoJobs = $mode -eq 'All' -and -not $Policy.ExpectedJobIds.Count
                if ($autoJobs) { $scopeEvidence=Get-VbrAutoJobScope; $scopeAxis='supported backup jobs'
                    $Policy.ExpectedJobIds=@($scopeEvidence.Ids); $jobList=$scopeEvidence.List
                    if (-not $Policy.ExpectedJobIds.Count) { $v=New-VbrVerdict Investigate 'No supported backup jobs are visible.'; break }
                }
                $jobs = Get-VbrExpectedJobs $Policy.ExpectedJobIds $jobList -VerifyListType:$autoJobs
                if ($jobs.Verdict.Status -ne 'Pass') { $v = $jobs.Verdict; break }
                $check = @{ '2010'='Days'; '2011'='DayRetentionMode'; '2012'='Daily'; '2013'='Health'; '4010'='Encryption'; '4011'='ApplicationAware' }[$Control]
                $minimum = if ($check -eq 'Days') { $Policy.MinimumRetentionDays } else { $Policy.MinimumRestorePoints }
                if ($check -eq 'Daily') {
                    $v = Test-VbrJobPolicy $jobs.Jobs $Policy.ExpectedJobIds $check $minimum $Policy.ClassifiedApplicationJobIds -RequiredDays $Policy.RequiredJobBackupDays
                } else {
                    $v = Test-VbrJobPolicy $jobs.Jobs $Policy.ExpectedJobIds $check $minimum $Policy.ClassifiedApplicationJobIds
                }
            }
            '2014' {
                $legacy = $Policy.PreferredHypervisorAssignment -ceq ''
                $preference = if ($legacy) { $Policy.PreferredVmwareAssignment } else { $Policy.PreferredHypervisorAssignment }
                if ($preference -cne 'Tags') {
                    $v = New-VbrVerdict Investigate 'Hypervisor assignment preference is not configured (select Tags explicitly).'; break
                }
                if ($Policy.ExpectedJobIds.Count -gt 1000 -or @($Policy.ExpectedJobIds | Where-Object { -not (Test-VbrGuid $_) }).Count -or
                    @($Policy.ExpectedJobIds | ForEach-Object { ([guid]$_).ToString('D') } | Select-Object -Unique).Count -ne $Policy.ExpectedJobIds.Count) {
                    $v = New-VbrVerdict Investigate 'Expected hypervisor job identifiers must be valid and unique.'; break
                }
                if ($mode -eq 'Explicit' -and -not $Policy.ExpectedJobIds.Count) { $v=New-VbrVerdict Investigate 'Expected job inventory is not configured.'; break }
                $autoJobs = $mode -eq 'All' -and -not $Policy.ExpectedJobIds.Count
                if ($autoJobs) { $scopeEvidence=Get-VbrAutoJobScope -HypervisorOnly -VmwareOnly:$legacy; $scopeAxis='applicable hypervisor jobs'
                    $Policy.ExpectedJobIds=@($scopeEvidence.Ids); $jobList=$scopeEvidence.List
                    if (-not $Policy.ExpectedJobIds.Count) { $v=New-VbrVerdict Investigate 'No applicable hypervisor jobs are visible.'; break }
                }
                $jobs = Get-VbrExpectedJobs $Policy.ExpectedJobIds $jobList -VerifyListType:$autoJobs
                if ($jobs.Verdict.Status -ne 'Pass') { $v = $jobs.Verdict; break }
                if ($Policy.PreferredHypervisorAssignment -ceq '') {
                    $v = Test-VbrVmwareTagPreference $jobs.Jobs $Policy.ExpectedJobIds $preference
                } else { $v = Test-VbrHypervisorTagPreference $jobs.Jobs $Policy.ExpectedJobIds $preference }
            }
            '2015' {
                $autoJobs = $mode -eq 'All' -and -not $Policy.ExpectedJobIds.Count
                $declaredIds = if ($autoJobs) { @(Get-VbrDeclaredClassJobIds $Policy.ServiceClassPolicyJson) } else { $Policy.ExpectedJobIds }
                $classPolicy = Get-VbrServiceClassPolicy $Policy.ServiceClassPolicyJson $declaredIds
                if ($classPolicy.Verdict) { $v = $classPolicy.Verdict; break }
                if ($autoJobs) { $scopeEvidence=Get-VbrAutoJobScope; $scopeAxis='supported backup jobs'
                    $Policy.ExpectedJobIds=@($scopeEvidence.Ids); $jobList=$scopeEvidence.List
                    $classPolicy=Get-VbrServiceClassPolicy $Policy.ServiceClassPolicyJson $Policy.ExpectedJobIds
                    if ($classPolicy.Verdict) { $v=$classPolicy.Verdict; break }
                }
                $jobs = Get-VbrExpectedJobs $Policy.ExpectedJobIds $jobList -VerifyListType:$autoJobs
                if ($jobs.Verdict.Status -ne 'Pass') { $v = $jobs.Verdict; break }
                $v = Test-VbrServiceClasses $jobs.Jobs $Policy.ExpectedJobIds $classPolicy
            }
            '2016' {
                if (-not $Policy.CatchAllJobId -and -not $Policy.CatchAllJobName) {
                    $v = New-VbrVerdict Investigate 'Designate a catch-all job by ID or exact name before collecting job evidence.'; break
                }
                if (($Policy.CatchAllJobId -and (-not (Test-VbrGuid $Policy.CatchAllJobId) -or
                    $Policy.CatchAllJobId -cnotmatch '\A[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\z')) -or
                    ($Policy.CatchAllJobName -and -not (Test-VbrSafeSelectorText $Policy.CatchAllJobName)) -or
                    $Policy.MinimumRetentionDays -isnot [int] -or $Policy.MinimumRetentionDays -lt 1 -or $Policy.MinimumRetentionDays -gt 9999 -or
                    -not (Test-VbrRequiredScheduleDays $Policy.RequiredJobBackupDays)) {
                    $v = New-VbrVerdict Investigate 'Catch-all designation or retention/weekday policy is invalid.'; break
                }
                $jobs = Get-VbrDesignatedCatchAllJob $Policy.CatchAllJobId $Policy.CatchAllJobName
                if ($jobs.Verdict) { $v = $jobs.Verdict; break }
                $v = Test-VbrCatchAllJob $jobs.Jobs[0] $Policy.MinimumRetentionDays $Policy.RequiredJobBackupDays
            }
            default { throw 'VBR.ControlNotImplemented' }
        }
        }
        if ($scopeEvidence) { Add-VbrScopeDisclosure $v $scopeEvidence $scopeAxis $mode }
        $v | Add-Member -NotePropertyName PolicyDescription -NotePropertyValue (Get-VbrControlPolicyText -Control $Control -Policy $Policy) -Force
        $v | Add-Member -NotePropertyName Control -NotePropertyValue $Control -Force
        $v | Add-Member -NotePropertyName Policy -NotePropertyValue $Policy -Force
        $jobNames = @{}
        if ($jobs) {
            foreach ($job in $jobs.Jobs) {
                if ((Test-VbrGuid $job.Id) -and ($Control -eq '2016' -or $job.Id -in $Policy.ExpectedJobIds) -and $job.Name -is [string]) { $jobNames[$job.Id] = $job.Name }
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
        if ($Control -eq '4033') {
            $v = New-VbrVerdict Fail 'Endpoint PQC observation or evaluation was unavailable; readiness cannot be established.'
            $v | Add-Member -NotePropertyName Control -NotePropertyValue $Control
            $v | Add-Member -NotePropertyName PolicyDescription -NotePropertyValue (Get-VbrControlPolicyText -Control $Control -Policy $Policy)
            return (Complete-VbrNativeResult $v)
        }
        if ($_.Exception.Message -eq 'VBR.ScopeAmbiguous') {
            $v = New-VbrVerdict Investigate 'API-visible scope contains an invalid, duplicate, or unknown identity or type.'
            $v | Add-Member -NotePropertyName Control -NotePropertyValue $Control
            $v | Add-Member -NotePropertyName Policy -NotePropertyValue $Policy
            $v | Add-Member -NotePropertyName PolicyDescription -NotePropertyValue (Get-VbrControlPolicyText -Control $Control -Policy $Policy)
            if($mode -eq 'All'){
                Add-VbrScopeDisclosure $v ([pscustomobject]@{Ids=@()}) 'supported inventory (scope not established)' $mode
            }
            return (Complete-VbrNativeResult $v)
        }
        if ($_.Exception.Message -in @('VBR.AdminProfileRequired','VBR.AdminOperationDenied')) {
            $reason = if ($_.Exception.Message -eq 'VBR.AdminOperationDenied') { 'This administrator-only read was denied by the API (403); other endpoint permissions may differ.' } else { 'Administrator access is explicitly restricted or unvalidated; no administrator evidence request was sent.' }
            $v = New-VbrVerdict Investigate $reason
            $v | Add-Member -NotePropertyName AdministratorEvidenceUnavailable -NotePropertyValue $true
            $v | Add-Member -NotePropertyName Control -NotePropertyValue $Control
            $v | Add-Member -NotePropertyName PolicyDescription -NotePropertyValue (Get-VbrControlPolicyText -Control $Control -Policy $Policy)
            Add-MtTestResultDetail -Investigate -Result (ConvertTo-VbrVerdictMarkdown $v)
            return $null
        }
        $code = $_.Exception.Message
        if ($code -match '^VBR\.[A-Za-z0-9.]+$') { throw "VBR.AssessmentError: $code" }
        throw 'VBR.AssessmentError: collection or evaluation failed.'
    } finally { $script:VbrControlBudget = $null; $controlCancellation.Dispose() }
}
