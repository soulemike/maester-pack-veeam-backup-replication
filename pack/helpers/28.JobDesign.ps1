# Configuration-only evidence. No selector identity or raw policy JSON is published.
function Test-VbrSafeSelectorText {
    param($Value)
    return ($Value -is [string] -and $Value.Length -gt 0 -and $Value.Length -le 256 -and
        -not [string]::IsNullOrWhiteSpace($Value) -and $Value -notmatch '[\p{Cc}\p{Cf}]')
}

function Get-VbrRawJobField {
    param($Value, [string]$Name)
    if ($Value -is [collections.IDictionary]) { return ,$Value[$Name] }
    if ($null -ne $Value) {
        $property = $Value.PSObject.Properties[$Name]
        if ($property) { return ,$property.Value }
    }
    return $null
}

function Get-VbrHypervisorSelection {
    param($Job, [ValidateSet('VMware','HyperV')][string]$Family)
    $scope = Get-VbrField $Job @('virtualMachines')
    $includes = Get-VbrRawJobField $scope 'includes'
    $result = [pscustomobject]@{ State = 'Unknown'; TagCount = 0; ExplicitCount = 0
        ContainerCount = 0; UnknownCount = 0; ExcludedVmCount = $null; ExcludedDiskCount = $null }
    if ($includes -isnot [array] -or $includes.Count -eq 0 -or $includes.Count -gt 1000) {
        $result.TagCount=$null; $result.ExplicitCount=$null
        $result.ContainerCount=$null; $result.UnknownCount=$null
        return $result
    }
    foreach ($selector in $includes) {
        $keys = if ($selector -is [collections.IDictionary]) { @($selector.Keys) }
            elseif ($null -ne $selector -and $selector -isnot [string] -and $selector -isnot [ValueType]) { @($selector.PSObject.Properties.Name) }
            else { @() }
        $allowed = if ($Family -eq 'HyperV') { @('platform','type','hostName','name','objectId','size','urn','parentObjectId','aclInfo') }
            else { @('platform','type','hostName','name','objectId','size','urn','powerState','metadata','aclInfo') }
        if (-not $keys.Count -or @($keys | Where-Object { $_ -cnotin $allowed }).Count -or
            ($null -ne (Get-VbrRawJobField $selector 'metadata') -and (Get-VbrRawJobField $selector 'metadata') -isnot [array]) -or
            ($null -ne (Get-VbrField $selector @('aclInfo')) -and (Get-VbrField $selector @('aclInfo')) -isnot [collections.IDictionary] -and (Get-VbrField $selector @('aclInfo')) -isnot [pscustomobject]) -or
            ($null -ne (Get-VbrField $selector @('size')) -and -not (Test-VbrSafeSelectorText (Get-VbrField $selector @('size')))) -or
            ($null -ne (Get-VbrField $selector @('urn')) -and -not (Test-VbrSafeSelectorText (Get-VbrField $selector @('urn')))) -or
            ($null -ne (Get-VbrField $selector @('powerState')) -and (Get-VbrField $selector @('powerState')) -cnotin @('PoweredOn','PoweredOff','Suspended')) -or
            ($null -ne (Get-VbrField $selector @('parentObjectId')) -and -not (Test-VbrSafeSelectorText (Get-VbrField $selector @('parentObjectId'))))) {
            $result.UnknownCount++; continue
        }
        $platform = Get-VbrField $selector @('platform')
        $type = Get-VbrField $selector @('type')
        $name = Get-VbrField $selector @('name')
        $hostName = Get-VbrField $selector @('hostName')
        $objectId = Get-VbrField $selector @('objectId')
        $types = if ($Family -eq 'HyperV') { @('VMGroup','ManagementGroup','HostGroup','Scvmm','Cluster','Host','VirtualMachine','Network','Volume','CSV','Tag','ClusterVolume') }
            else { @('Tag','VirtualMachine','vCenterServer','Datacenter','Cluster','Host','ResourcePool','Folder','Template','Datastore','DatastoreCluster') }
        $expectedPlatform = if ($Family -eq 'HyperV') { 'HyperV' } else { 'VSphere' }
        if ($platform -cne $expectedPlatform -or $platform -isnot [string] -or $type -isnot [string] -or
            $type -cnotin $types -or
            -not (Test-VbrSafeSelectorText $name) -or -not (Test-VbrSafeSelectorText $hostName) -or
            ($null -ne $objectId -and -not (Test-VbrSafeSelectorText $objectId)) -or
            (($Family -eq 'HyperV' -or $type -cnotin @('Host','vCenterServer')) -and -not (Test-VbrSafeSelectorText $objectId))) {
            $result.UnknownCount++; continue
        }
        switch -CaseSensitive ($type) {
            'Tag' { $result.TagCount++ }
            { $_ -cin @('VirtualMachine','Template') } { $result.ExplicitCount++ }
            default { $result.ContainerCount++ }
        }
    }
    # Exclusions can only qualify the configuration, not establish resolved membership.
    $excludes = Get-VbrField $scope @('excludes')
    if ($null -eq $excludes) {
        # Omitted optional context is not proof of a zero exclusion count.
    } elseif ($excludes -isnot [collections.IDictionary] -and $excludes -isnot [pscustomobject]) {
        $result.UnknownCount++
    } else {
        $excludeKeys = if ($excludes -is [collections.IDictionary]) { @($excludes.Keys) } else { @($excludes.PSObject.Properties.Name) }
        $templates = Get-VbrRawJobField $excludes 'templates'
        $allowedExcludes = if ($Family -eq 'HyperV') { @('vms','disks') } else { @('vms','disks','templates') }
        if (@($excludeKeys | Where-Object { $_ -cnotin $allowedExcludes }).Count -or
            ($null -ne $templates -and $templates -isnot [collections.IDictionary] -and $templates -isnot [pscustomobject])) {
            $result.UnknownCount++
        }
        $vms = Get-VbrRawJobField $excludes 'vms'; $disks = Get-VbrRawJobField $excludes 'disks'
        if (($null -eq $vms -or $vms -is [array]) -and ($null -eq $disks -or $disks -is [array]) -and
            @($vms).Count -le 1000 -and @($disks).Count -le 1000 -and
            @($vms | Where-Object { $_ -isnot [collections.IDictionary] -and $_ -isnot [pscustomobject] }).Count -eq 0 -and
            @($disks | Where-Object { $_ -isnot [collections.IDictionary] -and $_ -isnot [pscustomobject] }).Count -eq 0) {
            $result.ExcludedVmCount = if ($null -eq $vms) { $null } else { $vms.Count }
            $result.ExcludedDiskCount = if ($null -eq $disks) { $null } else { $disks.Count }
        } else { $result.UnknownCount++ }
    }
    $result.State = if ($result.UnknownCount) { 'Unknown' } else { 'Supported' }
    return $result
}

function Get-VbrVmwareSelection {
    param($Job)
    return Get-VbrHypervisorSelection $Job 'VMware'
}

function Test-VbrHypervisorTagPreference {
    param([object[]]$Jobs, [string[]]$ExpectedJobIds, [string]$Preference, [switch]$VmwareOnly)
    if ($Preference -cne 'Tags') { return (New-VbrVerdict Investigate 'Hypervisor assignment preference is not configured (select Tags explicitly).') }
    if ($ExpectedJobIds.Count -gt 1000 -or @($ExpectedJobIds | Where-Object { -not (Test-VbrGuid $_) }).Count -or
        @($ExpectedJobIds | ForEach-Object { ([guid]$_).ToString('D') } | Select-Object -Unique).Count -ne $ExpectedJobIds.Count) {
        return (New-VbrVerdict Investigate 'Expected hypervisor job identifiers must be valid and unique.')
    }
    $inventory = Test-VbrInventory $ExpectedJobIds $Jobs
    if ($inventory.Status -ne 'Pass') { return $inventory }
    $rows = @(); $failed = @(); $unknown = @()
    foreach ($id in $ExpectedJobIds) {
        $job = @($Jobs | Where-Object { $_.Id -eq $id })[0]
        $selection = if ($VmwareOnly) { $job.VmwareSelection } else { $job.HypervisorSelection }
        $notApplicable = $job.Family -in @('AgentWindows','AgentLinux') -or ($VmwareOnly -and $job.Family -eq 'HyperV')
        $status = if ($notApplicable -or $job.Family -notin @('VMware','HyperV')) { 'Investigate' }
            elseif ($null -eq $selection) { 'Investigate' }
            elseif ($selection.ExplicitCount -gt 0) { 'Fail' }
            elseif ($selection.State -ne 'Supported') { 'Investigate' }
            elseif ($selection.TagCount -eq 0) { 'Fail' } else { 'Pass' }
        $rows += [pscustomobject]@{ Id = $id; TagCount = $(if ($selection) { $selection.TagCount } else { $null });
            ExplicitCount = $(if ($selection) { $selection.ExplicitCount } else { $null });
            ContainerCount = $(if ($selection) { $selection.ContainerCount } else { $null });
            UnknownCount = $(if ($selection) { $selection.UnknownCount } else { $null });
            ExcludedVmCount = $(if ($selection) { $selection.ExcludedVmCount } else { $null });
            ExcludedDiskCount = $(if ($selection) { $selection.ExcludedDiskCount } else { $null });
            Family = $job.Family; NotApplicableReason = $(if ($VmwareOnly -and $job.Family -eq 'HyperV') { 'Legacy VMware preference does not apply to Hyper-V.' } elseif ($notApplicable) { 'Not a hypervisor backup job.' } elseif ($job.Family -notin @('VMware','HyperV')) { 'Job family is unsupported or unknown.' } else { $null }); ItemStatus = $status }
        if ($status -eq 'Fail') { $failed += $id } elseif ($status -eq 'Investigate') { $unknown += $id }
    }
    if ($failed.Count) { return (New-VbrVerdict Fail 'A hypervisor job lacks a tag selector or explicitly includes a VM/template; other jobs may remain unresolved.' @($failed + $unknown) $rows 'Tags') }
    if ($unknown.Count) { return (New-VbrVerdict Investigate 'Job selection is unresolved or a selected job is not applicable to tag preference.' $unknown $rows 'Tags') }
    return (New-VbrVerdict Pass 'Every selected hypervisor job uses a tag selector without explicit VM/template inclusion.' $ExpectedJobIds $rows 'Tags')
}

function Test-VbrVmwareTagPreference {
    param([object[]]$Jobs, [string[]]$ExpectedJobIds, [string]$Preference)
    return Test-VbrHypervisorTagPreference $Jobs $ExpectedJobIds $Preference -VmwareOnly
}

function Test-VbrCatchAllJob {
    param($Job, [int]$MinimumRetentionDays = 14,
        [string[]]$RequiredJobBackupDays = @('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday'))
    if (-not (Test-VbrRequiredScheduleDays $RequiredJobBackupDays) -or $MinimumRetentionDays -lt 1 -or $MinimumRetentionDays -gt 9999) {
        return (New-VbrVerdict Investigate 'Catch-all job policy has invalid retention or weekdays.')
    }
    $id = $Job.Id
    $r = $Job.Retention
    $days = if ($Job.ScheduleDays.State -eq 'Supported') { @($Job.ScheduleDays.Days) } else { @() }
    $failed = ($r.State -eq 'Supported' -and $r.Unit -ceq 'Days' -and $r.Value -lt $MinimumRetentionDays) -or
        ($Job.Daily.State -eq 'Supported' -and -not $Job.Daily.Value) -or
        ($Job.Automatic.State -eq 'Supported' -and -not $Job.Automatic.Value) -or
        ($Job.Disabled.State -eq 'Supported' -and $Job.Disabled.Value) -or
        ($Job.ScheduleDays.State -eq 'Supported' -and @($RequiredJobBackupDays | Where-Object { $_ -cnotin $days }).Count -gt 0)
    $unknown = $Job.Family -eq 'Unknown' -or $r.State -ne 'Supported' -or $r.Unit -cne 'Days' -or
        $Job.Daily.State -ne 'Supported' -or $Job.Automatic.State -ne 'Supported' -or
        $Job.Disabled.State -ne 'Supported' -or $Job.ScheduleDays.State -ne 'Supported'
    $status = if ($Job.Family -eq 'Unknown') { 'Investigate' } elseif ($failed) { 'Fail' } elseif ($unknown) { 'Investigate' } else { 'Pass' }
    $row = [pscustomobject]@{ Id = $id; MinimumRetentionDays = $MinimumRetentionDays; RequiredJobBackupDays = @($RequiredJobBackupDays)
        RetentionUnit = $r.Unit; RetentionQuantity = $r.Value; Daily = $Job.Daily.Value; Automatic = $Job.Automatic.Value
        Disabled = $Job.Disabled.Value; ScheduledDays = $days; ItemStatus = $status }
    $reason = switch ($status) {
        'Fail' { 'Designated catch-all job has a known retention or enabled automatic schedule shortfall.' }
        'Pass' { 'Designated catch-all job meets configured day-based retention and enabled automatic weekday schedule.' }
        default { 'Designated catch-all job configuration or retention unit cannot be verified.' }
    }
    return (New-VbrVerdict $status $reason @($id) @($row))
}

function Get-VbrServiceClassPolicy {
    param([string]$Json, [string[]]$ExpectedJobIds)
    $invalid = [pscustomobject]@{ Verdict = (New-VbrVerdict Investigate 'Service-class policy is absent, invalid, or does not assign each expected job exactly once.'); Classes = @(); ByJob = @{} }
    if ([string]::IsNullOrWhiteSpace($Json) -or [Text.Encoding]::UTF8.GetByteCount($Json) -gt 32768 -or
        $ExpectedJobIds.Count -lt 2 -or $ExpectedJobIds.Count -gt 100) { return $invalid }
    $expected = [collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($id in $ExpectedJobIds) { if (-not (Test-VbrGuid $id) -or -not $expected.Add(([guid]$id).ToString('D'))) { return $invalid } }
    $document = $null
    try {
        $options = [Text.Json.JsonDocumentOptions]::new()
        $options.MaxDepth = 8
        $document = [Text.Json.JsonDocument]::Parse($Json, $options)
        $policy = ConvertFrom-VbrJson $Json
    } catch { return $invalid } finally { if ($document) { $document.Dispose() } }
    if ($policy -isnot [collections.IDictionary] -or @($policy.Keys).Count -ne 1 -or @($policy.Keys)[0] -cne 'Classes' -or
        $policy.Classes -isnot [array] -or $policy.Classes.Count -lt 2 -or $policy.Classes.Count -gt 8) { return $invalid }
    $names = [collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $signatures = [collections.generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $assigned = @{}; $classes = @()
    $week = @('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday')
    foreach ($entry in $policy.Classes) {
        if ($entry -isnot [collections.IDictionary] -or @($entry.Keys).Count -ne 4 -or
            @($entry.Keys | Where-Object { $_ -cnotin @('Name','MinimumRetentionDays','RequiredJobBackupDays','JobIds') }).Count -or
            $entry.Name -isnot [string] -or $entry.Name -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}\z' -or $entry.Name -cne $entry.Name.Trim() -or
            -not $names.Add($entry.Name) -or $entry.MinimumRetentionDays -isnot [int] -or
            $entry.MinimumRetentionDays -lt 1 -or $entry.MinimumRetentionDays -gt 9999 -or
            $entry.RequiredJobBackupDays -isnot [array] -or @($entry.RequiredJobBackupDays | Where-Object { $_ -isnot [string] }).Count -or -not (Test-VbrRequiredScheduleDays $entry.RequiredJobBackupDays) -or
            $entry.JobIds -isnot [array] -or $entry.JobIds.Count -lt 1 -or $entry.JobIds.Count -gt 100) { return $invalid }
        $days = @($week | Where-Object { $_ -cin $entry.RequiredJobBackupDays })
        if (-not $signatures.Add(([string]$entry.MinimumRetentionDays) + ':' + ($days -join ','))) { return $invalid }
        $class = [pscustomobject]@{ Name = $entry.Name; MinimumRetentionDays = $entry.MinimumRetentionDays; RequiredJobBackupDays = $days }
        foreach ($id in $entry.JobIds) {
            if (-not (Test-VbrGuid $id)) { return $invalid }
            $canonical = ([guid]$id).ToString('D')
            if (-not $expected.Contains($canonical) -or $assigned.ContainsKey($canonical)) { return $invalid }
            $assigned[$canonical] = $class
        }
        $classes += $class
    }
    if ($assigned.Count -ne $expected.Count) { return $invalid }
    return [pscustomobject]@{ Verdict = $null; Classes = $classes; ByJob = $assigned }
}

function Test-VbrServiceClasses {
    param([object[]]$Jobs, [string[]]$ExpectedJobIds, $ClassPolicy)
    $inventory = Test-VbrInventory $ExpectedJobIds $Jobs
    if ($inventory.Status -ne 'Pass') { return $inventory }
    $rows = @(); $failed = @(); $unknown = @()
    foreach ($id in $ExpectedJobIds) {
        $job = @($Jobs | Where-Object { $_.Id -eq $id })[0]
        $class = $ClassPolicy.ByJob[([guid]$id).ToString('D')]
        $r = $job.Retention
        $days = if ($job.ScheduleDays.State -eq 'Supported') { @($job.ScheduleDays.Days) } else { @() }
        $disabled = ($job.Daily.State -eq 'Supported' -and -not $job.Daily.Value) -or
            ($job.Automatic.State -eq 'Supported' -and -not $job.Automatic.Value) -or
            ($job.Disabled.State -eq 'Supported' -and $job.Disabled.Value)
        $retentionFail = $r.State -eq 'Supported' -and $r.Unit -ceq 'Days' -and $r.Value -lt $class.MinimumRetentionDays
        $scheduleFail = $job.ScheduleDays.State -eq 'Supported' -and
            @($class.RequiredJobBackupDays | Where-Object { $_ -cnotin $days }).Count -gt 0
        $unresolved = $job.Family -eq 'Unknown' -or $r.State -ne 'Supported' -or $r.Unit -cne 'Days' -or
            $job.Daily.State -ne 'Supported' -or $job.Automatic.State -ne 'Supported' -or
            $job.Disabled.State -ne 'Supported' -or $job.ScheduleDays.State -ne 'Supported'
        $status = if ($job.Family -eq 'Unknown') { 'Investigate' } elseif ($retentionFail -or $disabled -or $scheduleFail) { 'Fail' } elseif ($unresolved) { 'Investigate' } else { 'Pass' }
        $rows += [pscustomobject]@{ Id = $id; ClassName = $class.Name; MinimumRetentionDays = $class.MinimumRetentionDays;
            RequiredJobBackupDays = $class.RequiredJobBackupDays; RetentionUnit = $r.Unit; RetentionQuantity = $r.Value;
            Daily = $job.Daily.Value; Automatic = $job.Automatic.Value; Disabled = $job.Disabled.Value;
            ScheduledDays = $days; ItemStatus = $status }
        if ($status -eq 'Fail') { $failed += $id } elseif ($status -eq 'Investigate') { $unknown += $id }
    }
    if ($failed.Count) { return (New-VbrVerdict Fail 'At least one expected job is below its declared class policy; other jobs may be unresolved.' @($failed + $unknown) $rows) }
    if ($unknown.Count) { return (New-VbrVerdict Investigate 'Class-policy job configuration or retention unit cannot be verified.' $unknown $rows) }
    return (New-VbrVerdict Pass 'Every expected job meets its explicitly declared, distinct class policy.' $ExpectedJobIds $rows)
}
