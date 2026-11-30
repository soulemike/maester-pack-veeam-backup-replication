# Plain Markdown only: the pinned report escapes HTML and parses table cells inline.
function Get-VbrFindingItemLabel {
    param([string]$Control)
    switch ($Control) {
        '1001' { 'Backup server' }
        '1002' { 'Repository availability' }
        '2001' { 'Configuration backup' }
        '2002' { 'Configuration backup retention' }
        '2003' { 'Configuration backup schedule' }
        '2010' { 'Day-based job retention' }
        '2011' { 'Restore-point-count job retention' }
        '2012' { 'Job schedule' }
        '2013' { 'Backup health checks' }
        '3001' { 'Protected-object restore-point freshness' }
        '3002' { 'Latest backup-session outcome' }
        '3003' { 'Active backup-session duration' }
        '3004' { 'Repository free space' }
        '3005' { 'Last successful configuration backup' }
        '4001' { 'Configuration backup encryption' }
        '4010' { 'Job encryption' }
        '4011' { 'Application-aware processing' }
        default { 'Expected protection scope' }
    }
}

function Format-VbrFindingBoolean {
    param($Value, [string]$Yes = 'Yes', [string]$No = 'No')
    if ($Value -isnot [bool]) { return '_Not verifiable_' }
    return '**' + $(if ($Value) { $Yes } else { $No }) + '**'
}

function Get-VbrFindingCurrentLines {
    param([string]$Control, $Row, $Verdict)
    $value = Get-VbrField $Row @('Value')
    if ($null -eq $value -and ($Row -is [ValueType] -or $Row -is [string])) { $value = $Row }
    switch ($Control) {
        '1001' { return @('- Installed build: ' + (Format-VbrReportValue $value)) }
        { $_ -in @('2001','4001','4010','2013') } {
            return @('- Setting: ' + (Format-VbrFindingBoolean $value 'Enabled' 'Disabled'))
        }
        { $_ -in @('2002','2010','2011') } {
            $unit = Get-VbrField $Row @('Unit')
            if ($Control -eq '2002') { $unit = 'RestorePoints' }
            $display = if ($unit -ceq 'Days') { 'Days' } elseif ($unit -ceq 'RestorePoints') { 'Restore points' } else { '_Not verifiable_' }
            $result = @(('- Retention mode: ' + $display), ('- Configured quantity: ' + (Format-VbrReportValue $value)))
            if (($Control -eq '2010' -and $unit -ceq 'RestorePoints') -or ($Control -eq '2011' -and $unit -ceq 'Days')) {
                $result += '- **Not comparable to this control:** the configured retention mode uses a different unit. Days and restore-point counts are not interchangeable.'
            }
            return $result
        }
        { $_ -in @('1002','3004') } {
            $result = @(('- Repository: ' + (Format-VbrFindingBoolean (Get-VbrField $Row @('Online')) 'Online' 'Offline')),
                ('- Components: ' + (Format-VbrFindingBoolean (Get-VbrField $Row @('OutOfDate')) 'Out of date' 'Current')))
            if ($Control -eq '3004') { $result += @(('- Free space (API GB): ' + (Format-VbrReportValue (Get-VbrField $Row @('FreeGB')))), ('- Free space (%): ' + (Format-VbrReportValue (Get-VbrField $Row @('FreePercent'))))) }
            return $result
        }
        { $_ -in @('2003','2012') } {
            if ($Control -eq '2003') { $result = @(('- Scheduling enabled: ' + (Format-VbrFindingBoolean (Get-VbrField $Row @('Enabled')))), ('- Day-based schedule enabled: ' + (Format-VbrFindingBoolean (Get-VbrField $Row @('DailyEnabled'))))) }
            else { $result = @(('- Day-based schedule enabled: ' + (Format-VbrFindingBoolean $value)), ('- Automatic execution: ' + (Format-VbrFindingBoolean (Get-VbrField $Row @('Automatic')))), ('- Job disabled: ' + (Format-VbrFindingBoolean (Get-VbrField $Row @('Disabled'))))) }
            $days = @(Get-VbrField $Row @('ScheduledDays') | Where-Object { $_ -cin @('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday') })
            $result += '- Scheduled days:'
            if ($days.Count) { $result += @($days | ForEach-Object { '  - ' + $_ }) } else { $result += '  - _Not verifiable_' }
            return $result
        }
        '3001' { return @(('- Latest correlated restore point: ' + (Format-VbrReportValue (Get-VbrField $Row @('PointTime')))), ('- Age (hours): ' + (Format-VbrReportValue (Get-VbrField $Row @('AgeHours'))))) }
        '3002' { return @(('- Latest terminal result: ' + (Format-VbrReportValue (Get-VbrField $Row @('Result')))), ('- Canceled: ' + (Format-VbrFindingBoolean (Get-VbrField $Row @('Canceled')))), ('- Completed (UTC): ' + (Format-VbrReportValue (Get-VbrField $Row @('EndTime'))))) }
        '3003' {
            $hours = Get-VbrField $Row @('RunningHours')
            if ($null -ne $hours) { return @('- Active duration (hours): ' + (Format-VbrReportValue $hours)) }
            return @($(if ($Verdict.Status -eq 'Pass') { '- No active backup sessions in the visible expected-job history.' } else { '- Active duration: _Not verifiable_' }))
        }
        '3005' {
            $observed=Get-VbrField $Row @('ObservedTime')
            if ($null -ne $observed) { return @('- Reported success timestamp (UTC): ' + (Format-VbrReportValue $observed)) }
            return @('- Hours since the last successful configuration backup: ' + (Format-VbrReportValue $value))
        }
        '4011' { return @(('- Application-aware setting: ' + (Format-VbrFindingBoolean $value 'Enabled' 'Disabled')), ('- Application classification: ' + (Format-VbrFindingBoolean (Get-VbrField $Row @('Classified')) 'Configured' 'Not configured'))) }
        default { return @('- Current state: _Not verifiable_') }
    }
}

function Get-VbrFindingRequiredLines {
    param([string]$Control, $Policy, [string]$Fallback)
    if ($Policy -isnot [collections.IDictionary]) { return @('- ' + $(if ($Fallback) { $Fallback } else { 'The configured protection requirement must be verifiable.' })) }
    switch ($Control) {
        '1001' { return @(('- Minimum build: **' + $Policy.MinimumVersion + '**'), '- Qualified family: **VBR 13.1**') }
        '1002' { return @('- Repository: **Online**', '- Components: **Current**') }
        { $_ -in @('2001','4001','4010','2013') } { return @('- Setting: **Enabled**') }
        '2002' { return @('- Configured retention: at least **' + $Policy.MinimumConfigurationBackupRestorePoints + ' restore points**') }
        { $_ -in @('2010','2011') } {
            $unit = if ($Control -eq '2010') { 'Days' } else { 'Restore points' }
            $minimum = if ($Control -eq '2010') { $Policy.MinimumRetentionDays } else { $Policy.MinimumRestorePoints }
            return @(('- Retention mode: **' + $unit + '**'), ('- Configured quantity: at least **' + $minimum + '**'))
        }
        { $_ -in @('2003','2012') } {
            $days = if ($Control -eq '2003') { $Policy.RequiredConfigurationBackupDays } else { $Policy.RequiredJobBackupDays }
            if (-not (Test-VbrRequiredScheduleDays $days)) { return @('- Required weekday policy: _Invalid_') }
            $result = @('- Day-based scheduling: **Enabled**')
            if ($Control -eq '2003') { $result += '- Scheduling enabled: **Yes**' } else { $result += @('- Automatic execution: **Yes**', '- Job disabled: **No**') }
            $result += '- Required weekday coverage:'
            $result += @($days | ForEach-Object { '  - ' + $_ })
            return $result
        }
        '3001' { return @(('- Newest correlated restore-point age: at most **' + $Policy.MaximumRestorePointAgeHours + ' hours**'), '- Correlated evidence for every expected job and protected object.') }
        '3002' { return @('- Latest backup-chain terminal result: **Success**', '- Canceled: **No**', ('- Warning handling: **' + $Policy.WarningHandling + '**')) }
        '3003' { return @('- Active backup-session duration: at most **' + $Policy.MaximumRunningSessionHours + ' hours**') }
        '3004' { return @('- Repository: **Online**', '- Components: **Current**', ('- Free space: at least **' + $Policy.MinimumFreeSpaceGB + ' API GB**'), ('- Free space: at least **' + $Policy.MinimumFreeSpacePercent + '%**')) }
        '3005' { return @('- Last successful configuration-backup age: at most **' + $Policy.MaximumConfigurationBackupAgeHours + ' hours**') }
        '4011' { return @('- Application-aware setting: **Enabled**', '- Application classification: **Configured**') }
        default { return @('- ' + $Fallback) }
    }
}

function ConvertTo-VbrReadableFinding {
    param([Parameter(Mandatory)]$Verdict)
    $control = [string](Get-VbrField $Verdict @('Control'))
    $names = Get-VbrField $Verdict @('JobNames')
    $rows = [collections.generic.List[object]]::new()
    $displayed = [collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($row in @($Verdict.Measured)) { if ($null -ne $row) { $rows.Add($row); $id=Get-VbrField $row @('Id'); if (Test-VbrGuid $id) { $null=$displayed.Add($id) } } }
    foreach ($id in $Verdict.ObjectIds) { if ((Test-VbrGuid $id) -and $displayed.Add($id)) { $rows.Add([pscustomobject]@{Id=$id}) } }
    if (-not $rows.Count) { $rows.Add([pscustomobject]@{}) }
    $lines = [collections.generic.List[string]]::new()
    foreach ($row in $rows) {
        if ($lines.Count) { $lines.Add(''); $lines.Add('---'); $lines.Add('') }
        $lines.Add('### ' + (Get-VbrFindingItemLabel $control)); $lines.Add('')
        $id=Get-VbrField $row @('Id'); $jobs=Get-VbrField $row @('JobIds'); $session=Get-VbrField $row @('SessionId')
        if ($jobs) { foreach ($job in $jobs) { $lines.Add('- **Job:** ' + (Format-VbrObjectIdentifier $job $names)) } }
        if (Test-VbrGuid $id) { $lines.Add('- **' + $(if ($jobs) { 'Protected object' } elseif (Test-VbrGuid $session) { 'Job' } else { 'Item' }) + ':** ' + (Format-VbrObjectIdentifier $id $names)) }
        if (Test-VbrGuid $session) { $lines.Add('- **Session:** ' + (Format-VbrObjectIdentifier $session $names)) }
        $lines.Add(''); $lines.Add('**Current state**'); $lines.Add('')
        foreach ($line in Get-VbrFindingCurrentLines $control $row $Verdict) { $lines.Add($line) }
        $lines.Add(''); $lines.Add('**Required state**'); $lines.Add('')
        foreach ($line in Get-VbrFindingRequiredLines $control (Get-VbrField $Verdict @('Policy')) (Get-VbrField $Verdict @('PolicyDescription'))) { $lines.Add($line) }
    }
    if ($Verdict.Status -ne 'Pass') { $lines.Add(''); $lines.Add('**Explanation:** ' + $Verdict.Reason) }
    return $lines -join "`n"
}
