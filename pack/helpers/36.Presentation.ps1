# Plain Markdown only: the pinned report escapes HTML and parses table cells inline.
function Get-VbrFindingItemLabel {
    param([string]$Control)
    switch ($Control) {
        '1001' { 'Backup server' }
        '1002' { 'Repository availability' }
        '1003' { 'Veeam Security Analyzer run health' }
        '2001' { 'Configuration backup' }
        '2002' { 'Configuration backup retention' }
        '2003' { 'Configuration backup schedule' }
        '2010' { 'Day-based job retention' }
        '2011' { 'Legacy restore-point retention migration' }
        '2012' { 'Job schedule' }
        '2013' { 'Backup health checks' }
        '2014' { 'Hypervisor tag-based job inclusion preference' }
        '2015' { 'Declared service classes for expected jobs' }
        '2016' { 'Designated catch-all job configuration' }
        '3001' { 'Protected-object restore-point freshness' }
        '3002' { 'Latest backup result for enabled jobs' }
        '3003' { 'Active backup-session duration' }
        '3004' { 'Repository free space' }
        '3005' { 'Last successful configuration backup' }
        '3006' { 'Listed restore-point quantity' }
        '3007' { 'Complete UTC-date restore-point coverage' }
        '4001' { 'Configuration backup encryption' }
        '4010' { 'Job encryption' }
        '4011' { 'Application-aware processing' }
        '4020' { 'Veeam-reported Security Analyzer findings' }
        '4030' { 'VBR users and groups review' }
        '4031' { 'VBR registered applications review' }
        '4032' { 'Current-run connection and authentication review' }
        '4033' { 'Observed endpoint post-quantum readiness' }
        default { 'Expected protection scope' }
    }
}

function Format-VbrFindingBoolean {
    param($Value, [string]$Yes = 'Yes', [string]$No = 'No')
    if ($Value -isnot [bool]) { return '_Not verifiable_' }
    return '**' + $(if ($Value) { $Yes } else { $No }) + '**'
}

function Format-VbrFindingScalar {
    param($Value)
    $text = Format-VbrReportValue $Value
    if ($text.StartsWith('_')) { return $text }
    return '**' + $text.Trim('*') + '**'
}

function Get-VbrFindingWeekdayGrid {
    param([object[]]$Days, [switch]$Required)
    $week = @('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday')
    $known = $Days.Count -gt 0 -and @($Days | Where-Object { $_ -cnotin $week }).Count -eq 0
    $cells = foreach ($day in $week) {
        if (-not $known) { '🔎' }
        elseif ($day -cin $Days) { '✅' }
        elseif ($Required) { '—' }
        else { '❌' }
    }
    return @('', '| Mo | Tu | We | Th | Fr | Sa | Su |', '| :---: | :---: | :---: | :---: | :---: | :---: | :---: |',
        ('| ' + ($cells -join ' | ') + ' |'), '',
        $(if ($Required) { '✅ Required · — Not required · 🔎 Not verifiable' } else { '✅ Scheduled · ❌ Not scheduled · 🔎 Not verifiable' }))
}

function Format-VbrHistoryWindow {
    param($Row)
    $start=Get-VbrField $Row @('WindowStart');$end=Get-VbrField $Row @('WindowEnd')
    if($start -isnot [DateTimeOffset] -or $end -isnot [DateTimeOffset]){return '_Not verifiable_'}
    return '**'+$start.UtcDateTime.ToString('yyyy-MM-dd',[cultureinfo]::InvariantCulture)+' to '+$end.UtcDateTime.ToString('yyyy-MM-dd',[cultureinfo]::InvariantCulture)+' UTC**'
}

function Format-VbrHistoryCounts {
    param($Row,$Names,[string]$Control)
    $parts=@()
    foreach($history in @(Get-VbrField $Row @('HistoryCounts'))){
        if($null -eq $history){continue}
        $job=Format-VbrFindingTableIdentifier (Get-VbrField $history @('JobId')) $Names
        $count=if($Control -eq '3006'){Get-VbrField $history @('PointCount')}else{Get-VbrField $history @('CoveredDayCount')}
        $status=switch(Get-VbrField $history @('ItemStatus')){'Pass'{'✅ Passed'}'Fail'{'❌ Failed'}default{'🔎 Investigate'}}
        $parts+=@($job+': '+(Format-VbrFindingScalar $count)+' ('+$status+')')
    }
    if(-not $parts.Count){return '_Not verifiable_'}
    return $parts -join ' · '
}

function Get-VbrFindingCurrentLines {
    param([string]$Control, $Row, $Verdict)
    $value = Get-VbrField $Row @('Value')
    if ($null -eq $value -and ($Row -is [ValueType] -or $Row -is [string])) { $value = $Row }
    switch ($Control) {
        '1001' { return @('- Build: ' + (Format-VbrFindingScalar $value)) }
        { $_ -in @('2001','4001','4010','2013') } {
            return @('- ' + (Format-VbrFindingBoolean $value 'Enabled' 'Disabled'))
        }
        { $_ -in @('2002','2010','2011') } {
            $unit = Get-VbrField $Row @('Unit')
            if ($Control -eq '2002') { $unit = 'RestorePoints' }
            $display = if ($unit -ceq 'Days') { '**Days**' } elseif ($unit -ceq 'RestorePoints') { '**Restore points**' } else { '_Not verifiable_' }
            $result = @(('- Retention mode: ' + $display), ('- Configured quantity: ' + (Format-VbrFindingScalar $value)))
            if ($Control -in @('2010','2011') -and $unit -ceq 'RestorePoints') {
                $result += '- **Upgrade required:** migrate this job to day-based retention using an approved retention period; point counts are not converted to days.'
            }
            return $result
        }
        { $_ -in @('1002','3004') } {
            $result = @(('- Repository: ' + (Format-VbrFindingBoolean (Get-VbrField $Row @('Online')) 'Online' 'Offline')),
                ('- Components: ' + (Format-VbrFindingBoolean (Get-VbrField $Row @('OutOfDate')) 'Out of date' 'Current')))
            if ($Control -eq '3004') { $result += @(('- Free space (API GB): ' + (Format-VbrFindingScalar (Get-VbrField $Row @('FreeGB')))), ('- Free space (%): ' + (Format-VbrFindingScalar (Get-VbrField $Row @('FreePercent'))))) }
            return $result
        }
        { $_ -in @('2003','2012') } {
            if ($Control -eq '2003') { $result = @(('- Scheduling: ' + (Format-VbrFindingBoolean (Get-VbrField $Row @('Enabled')) 'Enabled' 'Disabled')), ('- Day-based schedule: ' + (Format-VbrFindingBoolean (Get-VbrField $Row @('DailyEnabled')) 'Enabled' 'Disabled'))) }
            else {
                $disabled = Get-VbrField $Row @('Disabled')
                $enabled = if ($disabled -is [bool]) { -not $disabled } else { $null }
                $result = @(('- Job: ' + (Format-VbrFindingBoolean $enabled 'Enabled' 'Disabled')), ('- Day-based schedule: ' + (Format-VbrFindingBoolean $value 'Enabled' 'Disabled')), ('- Automatic execution: ' + (Format-VbrFindingBoolean (Get-VbrField $Row @('Automatic')) 'Enabled' 'Disabled')))
            }
            $days = @(Get-VbrField $Row @('ScheduledDays'))
            $result += '- Scheduled weekdays:'
            $result += Get-VbrFindingWeekdayGrid -Days $days
            return $result
        }
        '3001' { return @(('- Correlated restore-point age (hours): ' + (Format-VbrFindingScalar (Get-VbrField $Row @('AgeHours')))), ('- Latest correlated restore point (UTC): ' + (Format-VbrFindingScalar (Get-VbrField $Row @('PointTime'))))) }
        '3002' { return @(('- Job enabled: ' + (Format-VbrFindingBoolean (Get-VbrField $Row @('Enabled')))), ('- Latest backup result: ' + (Format-VbrFindingScalar (Get-VbrField $Row @('Result')))), ('- Canceled: ' + (Format-VbrFindingBoolean (Get-VbrField $Row @('Canceled')))), ('- Completed (UTC): ' + (Format-VbrFindingScalar (Get-VbrField $Row @('EndTime'))))) }
        '3003' {
            if ((Get-VbrField $Row @('NoActiveSessions')) -eq $true) { return @('- No active backup sessions in the visible expected-job history.') }
            $hours = Get-VbrField $Row @('RunningHours')
            if ($null -ne $hours) { return @('- Active duration (hours): ' + (Format-VbrFindingScalar $hours)) }
            return @($(if ($Verdict.Status -eq 'Pass') { '- No active backup sessions in the visible expected-job history.' } else { '- Active duration (hours): _Not verifiable_' }))
        }
        '3005' {
            $observed=Get-VbrField $Row @('ObservedTime')
            $result=@('- Last successful backup age (hours): ' + (Format-VbrFindingScalar $value))
            if ($null -ne $observed) { $result+=@('- Reported success timestamp (UTC): ' + (Format-VbrFindingScalar $observed)) }
            return $result
        }
        {$_ -in @('3006','3007')} {
            if ($Control -eq '3007' -and (Get-VbrField $Verdict @('Policy','RequiredRecoveryDays')) -eq 0) {
                return @('- UTC-date coverage policy: **Not configured (0 days)**.', '- Restore-point history: **Not collected** because no required lookback was configured.')
            }
            $names=Get-VbrField $Verdict @('JobNames')
            $best=Get-VbrField $Row @('BestJobId')
            $job=if(Test-VbrGuid $best){Format-VbrObjectIdentifier $best $names}else{'_Not verifiable_'}
            $result=@('- Selected clean job history: '+$job)
            if($Control -eq '3006'){$result+=@('- Listed points: '+(Format-VbrFindingScalar (Get-VbrField $Row @('AvailablePointCount'))))}
            else{$result+=@(('- Covered complete UTC dates: '+(Format-VbrFindingScalar (Get-VbrField $Row @('CoveredDayCount')))),('- UTC window: '+(Format-VbrHistoryWindow $Row)))}
            $result+=@('- Per-job histories (never summed): '+(Format-VbrHistoryCounts $Row $names $Control))
            return $result
        }
        '4011' { return @(('- Application-aware setting: ' + (Format-VbrFindingBoolean $value 'Enabled' 'Disabled')), ('- Listed as an application job: ' + (Format-VbrFindingBoolean (Get-VbrField $Row @('Classified')) 'Yes' 'No'))) }
        default { return @('- Current state: _Not verifiable_') }
    }
}

function Get-VbrFindingRequiredLines {
    param([string]$Control, $Policy, [string]$Fallback)
    if ($Policy -isnot [collections.IDictionary]) { return @('- ' + $(if ($Fallback) { $Fallback } else { 'The configured protection requirement must be verifiable.' })) }
    switch ($Control) {
        '1001' { return @(('- Build: at least **' + $Policy.MinimumVersion + '** and the family minimum'), '- Supported family: **VBR 13.1 (13.1.2.57+) or 13.2 (13.2.0.193+)**; feature qualification is documented separately.') }
        '1002' { return @('- Repository: **Online**', '- Components: **Current**') }
        { $_ -in @('2001','4001','4010','2013') } { return @('- **Enabled**') }
        '2002' { return @('- Retention mode: **Restore points**', ('- Configured quantity: at least **' + $Policy.MinimumConfigurationBackupRestorePoints + '**')) }
        '2010' { return @('- Retention mode: **Days**', ('- Configured quantity: at least **' + $Policy.MinimumRetentionDays + '**')) }
        '2011' { return @('- Retention mode: **Days**', '- Configured quantity: evaluated separately by **MP.VBR.2010**; no restore-point count can satisfy the migration requirement.') }
        { $_ -in @('2003','2012') } {
            $days = if ($Control -eq '2003') { $Policy.RequiredConfigurationBackupDays } else { $Policy.RequiredJobBackupDays }
            if (-not (Test-VbrRequiredScheduleDays $days)) { return @('- Required weekday policy: _Invalid_') }
            $result = if ($Control -eq '2003') { @('- Scheduling: **Enabled**', '- Day-based schedule: **Enabled**') } else { @('- Job: **Enabled**', '- Day-based schedule: **Enabled**', '- Automatic execution: **Enabled**') }
            $result += '- Scheduled weekdays:'
            $result += Get-VbrFindingWeekdayGrid -Days $days -Required
            return $result
        }
        '3001' { return @(('- Correlated restore-point age (hours): at most **' + $Policy.MaximumRestorePointAgeHours + '**'), '- Correlated evidence for every expected job and protected object.') }
        '3002' { return @('- Latest backup result: **Success**', '- Canceled: **No**', '- Assessed jobs: **Verified enabled** only.') }
        '3003' { return @('- Active duration (hours): at most **' + $Policy.MaximumRunningSessionHours + '**') }
        '3004' { return @('- Repository: **Online**', '- Components: **Current**', ('- Free space (API GB): at least **' + $Policy.MinimumFreeSpaceGB + '**'), ('- Free space (%): at least **' + $Policy.MinimumFreeSpacePercent + '**')) }
        '3005' { return @('- Last successful backup age (hours): at most **' + $Policy.MaximumConfigurationBackupAgeHours + '**') }
        '3006' { return @('- Listed points: at least **'+$Policy.MinimumAvailableRestorePoints+'** in one clean job history.', '- Correlated evidence for every expected job and object; never sum jobs.') }
        '3007' {
            if($Policy.RequiredRecoveryDays -eq 0){return @('- Complete UTC-date policy: **Not configured**. Choose days explicitly; no daily expectation is inferred.')}
            return @('- Covered complete UTC dates: **'+$Policy.RequiredRecoveryDays+'** before today in one clean job history.', '- Correlated evidence for every expected job and object; today is excluded.')
        }
        '4011' { return @('- Advisory only: review whether application-aware processing is appropriate for **known SQL Server or Active Directory workloads**; do not require it for every job.') }
        default { return @('- ' + $Fallback) }
    }
}

function Format-VbrFindingTableIdentifier {
    param([string]$Id,$Names)
    $text=Format-VbrObjectIdentifier $Id $Names
    if((Test-VbrGuid $Id) -and $text.StartsWith('**')) {
        return $text.Replace((' (Object ID: `'+$Id+'`)'),(' (`'+([guid]$Id).ToString('N').Substring(24)+'`)'))
    }
    return $text
}

function ConvertTo-VbrFindingTableCell {
    param([string[]]$Lines)
    $parts=@()
    $week=@('Mo','Tu','We','Th','Fr','Sa','Su')
    foreach($line in $Lines) {
        if($line -match '^\|.*[✅❌🔎—].*\|$') {
            $cells=@($line.Trim('|').Split('|')|ForEach-Object{$_.Trim()})
            if($cells.Count -eq 7){
                $marks=(0..6|ForEach-Object{$week[$_]+' '+$cells[$_]}) -join ' '
                if($parts.Count -and $parts[-1] -eq 'Scheduled weekdays:'){$parts[-1]+=' '+$marks}else{$parts+=@($marks)}
            }
        } elseif($line.StartsWith('- ')) {
            $parts+=@($line.Substring(2))
        }
    }
    $text=($parts -join ' · ') -replace '[\r\n]+',' '
    return [regex]::Replace($text,'(?<!\\)\|','\|')
}

function Format-VbrFindingRetentionText {
    param($Unit,$Quantity,[switch]$Minimum)
    $unitText=switch -CaseSensitive ($Unit){'Days'{'days'}'RestorePoints'{'restore points'}default{$null}}
    $number=Get-VbrTypedNumber $Quantity
    if(-not $unitText -or $number.State -ne 'Supported'){return '_Not verifiable_'}
    $text='**'+$number.Value.ToString('0.##',[cultureinfo]::InvariantCulture)+' '+$unitText+'**'
    if($Minimum){return 'at least '+$text}
    return $text
}

function Get-VbrFindingWeekdayMarks {
    param([object[]]$Days,[switch]$Required)
    $grid=Get-VbrFindingWeekdayGrid -Days $Days -Required:$Required
    return @($grid[3].Trim('|').Split('|')|ForEach-Object{$_.Trim()})
}

function Get-VbrFindingUsefulReason {
    param([string]$Reason)
    return ([regex]::Replace($Reason,'(?i)\s*Unresolved (?:objects|jobs)\s*=\s*0(?=\.?(?:\s|$))\.?','')).Trim().TrimEnd([char[]]';,')
}

function Format-VbrClassName {
    param($Name)
    if ($Name -isnot [string] -or $Name -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}\z' -or $Name -cne $Name.Trim()) { return '_Not verifiable_' }
    return '**' + [regex]::Replace($Name, '([._-])', '\$1') + '**'
}

function ConvertTo-VbrJobDesignFinding {
    param([string]$Control, $Verdict, $Names)
    if (-not @($Verdict.Measured | Where-Object { $null -ne $_ }).Count) {
        $genericPreference=Get-VbrField $Verdict @('Policy','PreferredHypervisorAssignment')
        $effectivePreference=if($null -eq $genericPreference -or $genericPreference -ceq ''){Get-VbrField $Verdict @('Policy','PreferredVmwareAssignment')}else{$genericPreference}
        $requirement = if ($Control -eq '2014' -and $effectivePreference -cne 'Tags') {
            'Assignment preference: **Not configured**. Approve Tags explicitly before evaluating this preference.'
        } else { Get-VbrField $Verdict @('PolicyDescription') }
        return @(('### ' + (Get-VbrFindingItemLabel $Control)), '', '**Current state**',
            '- Job configuration: **Not assessed**.', '', '**Required state**', ('- ' + $requirement),
            '', ('**Explanation:** ' + (Get-VbrFindingUsefulReason $Verdict.Reason))) -join "`n"
    }
    $lines = [collections.generic.List[string]]::new()
    $lines.Add('### ' + (Get-VbrFindingItemLabel $Control)); $lines.Add('')
    $lines.Add('**Current state** / **Required state**'); $lines.Add('')
    if ($Control -eq '2014') {
        $lines.Add('| Job | Result | Tag inclusions | Explicit VM/template inclusions | Other selectors | Unresolved selectors | Excluded VMs/disks | Applicability |')
        $lines.Add('| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |')
    } else {
        if ($Control -eq '2016') {
            $lines.Add('| Job | Result | Retention | Current schedule | Required state |')
            $lines.Add('| --- | --- | --- | --- | --- |')
        } else {
            $lines.Add('| Job | Class | Result | Retention | Current schedule | Required class policy |')
            $lines.Add('| --- | --- | --- | --- | --- | --- |')
        }
    }
    $header=@($lines[$lines.Count-2],$lines[$lines.Count-1])
    $requiredRow=if($Control -eq '2014'){
        '| **Required state** | — | **At least one Tag** | **None** | Allowed with Tag | **None** | Counts only | VMware / Hyper-V (legacy preference: VMware only) |'
    }elseif($Control -eq '2016'){
        '| **Required state** | — | At least configured minimum in **days** | **Enabled**, automatic, required weekdays | Only the explicitly designated job; no asset-coverage claim |'
    }else{
        '| **Required state** | At least **two distinct assigned classes** | — | Each class minimum in **days** | Enabled automatic weekday schedule | Every expected job assigned exactly once; meets its declared class requirement |'
    }
    $lines.Add($requiredRow)
    $rowsInChunk=0
    $ids = [collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($row in @($Verdict.Measured)) {
        if ($null -eq $row) { continue }
        if($rowsInChunk -eq 20){
            $lines.Add('');foreach($heading in $header){$lines.Add($heading)}
            $lines.Add($requiredRow);$rowsInChunk=0
        }
        $id = Get-VbrField $row @('Id')
        if (Test-VbrGuid $id) { $null = $ids.Add($id) }
        $job = Format-VbrFindingTableIdentifier $id $Names
        $result = switch (Get-VbrField $row @('ItemStatus')) { 'Pass' { '✅ Passed' } 'Fail' { '❌ Failed' } default { '🔎 Investigate' } }
        if ($Control -eq '2014') {
            $excluded = if ($null -eq $row.ExcludedVmCount -or $null -eq $row.ExcludedDiskCount) { '_Not verifiable_' }
                else { (Format-VbrFindingScalar $row.ExcludedVmCount) + ' / ' + (Format-VbrFindingScalar $row.ExcludedDiskCount) }
            $applicable = if ($row.NotApplicableReason -eq 'Legacy VMware preference does not apply to Hyper-V.') { 'Legacy VMware scope: not Hyper-V' }
                elseif ($row.NotApplicableReason) { 'Not applicable or unknown family' } else { $row.Family + ' selection' }
            $cells = @($job,$result,(Format-VbrFindingScalar $row.TagCount),(Format-VbrFindingScalar $row.ExplicitCount),
                (Format-VbrFindingScalar $row.ContainerCount),(Format-VbrFindingScalar $row.UnknownCount),$excluded,$applicable)
        } else {
            $current = (Format-VbrFindingBoolean $row.Daily 'Daily on' 'Daily off') + '; ' +
                (Format-VbrFindingBoolean $row.Automatic 'Automatic on' 'Automatic off') + '; ' +
                (Format-VbrFindingBoolean $row.Disabled 'Disabled' 'Enabled') + '; ' +
                $(if ($row.ScheduledDays.Count) { (@($row.ScheduledDays | Where-Object { $_ -cin @('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday') }) -join ', ') } else { '_Not verifiable_' })
            $required = (Format-VbrFindingRetentionText 'Days' $row.MinimumRetentionDays -Minimum) + '; enabled automatic daily schedule: ' +
                $(if ($row.RequiredJobBackupDays.Count) { $row.RequiredJobBackupDays -join ', ' } else { '_Not verifiable_' })
            $cells = if ($Control -eq '2016') { @($job,$result,
                (Format-VbrFindingRetentionText $row.RetentionUnit $row.RetentionQuantity),$current,$required) }
                else { @($job,(Format-VbrClassName $row.ClassName),$result,
                    (Format-VbrFindingRetentionText $row.RetentionUnit $row.RetentionQuantity),$current,$required) }
        }
        $safe = @($cells | ForEach-Object { [regex]::Replace(($_ -replace '[\r\n]+',' '),'(?<!\\)\|','\|') })
        $lines.Add('| ' + ($safe -join ' | ') + ' |')
        $rowsInChunk++
    }
    if ($Control -eq '2014') {
        $lines.Add(''); $lines.Add('Selector and exclusion counts are configuration evidence, not proof of resolved membership or complete protected-asset coverage.')
    } elseif ($Control -eq '2016') {
        $lines.Add(''); $lines.Add('Catch-all is a user designation, not an API job class or proof of protected-asset coverage.')
    } else {
        $lines.Add(''); $lines.Add('Day-based retention and schedule configuration are not actual backup execution, recovery assurance or a business RPO.')
    }
    if ($ids.Count) {
        $lines.Add(''); $lines.Add('**Full identifiers**'); $lines.Add('')
        foreach ($id in $ids) { $lines.Add('- ' + (Format-VbrObjectIdentifier $id $Names)) }
    }
    if ($Verdict.Status -ne 'Pass') { $lines.Add(''); $lines.Add('**Explanation:** ' + (Get-VbrFindingUsefulReason $Verdict.Reason)) }
    return $lines -join "`n"
}

function Format-VbrAnalyzerName {
    param($Name)
    if (-not (Test-VbrAnalyzerFindingName $Name)) { return '_Name not verifiable_' }
    $escaped = [Net.WebUtility]::HtmlEncode($Name.Trim())
    return [regex]::Replace($escaped, '([\\`*_{}\[\]()+.!|~\-])', '\$1')
}

function ConvertTo-VbrAnalyzerFinding {
    param($Verdict, [string]$Control)
    $lines = [collections.generic.List[string]]::new()
    $lines.Add('### ' + (Get-VbrFindingItemLabel $Control)); $lines.Add('')
    $lines.Add('**VEEAM-REPORTED — NOT OS INSTANCE VALIDATED.** Read-only REST source observations; no Windows host configuration was probed.')
    $m = $Verdict.Measured
    if ($Control -eq '1003') {
        $outcome=switch($Verdict.Status){'Pass'{'✅ Passed'}'Fail'{'❌ Failed'}default{'🔎 Investigate'}}
        $lines.Add(''); $lines.Add('**Run-health result: '+$outcome+'**')
        $lines.Add(''); $lines.Add((Get-VbrFindingUsefulReason $Verdict.Reason))
        $lines.Add(''); $lines.Add('**Current state**'); $lines.Add('')
        $state=Get-VbrField $m @('State')
        $activity=if($state -ceq 'Stopped'){'Completed (Veeam state: Stopped)'}elseif($state -cin @('Starting','Stopping','Working','Pausing','Resuming','WaitingTape','Idle','Postprocessing','WaitingRepository','WaitingSlot','ActionRequired')){'Not completed (Veeam state: '+$state+')'}else{'_Not verifiable_'}
        $result=Get-VbrField $m @('Result')
        if($result -cnotin @('Success','Failed','Warning','None')){$result='_Not verifiable_'}
        $lines.Add('- Run: '+$activity+'; Veeam-reported result: **'+$result+'**.')
        $lines.Add('- Last completed: '+(Format-VbrReportValue (Get-VbrField $m @('EndTime')))+'; age: **'+(Format-VbrReportValue (Get-VbrField $m @('AgeHours')))+' hours**.')
        $lines.Add('- Canceled: '+(Format-VbrFindingBoolean (Get-VbrField $m @('Canceled'))))
        $lines.Add('');$lines.Add('**Required state**');$lines.Add('')
        $lines.Add('- Completed **Success**, not canceled; completion age no more than **'+(Format-VbrReportValue (Get-VbrField $Verdict @('Threshold')))+' hours**.')
        $warning=Get-VbrField $m @('WarningHandling')
        $warningText=if($warning -ceq 'Fail'){'Fail'}elseif($warning -ceq 'Investigate'){'Investigate (unless another failure condition applies)'}else{'_Not verifiable_'}
        $lines.Add('- Warning policy: **'+$warningText+'**.')
        $lines.Add('- This control evaluates run health only; it does not assess findings or Windows configuration.')
        $lines.Add('');$lines.Add('**Source context**');$lines.Add('')
        $lines.Add('- Run ID: '+(Format-VbrReportValue (Get-VbrField $m @('Id')))+'; started: '+(Format-VbrReportValue (Get-VbrField $m @('CreationTime')))+'.')
    } else {
        $lines.Add('');$lines.Add('**Current state / Required state**');$lines.Add('')
        $lines.Add('| API check name / ID | Veeam-reported status | Result |')
        $lines.Add('| --- | --- | --- |')
        $header=@($lines[$lines.Count-2],$lines[$lines.Count-1])
        $required='| **Required state** | OK; investigate suppressed, incomplete or conflicting evidence | Review findings; no OS-validated Pass |'
        $lines.Add($required)
        $count=0
        foreach($row in @(Get-VbrField $m @('Items'))){
            if($null -eq $row){continue}
            if($count -eq 20){$lines.Add('');foreach($h in $header){$lines.Add($h)};$lines.Add($required);$count=0}
            $id=Get-VbrField $row @('Id')
            $name=Format-VbrAnalyzerName (Get-VbrField $row @('Name'))
            $identifier=if(Test-VbrGuid $id){'`'+$id+'`'}else{'_Invalid or missing ID; source index '+(Format-VbrReportValue (Get-VbrField $row @('SourceIndex')))+'_'}
            $status=Get-VbrField $row @('ReportedStatus')
            if($status -isnot [string] -or $status -cnotmatch '\A(?:OK|Violation|Suppressed|UnableToCheck|Analyzing|None|Unknown|Conflict: (?:OK|Violation|Suppressed|UnableToCheck|Analyzing|None)(?:, (?:OK|Violation|Suppressed|UnableToCheck|Analyzing|None))*)\z'){$status='Unknown'}
            $marker=switch(Get-VbrField $row @('ItemStatus')){'Fail'{'❌ Veeam-reported violation'}'Pass'{'✅ Veeam-reported OK'}default{'🔎 Investigate'}}
            $lines.Add('| '+$name+' ('+$identifier+') | '+$status+' | '+$marker+' |')
            $count++
        }
        $lines.Add('');$lines.Add('**Source context**');$lines.Add('')
        if ($null -eq (Get-VbrField $m @('SourceItems'))) {
            $lines.Add('- No usable findings list was available; the number of findings is unknown.')
        } else {
            $lines.Add('- Returned '+(Format-VbrReportValue (Get-VbrField $m @('SourceItems')))+' source items; displayed '+(Format-VbrReportValue (Get-VbrField $m @('Unique')))+' rows after merging identical duplicates.')
        }
        foreach($entry in @(@('Duplicates','Identical duplicates merged'),@('Conflicts','Conflicting identities requiring review'),@('Unresolved','Malformed or incomplete items requiring review'))){
            if((Get-VbrField $m @($entry[0])) -gt 0){$lines.Add('- '+$entry[1]+': '+(Format-VbrReportValue (Get-VbrField $m @($entry[0])))+'.')}
        }
        $lines.Add('- Last-run context ID: '+(Format-VbrReportValue (Get-VbrField $m @('RunId')))+'; findings retrieved: '+(Format-VbrReportValue (Get-VbrField $m @('RetrievedAt')))+'.')
        $lines.Add('- Items lack run identity and timestamps; lastRun is context, not proof of association. Reported OK is not OS validation or an aggregate clean result.')
    }
    if($Control -ne '1003' -and $Verdict.Status -ne 'Pass'){$lines.Add('');$lines.Add('**Explanation:** '+(Get-VbrFindingUsefulReason $Verdict.Reason))}
    return ($lines -join "`n")
}

function ConvertTo-VbrMultiFindingTable {
    param([string]$Control,[object[]]$Rows,$Verdict,$Names)
    $policy=Get-VbrField $Verdict @('Policy')
    $required=@(Get-VbrFindingRequiredLines $Control $policy (Get-VbrField $Verdict @('PolicyDescription')))
    $retention=$Control -in @('2010','2011')
    $itemLabel=if($Control -in @('1002','3004')){'Repository'}elseif($Control -eq '3001'){'Item / associated jobs'}elseif($Control -in @('3002','3003')){'Job / session'}else{'Job'}
    $lines=[collections.generic.List[string]]::new()
    $lines.Add('### '+(Get-VbrFindingItemLabel $Control));$lines.Add('')
    $lines.Add('**Current state / Required state**');$lines.Add('')
    if($retention){
        $lines.Add('| Job | Result | Retention |')
        $lines.Add('| --- | --- | --- |')
    }elseif($Control -eq '2012'){
        $lines.Add('| Job | Result | Job enabled | Day-based schedule | Automatic execution | Mo | Tu | We | Th | Fr | Sa | Su |')
        $lines.Add('| --- | --- | --- | --- | --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |')
    }elseif($Control -eq '3004'){
        $lines.Add('| Repository | Result | Availability | Components | Free space (API GB) | Free space (%) |')
        $lines.Add('| --- | --- | --- | --- | ---: | ---: |')
    }elseif($Control -eq '1002'){
        $lines.Add('| Repository | Result | Availability | Components |');$lines.Add('| --- | --- | --- | --- |')
    }elseif($Control -in @('2013','4010')){
        $setting=if($Control -eq '2013'){'Health checks'}else{'Encryption'}
        $lines.Add('| Job | Result | '+$setting+' |');$lines.Add('| --- | --- | --- |')
    }elseif($Control -eq '4011'){
        $lines.Add('| Job | Result | Application-aware processing | Listed as application job |');$lines.Add('| --- | --- | --- | --- |')
    }elseif($Control -eq '3001'){
        $lines.Add('| Protected object / expected identifier | Associated jobs | Result | Age (hours) | Latest restore point (UTC) |');$lines.Add('| --- | --- | --- | ---: | --- |')
    }elseif($Control -eq '3002'){
        $lines.Add('| Job | Enabled | Backup run ID | Result | Latest backup result | Canceled | Completed (UTC) |');$lines.Add('| --- | --- | --- | --- | --- | --- | --- |')
    }elseif($Control -eq '3003'){
        $lines.Add('| Job | Session | Result | Activity | Duration (hours) |');$lines.Add('| --- | --- | --- | --- | ---: |')
    }elseif($Control -in @('3006','3007')){
        $label=if($Control -eq '3006'){'Listed points'}else{'Covered UTC dates'}
        $lines.Add('| Protected object | Result | Selected clean job | '+$label+' | UTC window | Per-job histories |');$lines.Add('| --- | --- | --- | ---: | --- | --- |')
    }else{
        $lines.Add('| '+$itemLabel+' | Result | Current state | Required state |')
        $lines.Add('| --- | --- | --- | --- |')
    }
    $header=@($lines[$lines.Count-2],$lines[$lines.Count-1])
    $requiredRow = if($Control -eq '2012'){
        $marks=Get-VbrFindingWeekdayMarks -Days @(Get-VbrField $policy @('RequiredJobBackupDays')) -Required
        '| **Required state** | — | **Enabled** | **Enabled** | **Enabled** | '+($marks -join ' | ')+' |'
    }elseif($Control -eq '3004'){
        '| **Required state** | — | **Online** | **Current** | at least '+(Format-VbrFindingScalar (Get-VbrField $policy @('MinimumFreeSpaceGB')))+' | at least '+(Format-VbrFindingScalar (Get-VbrField $policy @('MinimumFreeSpacePercent')))+' |'
    }elseif($retention){
        $target=if($Control -eq '2010'){Format-VbrFindingRetentionText 'Days' (Get-VbrField $policy @('MinimumRetentionDays')) -Minimum}else{'**Days** (minimum period assessed by MP.VBR.2010)'}
        '| **Required state** | — | '+$target+' |'
    }elseif($Control -eq '1002'){'| **Required state** | — | **Online** | **Current** |'
    }elseif($Control -in @('2013','4010')){'| **Required state** | — | **Enabled** |'
    }elseif($Control -eq '4011'){'| **Review guidance** | — | Known SQL Server / Active Directory workload: verify applicability | Advisory, not mandatory for every job |'
    }elseif($Control -eq '3001'){
        '| **Required state** | Every expected job | — | at most '+(Format-VbrFindingScalar (Get-VbrField $policy @('MaximumRestorePointAgeHours')))+' | Correlated restore-point evidence |'
    }elseif($Control -eq '3002'){'| **Required state** | **Yes** | Latest backup run | — | **Success** | **No** | — |'
    }elseif($Control -eq '3003'){
        '| **Required state** | — | — | No sessions exceeding the limit | at most '+(Format-VbrFindingScalar (Get-VbrField $policy @('MaximumRunningSessionHours')))+' |'
    }elseif($Control -in @('3006','3007')){
        $minimum=if($Control -eq '3006'){'at least '+(Format-VbrFindingScalar $policy.MinimumAvailableRestorePoints)}else{Format-VbrFindingScalar $policy.RequiredRecoveryDays}
        $window=if($Control -eq '3006'){'—'}else{Format-VbrHistoryWindow $Rows[0]}
        '| **Required state** | — | One single-job history | '+$minimum+' | '+$window+' | Never summed across jobs |'
    }
    if($requiredRow){$lines.Add($requiredRow)}
    $ids=[collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $mismatch=$false
    $rowsInChunk=0
    foreach($row in $Rows){
        if($rowsInChunk -eq 20){
            $lines.Add(''); foreach($heading in $header){$lines.Add($heading)}
            if($requiredRow){$lines.Add($requiredRow)}
            $rowsInChunk=0
        }
        $id=Get-VbrField $row @('Id');$jobs=@(Get-VbrField $row @('JobIds')|Where-Object{Test-VbrGuid $_});$session=Get-VbrField $row @('SessionId')
        $item=Format-VbrFindingTableIdentifier $id $Names
        if($Control -eq '3001'){
            $item=$(if($jobs.Count){'Protected object: '}else{'Expected identifier: '})+$item
        }
        $sessionText=if(Test-VbrGuid $session){Format-VbrFindingTableIdentifier $session $Names}else{'—'}
        foreach($identifier in @($id)+@($jobs)+@($session)){if(Test-VbrGuid $identifier){$null=$ids.Add($identifier)}}
        $status=switch([string](Get-VbrField $row @('ItemStatus'))){'Pass'{'✅ Passed'}'Fail'{'❌ Failed'}default{'🔎 Investigate'}}
        $current=@(Get-VbrFindingCurrentLines $Control $row $Verdict)
        if($Control -eq '3003' -and (Get-VbrField $row @('NoActiveSessions')) -ne $true -and $null -eq (Get-VbrField $row @('RunningHours'))){
            $current=@('- Active duration (hours): _Not verifiable_')
        }
        if($retention){
            $actual=Format-VbrFindingRetentionText (Get-VbrField $row @('Unit')) (Get-VbrField $row @('Value'))
            if((Get-VbrField $row @('Unit')) -ceq 'RestorePoints'){$actual+=' *Upgrade to day-based retention*';$mismatch=$true}
            $cells=@($item,$status,$actual)
        }elseif($Control -eq '2012'){
            $disabled=Get-VbrField $row @('Disabled');$enabled=if($disabled -is [bool]){-not $disabled}else{$null}
            $marks=Get-VbrFindingWeekdayMarks -Days @(Get-VbrField $row @('ScheduledDays'))
            $cells=@($item,$status,(Format-VbrFindingBoolean $enabled 'Enabled' 'Disabled'),(Format-VbrFindingBoolean (Get-VbrField $row @('Value')) 'Enabled' 'Disabled'),(Format-VbrFindingBoolean (Get-VbrField $row @('Automatic')) 'Enabled' 'Disabled'))+@($marks)
        }elseif($Control -eq '3004'){
            $cells=@($item,$status,(Format-VbrFindingBoolean (Get-VbrField $row @('Online')) 'Online' 'Offline'),(Format-VbrFindingBoolean (Get-VbrField $row @('OutOfDate')) 'Out of date' 'Current'),(Format-VbrFindingScalar (Get-VbrField $row @('FreeGB'))),(Format-VbrFindingScalar (Get-VbrField $row @('FreePercent'))))
        }elseif($Control -eq '1002'){
            $cells=@($item,$status,(Format-VbrFindingBoolean (Get-VbrField $row @('Online')) 'Online' 'Offline'),(Format-VbrFindingBoolean (Get-VbrField $row @('OutOfDate')) 'Out of date' 'Current'))
        }elseif($Control -in @('2013','4010')){
            $cells=@($item,$status,(Format-VbrFindingBoolean (Get-VbrField $row @('Value')) 'Enabled' 'Disabled'))
        }elseif($Control -eq '4011'){
            $cells=@($item,$status,(Format-VbrFindingBoolean (Get-VbrField $row @('Value')) 'Enabled' 'Disabled'),(Format-VbrFindingBoolean (Get-VbrField $row @('Classified'))))
        }elseif($Control -eq '3001'){
            $jobText=if($jobs.Count){(@($jobs|ForEach-Object{Format-VbrFindingTableIdentifier $_ $Names})-join ' · ')}else{'—'}
            $cells=@($item,$jobText,$status,(Format-VbrFindingScalar (Get-VbrField $row @('AgeHours'))),(Format-VbrFindingScalar (Get-VbrField $row @('PointTime'))))
        }elseif($Control -eq '3002'){
            $cells=@($item,(Format-VbrFindingBoolean (Get-VbrField $row @('Enabled'))),$sessionText,$status,(Format-VbrFindingScalar (Get-VbrField $row @('Result'))),(Format-VbrFindingBoolean (Get-VbrField $row @('Canceled'))),(Format-VbrFindingScalar (Get-VbrField $row @('EndTime'))))
        }elseif($Control -eq '3003'){
            $none=(Get-VbrField $row @('NoActiveSessions')) -eq $true
            $hours=Get-VbrField $row @('RunningHours')
            $activity=if($none){'**No active backup sessions**'}elseif($null -ne $hours){'**Active**'}else{'_Not verifiable_'}
            $duration=if($none){'—'}else{Format-VbrFindingScalar $hours}
            $cells=@($item,$sessionText,$status,$activity,$duration)
        }elseif($Control -in @('3006','3007')){
            $best=Get-VbrField $row @('BestJobId');$job=if(Test-VbrGuid $best){Format-VbrFindingTableIdentifier $best $Names}else{'—'}
            $number=if($Control -eq '3006'){Get-VbrField $row @('AvailablePointCount')}else{Get-VbrField $row @('CoveredDayCount')}
            $window=if($Control -eq '3006'){'—'}else{Format-VbrHistoryWindow $row}
            $cells=@($item,$status,$job,(Format-VbrFindingScalar $number),$window,(Format-VbrHistoryCounts $row $Names $Control))
        }else{
            $cells=@($item,$status,(ConvertTo-VbrFindingTableCell $current),(ConvertTo-VbrFindingTableCell $required))
        }
        $safe=@($cells|ForEach-Object{[regex]::Replace(($_ -replace '[\r\n]+',' '),'(?<!\\)\|','\|')})
        $lines.Add('| '+($safe -join ' | ')+' |')
        $rowsInChunk++
    }
    if($Control -eq '2012'){$lines.Add('');$lines.Add('Weekday marks: ✅ Scheduled/required · ❌ Not scheduled · — Not required · 🔎 Not verifiable.')}
    if($mismatch){$lines.Add('');$lines.Add('**Upgrade required:** restore-point-based jobs must be migrated to day-based retention. Days and restore-point counts are not interchangeable.')}
    if($ids.Count){
        $lines.Add('');$lines.Add('**Full identifiers**');$lines.Add('')
        foreach($identifier in $ids){$lines.Add('- '+(Format-VbrObjectIdentifier $identifier $Names))}
    }
    if($Verdict.Status -ne 'Pass'){$lines.Add('');$lines.Add('**Explanation:** '+(Get-VbrFindingUsefulReason $Verdict.Reason))}
    return $lines -join "`n"
}

function ConvertTo-VbrReadableFindingCore {
    param([Parameter(Mandatory)]$Verdict)
    $control = [string](Get-VbrField $Verdict @('Control'))
    $names = Get-VbrField $Verdict @('JobNames')
    if ($control -in @('1003','4020')) { return ConvertTo-VbrAnalyzerFinding $Verdict $control }
    if ($control -in @('4030','4031','4032')) { return ConvertTo-VbrIdentityReviewFinding -Verdict $Verdict -Control $control }
    if ($control -eq '4033') { return ConvertTo-VbrPqcEndpointFinding $Verdict }
    if ($control -in @('2014','2015','2016')) { return ConvertTo-VbrJobDesignFinding $control $Verdict $names }
    $rows = [collections.generic.List[object]]::new()
    $displayed = [collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($row in @($Verdict.Measured)) { if ($null -ne $row) { $rows.Add($row); $id=Get-VbrField $row @('Id'); if (Test-VbrGuid $id) { $null=$displayed.Add($id) } } }
    foreach ($id in $Verdict.ObjectIds) { if ((Test-VbrGuid $id) -and $displayed.Add($id)) { $rows.Add([pscustomobject]@{Id=$id}) } }
    if (-not $rows.Count) { $rows.Add([pscustomobject]@{}) }
    if($rows.Count -gt 1 -and $control -in @('1002','2010','2011','2012','2013','3001','3002','3003','3004','3006','3007','4010','4011')){
        return ConvertTo-VbrMultiFindingTable -Control $control -Rows $rows.ToArray() -Verdict $Verdict -Names $names
    }
    $lines = [collections.generic.List[string]]::new()
    foreach ($row in $rows) {
        if ($lines.Count) { $lines.Add(''); $lines.Add('---'); $lines.Add('') }
        $marker = ''
        if ($rows.Count -gt 1) {
            $marker = switch ([string](Get-VbrField $row @('ItemStatus'))) {
                'Pass' { '✅ Passed — ' }
                'Fail' { '❌ Failed — ' }
                default { '🔎 Investigate — ' }
            }
        }
        $lines.Add('### ' + $marker + (Get-VbrFindingItemLabel $control)); $lines.Add('')
        $id=Get-VbrField $row @('Id'); $jobs=Get-VbrField $row @('JobIds'); $session=Get-VbrField $row @('SessionId')
        if ($jobs) { foreach ($job in $jobs) { $lines.Add('- **Job:** ' + (Format-VbrObjectIdentifier $job $names)) } }
        if (Test-VbrGuid $id) { $lines.Add('- **' + $(if ($jobs) { 'Protected object' } elseif (Test-VbrGuid $session) { 'Job' } else { 'Item' }) + ':** ' + (Format-VbrObjectIdentifier $id $names)) }
        if (Test-VbrGuid $session) { $lines.Add('- **' + $(if ($control -eq '3002') { 'Backup run' } else { 'Session' }) + ':** ' + (Format-VbrObjectIdentifier $session $names)) }
        $lines.Add(''); $lines.Add('**Current state**'); $lines.Add('')
        foreach ($line in Get-VbrFindingCurrentLines $control $row $Verdict) { $lines.Add($line) }
        $lines.Add(''); $lines.Add('**Required state**'); $lines.Add('')
        foreach ($line in Get-VbrFindingRequiredLines $control (Get-VbrField $Verdict @('Policy')) (Get-VbrField $Verdict @('PolicyDescription'))) { $lines.Add($line) }
    }
    if ($Verdict.Status -ne 'Pass') { $lines.Add(''); $lines.Add('**Explanation:** ' + (Get-VbrFindingUsefulReason $Verdict.Reason)) }
    return $lines -join "`n"
}

function ConvertTo-VbrReadableFinding {
    param([Parameter(Mandatory)]$Verdict)
    $finding = ConvertTo-VbrReadableFindingCore $Verdict
    $finding += "`n`n**Framework scope:** Native Control references, where present, describe limited evidence contributions only—not full framework coverage, compliance or certification. Unassessed requirements remain outside the mapped-test results. See the pack's docs/coverage.md."
    $scope = Get-VbrField $Verdict @('ScopeDisclosure')
    if (-not $scope) { return $finding }
    $lines = [collections.generic.List[string]]::new()
    $lines.Add('**Assessment scope:** API-visible '+(Get-VbrField $scope @('Axis'))+' only; not an authoritative asset inventory or proof of never-backed-up assets.')
    $lines.Add('Scope mode: '+$scope.Mode+'; selected: '+$scope.SelectedCount+'; excluded: '+$scope.ExcludedCount+'.')
    if ($null -ne $scope.ScopedSupportedBackupCount) { $lines.Add('Backups correlated to selected supported jobs: '+$scope.ScopedSupportedBackupCount+' (not the entire backup universe).') }
    $stamp = Get-VbrTimestamp (Get-VbrField $scope @('AcquiredAt'))
    if ($stamp) { $lines.Add('Scope acquired: '+$stamp.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')+' UTC.') }
    $disabledCount=@($scope.Excluded|Where-Object{(Get-VbrField $_ @('Reason')) -ceq 'Disabled'}).Count
    if($disabledCount){$lines.Add('Disabled jobs excluded from backup-result assessment: '+$disabledCount+'.')}
    foreach ($entry in @($scope.Excluded)) {
        if ($null -eq $entry) { continue }
        $id = Get-VbrField $entry @('Id'); $token = Get-VbrField $entry @('TypeToken')
        if ((Test-VbrGuid $id) -and $token -is [string] -and $token -cmatch '\A[A-Za-z0-9]{1,64}\z') {
            if ((Get-VbrField $entry @('Reason')) -ceq 'Disabled') {
                $entryNames=@{}; $entryNames[$id]=Get-VbrField $entry @('Name')
                $lines.Add('Excluded disabled job: '+(Format-VbrObjectIdentifier $id $entryNames)+' ('+$token+').')
            } else { $lines.Add('Excluded job: `'+$id+'` ('+$token+').') }
        }
    }
    $unresolved=@($scope.UnresolvedBackupIds|Where-Object{Test-VbrGuid $_})
    $outside=@($scope.UnassessedBackupIds|Where-Object{(Test-VbrGuid $_) -and $_ -notin $unresolved})
    if($outside.Count){
        $lines.Add('Out-of-scope backups (visible job not selected): '+$outside.Count+'.')
        foreach($id in $outside){$lines.Add('Out-of-scope backup: `'+$id+'`.')}
    }
    if($unresolved.Count){
        $lines.Add('Unresolved backups (missing, invalid or invisible job): '+$unresolved.Count+'; scope unknown.')
        foreach($id in $unresolved){$lines.Add('Unresolved backup: `'+$id+'`.')}
    }
    foreach ($id in @($scope.MissingBackupJobIds)) { if (Test-VbrGuid $id) { $lines.Add('Supported job with no visible backup: `'+$id+'`.') } }
    return $finding+"`n`n"+($lines -join "`n")
}
