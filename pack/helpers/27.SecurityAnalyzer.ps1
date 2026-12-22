# Security Analyzer evidence is Veeam-reported source data, never an OS probe.
function Get-VbrAnalyzerRunEvidence {
    try { Get-VbrAssessmentEvidence 'GetSecurityAnalyzerSession' -BypassCache }
    catch {
        # Both analyzer checks can represent incomplete successful responses.
        # Leave HTTP, invalid JSON, transport and authorization errors intact.
        if ($_.Exception.Message -cnotin @('VBR.IncompleteSchema','VBR.InvalidSingleton')) { throw }
    }
}

function ConvertTo-VbrAnalyzerSession {
    param($Session, [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow)
    $id = Get-VbrField $Session @('id')
    $created = Get-VbrTimestamp (Get-VbrField $Session @('creationTime'))
    $ended = Get-VbrTimestamp (Get-VbrField $Session @('endTime'))
    $type = Get-VbrField $Session @('sessionType')
    $state = Get-VbrField $Session @('state')
    $result = Get-VbrField $Session @('result','result')
    $canceled = Get-VbrField $Session @('result','isCanceled')
    $valid = (Test-VbrGuid $id) -and $null -ne $created -and $created -le $Now -and
        $type -is [string] -and $type -ceq 'SecurityComplianceAnalyzer' -and
        $state -is [string] -and $state -cin @('Stopped','Starting','Stopping','Working','Pausing','Resuming','WaitingTape','Idle','Postprocessing','WaitingRepository','WaitingSlot','ActionRequired') -and
        $result -is [string] -and $result -cin @('Success','Warning','Failed','None') -and $canceled -is [bool]
    if ($state -ceq 'Stopped') { $valid = $valid -and $null -ne $ended -and $ended -ge $created -and $ended -le $Now }
    elseif ($null -ne (Get-VbrField $Session @('endTime'))) { $valid = $false }
    $safe = [pscustomobject]@{ Id = $(if(Test-VbrGuid $id){([guid]$id).ToString('D')}else{$null}); CreationTime=$created
        EndTime=$ended; SessionType=$(if($type -ceq 'SecurityComplianceAnalyzer'){$type}else{$null})
        State=$(if($state -cin @('Stopped','Starting','Stopping','Working','Pausing','Resuming','WaitingTape','Idle','Postprocessing','WaitingRepository','WaitingSlot','ActionRequired')){$state}else{$null})
        Result=$(if($result -cin @('Success','Warning','Failed','None')){$result}else{$null})
        Canceled=$(if($canceled -is [bool]){$canceled}else{$null})
        AgeHours=$(if($ended -and $ended -le $Now){($Now - $ended).TotalHours}else{$null})
        Valid=[bool]$valid }
    return $safe
}

function Test-VbrAnalyzerHealth {
    param($Session, [int]$MaximumAgeHours = 48, [ValidateSet('Investigate','Fail')][string]$WarningHandling = 'Investigate',
        [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow)
    if ($MaximumAgeHours -le 0) { return (New-VbrVerdict Investigate 'Security Analyzer age policy must be positive; no evidence was collected.') }
    $run = ConvertTo-VbrAnalyzerSession $Session $Now
    $measured = [pscustomobject]@{ Id=$run.Id; CreationTime=$run.CreationTime; EndTime=$run.EndTime
        SessionType=$run.SessionType; State=$run.State; Result=$run.Result; Canceled=$run.Canceled
        AgeHours=$run.AgeHours; MaximumAgeHours=$MaximumAgeHours; WarningHandling=$WarningHandling }
    if (-not $run.Valid -or $run.State -cne 'Stopped') { return (New-VbrVerdict Investigate 'Veeam Security Analyzer last-run metadata is incomplete, malformed, or still running.' @() $measured $MaximumAgeHours) }
    if ($run.Canceled -or $run.Result -ceq 'Failed' -or $run.AgeHours -gt $MaximumAgeHours -or
        ($run.Result -ceq 'Warning' -and $WarningHandling -eq 'Fail')) {
        $reasons = [collections.generic.List[string]]::new()
        if ($run.Canceled) { $reasons.Add('Veeam reports that the run was canceled.') }
        if ($run.Result -ceq 'Failed') { $reasons.Add('Veeam reports a Failed run result.') }
        if ($run.AgeHours -gt $MaximumAgeHours) {
            $age = $run.AgeHours.ToString('0.00', [Globalization.CultureInfo]::InvariantCulture)
            $reasons.Add("The last completed run is $age hours old, exceeding the $MaximumAgeHours-hour maximum.")
        }
        if ($run.Result -ceq 'Warning' -and $WarningHandling -eq 'Fail') { $reasons.Add('Veeam reports Warning, and the configured warning policy is Fail.') }
        return (New-VbrVerdict Fail ($reasons -join ' ') @($run.Id) $measured $MaximumAgeHours)
    }
    if ($run.Result -ceq 'Warning') { return (New-VbrVerdict Investigate 'Veeam reports Warning, and the configured warning policy is Investigate.' @($run.Id) $measured $MaximumAgeHours) }
    if ($run.Result -ceq 'None') { return (New-VbrVerdict Investigate 'Veeam reports None: the completed run has no conclusive result.' @($run.Id) $measured $MaximumAgeHours) }
    return (New-VbrVerdict Pass 'Veeam-reported Security Analyzer run completed successfully within the age policy; findings and OS configuration are not validated by this control.' @($run.Id) $measured $MaximumAgeHours)
}

function Test-VbrAnalyzerFindingName {
    param($Name)
    return ($Name -is [string] -and $Name.Length -gt 0 -and $Name.Length -le 512 -and
        -not [string]::IsNullOrWhiteSpace($Name) -and $Name -notmatch '[\p{Cc}\p{Cf}]')
}

function Test-VbrAnalyzerFindings {
    param($Before, $Payload, $After, [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow,
        [DateTimeOffset]$RetrievedAt = [DateTimeOffset]::UtcNow)
    $first = ConvertTo-VbrAnalyzerSession $Before $Now
    $last = ConvertTo-VbrAnalyzerSession $After $Now
    $stable = $first.Valid -and $last.Valid -and $first.State -ceq 'Stopped' -and $last.State -ceq 'Stopped' -and
        $first.Id -ceq $last.Id -and $first.CreationTime -eq $last.CreationTime -and $first.EndTime -eq $last.EndTime -and
        $first.Result -ceq $last.Result -and $first.Canceled -eq $last.Canceled
    $qualified = $stable -and -not $first.Canceled -and $first.Result -cin @('Success','Warning')
    if ($Payload -isnot [collections.IDictionary] -or $Payload.items -isnot [array]) { throw 'VBR.IncompleteSchema' }
    $items = $Payload.items
    if ($items.Count -gt 1000) { throw 'VBR.CollectionLimit' }
    $groups = [ordered]@{}; $unresolved = [collections.generic.List[object]]::new()
    $poisoned = [collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $duplicates = 0; $conflicts = 0
    for ($i=0; $i -lt $items.Count; $i++) {
        $item = $items[$i]
        if ($item -isnot [collections.IDictionary]) { $item = @{} }
        # Pinned BestPracticesComplianceModel is flat. bestPractice is the
        # display string; item.id is the identity (never a nested object).
        $rawId = Get-VbrField $item @('id'); $rawName = Get-VbrField $item @('bestPractice')
        $id = if (Test-VbrGuid $rawId) { ([guid]$rawId).ToString('D') } else { $null }
        $name = if (Test-VbrAnalyzerFindingName $rawName) { [regex]::Replace($rawName.Trim(),'\s+',' ') } else { $null }
        $status = Get-VbrField $item @('status')
        $known = $status -is [string] -and $status -cin @('OK','Violation','Suppressed','UnableToCheck','Analyzing','None')
        $note = Get-VbrField $item @('note')
        $validNote = $null -eq $note -or $note -is [string]
        if (-not $id -or -not $name -or -not $known -or -not $validNote) {
            if($id){$null=$poisoned.Add($id)}
            $unresolved.Add([pscustomobject]@{ Id=$id; Name=$name; ReportedStatus=$(if($known){$status}else{'Unknown'});
                ItemStatus='Investigate'; SourceIndex=$i; DuplicateCount=0; Conflict=$false })
            continue
        }
        if ($groups.Contains($id)) {
            $entry = $groups[$id]
            if ([string]::Equals($entry.Name,$name,[StringComparison]::OrdinalIgnoreCase) -and
                $entry.ReportedStatus -ceq $status -and
                (($null -eq $entry.PrivateNote -and $null -eq $note) -or
                    ($null -ne $entry.PrivateNote -and $null -ne $note -and [string]::Equals($entry.PrivateNote,$note,[StringComparison]::Ordinal)))) {
                $entry.DuplicateCount++; $duplicates++
            } else {
                if (-not $entry.Conflict) { $conflicts++ }
                $entry.Conflict = $true
                $null = $entry.Statuses.Add($status)
            }
            continue
        }
        $statuses = [collections.generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $null = $statuses.Add($status)
        $groups[$id] = [pscustomobject]@{ Id=$id; Name=$name; ReportedStatus=$status; PrivateNote=$note;
            SourceIndex=$i; DuplicateCount=0; Conflict=$false; Statuses=$statuses }
    }
    $rows = [collections.generic.List[object]]::new()
    $violations = 0
    foreach ($entry in $groups.Values) {
        if($poisoned.Contains($entry.Id)){
            if(-not $entry.Conflict){$conflicts++}
            $entry.Conflict=$true
        }
        $rowStatus = if ($entry.Conflict) { 'Investigate' } elseif ($entry.ReportedStatus -ceq 'Violation' -and $qualified) { 'Fail' }
            elseif ($entry.ReportedStatus -ceq 'OK') { 'Pass' } else { 'Investigate' }
        if ($rowStatus -eq 'Fail') { $violations++ }
        $rows.Add([pscustomobject]@{ Id=$entry.Id; Name=$entry.Name
            ReportedStatus=$(if($entry.Conflict){'Conflict: '+(@($entry.Statuses|Sort-Object) -join ', ')}else{$entry.ReportedStatus})
            ItemStatus=$rowStatus; SourceIndex=$entry.SourceIndex; DuplicateCount=$entry.DuplicateCount; Conflict=$entry.Conflict })
    }
    foreach ($row in $unresolved) { $rows.Add($row) }
    $orderedRows = @($rows.ToArray() | Sort-Object SourceIndex)
    $measured = [pscustomobject]@{ SourceItems=$items.Count; Unique=$rows.Count; Duplicates=$duplicates
        Conflicts=$conflicts; Unresolved=$unresolved.Count; RunId=$first.Id; RunState=$first.State
        RunResult=$first.Result; RunCanceled=$first.Canceled; RunCreationTime=$first.CreationTime
        RunEndTime=$first.EndTime; RetrievedAt=$RetrievedAt; StableCompletedContext=[bool]$qualified
        Items=$orderedRows }
    $reason = if (-not $qualified) { 'Security Analyzer last-run context is incomplete, unstable, failed or canceled; Veeam findings cannot support a failure or clean outcome.' }
        elseif ($violations) { 'Veeam reported violation in retrieved findings; this is not current OS configuration validation. Findings have no run identity or timestamp proving association to lastRun.' }
        else { 'Veeam-reported findings require review: items lack run identity and timestamps; lastRun is context, not proof of association or OS configuration validation.' }
    $overall = if ($qualified -and $violations) { 'Fail' } else { 'Investigate' }
    return (New-VbrVerdict $overall $reason @($orderedRows | Where-Object Id | ForEach-Object Id) $measured)
}
