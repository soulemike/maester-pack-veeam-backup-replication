# A control's discovered universe is limited to complete, registered GET responses.
# This is deliberately separate from the partial-candidate public inventory API.
function Get-VbrScopeIds {
    param([object[]]$Records, [int]$Maximum = 1000)
    if ($Records.Count -gt $Maximum) { throw 'VBR.CollectionLimit' }
    $ids = [collections.generic.List[string]]::new()
    $seen = [collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($record in $Records) {
        $id = Get-VbrField $record @('id')
        if (-not (Test-VbrGuid $id) -or -not $seen.Add(([guid]$id).ToString('D'))) { throw 'VBR.ScopeAmbiguous' }
        $ids.Add(([guid]$id).ToString('D'))
    }
    return $ids.ToArray()
}

function Get-VbrAutoJobScope {
    param([switch]$HypervisorOnly, [switch]$VmwareOnly)
    $list = Get-VbrAssessmentEvidence 'GetAllJobs'
    $null = Get-VbrScopeIds @($list.Data)
    $supported = @('WindowsAgentBackup','LinuxAgentBackup','VSphereBackup','HyperVBackup')
    # Pinned REST 1.3-rev2 EJobType tokens; unknown tokens cannot be excluded silently.
    $known = @('VSphereReplica','CloudDirectorBackup','NutanixAHVBackupJob','ProxmoxBackupJob',
        'WindowsAgentBackupFailoverCluster','WindowsAgentBackupWorkstationPolicy','LinuxAgentBackupWorkstationPolicy',
        'WindowsAgentBackupServerPolicy','LinuxAgentBackupServerPolicy','EntraIDTenantBackup','EntraIDAuditLogBackup',
        'EntraIDTenantBackupCopy','FileBackup','ObjectStorageBackup','CloudBackupAzure','CloudBackupAWS',
        'CloudBackupGoogle','SureBackupContentScan','BackupCopy','FileBackupCopy','LegacyBackupCopy','IrisBackup')
    $selected = [collections.generic.List[string]]::new()
    $excluded = [collections.generic.List[object]]::new()
    foreach ($job in @($list.Data)) {
        $type = Get-VbrField $job @('type')
        if ($type -isnot [string] -or $type -cnotin @($supported + $known)) { throw 'VBR.ScopeAmbiguous' }
        $id = ([guid](Get-VbrField $job @('id'))).ToString('D')
        if ($type -cnotin $supported -or ($HypervisorOnly -and $type -cnotin @('VSphereBackup','HyperVBackup')) -or
            ($VmwareOnly -and $type -cne 'VSphereBackup')) {
            $excluded.Add([pscustomobject]@{Id=$id;TypeToken=$type})
        } else { $selected.Add($id) }
    }
    [pscustomobject]@{ Ids = $selected.ToArray(); List = $list; Excluded = $excluded.ToArray(); VisibleCount = @($list.Data).Count }
}

function Get-VbrDeclaredClassJobIds {
    param([string]$Json)
    if ([string]::IsNullOrWhiteSpace($Json) -or [Text.Encoding]::UTF8.GetByteCount($Json) -gt 32768) { return @() }
    $document = $null
    try {
        $options = [Text.Json.JsonDocumentOptions]::new(); $options.MaxDepth = 8
        $document = [Text.Json.JsonDocument]::Parse($Json, $options)
        $policy = ConvertFrom-VbrJson $Json
        if ($policy -isnot [collections.IDictionary] -or $policy.Classes -isnot [array]) { return @() }
        $ids = @($policy.Classes | ForEach-Object { @($_.JobIds) })
        if ($ids.Count -gt 100) { return @() }
        return $ids
    } catch { return @() } finally { if ($document) { $document.Dispose() } }
}

function Get-VbrAutoObjectScope {
    param([string[]]$JobIds, [string[]]$DeclaredObjectIds = @(), [switch]$AutoJobs, $JobList = $null)
    if ($null -eq $JobList) { $JobList = Get-VbrAssessmentEvidence 'GetAllJobs' }
    $visibleJobIds = @(Get-VbrScopeIds @($JobList.Data))
    $visibleJobs = [collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($id in $visibleJobIds) { $null = $visibleJobs.Add($id) }
    $backups = Get-VbrAssessmentEvidence 'GetAllBackups'
    $null = Get-VbrScopeIds @($backups.Data) 1000
    $selected = [collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($id in $JobIds) { $null = $selected.Add($id) }
    $unassessed = [collections.generic.List[string]]::new()
    $unknown = [collections.generic.List[string]]::new()
    $matched = [collections.generic.List[object]]::new()
    foreach ($backup in @($backups.Data)) {
        $jobId = Get-VbrField $backup @('jobId')
        $backupId = ([guid](Get-VbrField $backup @('id'))).ToString('D')
        if (-not (Test-VbrGuid $jobId) -or -not $visibleJobs.Contains(([guid]$jobId).ToString('D'))) {
            $unassessed.Add($backupId); $unknown.Add($backupId)
            continue
        }
        if (-not $selected.Contains(([guid]$jobId).ToString('D'))) {
            $unassessed.Add($backupId)
            continue
        }
        $matched.Add($backup)
    }
    if ($matched.Count -gt 32) { throw 'VBR.CollectionLimit' }
    $objects = @{}; $names = @{}; $ambiguousNames = [collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $backedJobs = [collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($backup in $matched) {
        $jobId = ([guid](Get-VbrField $backup @('jobId'))).ToString('D')
        $null = $backedJobs.Add($jobId)
        $data = Get-VbrAssessmentEvidence 'GetBackupObjects' @{ id = (Get-VbrField $backup @('id')) }
        $null = Get-VbrScopeIds @($data.Data) 1000
        foreach ($record in @($data.Data)) {
            $id = ([guid](Get-VbrField $record @('id'))).ToString('D')
            if (-not $objects.ContainsKey($id)) {
                if ($objects.Count -ge 100) { throw 'VBR.CollectionLimit' }
                $objects[$id] = [collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            }
            $null = $objects[$id].Add($jobId)
            $name = ConvertTo-VbrInventoryText (Get-VbrField $record @('name'))
            if ($name -and -not $ambiguousNames.Contains($id)) {
                if ($names.ContainsKey($id) -and $names[$id] -cne $name) { $names.Remove($id); $null = $ambiguousNames.Add($id) }
                else { $names[$id] = $name }
            }
        }
    }
    $qualified = @($JobIds | Where-Object { $backedJobs.Contains($_) })
    if ($AutoJobs -and $DeclaredObjectIds.Count) {
        foreach ($id in $DeclaredObjectIds) { if (-not $objects.ContainsKey($id)) { throw 'VBR.ScopeAmbiguous' } }
        $qualified = @($JobIds | Where-Object {
            $jobId = $_
            @($DeclaredObjectIds | Where-Object { $objects.ContainsKey($_) -and $objects[$_].Contains($jobId) }).Count -gt 0
        })
    }
    $missing = @($JobIds | Where-Object { -not $backedJobs.Contains($_) })
    if ($AutoJobs -and $DeclaredObjectIds.Count) { $missing = @() }
    [pscustomobject]@{ Backups = $backups; ObjectIds = @($objects.Keys | Sort-Object); ObjectJobs = $objects
        Names = $names; JobList = $JobList; UnassessedBackupIds = $unassessed.ToArray(); UnresolvedBackupIds = $unknown.ToArray(); MissingBackupJobIds = $missing
        QualifiedJobIds = $qualified; SupportedBackupCount = $matched.Count }
}

function Add-VbrScopeDisclosure {
    param($Verdict, $Scope, [string]$Axis, [string]$Mode)
    $unknown = @(Get-VbrField $Scope @('UnresolvedBackupIds') | Where-Object { $null -ne $_ })
    $unassessed = @(Get-VbrField $Scope @('UnassessedBackupIds') | Where-Object { $null -ne $_ })
    $excluded = @(Get-VbrField $Scope @('Excluded') | Where-Object { $null -ne $_ })
    $description = 'API-visible '+$Axis+' only; not an authoritative asset inventory or proof of never-backed-up assets.'
    $Verdict | Add-Member -NotePropertyName ScopeDescription -NotePropertyValue $description -Force
    $Verdict | Add-Member -NotePropertyName ScopeDisclosure -NotePropertyValue ([pscustomobject]@{
        Mode=$Mode; Axis=$Axis; SelectedCount=@(Get-VbrField $Scope @('Ids')).Count
        ExcludedCount=$excluded.Count; Excluded=$excluded; UnassessedBackupIds=$unassessed
        UnassessedBackupCount=$unassessed.Count; UnresolvedBackupIds=$unknown; UnresolvedBackupCount=$unknown.Count; ScopeUnknown=($unknown.Count -gt 0)
        VisibleJobCount=(Get-VbrField $Scope @('VisibleCount'))
        ScopedSupportedBackupCount=(Get-VbrField $Scope @('SupportedBackupCount'))
        MissingBackupJobIds=@(Get-VbrField $Scope @('MissingBackupJobIds') | Where-Object { $null -ne $_ })
        AcquiredAt=(Get-VbrField $Scope @('AcquiredAt')) }) -Force
    if ($unknown.Count -and $Verdict.Status -eq 'Pass') {
        $Verdict.Status = 'Investigate'; $Verdict.Reason = 'API-visible backup correlation does not cover all visible backups.'
    }
}
