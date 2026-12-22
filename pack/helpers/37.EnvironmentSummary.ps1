function Get-VbrEnvironmentSections {
    # Explicit scalar field paths, not API response dumps. [] selects display values
    # from a bounded array. IDs are kept as reported so tables can be cross-referenced.
    [ordered]@{
        'Backup server' = @('GetServerInfo', 'Server=name', 'VBR ID=vbrId', 'Platform=platform', 'Build=buildVersion', 'Patches=patches[]', 'Database vendor=databaseVendor', 'SQL version=sqlServerVersion', 'Database schema=databaseSchemaVersion')
        'License' = @('GetInstalledLicense', 'Status=status', 'Type=type', 'Edition=edition', 'Licensed sockets=socketLicenseSummary.licensedSocketsNumber', 'Used sockets=socketLicenseSummary.usedSocketsNumber', 'Licensed instances=instanceLicenseSummary.licensedInstancesNumber', 'Used instances=instanceLicenseSummary.usedInstancesNumber', 'Licensed capacity (TB)=capacityLicenseSummary.licensedCapacityTb', 'Used capacity (TB)=capacityLicenseSummary.usedCapacityTb', 'Instance expiry=instanceLicenseSummary.expirationDate', 'Socket expiry=socketLicenseSummary.expirationDate')
        'Managed servers' = @('GetAllManagedServers', 'Name=name', 'ID=id', 'Type=type', 'Status=status', 'Backup server=isBackupServer', 'Default mount server=isDefaultMountServer', 'Update state=updatesState')
        'Backup proxies' = @('GetAllProxies', 'Name=name', 'ID=id', 'Type=type', 'Host ID=server.hostId', 'Host=server.hostName', 'Transport=server.transportMode', 'Max tasks=server.maxTaskCount')
        'Repositories' = @('GetAllRepositories', 'Name=name', 'ID=id', 'Type=type', 'Host ID=hostId', 'Windows mount server ID=mountServer.windows.mountServerId', 'Linux mount server ID=mountServer.linux.mountServerId')
        'Repository state and capacity' = @('GetAllRepositoriesStates', 'Name=name', 'Repository ID=id', 'Type=type', 'Host ID=hostId', 'Host=hostName', 'Capacity (GB)=capacityGB', 'Free (GB)=freeGB', 'Used (GB)=usedSpaceGB', 'Online=isOnline', 'Out of date=isOutOfDate')
        'Scale-out repositories' = @('GetAllScaleOutRepositories', 'Name=name', 'ID=id', 'Performance extent IDs=performanceTier.performanceExtents[].id', 'Capacity enabled=capacityTier.isEnabled', 'Capacity extent IDs=capacityTier.extents[].id', 'Archive enabled=archiveTier.isEnabled', 'Archive extent ID=archiveTier.extentId')
        'WAN accelerators' = @('GetAllWANAccelerators', 'Name=name', 'ID=id', 'Host ID=server.hostId', 'Streams=server.streamsCount', 'Cache size=cache.cacheSize', 'Cache unit=cache.cacheSizeUnit')
        'Configuration backup' = @('GetConfigBackupOptions', 'Enabled=isEnabled', 'Repository ID=backupRepositoryId', 'Restore points to keep=restorePointsToKeep', 'Schedule enabled=schedule.isEnabled', 'Encryption enabled=encryption.isEnabled', 'Last successful backup=lastSuccessfulBackup.lastSuccessfulTime', 'Session ID=lastSuccessfulBackup.sessionId')
        'Jobs' = @('GetAllJobs', 'Name=name', 'Job ID=id', 'Type=type', 'Disabled=isDisabled', 'Automatic schedule=schedule.runAutomatically', 'Retention unit=storage.retentionPolicy.type', 'Retention quantity=storage.retentionPolicy.quantity')
        'Job states and targets' = @('GetAllJobsStates', 'Name=name', 'Job ID=id', 'Type=type', 'Workload=workload', 'Object count=objectsCount', 'Repository ID=repositoryId', 'Repository=repositoryName', 'Runs after job ID=runAfterJob.jobId', 'Status=status', 'Last result=lastResult', 'Last run=lastRun', 'Next run=nextRun', 'Session ID=sessionId')
        'Backups' = @('GetAllBackups', 'Name=name', 'Backup ID=id', 'Job ID=jobId', 'Job type=jobType', 'Repository ID=repositoryId', 'Repository=repositoryName', 'Platform=platformName', 'Created=creationTime')
        'Backup objects' = @('GetAllBackupObjects', 'Name=name', 'Object ID=id', 'Type=type', 'Platform=platformName', 'Platform ID=platformId', 'Backup ID=backupId', 'Reported restore points=restorePointsCount')
        'Restore points' = @('GetAllObjectRestorePoints', 'Name=name', 'Restore point ID=id', 'Backup ID=backupId', 'Session ID=sessionId', 'Type=type', 'Platform=platformName', 'Platform ID=platformId', 'Created=creationTime')
        'Replicas' = @('GetAllReplicas', 'Name=name', 'Replica ID=id', 'Job ID=jobId', 'Type=type', 'Platform=platformName', 'Platform ID=platformId')
        'Agent protection groups' = @('GetAllProtectionGroups', 'Name=name', 'Group ID=id', 'Type=type', 'Disabled=isDisabled')
        'Protected Linux computers' = @('GetProtectedComputers', 'Name=name', 'Computer ID=id', 'Type=type', 'Protection group IDs=protectionGroups[].id')
        'Unstructured data sources' = @('GetAllUnstructuredDataServers', 'Name=name', 'ID=id', 'Type=type', 'Host ID=hostId')
        'Microsoft Entra ID tenants' = @('GetAllEntraIDTenants', 'Name=name', 'ID=id', 'Tenant ID=azureTenantId', 'Region=region', 'Cache repository ID=cacheRepositoryId')
        'Sessions' = @('GetAllSessions', 'Name=name', 'Session ID=id', 'Job ID=jobId', 'Parent session ID=parentSessionId', 'Type=sessionType', 'State=state', 'Result=result.result', 'Started=creationTime', 'Ended=endTime')
        'Traffic rules' = @('GetAllTrafficRules', '@trafficRules', 'Name=name', 'ID=id', 'Encryption=encryptionEnabled', 'Throttling=throttlingEnabled', 'Throttle value=throttlingValue', 'Throttle unit=throttlingUnit')
        'Email notifications' = @('GetEmailSettings', 'Enabled=notificationsEnabled', 'Mail server type=mailServer', 'Notify on success=emailSettings.notifyOnSuccess', 'Notify on warning=emailSettings.notifyOnWarning', 'Notify on failure=emailSettings.notifyOnFailure')
        'Malware detection settings' = @('GetMalwareGeneralSettings', 'Inline scan=encryptionDetectionSettings.inlineMalwareScanEnabled', 'Guest index scan=fileDetectionSettings.guestIndexScanEnabled', 'Detect indicators=fileDetectionSettings.detectIndicatorsOfCompromise', 'Signature engine=signatureDetectionSettings.detectionEngine')
        'Users and groups' = @('ViewAllUsers', 'Name=name', 'ID=id', 'Type=type', 'Role IDs=roles[].id', 'Role names=roles[].name', 'Service account=isServiceAccount', 'MFA enabled=mfaEnabled')
        'Registered applications' = @('ViewAllApplications', 'Name=name', 'ID=id', 'Role IDs=roles[].id', 'Role names=roles[].name', 'Created=creationTime')
    }
}

function Get-VbrEnvironmentDisplayValue {
    param($Record, [string]$Path)
    $arrayPath = $Path.Split('[]', 2, [StringSplitOptions]::None)
    if ($arrayPath.Count -eq 2) {
        $items = Get-VbrEnvironmentField $Record $arrayPath[0]
        if ($items -isnot [array]) { return '—' }
        if ($items.Length -eq 0) { return 'None' }
        $values = foreach ($item in $items | Select-Object -First 12) {
            if ($arrayPath[1]) { Get-VbrEnvironmentDisplayValue $item $arrayPath[1].Substring(1) }
            else { Get-VbrEnvironmentDisplayValue $item '' }
        }
        $suffix = if ($items.Length -gt 12) { ' (+{0} more)' -f ($items.Length - 12) }
        return ($values -join ', ') + $suffix
    }
    $value = if ($Path) { Get-VbrEnvironmentField $Record $Path } else { $Record }
    if ($value -is [string]) {
        $value = ($value -replace '[\p{Cc}\p{Cf}]', ' ').Trim()
        if ($value.Length -gt 256) { return $value.Substring(0, 256) + '…' }
        if ($value) { return $value }
    } elseif ($value -is [bool]) {
        return $(if ($value) { 'Yes' } else { 'No' })
    } elseif ($value -is [int] -or $value -is [long] -or ($value -is [double] -and [double]::IsFinite($value))) {
        return $value.ToString([cultureinfo]::InvariantCulture)
    }
    return '—'
}

function Get-VbrEnvironmentField {
    param($Record, [string]$Path)
    foreach ($key in $Path.Split('.')) {
        if ($Record -isnot [collections.IDictionary] -or -not $Record.Contains($key)) { return }
        $Record = $Record[$key]
    }
    return ,$Record
}

function Get-VbrEnvironmentSectionState {
    param([string]$Code)
    switch -Regex ($Code) {
        '^VBR\.(AdminOperationDenied|PermissionDenied|HttpStatus\.403)$' { 'Access denied'; break }
        '^VBR\.AdminProfileRequired$' { 'Restricted by the connection profile'; break }
        '^VBR\.ApiRevisionUnsupported$' { 'Requires REST 1.3-rev3'; break }
        '^VBR\.HttpStatus\.(404|405|501)$' { 'Endpoint or feature unavailable'; break }
        '^VBR\.(CollectionLimit|PageLimit)$' { 'Collection limit reached; count unavailable'; break }
        default { 'Read incomplete or unavailable'; break }
    }
}

function Get-VbrEnvironmentEvidence {
    param([string]$OperationId, [Threading.CancellationToken]$CancellationToken)
    Invoke-VbrRestRequest -OperationId $OperationId -TimeoutSeconds 8 -CancellationToken $CancellationToken
}

function Get-VbrEnvironmentReport {
    [CmdletBinding()]
    param()
    $sections = Get-VbrEnvironmentSections
    $start = [DateTimeOffset]::UtcNow
    $deadline = [Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds(45))
    $summary = [Text.StringBuilder]::new()
    $detail = [Text.StringBuilder]::new()
    $rowLimit = 100
    $relationships = Get-VbrTopologyRelationships
    $topology = @{}
    $sectionNumber = 0
    try {
        foreach ($title in $sections.Keys) {
            $sectionNumber++
            $definition = $sections[$title]
            $operation = $definition[0]
            $fields = @($definition | Select-Object -Skip 1 | Where-Object { -not $_.StartsWith('@') })
            $records = $null
            $total = '—'
            $shown = 0
            $state = 'Not collected: time budget reached'
            if (-not $deadline.IsCancellationRequested) {
                try {
                    $evidence = Get-VbrEnvironmentEvidence $operation $deadline.Token
                    if ($evidence.Complete -ne $true -or $null -eq $evidence.Data) { throw 'VBR.CollectionIncomplete' }
                    $records = $evidence.Data
                    if ($definition[1].StartsWith('@')) {
                        $records = Get-VbrEnvironmentField $records $definition[1].Substring(1)
                        if ($records -isnot [array] -or @($records | Where-Object { $_ -isnot [collections.IDictionary] }).Count) { throw 'VBR.IncompleteSchema' }
                    }
                    $total = @($records).Count
                    $shown = [Math]::Min($total, $rowLimit)
                    $state = if ($total -eq 0) { 'Empty' } elseif ($shown -lt $total) { "Showing first $shown rows" } else { 'Collected' }
                } catch {
                    $state = if ($deadline.IsCancellationRequested) { 'Read incomplete: time budget reached' } else { Get-VbrEnvironmentSectionState $_.Exception.Message }
                } finally { $evidence = $null }
            }
            $safeTitle = [Net.WebUtility]::HtmlEncode($title)
            [void]$summary.AppendLine("<tr><th scope='row'>$safeTitle</th><td>$total</td><td>$state</td></tr>")
            if ($shown -eq 0) { continue }
            Add-VbrTopologySource $topology $relationships $title $records $rowLimit
            [void]$detail.Append("<details><summary>$safeTitle ($shown of $total)</summary><div class='table-scroll' tabindex='0' role='region' aria-labelledby='table-$sectionNumber'><table><caption id='table-$sectionNumber'>$safeTitle</caption><thead><tr>")
            $paths = foreach ($field in $fields) {
                $label, $path = $field.Split('=', 2)
                [void]$detail.Append("<th scope='col'>$([Net.WebUtility]::HtmlEncode($label))</th>")
                $path
            }
            [void]$detail.Append('</tr></thead><tbody>')
            foreach ($record in $records | Select-Object -First $rowLimit) {
                [void]$detail.Append('<tr>')
                foreach ($path in $paths) {
                    $text = Get-VbrEnvironmentDisplayValue $record $path
                    [void]$detail.Append("<td>$([Net.WebUtility]::HtmlEncode($text))</td>")
                }
                [void]$detail.AppendLine('</tr>')
            }
            [void]$detail.AppendLine('</tbody></table></div></details>')
        }
    } finally { $deadline.Dispose() }

    $from = $start.ToString('u')
    $until = [DateTimeOffset]::UtcNow.ToString('u')
    $endpoint = [Net.WebUtility]::HtmlEncode([string]$script:VbrSession.EndpointLabel)
    $revision = [Net.WebUtility]::HtmlEncode([string]$script:VbrSession.ApiRevision)
    $html = @"
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Environment Summary</title>
<style>
:root{color-scheme:light dark}body{font:1rem/1.5 system-ui,sans-serif;background:Canvas;color:CanvasText;margin:0}main{max-width:90rem;margin:auto;padding:1.5rem}h1{margin:0}p{max-width:85ch}table{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums}caption{text-align:left;font-weight:600;padding:.5rem}th,td{text-align:left;vertical-align:top;border-bottom:1px solid GrayText;padding:.5rem;overflow-wrap:anywhere;min-inline-size:7ch}thead{background:ButtonFace;color:ButtonText}details{margin:.6rem 0;border:1px solid GrayText;border-radius:.4rem}summary{cursor:pointer;padding:.65rem;font-weight:600}.table-scroll{overflow:auto;padding:0 .65rem}
</style></head><body><main>
<h1>Environment Summary</h1>
<p>Veeam Backup &amp; Replication REST inventory for <strong>$endpoint</strong> (connection revision $revision). Collection: $from to $until.</p>
<p>Counts are API-visible records per source, not a total estate count. This snapshot does not apply assessment scope, assign verdicts, or infer protection. Sources are read separately and may change during collection.</p>
<p>Private inventory: review before sharing. A dash means a value or count was not available. Detail tables show up to $rowLimit rows per source and up to 12 entries per list field.</p>
<h2>Inventory counts</h2>
<table><thead><tr><th scope="col">Source</th><th scope="col">Records</th><th scope="col">Collection</th></tr></thead><tbody>
$summary</tbody></table>
<h2>Inventory details</h2>
$detail
<p>Coverage is limited to the connected VBR REST API. Host-side, tape, Cloud Connect, and other PowerShell-only inventory are not included. Session and restore-point counts reflect only records exposed by the API.</p>
</main></body></html>
"@
    [pscustomobject]@{ SummaryHtml=$html; Topology=$topology; Relationships=$relationships; RowLimit=$rowLimit; Endpoint=$script:VbrSession.EndpointLabel; CollectedAt=$start.ToString('o') }
}
