function Get-VbrTopologyRelationships {
    # View, source section, label, reference path, target section. Every arrow is
    # backed by an explicit ID reference, never a name match or an assumed data path.
    @(
        @{ View='Backup and recovery'; From='Job states and targets'; Label='Configured target'; Path='repositoryId'; TargetNamePath='repositoryName'; To='Repositories'; Alternate='Scale-out repositories' }
        @{ View='Backup and recovery'; From='Job states and targets'; Label='Runs after'; Path='runAfterJob.jobId'; TargetNamePath='runAfterJob.jobName'; To='Jobs' }
        @{ View='Backup and recovery'; From='Jobs'; Label='Copy target'; Path='target.backupRepositoryId'; To='Repositories'; Alternate='Scale-out repositories' }
        @{ View='Backup and recovery'; From='Jobs'; Label='Copies from job'; Path='sourceObjects.includes.jobs[].id'; To='Jobs' }
        @{ View='Backup and recovery'; From='Jobs'; Label='Copies from job'; Path='primaryJobId'; To='Jobs' }
        @{ View='Backup and recovery'; From='Jobs'; Label='Copy target'; Path='backupRepositoryId'; To='Repositories'; Alternate='Scale-out repositories' }
        @{ View='Backup and recovery'; From='Backups'; Label='Created by'; Path='jobId'; To='Jobs' }
        @{ View='Backup and recovery'; From='Backups'; Label='Stored in'; Path='repositoryId'; To='Repositories'; Alternate='Scale-out repositories' }
        @{ View='Backup and recovery'; From='Backup objects'; Label='Belongs to'; Path='backupId'; To='Backups' }
        @{ View='Backup and recovery'; From='Restore points'; Label='Belongs to'; Path='backupId'; To='Backups' }
        @{ View='Backup and recovery'; From='Replicas'; Label='Created by'; Path='jobId'; To='Jobs' }
        @{ View='Backup and recovery'; From='Configuration backup'; Label='Configured target'; Path='backupRepositoryId'; To='Repositories'; Alternate='Scale-out repositories' }
        @{ View='Infrastructure and integrations'; From='Backup proxies'; Label='Runs on'; Path='server.hostId'; TargetNamePath='server.hostName'; To='Managed servers' }
        @{ View='Infrastructure and integrations'; From='Jobs'; Label='Configured backup proxy'; Path='storage.backupProxies.proxyIds[]'; To='Backup proxies' }
        @{ View='Infrastructure and integrations'; From='Jobs'; Label='Configured off-host proxy'; Path='storage.backupProxies.offHostSettings.proxyIds[]'; To='Backup proxies' }
        @{ View='Infrastructure and integrations'; From='Jobs'; Label='Configured replica source proxy'; Path='dataTransfer.sourceProxies.proxyIds[]'; To='Backup proxies' }
        @{ View='Infrastructure and integrations'; From='Jobs'; Label='Configured replica target proxy'; Path='dataTransfer.targetProxies.proxyIds[]'; To='Backup proxies' }
        @{ View='Infrastructure and integrations'; From='WAN accelerators'; Label='Runs on'; Path='server.hostId'; To='Managed servers' }
        @{ View='Infrastructure and integrations'; From='Repository state and capacity'; Label='Hosted by'; Path='hostId'; TargetNamePath='hostName'; To='Managed servers' }
        @{ View='Infrastructure and integrations'; From='Repositories'; Label='Hosted by'; Path='hostId'; To='Managed servers' }
        @{ View='Infrastructure and integrations'; From='Scale-out repositories'; Label='Performance extent'; Path='performanceTier.performanceExtents[].id'; To='Repositories' }
        @{ View='Infrastructure and integrations'; From='Scale-out repositories'; Label='Capacity extent'; Path='capacityTier.extents[].id'; To='Repositories' }
        @{ View='Infrastructure and integrations'; From='Scale-out repositories'; Label='Archive extent'; Path='archiveTier.extentId'; To='Repositories' }
        @{ View='Infrastructure and integrations'; From='Unstructured data sources'; Label='Host reference'; Path='hostId'; To='Managed servers' }
        @{ View='Infrastructure and integrations'; From='Microsoft Entra ID tenants'; Label='Cache repository'; Path='cacheRepositoryId'; To='Repositories'; Alternate='Scale-out repositories' }
        @{ View='Infrastructure and integrations'; From='Protected Linux computers'; Label='Member of'; Path='protectionGroups[].id'; To='Agent protection groups' }
    )
}

function Test-VbrTopologyId {
    param($Value)
    $Value -is [string] -and $Value -cmatch '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' -and $Value -ne [guid]::Empty.ToString()
}

function Add-VbrTopologySource {
    param($Snapshot, $Relationships, [string]$Section, $Records, [int]$Limit)
    $outgoing = @($Relationships | Where-Object From -EQ $Section)
    if (-not $outgoing.Count -and $Section -notin $Relationships.To -and $Section -notin $Relationships.Alternate) { return }
    $Snapshot[$Section] = @{
        Names = @{}; Edges = @{}; Types = @{}; BackupHosts = @{}
    }
    $entry = $Snapshot[$Section]
    foreach ($link in $outgoing) { $entry.Edges[$link.Path] = [collections.generic.List[object]]::new() }
    foreach ($record in $Records | Select-Object -First $Limit) {
        $id = Get-VbrEnvironmentField $record 'id'
        if (-not (Test-VbrTopologyId $id) -and $Section -ne 'Configuration backup') { continue }
        $name = Get-VbrEnvironmentDisplayValue $record 'name'
        if ($Section -eq 'Configuration backup') { $name = $Section; $id = $null }
        else {
            $entry.Names[$id] = $name
            $entry.Types[$id] = Get-VbrEnvironmentDisplayValue $record 'type'
            if ($Section -eq 'Managed servers') {
                $backupHost = Get-VbrEnvironmentField $record 'isBackupServer'
                if ($backupHost -is [bool]) { $entry.BackupHosts[$id] = $backupHost }
            }
        }
        foreach ($link in $outgoing) {
            $path = $link.Path.Split('[]', 2, [StringSplitOptions]::None)
            $references = Get-VbrEnvironmentField $record $path[0]
            if ($path.Count -eq 2) {
                if ($references -isnot [array]) { continue }
                $references = @($references | Select-Object -First 12 | ForEach-Object {
                    if ($path[1]) { Get-VbrEnvironmentField $_ $path[1].Substring(1) } else { $_ }
                })
            } elseif ($references -isnot [string]) { continue }
            $seen = [collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            foreach ($target in $references) {
                if ((Test-VbrTopologyId $target) -and $seen.Add($target)) {
                    $targetName = if ($link.TargetNamePath) { Get-VbrEnvironmentDisplayValue $record $link.TargetNamePath }
                    $entry.Edges[$link.Path].Add(@{ Source = $name; SourceId = $id; TargetId = $target; TargetName = $targetName })
                }
            }
        }
    }
}

function Format-VbrTopologyNode {
    param([string]$Name, [string]$Id)
    $encodedId = [Net.WebUtility]::HtmlEncode($Id)
    if (-not $Name -or $Name -eq '—') { return "<code>$encodedId</code>" }
    $encodedName = [Net.WebUtility]::HtmlEncode($Name)
    if (-not $Id) { return $encodedName }
    return "$encodedName<br><code>$encodedId</code>"
}

function ConvertTo-VbrTopologyHtml {
    param($Snapshot, $Relationships, [string]$Endpoint, [int]$Limit)
    $body = [Text.StringBuilder]::new()
    $viewNumber = 0
    foreach ($view in $Relationships | Group-Object View) {
        $viewNumber++
        $nodes = [Text.StringBuilder]::new()
        $detail = [Text.StringBuilder]::new()
        $y = 8
        [void]$body.AppendLine("<section><h2>$($view.Name)</h2>")
        foreach ($link in $view.Group) {
            if (-not $Snapshot.ContainsKey($link.From)) { continue }
            $edges = $Snapshot[$link.From].Edges[$link.Path]
            if (-not $edges.Count) { continue }
            $to = if ($link.Alternate) { 'Backup repositories' } else { $link.To }
            $count = $edges.Count
            $middle = $y + 34
            [void]$nodes.AppendLine(@"
<g><title>$($link.From) → $to — $($link.Label): $count</title>
<rect x="8" y="$y" width="252" height="46" rx="8"/><rect x="560" y="$y" width="252" height="46" rx="8"/>
<text class="node" x="134" y="$($y+28)">$($link.From)</text><text class="node" x="686" y="$($y+28)">$to</text>
<text x="410" y="$($y+21)">$($link.Label) · $count</text>
<path d="M266 $middle H553 m-7 -4 l7 4 -7 4"/></g>
"@)
            $y += 54
            [void]$detail.AppendLine("<details><summary>$($link.From) → ${to}: $($link.Label) ($count)</summary><table><thead><tr><th scope='col'>Source</th><th scope='col'>Referenced target</th></tr></thead><tbody>")
            foreach ($edge in $edges | Select-Object -First 12) {
                $name = $null
                $targets = @($link.To, $link.Alternate | Where-Object { $_ -and $Snapshot.ContainsKey($_) -and $Snapshot[$_].Names.ContainsKey($edge.TargetId) })
                if ($targets.Count -eq 1) { $name = $Snapshot[$targets[0]].Names[$edge.TargetId] }
                $note = if ($targets.Count -eq 0) { '<br><small>Not in displayed inventory</small>' } elseif ($targets.Count -gt 1) { '<br><small>Matches multiple inventory types</small>' }
                [void]$detail.AppendLine("<tr><td>$(Format-VbrTopologyNode $edge.Source $edge.SourceId)</td><td>$(Format-VbrTopologyNode $name $edge.TargetId)$note</td></tr>")
            }
            [void]$detail.AppendLine('</tbody></table></details>')
        }
        if ($y -eq 8) { [void]$body.AppendLine('<p>No relationships were visible in the collected rows for this view.</p></section>'); continue }
        [void]$body.AppendLine(@"
<div class="diagram" tabindex="0" role="region" aria-label="$($view.Name) diagram">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 $y" role="img" aria-labelledby="view-$viewNumber">
<title id="view-$viewNumber">$($view.Name) relationships. A text version follows.</title>$nodes</svg></div>
$detail</section>
"@)
    }
    return @"
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Environment Topology</title><style>
:root{color-scheme:light dark}body{font:1rem/1.5 system-ui,sans-serif;background:Canvas;color:CanvasText;margin:0}main{max-width:60rem;margin:auto;padding:1.5rem}h1{margin:0}p{max-width:78ch}section{margin-block:2rem}.diagram{overflow:auto}svg{display:block;width:100%;min-width:44rem;font:14px system-ui,sans-serif}svg rect{fill:ButtonFace;stroke:GrayText}svg text{fill:CanvasText;text-anchor:middle}svg .node{font-weight:650;fill:ButtonText}svg path{stroke:CanvasText;fill:none}details{padding:.55rem;border-bottom:1px solid GrayText}summary{cursor:pointer}table{width:100%;border-collapse:collapse}th,td{text-align:left;vertical-align:top;padding:.4rem;border-bottom:1px solid GrayText;overflow-wrap:anywhere}code{font-size:.85em}
</style></head><body><main><h1>Environment Topology</h1>
<p>Veeam Backup &amp; Replication relationships for <strong>$([Net.WebUtility]::HtmlEncode($Endpoint))</strong>.</p>
<p>Arrows point from the record containing a reference to the referenced resource. Numbers count distinct source–target references within the first $Limit rows per inventory source and first 12 IDs per list. Expand a relationship to see up to 12 examples.</p>
<p>Missing arrows do not prove a relationship is absent. See Environment Summary for collection status and complete source counts. These diagrams show configuration and inventory references, not network traffic or inferred dependencies.</p>
$body</main></body></html>
"@
}
