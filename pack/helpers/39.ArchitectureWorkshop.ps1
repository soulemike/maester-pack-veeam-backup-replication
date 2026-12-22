function Get-VbrWorkshopBaseline {
    param($Report)
    # Historical objects, restore points and sessions remain on the evidence tabs.
    $sections = @('Jobs','Repositories','Scale-out repositories','Managed servers','Backup proxies',
        'WAN accelerators','Agent protection groups','Protected Linux computers','Unstructured data sources',
        'Microsoft Entra ID tenants','Configuration backup')
    $canonical = @{'Job states and targets'='Jobs'; 'Repository state and capacity'='Repositories'}
    $snapshot = $Report.Topology
    $nodes = [collections.generic.List[object]]::new()
    $edges = [collections.generic.List[object]]::new()
    $keys = @{}
    $observedKeys = @{}
    $edgeKeys = @{}
    $nodeById = @{}
    $truncated = $false
    foreach ($section in $sections) {
        $names = @{}
        $types = @{}
        # The state endpoints may be readable even if the corresponding inventory
        # endpoint is not. Merge only by ID; primary inventory names take precedence.
        foreach ($source in (@($canonical.Keys | Where-Object { $canonical[$_] -eq $section }) + @($section))) {
            if (-not $snapshot.ContainsKey($source)) { continue }
            foreach ($id in $snapshot[$source].Names.Keys) {
                $value = $snapshot[$source].Names[$id]
                if (-not $names.ContainsKey($id) -or ($value -and $value -ne '—')) { $names[$id] = $value }
                $type = $snapshot[$source].Types[$id]
                if ($type -and $type -ne '—') { $types[$id] = $type }
            }
        }
        foreach ($id in ($names.Keys | Sort-Object)) {
            if ($nodes.Count -ge 160) { $truncated = $true; break }
            $name = $names[$id]
            $node = @{id="b$($nodes.Count + 1)"; name=$(if ($name -and $name -ne '—') { $name } else { $id }); kind=$section; resourceType=$types[$id]; sourceId=$id; observed=$true}
            if ($section -eq 'Managed servers' -and $snapshot[$section].BackupHosts.ContainsKey($id)) { $node.isBackupServer = $snapshot[$section].BackupHosts[$id] }
            $nodes.Add($node)
            $nodeById[$node.id] = $node
            $keys["$section|$id"] = $node.id
            $observedKeys["$section|$id"] = $true
        }
    }
    foreach ($link in $Report.Relationships) {
        $from = if ($canonical.ContainsKey($link.From)) { $canonical[$link.From] } else { $link.From }
        if ($from -notin $sections -or $link.To -notin $sections -or -not $snapshot.ContainsKey($link.From)) { continue }
        foreach ($edge in $snapshot[$link.From].Edges[$link.Path]) {
            if ($edges.Count -ge 240) { $truncated = $true; break }
            $sourceKey = "$from|$($edge.SourceId)"
            if (-not $keys.ContainsKey($sourceKey) -and $from -eq 'Configuration backup') {
                if ($nodes.Count -ge 200) { $truncated = $true; continue }
                $node = @{id="b$($nodes.Count + 1)"; name=$from; kind=$from; sourceId=''; observed=$true}
                $nodes.Add($node)
                $keys[$sourceKey] = $node.id
            }
            if (-not $keys.ContainsKey($sourceKey)) { $truncated = $true; continue }
            $targets = @($link.To, $link.Alternate | Where-Object { $_ -and $observedKeys.ContainsKey("$_|$($edge.TargetId)") })
            $targetKind = if ($targets.Count -eq 1) { $targets[0] } elseif ($link.Alternate) { 'Backup repositories' } else { $link.To }
            $targetKey = "$targetKind|$($edge.TargetId)"
            if (-not $keys.ContainsKey($targetKey)) {
                if ($nodes.Count -ge 200) { $truncated = $true; continue }
                $name = if ($edge.TargetName -and $edge.TargetName -ne '—') { $edge.TargetName } else { $edge.TargetId }
                $node = @{id="b$($nodes.Count + 1)"; name=$name; kind=$targetKind; sourceId=$edge.TargetId; observed=$false}
                $nodes.Add($node)
                $keys[$targetKey] = $node.id
            }
            $edgeKey = "$($keys[$sourceKey])|$($keys[$targetKey])|$($link.Label)"
            if ($edgeKeys.ContainsKey($edgeKey)) { continue }
            $edgeKeys[$edgeKey] = $true
            $isCopy = $from -eq 'Jobs' -and ($link.Label -in @('Copy target','Copies from job') -or ($link.Label -eq 'Configured target' -and $nodeById[$keys[$sourceKey]].resourceType -in @('BackupCopy','LegacyBackupCopy','FileBackupCopy','EntraIDTenantBackupCopy')))
            $edges.Add(@{from=$keys[$sourceKey]; to=$keys[$targetKey]; label=$link.Label; flow=$(if ($isCopy) {'Backup copy'} elseif ($link.View -eq 'Backup and recovery') {'Protection'} else {'Infrastructure'})})
        }
    }
    # Match a draft to the exact snapshot, not a similarly named environment.
    $baseline = @{nodes=$nodes.ToArray(); edges=$edges.ToArray(); truncated=$truncated; endpoint=$Report.Endpoint; collectedAt=$Report.CollectedAt}
    $baseline
}

function ConvertTo-VbrWorkshopHtml {
    param([Parameter(Mandatory)]$Report)
    $assets = Join-Path $script:VbrPackRoot 'helpers/assets'
    $html = [IO.File]::ReadAllText((Join-Path $assets 'architecture-workshop.html'))
    $scriptText = [IO.File]::ReadAllText((Join-Path $assets 'architecture-workshop.js')).Replace("`r`n", "`n").Replace("`r", "`n")
    if ($scriptText -match '</script' -or [Text.Encoding]::UTF8.GetByteCount($scriptText) -gt 64KB) { throw 'VBR.InvalidWorkshopScript' }
    $hash = [Convert]::ToBase64String([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($scriptText)))
    $json = ConvertTo-Json -InputObject (Get-VbrWorkshopBaseline $Report) -Depth 8 -Compress
    $bytes = [Text.Encoding]::UTF8.GetBytes($json)
    $fingerprint = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
    # No environment or plan text is interpolated into markup or executable code.
    $html.Replace('__SCRIPT_HASH__', $hash).Replace('__FINGERPRINT__', $fingerprint).
        Replace('__BASELINE_BASE64__', [Convert]::ToBase64String($bytes)).Replace('__WORKSHOP_SCRIPT__', $scriptText)
}
