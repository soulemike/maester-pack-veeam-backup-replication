function Update-VbrPermissionMatrix {
    [CmdletBinding()]
    param()
    $root = Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) 'pack'
    $catalog = Get-Content (Join-Path $root 'catalog/endpoints.json') -Raw | ConvertFrom-Json
    $permissions = Get-Content (Join-Path $root 'catalog/permissions.json') -Raw | ConvertFrom-Json
    $lines = [Collections.Generic.List[string]]::new()
    $lines.Add('# Permission matrix')
    $lines.Add('')
    $lines.Add('Generated from `catalog/permissions.json` and `catalog/endpoints.json`. Public schema verification is not a live RBAC probe. Custom permission IDs and edition/visibility behavior remain unverified.')
    $lines.Add('')
    $lines.Add('All assessment operations below are GET reads. Backup Administrator is nevertheless a privileged, writable account role; a GET-only pack does not make that account read-only. Connections automatically validate access with the supplied approved identity; no profile or administrator opt-in is required.')
    $lines.Add('')
    $lines.Add('| Test | Profile | GET operations | Required visibility |')
    $lines.Add('| --- | --- | --- | --- |')
    foreach ($test in $permissions.Tests) {
        $operations = foreach ($id in $test.Operations) {
            $operation = $catalog.Operations | Where-Object Id -EQ $id
            if (-not $operation) { throw "Unregistered permission operation: $id" }
            "$id (``$($operation.Path)``)"
        }
        $lines.Add("| $($test.TestId) | $($test.Profile) | $($operations -join '<br>') | $($test.Scope) |")
    }
    $lines.Add('')
    $lines.Add('The table''s profiles describe evidence categories, not the connection''s actual Veeam role. VBR REST does not document current-effective-role introspection. Connection details mark the role unverified and record validated endpoint access instead. A successful serverInfo probe is not proof of access to every administrator endpoint; each assessment GET remains subject to server authorization, including analyzer access for Security Administrator identities.')
    $lines.Add('')
    $lines.Add('The read-only inventory helper uses '+($permissions.Inventory.Operations -join ', ')+'. It returns candidate IDs for manual scope approval, requires selected jobs for protected objects, and reports caps or incomplete collections explicitly. It does not grant roles, write configuration or start backups.')
    $lines.Add('')
    $lines.Add('The default Auto connection probes serverInfo and permits read-only attempts for administrator evidence; denied administrator GETs Investigate. Explicit OperationalReader remains a collection restriction and sends no administrator-only requests. Explicit ComprehensiveAdministrator requires serverInfo access. AllowAdministrator is deprecated. No credential fallback, merging, or privilege elevation occurs. Probe failures other than 403 fail closed; explicit OperationalReader is available when serverInfo probing is prohibited. Auto reader probes may generate expected 403 audit events.')
    [IO.File]::WriteAllText((Join-Path $root 'docs/permissions.md'), (($lines -join "`n") + "`n"))
}
