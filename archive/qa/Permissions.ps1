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
    $lines.Add('Registered REST assessment operations below are GET reads. 4033 makes a separate fresh TLS handshake to the configured HTTPS listener without sending HTTP requests or credentials. Backup Administrator is nevertheless a privileged, writable account role; a GET-only REST pack does not make that account read-only. Connections automatically validate access with the supplied approved identity; no profile or administrator opt-in is required.')
    $lines.Add('')
    $lines.Add('| Test | Evidence access | GET operations | Required visibility |')
    $lines.Add('| --- | --- | --- | --- |')
    foreach ($test in $permissions.Tests) {
        $operations = foreach ($id in $test.Operations) {
            $operation = $catalog.Operations | Where-Object Id -EQ $id
            if (-not $operation) { throw "Unregistered permission operation: $id" }
            "$id (``$($operation.Path)``)"
        }
        $access = if ($test.Operations.Count -eq 0) {
            if ($test.TestId -ceq 'MP.VBR.4032') { 'Connection metadata' } elseif ($test.TestId -ceq 'MP.VBR.4033') { 'TLS evidence' } else { 'Not collected (placeholder)' }
        } elseif ($test.Profile -ceq 'ComprehensiveAdministrator') { 'Privileged read' }
        else { 'Standard read' }
        $lines.Add("| $($test.TestId) | $access | $($operations -join '<br>') | $($test.Scope) |")
    }
    $lines.Add('')
    $lines.Add('The table labels describe required evidence access, not a connection profile or effective Veeam role. Connection discovery uses the same users/application inventories as 4030/4031 and records directly assigned roles for a unique matching identity. Missing or ambiguous matches leave roles unknown; group inheritance is not inferred. Denied or unavailable inventory is explicitly assumed reader, not a verified Backup Viewer assignment. Inventory access is not proof of access to every administrator endpoint; each assessment GET remains subject to server authorization, including analyzer access for Security Administrator identities.')
    $lines.Add('')
    $lines.Add('The read-only inventory helper uses '+($permissions.Inventory.Operations -join ', ')+'. It returns candidate IDs for manual scope approval, requires selected jobs for protected objects, and reports caps or incomplete collections explicitly. It does not grant roles, write configuration or start backups.')
    $lines.Add('')
    $lines.Add('The default Auto connection reads users for password authentication or applications for application authentication. A 403/404 assumes reader access; authentication, transport or malformed-envelope failures fail closed. Discovery is capped at 1,000 records and six pages; capped inventories leave assigned roles unknown. Auto permits independently authorized administrator evidence GETs; denied administrator GETs Investigate. Explicit OperationalReader sends no administrator-only requests. Explicit ComprehensiveAdministrator requires identity-inventory access. AllowAdministrator is deprecated. No credential fallback, merging, or privilege elevation occurs. Discovery and renewal may read full identity inventories or generate expected 403 audit events. Application inventory normally requires a separate Backup Administrator user connection. ServerInfo supplies server metadata, not role classification.')
    [IO.File]::WriteAllText((Join-Path $root 'docs/permissions.md'), (($lines -join "`n") + "`n"))
}
