# Identity review is read-only, advisory evidence. Never retain raw REST or credential objects.
function Get-VbrIdentityReviewText {
    param($Value, [int]$Maximum = 512)
    if ($Value -isnot [string] -or $Value.Length -gt $Maximum -or
        [string]::IsNullOrWhiteSpace($Value) -or $Value -match '[\p{Cc}\p{Cf}]' -or
        $Value -match '(?i)(?:bearer\s+|(?:password|secret|api[_-]?key|access[_-]?token)\s*[:=])') { return $null }
    return $Value.Trim()
}

function Get-VbrIdentityReviewRawField {
    param($Value, [string]$Name)
    if ($Value -is [collections.IDictionary]) { return ,$Value[$Name] }
    if ($null -ne $Value) {
        $property = $Value.PSObject.Properties[$Name]
        if ($property) { return ,$property.Value }
    }
    return $null
}

function Get-VbrIdentityReviewRoles {
    param($Value)
    if ($Value -isnot [array] -or $Value.Count -lt 1 -or $Value.Count -gt 50) { return $null }
    $roles = [collections.generic.List[object]]::new()
    foreach ($role in $Value) {
        $id = Get-VbrField $role @('id')
        $name = Get-VbrIdentityReviewText (Get-VbrField $role @('name'))
        $builtIn = Get-VbrField $role @('isBuiltIn')
        if (-not (Test-VbrGuid $id) -or -not $name -or ($null -ne $builtIn -and $builtIn -isnot [bool])) { return $null }
        $roles.Add([pscustomobject]@{ Id = ([guid]$id).ToString('D'); Name = $name
            IsBuiltIn = $(if ($builtIn -is [bool]) { $builtIn } else { $null }) })
    }
    return ,$roles.ToArray()
}

function Copy-VbrDirectAssignedRoles {
    param($Roles)
    $copy = [collections.generic.List[object]]::new()
    foreach ($role in @($Roles)) {
        $id = Get-VbrField $role @('Id')
        $name = Get-VbrIdentityReviewText (Get-VbrField $role @('Name'))
        if (-not (Test-VbrGuid $id) -or -not $name -or $copy.Count -ge 50) { return ,@() }
        $copy.Add([pscustomobject]@{ Id=([guid]$id).ToString('D'); Name=$name })
    }
    return ,$copy.ToArray()
}

function Test-VbrIdentityInventory {
    param([object[]]$Items, [ValidateSet('Users','Applications')][string]$Kind, $AcquiredAt)
    if ($Items.Count -gt 1000) { throw 'VBR.CollectionLimit' }
    $rows = [collections.generic.List[object]]::new()
    $seen = [collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $duplicates = [collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    for ($i = 0; $i -lt $Items.Count; $i++) {
        $source = $Items[$i]
        $rawId = Get-VbrField $source @('id')
        $id = if (Test-VbrGuid $rawId) { ([guid]$rawId).ToString('D') } else { $null }
        if ($id -and -not $seen.Add($id)) { $null = $duplicates.Add($id) }
        $name = Get-VbrIdentityReviewText (Get-VbrField $source @('name'))
        $rawRoles = Get-VbrIdentityReviewRawField $source 'roles'
        $roles = Get-VbrIdentityReviewRoles $rawRoles
        $valid = $null -ne $id -and $null -ne $name -and $null -ne $roles
        if ($Kind -eq 'Users') {
            $type = Get-VbrField $source @('type')
            $service = Get-VbrField $source @('isServiceAccount')
            $mfa = Get-VbrField $source @('mfaEnabled')
            $valid = $valid -and $type -is [string] -and $type -cin @('InternalUser','InternalGroup','ExternalUser','ExternalGroup') -and
                $service -is [bool] -and $mfa -is [bool]
            $rows.Add([pscustomobject]@{ Id=$id; Name=$name; Type=$(if ($type -is [string] -and $type -cin @('InternalUser','InternalGroup','ExternalUser','ExternalGroup')) { $type } else { $null })
                Roles=$(if ($null -ne $roles) { @($roles) } else { @() }); IsServiceAccount=$(if ($service -is [bool]) { $service } else { $null })
                MfaEnabled=$(if ($mfa -is [bool]) { $mfa } else { $null }); SourceIndex=$i; Invalid=[bool](-not $valid); Duplicate=$false; ItemStatus='Investigate' })
        } else {
            $client = Get-VbrIdentityReviewText (Get-VbrField $source @('clientId'))
            $owner = Get-VbrIdentityReviewText (Get-VbrField $source @('owner'))
            $created = Get-VbrTimestamp (Get-VbrField $source @('creationTime'))
            $valid = $valid -and $null -ne $client -and $null -ne $owner -and $null -ne $created
            $secret = Get-VbrField $source @('secretDetails')
            $secretState = 'Unknown'
            $expires = $null
            if ($valid -and $source -is [collections.IDictionary] -and -not $source.Contains('secretDetails')) {
                $secretState = 'No configured secret known from documented schema'
            } elseif ($valid -and $null -ne $secret) {
                $secretCreated = Get-VbrTimestamp (Get-VbrField $secret @('creationTime'))
                $expires = Get-VbrTimestamp (Get-VbrField $secret @('expirationTime'))
                if ($null -eq $secretCreated -or $null -eq $expires -or $expires -lt $secretCreated) { $valid = $false; $expires = $null }
                else { $secretState = 'Configured secret metadata' }
            } elseif ($null -ne $secret -or ($source -is [collections.IDictionary] -and $source.Contains('secretDetails'))) {
                $valid = $false
            }
            $rows.Add([pscustomobject]@{ Id=$id; ClientId=$client; Name=$name; Owner=$owner
                Roles=$(if ($null -ne $roles) { @($roles) } else { @() }); CreationTime=$created
                SecretExpiresOn=$expires; SecretState=$secretState; SourceIndex=$i; Invalid=[bool](-not $valid)
                Duplicate=$false; ItemStatus='Investigate' })
        }
    }
    foreach ($row in $rows) { if ($row.Id -and $duplicates.Contains($row.Id)) { $row.Duplicate = $true } }
    $stamp = Get-VbrTimestamp $AcquiredAt
    $reason = "Review Veeam-reported $Kind inventory and role assignments against approved access records; this advisory cannot certify identity, OS account state, or effective permissions."
    if ($null -eq $stamp) { $reason += ' Collection time is unknown.' }
    if (@($rows | Where-Object { $_.Invalid -or $_.Duplicate }).Count) { $reason += ' Invalid or duplicate normalized records require investigation; all normalized rows remain visible. Collection-integrity errors can prevent inventory collection.' }
    return (New-VbrVerdict Investigate $reason @() ([pscustomobject]@{ Kind=$Kind; Count=$Items.Count; Items=$rows.ToArray() }) $null $stamp)
}

function Test-VbrRunAuthenticationReview {
    param($Description)
    # The connector description is provenance, not a decoded token or a server-side audit.
    $origin = Get-VbrIdentityReviewText (Get-VbrField $Description @('Origin'))
    $uri = $null
    if ($origin -and [uri]::TryCreate($origin, [UriKind]::Absolute, [ref]$uri) -and
        $uri.Scheme -in @('https','http') -and -not $uri.UserInfo -and -not $uri.Query -and -not $uri.Fragment) {
        $origin = $uri.GetLeftPart([UriPartial]::Authority)
    } else { $origin = $null }
    $serverId = Get-VbrField $Description @('ServerIdentity')
    $revision = Get-VbrField $Description @('ApiRevision')
    $supports = Get-VbrField $Description @('SupportsApiRevision3')
    $connected = Get-VbrTimestamp (Get-VbrField $Description @('ConnectedAt'))
    $expiry = Get-VbrTimestamp (Get-VbrField $Description @('ExpiresOn'))
    $operationAccess = @{}
    $operationTimes = @{}
    $rawOperationAccess = Get-VbrField $Description @('AdminOperationAccess')
    $rawOperationTimes = Get-VbrField $Description @('AdminOperationValidatedAt')
    if ($rawOperationAccess -is [collections.IDictionary]) {
        foreach ($id in @($rawOperationAccess.Keys | Select-Object -First 100)) {
            if ($id -is [string] -and $id -cmatch '^[A-Za-z][A-Za-z0-9]{0,63}$' -and
                $rawOperationAccess[$id] -cin @('ReadValidated','ReadDenied','ReadUnavailable')) {
                $operationAccess[$id] = $rawOperationAccess[$id]
                if ($rawOperationTimes -is [collections.IDictionary]) { $operationTimes[$id] = Get-VbrTimestamp $rawOperationTimes[$id] }
            }
        }
    }
    $measured = [pscustomobject]@{
        Origin=$origin; ServerName=(Get-VbrIdentityReviewText (Get-VbrField $Description @('ServerName')))
        EndpointLabel=(Get-VbrIdentityReviewText (Get-VbrField $Description @('EndpointLabel')))
        ServerIdentity=$(if (Test-VbrGuid $serverId) { ([guid]$serverId).ToString('D') } else { $null })
        Principal=(Get-VbrIdentityReviewText (Get-VbrField $Description @('Principal')))
        AutomaticAccessDiscovery=$(if ((Get-VbrField $Description @('AutomaticAccessDiscovery')) -is [bool]) { Get-VbrField $Description @('AutomaticAccessDiscovery') } else { $null })
        AdministratorReadsRestricted=$(if ((Get-VbrField $Description @('AdministratorReadsRestricted')) -is [bool]) { Get-VbrField $Description @('AdministratorReadsRestricted') } else { $null })
        AccessValidation=$(if ((Get-VbrField $Description @('AccessValidation')) -cin @('IdentityInventoryReadValidated','IdentityInventoryDenied','IdentityInventoryUnavailable','ExplicitReaderRestriction','Unavailable')) { Get-VbrField $Description @('AccessValidation') } else { $null })
        RoleValidation=$(if ((Get-VbrField $Description @('RoleValidation')) -cin @('Unavailable','AssumedReader','InventoryIncomplete','DirectAssignmentMatched')) { Get-VbrField $Description @('RoleValidation') } else { $null })
        RoleSource=$(if ((Get-VbrField $Description @('RoleSource')) -cin @('ViewAllUsers','ViewAllApplications')) { Get-VbrField $Description @('RoleSource') } else { $null })
        MatchedIdentityId=$(if (Test-VbrGuid (Get-VbrField $Description @('MatchedIdentityId'))) { ([guid](Get-VbrField $Description @('MatchedIdentityId'))).ToString('D') } else { $null })
        AssignedRoles=$(if ((Get-VbrField $Description @('RoleValidation')) -ceq 'DirectAssignmentMatched') { Copy-VbrDirectAssignedRoles (Get-VbrField $Description @('AssignedRoles')) } else { @() })
        EffectiveRoleVerified=$false
        AccessValidatedAt=(Get-VbrTimestamp (Get-VbrField $Description @('AccessValidatedAt')))
        AdminOperationAccess=$operationAccess
        AdminOperationValidatedAt=$operationTimes
        AuthenticationMethod=$(if ($Description -and (Get-VbrField $Description @('AuthenticationMethod')) -cin @('Application','Password')) { Get-VbrField $Description @('AuthenticationMethod') } else { $null })
        ApiRevision=$(if ($revision -cin @('1.3-rev2','1.3-rev3')) { $revision } else { $null })
        SupportsApiRevision=$(if ($supports -is [bool]) { $supports } else { $null })
        ConnectedAt=$connected; ExpiresOn=$expiry
        TransportSecurity=$(if ((Get-VbrField $Description @('TransportSecurity')) -cin @('Verified','Plaintext','CertificateUnverified')) { Get-VbrField $Description @('TransportSecurity') } else { $null })
        Provenance='Connector-recorded current run'
    }
    return (New-VbrVerdict Investigate 'Review current-run authentication, identity inventory read access, direct role assignments if uniquely matched, and transport provenance. Endpoint access and direct assignments do not verify effective Veeam role or inherited group membership. An assumed reader is not a verified Backup Viewer. No token decoding or secret values are reported.' @() $measured)
}

function Format-VbrIdentityReviewText {
    param($Value)
    if ($Value -isnot [string] -or -not $Value) { return '_Unknown_' }
    $escaped = [Net.WebUtility]::HtmlEncode($Value)
    return [regex]::Replace($escaped, '([\\`*_{}\[\]()+.!|~\-:/])', '\$1')
}

function Format-VbrIdentityReviewTime {
    param($Value)
    if ($Value -isnot [DateTimeOffset]) { return '_Unknown_' }
    return $Value.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss', [cultureinfo]::InvariantCulture) + ' UTC'
}

function ConvertTo-VbrIdentityReviewFinding {
    param($Verdict, [ValidateSet('4030','4031','4032')][string]$Control)
    $lines = [collections.generic.List[string]]::new()
    $title = switch ($Control) { '4030' { 'VBR user and group access review' } '4031' { 'VBR application access review' } default { 'Current-run authentication provenance' } }
    $lines.Add('### ' + $title); $lines.Add('')
    $lines.Add('**Current state / Required state**'); $lines.Add('')
    $m = Get-VbrField $Verdict @('Measured')
    if ($Control -eq '4032') {
        $lines.Add('- Provenance: **Connector-recorded current run**; no extra API request or token decoding.')
        foreach ($entry in @(@('Origin','Endpoint'),@('ServerName','Server name'),@('EndpointLabel','Endpoint label'),@('ServerIdentity','Server identity'),@('Principal','Principal'),@('AccessValidation','Access validation'),@('RoleValidation','Veeam role validation'),@('RoleSource','Role source'),@('MatchedIdentityId','Matched identity ID'),@('AuthenticationMethod','Authentication method'),@('ApiRevision','API revision'),@('TransportSecurity','Transport security'))) {
            $lines.Add('- ' + $entry[1] + ': ' + (Format-VbrIdentityReviewText (Get-VbrField $m @($entry[0]))))
        }
        foreach ($entry in @(@('AutomaticAccessDiscovery','Automatic access discovery'),@('AdministratorReadsRestricted','Administrator reads restricted'))) {
            $value=Get-VbrField $m @($entry[0])
            $text=if($value -is [bool]){if($value){'Yes'}else{'No'}}else{'_Unknown_'}
            $lines.Add('- ' + $entry[1] + ': ' + $text)
        }
        foreach ($role in @(Get-VbrField $m @('AssignedRoles'))) {
            $id = if (Test-VbrGuid $role.Id) { ([guid]$role.Id).ToString('D') } else { 'unknown ID' }
            $lines.Add('- Direct assigned role: ' + (Format-VbrIdentityReviewText $role.Name) + ' (`' + $id + '`)')
        }
        $lines.Add('- Effective role verified: **No** (group membership and inherited permissions not resolved).')
        $supported = Get-VbrField $m @('SupportsApiRevision')
        $lines.Add('- Supports API rev3: ' + $(if ($supported -is [bool]) { Format-VbrFindingBoolean $supported } else { '_Unknown_' }))
        $lines.Add('- Connected at: ' + (Format-VbrIdentityReviewTime (Get-VbrField $m @('ConnectedAt'))))
        $lines.Add('- Access validated at: ' + (Format-VbrIdentityReviewTime (Get-VbrField $m @('AccessValidatedAt'))))
        $adminReads = Get-VbrField $m @('AdminOperationAccess')
        if ($adminReads -is [collections.IDictionary]) {
            foreach ($id in @($adminReads.Keys | Sort-Object)) {
                $times = Get-VbrField $m @('AdminOperationValidatedAt')
                $time = if ($times -is [collections.IDictionary]) { $times[$id] } else { $null }
                $lines.Add('- Administrator endpoint ' + (Format-VbrIdentityReviewText $id) + ': ' + (Format-VbrIdentityReviewText $adminReads[$id]) + '; GET access checked at: ' + (Format-VbrIdentityReviewTime $time))
            }
        }
        $lines.Add('- Token expiry (connector-recorded): ' + (Format-VbrIdentityReviewTime (Get-VbrField $m @('ExpiresOn'))))
        $lines.Add(''); $lines.Add('**Required state**'); $lines.Add('')
        $lines.Add('- Review endpoint, principal, detected access, direct assignments, method, token expiry and TLS against approved connector configuration; the effective Veeam role is not verified by this probe.')
        $lines.Add('- Prefer application authentication for reader automation. Password authentication can be legitimate for administrator-only user/application inventory GETs; applications cannot receive Backup Administrator.')
    } elseif ($null -eq $m -or (Get-VbrIdentityReviewRawField $m 'Items') -isnot [array]) {
        $lines.Add('- Inventory: **Not collected** (administrator permission, API revision, or collection may be unavailable).')
        $lines.Add(''); $lines.Add('**Required state**'); $lines.Add('')
        $lines.Add('- Collect the complete administrator-authorized inventory on a supported API revision, then review roles and ownership against approved access records.')
    } else {
        $users = $Control -eq '4030'
        $header = if ($users) { @('| User/group | Type | Roles | Service account | MFA | Result |','| --- | --- | --- | --- | --- | --- |') }
            else { @('| App / client ID | Owner | Roles | Created UTC | Secret expires UTC | Result |','| --- | --- | --- | --- | --- | --- |') }
        $guidance = if ($users) { '| **Required state** | Review identity type | Verify approved roles | Review service usage | Verify MFA applicability | — |' }
            else { '| **Required state** | Verify approved owner | Verify approved roles | Review creation time | Review secret expiry; no secret value assessed | — |' }
        foreach ($h in $header) { $lines.Add($h) }; $lines.Add($guidance)
        $count = 0
        foreach ($row in (Get-VbrIdentityReviewRawField $m 'Items')) {
            if ($null -eq $row) { continue }
            if ($count -eq 20) { $lines.Add(''); foreach ($h in $header) { $lines.Add($h) }; $lines.Add($guidance); $count = 0 }
            $id = Get-VbrField $row @('Id')
            $identity = (Format-VbrIdentityReviewText (Get-VbrField $row @('Name'))) + ' (' + $(if (Test-VbrGuid $id) { '`' + $id + '`' } else { 'invalid/missing ID; row ' + ((Get-VbrField $row @('SourceIndex')) + 1) }) + ')'
            $roles = @(Get-VbrField $row @('Roles'))
            $roleText = if ($roles.Count) { (@($roles | ForEach-Object { (Format-VbrIdentityReviewText $_.Name) + ' (`' + $_.Id + '`)' }) -join '; ') } else { '_Unknown or none; verify_' }
            $result = '🔎 Investigate'
            if (Get-VbrField $row @('Invalid')) { $result += ' (invalid fields)' }
            if (Get-VbrField $row @('Duplicate')) { $result += ' (duplicate ID)' }
            if ($users) {
                $cells = @($identity,(Format-VbrIdentityReviewText (Get-VbrField $row @('Type'))),$roleText,
                    (Format-VbrFindingBoolean (Get-VbrField $row @('IsServiceAccount'))),
                    (Format-VbrFindingBoolean (Get-VbrField $row @('MfaEnabled'))),$result)
            } else {
                $identity += '; client: ' + (Format-VbrIdentityReviewText (Get-VbrField $row @('ClientId')))
                $secretText = if ((Get-VbrField $row @('SecretState')) -eq 'No configured secret known from documented schema') { 'No configured secret known from documented schema' }
                    else { Format-VbrIdentityReviewTime (Get-VbrField $row @('SecretExpiresOn')) }
                $cells = @($identity,(Format-VbrIdentityReviewText (Get-VbrField $row @('Owner'))),$roleText,
                    (Format-VbrIdentityReviewTime (Get-VbrField $row @('CreationTime'))),$secretText,$result)
            }
            $lines.Add('| ' + ($cells -join ' | ') + ' |'); $count++
        }
        $lines.Add(''); $lines.Add('Returned ' + (Get-VbrField $m @('Count')) + ' inventory records; acquired: ' + (Format-VbrIdentityReviewTime (Get-VbrField $Verdict @('AcquiredAt'))) + '.')
        $lines.Add('Identity inventory is not OS-account validation, effective access attestation, or certification. Empty inventory is not a clean finding.')
    }
    $lines.Add(''); $lines.Add('**Explanation:** ' + (Format-VbrIdentityReviewText (Get-VbrField $Verdict @('Reason'))))
    return $lines -join "`n"
}
