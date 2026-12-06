function Invoke-VbrIdentityReviewTests {
Describe 'Read-only identity review contracts (offline)' {
BeforeAll {
    $script:identityRoot=[IO.Path]::GetFullPath("$PSScriptRoot/../../../pack")
    function New-IdentityTestPack {
        New-Module -Name VbrOfflineIdentityReview -ScriptBlock {
            param($root)
            foreach ($file in @('00.Foundation','10.Transport','20.Capabilities','29.IdentityReview','30.Controls','35.Reporting','36.Presentation')) {
                . "$root/helpers/$file.ps1"
            }
            Export-ModuleMember -Function @() -Variable @() -Alias @()
        } -ArgumentList $script:identityRoot
    }
    $script:identityId='11111111-1111-1111-1111-111111111111'
    $script:roleId='22222222-2222-2222-2222-222222222222'
    $script:stamp='2026-12-01T13:00:00+01:00'
    function New-IdentityUser($name='Synthetic user') {
        @{ id=$script:identityId; name=$name; type='InternalUser'; roles=@(@{id=$script:roleId;name='Backup Viewer';isBuiltIn=$true}); isServiceAccount=$false; mfaEnabled=$true }
    }
    function New-IdentityApp($name='Synthetic application') {
        @{ id=$script:identityId; name=$name; clientId='urn:veeam:synthetic:client'; owner='Synthetic owner'; creationTime=$script:stamp
            roles=@(@{id=$script:roleId;name='Backup Viewer';isBuiltIn=$false}) }
    }
}
BeforeEach { $script:identityPack=New-IdentityTestPack }
AfterEach { Remove-Module $identityPack -ErrorAction SilentlyContinue }

It 'recognizes exactly four user/group types, UUID role identity, role names and typed flags' {
    foreach ($type in @('InternalUser','InternalGroup','ExternalUser','ExternalGroup')) {
        $user=New-IdentityUser; $user.type=$type
        $result=& $identityPack { param($u,$at) Test-VbrIdentityInventory @($u) Users $at } $user $stamp
        $result.Status | Should -Be 'Investigate'
        $result.Measured.Items[0].Type | Should -Be $type
        $result.Measured.Items[0].Invalid | Should -BeFalse
        $result.Measured.Items[0].Roles[0].Id | Should -Be $roleId
        $result.Measured.Items[0].Roles[0].Name | Should -Be 'Backup Viewer'
        $result.Measured.Items[0].IsServiceAccount | Should -BeFalse
        $result.Measured.Items[0].MfaEnabled | Should -BeTrue
    }
    foreach ($change in @('type','roles','roleId','roleName','service','mfa')) {
        $user=New-IdentityUser
        switch ($change) {
            type {$user.type='Unsupported'}
            roles {$user.roles=@()}
            roleId {$user.roles[0].id='not-a-uuid'}
            roleName {$user.roles[0].name=''}
            service {$user.isServiceAccount='false'}
            mfa {$user.mfaEnabled=1}
        }
        $verdict=& $identityPack { param($u,$at) Test-VbrIdentityInventory @($u) Users $at } $user $stamp
        $verdict.Measured.Items.Count | Should -Be 1
        $verdict.Measured.Items[0].Invalid | Should -BeTrue
        $verdict.Measured.Items[0].ItemStatus | Should -Be 'Investigate'
    }
}

It 'preserves all malformed, missing and duplicate user rows as Investigate without account enablement inference' {
    $first=New-IdentityUser; $first.accountEnabled=$true
    $duplicate=New-IdentityUser 'Duplicate name'; $duplicate.id=$identityId.ToUpperInvariant()
    $missing=New-IdentityUser 'Missing identity'; $missing.Remove('id')
    $malformed=New-IdentityUser 'Malformed identity'; $malformed.id='not-guid'; $malformed.Remove('mfaEnabled')
    $v=& $identityPack { param($items,$at) Test-VbrIdentityInventory $items Users $at } @($first,$duplicate,$missing,$malformed) $stamp
    $v.Status | Should -Be 'Investigate'
    $v.Measured.Count | Should -Be 4
    $v.Measured.Items.Count | Should -Be 4
    @($v.Measured.Items | Where-Object Duplicate).Count | Should -Be 2
    @($v.Measured.Items | Where-Object Invalid).Count | Should -Be 2
    @($v.Measured.Items | Where-Object { $_.ItemStatus -ne 'Investigate' }).Count | Should -Be 0
    $v.Measured.Items[0].PSObject.Properties.Name | Should -Not -Contain 'accountEnabled'
    $v.Measured.Items[3].MfaEnabled | Should -BeNullOrEmpty
}

It 'normalizes non-GUID client IDs, owner, optional secret dates in UTC and absent secret metadata without copying secret values' {
    $app=New-IdentityApp
    $app.secretDetails=@{ creationTime='2026-11-01T13:00:00+01:00'; expirationTime='2027-01-01T04:00:00-08:00'; secret='SYNTHETIC_RAW_SECRET' }
    $app.password='SYNTHETIC_RAW_PASSWORD'; $app.accessToken='SYNTHETIC_RAW_TOKEN'
    $app.description='SYNTHETIC_RAW_DESCRIPTION'; $app.note='SYNTHETIC_RAW_NOTE'
    $absent=New-IdentityApp 'No secret metadata'; $absent.id='33333333-3333-3333-3333-333333333333'
    $v=& $identityPack { param($items,$at) Test-VbrIdentityInventory $items Applications $at } @($app,$absent) $stamp
    $v.Status | Should -Be 'Investigate'
    $v.Measured.Items[0].Invalid | Should -BeFalse
    $v.Measured.Items[0].ClientId | Should -Be 'urn:veeam:synthetic:client'
    $v.Measured.Items[0].Owner | Should -Be 'Synthetic owner'
    $v.Measured.Items[0].SecretState | Should -Be 'Configured secret metadata'
    $v.Measured.Items[0].SecretExpiresOn.ToUniversalTime().ToString('o') | Should -Be '2027-01-01T12:00:00.0000000+00:00'
    $v.Measured.Items[1].SecretState | Should -Be 'No configured secret known from documented schema'
    $v.Measured.Items[1].SecretExpiresOn | Should -BeNullOrEmpty
    $json=ConvertTo-Json -InputObject $v -Depth 10
    $json | Should -Not -Match 'SYNTHETIC_RAW_SECRET|SYNTHETIC_RAW_PASSWORD|SYNTHETIC_RAW_TOKEN|SYNTHETIC_RAW_DESCRIPTION|SYNTHETIC_RAW_NOTE'
}

It 'retains malformed applications, wrong optional secret dates and duplicate IDs without a clean finding' {
    $first=New-IdentityApp
    $duplicate=New-IdentityApp 'Duplicate'; $duplicate.id=$identityId.ToUpperInvariant()
    $missing=New-IdentityApp 'Missing owner'; $missing.id='55555555-5555-5555-5555-555555555555'; $missing.Remove('owner')
    $wrong=New-IdentityApp 'Bad secret'; $wrong.id='44444444-4444-4444-4444-444444444444'; $wrong.secretDetails=@{creationTime='2026-12-01T00:00:00Z';expirationTime='2026-11-01T00:00:00Z'}
    $v=& $identityPack { param($items,$at) Test-VbrIdentityInventory $items Applications $at } @($first,$duplicate,$missing,$wrong) $stamp
    $v.Measured.Items.Count | Should -Be 4
    @($v.Measured.Items | Where-Object Duplicate).Count | Should -Be 2
    @($v.Measured.Items | Where-Object Invalid).Count | Should -Be 2
    $v.Measured.Items[3].SecretExpiresOn | Should -BeNullOrEmpty
    $v.Status | Should -Be 'Investigate'
}

It 'accepts up to 1000 review records but rejects 1001 before building a partial verdict' {
    $user=New-IdentityUser; $app=New-IdentityApp
    foreach ($kind in @('Users','Applications')) {
        $source=if ($kind -eq 'Users') {$user} else {$app}
        $thousand=[object[]]::new(1000); for ($i=0;$i -lt 1000;$i++) { $thousand[$i]=$source }
        $v=& $identityPack { param($items,$k,$at) Test-VbrIdentityInventory $items $k $at } $thousand $kind $stamp
        $v.Status | Should -Be 'Investigate'
        $v.Measured.Count | Should -Be 1000
        $v.Measured.Items.Count | Should -Be 1000
        $tooMany=[object[]]::new(1001); [array]::Copy($thousand,$tooMany,1000); $tooMany[1000]=$source
        { & $identityPack { param($items,$k,$at) Test-VbrIdentityInventory $items $k $at } $tooMany $kind $stamp } | Should -Throw 'VBR.CollectionLimit'
    }
}

It 'renders six-column escaped user and application tables for zero, one, 21 and 41 source rows' {
    foreach ($kind in @('Users','Applications')) {
        $control=if ($kind -eq 'Users') {'4030'} else {'4031'}
        foreach ($count in @(0,1,21,41)) {
            $items=[collections.generic.List[object]]::new()
            for ($i=0;$i -lt $count;$i++) {
                $item=if ($kind -eq 'Users') {New-IdentityUser "Row$i"} else {New-IdentityApp "Row$i"}
                $item.id=([guid]::NewGuid()).ToString('D'); $items.Add($item)
            }
            $markdown=& $identityPack { param($data,$k,$at,$c)
                $v=Test-VbrIdentityInventory $data $k $at
                ConvertTo-VbrIdentityReviewFinding $v $c
            } $items.ToArray() $kind $stamp $control
            $headers=@($markdown -split "`n" | Where-Object { $_ -like '| *' -and $_ -match ' \| Result \|$' -and $_ -match 'User/group|App / client ID' })
            $headers.Count | Should -Be ($(if ($count -gt 20) { [int][Math]::Ceiling($count / 20.0) } else { 1 }))
            $rows=@($markdown -split "`n" | Where-Object { $_ -match '^\| .*🔎 Investigate' })
            $rows.Count | Should -Be $count
            foreach ($line in $rows) { ([regex]::Matches($line,'(?<!\\)\|')).Count | Should -Be 7 }
            $markdown | Should -Match 'Required state'
            if ($count -eq 0) { $markdown | Should -Match 'Empty inventory is not a clean finding' }
        }
    }
}

It 'escapes hostile names, roles, client IDs and owners rather than generating active Markdown or HTML' {
    $attack='<img src=x onerror=alert(1)> [click](https://evil.example) domain\user | `code`'
    $user=New-IdentityUser $attack; $user.roles[0].name=$attack
    $app=New-IdentityApp $attack; $app.clientId=$attack; $app.owner=$attack; $app.roles[0].name=$attack
    foreach ($case in @(@('Users','4030',$user),@('Applications','4031',$app))) {
        $markdown=& $identityPack { param($row,$kind,$at,$control)
            ConvertTo-VbrIdentityReviewFinding (Test-VbrIdentityInventory @($row) $kind $at) $control
        } $case[2] $case[0] $stamp $case[1]
        $markdown | Should -Not -Match '<img|\[click\]\(https://evil|(?<!\\)\| `code`'
        $markdown | Should -Match '&lt;img'
        $markdown | Should -Match '\\\|'
        $rows=@($markdown -split "`n" | Where-Object { $_ -match '^\| .*🔎 Investigate' })
        $rows.Count | Should -Be 1
        ([regex]::Matches($rows[0],'(?<!\\)\|')).Count | Should -Be 7
    }
}

It 'whitelists current-run connector description without parsing JWTs or unknown fields and allows administrator password provenance' {
    $description=@{ Origin='https://vbr.example.net:9419/'; ServerName='vbr.example.net'; EndpointLabel='vbr.example.net:9419'
        ServerIdentity=$identityId; Principal='synthetic-admin'; Profile='ComprehensiveAdministrator';AccessMode='ComprehensiveAdministrator'
        AutomaticAccessDiscovery=$true;AdministratorReadsRestricted=$false;AccessValidation='IdentityInventoryReadValidated';AuthenticationMethod='Password'
        ApiRevision='1.3-rev3'; SupportsApiRevision3=$true; ConnectedAt=$stamp; ExpiresOn='2026-12-01T14:00:00+01:00'
        TransportSecurity='Verified'; token='SYNTHETIC_JWT_SECRET'; decodedJwt='SYNTHETIC_JWT_ROLE'; unknown='SYNTHETIC_UNKNOWN_FIELD' }
    $result=& $identityPack { param($d) Test-VbrRunAuthenticationReview $d } $description
    $result.Status | Should -Be 'Investigate'
    $result.Measured.AuthenticationMethod | Should -Be 'Password'
    $result.Measured.AutomaticAccessDiscovery | Should -BeTrue
    $result.Measured.AdministratorReadsRestricted | Should -BeFalse
    $result.Measured.AccessValidation | Should -Be 'IdentityInventoryReadValidated'
    $result.Measured.PSObject.Properties.Name | Should -Not -Contain 'Profile'
    $result.Measured.PSObject.Properties.Name | Should -Not -Contain 'AccessMode'
    $result.Measured.Origin | Should -Be 'https://vbr.example.net:9419'
    $result.Measured.Provenance | Should -Be 'Connector-recorded current run'
    $result.Reason | Should -Match 'identity inventory read access'
    $result.Reason | Should -Match 'do not verify effective Veeam role'
    $markdown=& $identityPack { param($v) ConvertTo-VbrIdentityReviewFinding $v '4032' } $result
    $markdown | Should -Match 'Password authentication can be legitimate'
    $markdown | Should -Match '(?m)^- Automatic access discovery: Yes\s*$'
    $markdown | Should -Match '(?m)^- Administrator reads restricted: No\s*$'
    $markdown | Should -Not -Match 'Requested restriction|Detected access mode|ComprehensiveAdministrator|OperationalReader|Unvalidated'
    (ConvertTo-Json -InputObject $result -Depth 8) + $markdown | Should -Not -Match 'SYNTHETIC_JWT_SECRET|SYNTHETIC_JWT_ROLE|SYNTHETIC_UNKNOWN_FIELD'
    $description.AuthenticationMethod='Application'; $description.Profile='OperationalReader'
    $appReview=& $identityPack { param($d) Test-VbrRunAuthenticationReview $d } $description
    $appReview.Measured.AuthenticationMethod | Should -Be 'Application'
    $description.AuthenticationMethod='Unknown'; $description.SupportsApiRevision3='true'; $description.Principal='bearer SYNTHETIC_JWT_SECRET'
    $untrusted=& $identityPack { param($d) Test-VbrRunAuthenticationReview $d } $description
    $untrusted.Measured.AuthenticationMethod | Should -BeNullOrEmpty
    $untrusted.Measured.SupportsApiRevision | Should -BeNullOrEmpty
    $untrusted.Measured.Principal | Should -BeNullOrEmpty
    $description.Remove('AutomaticAccessDiscovery')
    $description.Remove('AdministratorReadsRestricted')
    $missingFlags=& $identityPack { param($d) Test-VbrRunAuthenticationReview $d } $description
    $missingFlags.Measured.AutomaticAccessDiscovery | Should -BeNullOrEmpty
    $missingFlags.Measured.AdministratorReadsRestricted | Should -BeNullOrEmpty
}
It 'renders role and restriction evidence without leaking private mode aliases into 4032' {
    foreach($case in @(
        @{Auto=$true;Restricted=$false;Validation='IdentityInventoryReadValidated';Role='DirectAssignmentMatched'},
        @{Auto=$true;Restricted=$false;Validation='IdentityInventoryDenied';Role='AssumedReader'},
        @{Auto=$false;Restricted=$true;Validation='ExplicitReaderRestriction';Role='Unavailable'}
    )) {
        $description=@{Origin='https://vbr.example.net:9419/';Profile='OperationalReader';AccessMode='OperationalReader'
            AutomaticAccessDiscovery=$case.Auto;AdministratorReadsRestricted=$case.Restricted
            AccessValidation=$case.Validation;RoleValidation=$case.Role;AuthenticationMethod='Password'
            ApiRevision='1.3-rev3';TransportSecurity='Verified'}
        $verdict=& $identityPack {param($d) Test-VbrRunAuthenticationReview $d} $description
        $finding=& $identityPack {param($v) ConvertTo-VbrIdentityReviewFinding $v '4032'} $verdict
        $verdict.Measured.PSObject.Properties.Name | Should -Not -Contain 'Profile'
        $verdict.Measured.PSObject.Properties.Name | Should -Not -Contain 'AccessMode'
        $finding | Should -Match ('(?m)^- Automatic access discovery: '+$(if($case.Auto){'Yes'}else{'No'})+'\s*$')
        $finding | Should -Match ('(?m)^- Administrator reads restricted: '+$(if($case.Restricted){'Yes'}else{'No'})+'\s*$')
        $finding | Should -Not -Match 'Requested restriction|Detected access mode|ComprehensiveAdministrator|OperationalReader|Unvalidated'
    }
}
It 'copies direct assigned roles across description, public state and report boundaries' {
    & $identityPack {
        $role=[pscustomobject]@{Id='22222222-2222-2222-2222-222222222222';Name='Backup Viewer'}
        $session=@{Origin=[uri]'https://vbr.example.net:9419';ServerName='vbr.example.net';EndpointLabel='vbr.example.net:9419'
            ServerIdentity='Origin:https://vbr.example.net:9419/';Principal='user';Profile='Auto';AuthenticationMethod='Password'
            AccessMode='ComprehensiveAdministrator';AccessValidation='IdentityInventoryReadValidated';RoleValidation='DirectAssignmentMatched'
            AssignedRoles=@($role);MatchedIdentityId='11111111-1111-1111-1111-111111111111';RoleSource='ViewAllUsers'
            ApiRevision='1.3-rev2';TransportSecurity='Verified';ConnectedAt=[DateTimeOffset]::UtcNow;ExpiresOn=[DateTimeOffset]::UtcNow }
        $script:VbrSession=$session
        try {
            $description=Get-VbrConnectionDescription
            $verdict=Test-VbrRunAuthenticationReview $description
            $description.AutomaticAccessDiscovery | Should -BeTrue
            $description.AdministratorReadsRestricted | Should -BeFalse
            $description.PSObject.Properties.Name | Should -Not -Contain 'Profile'
            $description.PSObject.Properties.Name | Should -Not -Contain 'AccessMode'
            $description.AssignedRoles[0].Name='Changed externally'
            $verdict.Measured.AssignedRoles[0].Name='Changed report'
            $session.AssignedRoles[0].Name | Should -Be 'Backup Viewer'
            $description.AssignedRoles[0].Name | Should -Be 'Changed externally'
            $verdict.Measured.EffectiveRoleVerified | Should -BeFalse
        } finally { $script:VbrSession=$null }
    }
}
}
}
