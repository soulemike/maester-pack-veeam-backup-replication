function Invoke-VbrAutoAccessTests {
Describe 'Inventory-based automatic access detection (synthetic HTTP)' {
    BeforeAll {
        if (-not ('VbrAuthMockHttpHandler' -as [type])) { Add-Type -Path "$PSScriptRoot/../AuthMockHttp.cs" }
        $script:root=[IO.Path]::GetFullPath("$PSScriptRoot/../../../pack")
        $script:token='{"access_token":"SYNTHETIC_ACCESS","refresh_token":"SYNTHETIC_REFRESH","token_type":"bearer","expires_in":900}'
        $script:appToken='{"access_token":"SYNTHETIC_APP_ACCESS","token_type":"bearer","expires_in":900}'
        $script:info='{"vbrId":"11111111-1111-1111-1111-111111111111","buildVersion":"13.2.0.193","name":"backup.example.net"}'
        $script:jobs='{"data":[],"pagination":{"total":0,"count":0}}'
        $script:user='{"id":"22222222-2222-2222-2222-222222222222","name":"synthetic-user","type":"InternalUser","isServiceAccount":true,"mfaEnabled":false,"roles":[{"id":"33333333-3333-3333-3333-333333333333","name":"Backup Operator"}]}'
        $script:app='{"id":"22222222-2222-2222-2222-222222222222","name":"synthetic app","clientId":"synthetic-user","owner":"owner","creationTime":"2026-01-01T00:00:00Z","roles":[{"id":"33333333-3333-3333-3333-333333333333","name":"Backup Viewer"}]}'
        function New-AutoPack {
            New-Module -Name VbrAutoAccess -ScriptBlock {
                param($root)
                foreach($file in Get-ChildItem (Join-Path $root 'helpers') -Filter '*.ps1' -File | Sort-Object Name){. $file.FullName}
                . "$root/connectors/Vbr.ps1"
                function Set-MtConnectionState {param($Service,$Value,$Account,$Tenant) $script:state=$Value; $script:tenant=$Tenant}
                function Get-MtConnectionState {param($Service) $script:state}
                function Clear-MtConnectionState {param($Service) $script:state=$null}
                function Add-MtTestResultDetail {param([switch]$Investigate,[string]$Result) $script:notice=$Result}
                function New-VbrHttpClientHandler {param([switch]$SkipCertificateCheck) $script:handler}
                $script:handler=[VbrAuthMockHttpHandler]::new()
                $script:credential=[pscredential]::new('synthetic-user',(ConvertTo-SecureString 'SYNTHETIC_PASSWORD' -AsPlainText -Force))
                Export-ModuleMember -Function @() -Variable @() -Alias @()
            } -ArgumentList $script:root
        }
        function New-AutoPage([string]$Rows,[int]$Total,[int]$Count,[int]$Skip) {
            '{"data":['+$Rows+'],"pagination":{"total":'+$Total+',"count":'+$Count+',"skip":'+$Skip+'}}'
        }
    }
    BeforeEach { $script:pack=New-AutoPack }
    AfterEach {
        try { & $pack {
            if($script:VbrSession){$script:VbrSession.AccessToken=$null; if($script:VbrSession.ApplicationCredential){$script:VbrSession.ApplicationCredential.Password.Dispose()}; $script:VbrSession.Client.Dispose(); $script:VbrSession=$null}
            $script:credential.Password.Dispose()
        } } finally { Remove-Module $pack -ErrorAction SilentlyContinue }
    }
    It 'finds a single direct user assignment without asserting effective role or retaining inventory' {
        $page=New-AutoPage $user 1 1 0
        & $pack {param($token,$page,$info)
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(200,$page); $script:handler.Enqueue(200,$info)
            Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential
            $d=Get-VbrConnectionDescription
            $d.AutomaticAccessDiscovery | Should -BeTrue
            $d.AdministratorReadsRestricted | Should -BeFalse
            $d.PSObject.Properties.Name | Should -Not -Contain 'Profile'
            $d.PSObject.Properties.Name | Should -Not -Contain 'AccessMode'
            @($script:state.Keys) | Should -Not -Contain 'Profile'
            @($script:state.Keys) | Should -Not -Contain 'AccessMode'
            $script:tenant | Should -Not -Match 'ComprehensiveAdministrator|OperationalReader|Unvalidated'
            $d.AccessValidation | Should -Be 'IdentityInventoryReadValidated'
            $d.RoleValidation | Should -Be 'DirectAssignmentMatched'
            $d.RoleSource | Should -Be 'ViewAllUsers'
            $d.MatchedIdentityId | Should -Be '22222222-2222-2222-2222-222222222222'
            $d.AssignedRoles[0].Name | Should -Be 'Backup Operator'
            $script:tenant | Should -Match 'direct assigned roles: Backup Operator; effective role unverified'
            $d.AssignedRoles[0].Name='Externally mutated'
            $script:state.AssignedRoles[0].Name='State mutated'
            $script:VbrSession.AssignedRoles[0].Name | Should -Be 'Backup Operator'
            $script:handler.Requests[1].Path | Should -Be '/api/v1/security/users?limit=200&skip=0'
            $script:handler.Requests[2].Path | Should -Be '/api/v1/serverInfo'
            $serialized=ConvertTo-Json -InputObject @{State=@{ AssignedRoles=$script:state.AssignedRoles; MatchedIdentityId=$script:state.MatchedIdentityId }; Description=$d; Tenant=$script:tenant} -Depth 6
            $serialized | Should -Not -Match 'SYNTHETIC_PASSWORD|secretDetails|isServiceAccount|mfaEnabled'
            $v=Test-VbrRunAuthenticationReview $d
            $v.Measured.EffectiveRoleVerified | Should -BeFalse
            (ConvertTo-VbrIdentityReviewFinding $v '4032') | Should -Match 'inherited permissions not resolved'
        } $token $page $info
    }
    It 'uses rev3 application clientId exact matching and does not claim Backup Administrator' {
        $page=New-AutoPage $app 1 1 0
        & $pack {param($token,$page,$info)
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(200,$page); $script:handler.Enqueue(200,$info)
            Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential -AuthenticationMethod Application
            $d=Get-VbrConnectionDescription
            $d.RoleValidation | Should -Be 'DirectAssignmentMatched'
            $d.AssignedRoles[0].Name | Should -Be 'Backup Viewer'
            $script:handler.Requests[1].Path | Should -Be '/api/v1/security/applications?limit=200&skip=0'
            $script:handler.Requests[1].ApiVersion | Should -Be '1.3-rev3'
        } $appToken $page $info
    }
    It 'summarizes a direct Backup Administrator assignment without printing the private profile alias' {
        $page=New-AutoPage ($user.Replace('Backup Operator','Backup Administrator')) 1 1 0
        & $pack {param($token,$page,$info)
            $script:handler.Enqueue(200,$token);$script:handler.Enqueue(200,$page);$script:handler.Enqueue(200,$info)
            Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential
            $script:tenant | Should -Match 'direct assigned roles: Backup Administrator; effective role unverified'
            $script:tenant | Should -Not -Match 'ComprehensiveAdministrator|OperationalReader|Unvalidated'
            (Get-VbrConnectionDescription).AutomaticAccessDiscovery | Should -BeTrue
        } $token $page $info
    }
    It 'assumes reader for denied or unavailable application inventories without claiming a role' {
        foreach($status in @(403,404)) {
            & $pack {param($token,$status,$jobs)
                $script:handler=[VbrAuthMockHttpHandler]::new()
                $script:handler.Enqueue(200,$token); $script:handler.Enqueue($status,'PRIVATE')
                $script:handler.Enqueue(200,$jobs)
                Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential -AuthenticationMethod Application
                $d=Get-VbrConnectionDescription
                $d.AutomaticAccessDiscovery | Should -BeTrue
                $d.AdministratorReadsRestricted | Should -BeFalse
                $d.RoleValidation | Should -Be 'AssumedReader'
                $d.AssignedRoles.Count | Should -Be 0
                $d.RoleSource | Should -Be 'ViewAllApplications'
                $d.AdminOperationAccess.ViewAllApplications | Should -Be $(if($status -eq 403){'ReadDenied'}else{'ReadUnavailable'})
                (Test-VbrRunAuthenticationReview $d).Measured.AdminOperationAccess.ViewAllApplications | Should -Be $d.AdminOperationAccess.ViewAllApplications
                $d.VbrId | Should -BeNullOrEmpty
                $script:handler.Requests[1].ApiVersion | Should -Be '1.3-rev3'
                $script:handler.Requests.Count | Should -Be 3
                $script:handler.Requests[2].Path | Should -Be '/api/v1/jobs?limit=200&skip=0'
            } $appToken $status $jobs
        }
    }
    It 'assumes reader on 403/404, but independently permits other admin GETs in Auto' {
        foreach($status in @(403,404)) {
            & $pack {param($token,$jobs,$status)
                $script:handler=[VbrAuthMockHttpHandler]::new()
                $script:handler.Enqueue(200,$token); $script:handler.Enqueue($status,'SYNTHETIC_PRIVATE_ERROR')
                $script:handler.Enqueue(200,$jobs)
                Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential
                $d=Get-VbrConnectionDescription
                $d.AccessValidation | Should -Be $(if($status -eq 403){'IdentityInventoryDenied'}else{'IdentityInventoryUnavailable'})
                $d.RoleValidation | Should -Be 'AssumedReader'
                $script:tenant | Should -Match 'assumed reader \(not verified Backup Viewer\)'
                $script:tenant | Should -Not -Match 'ComprehensiveAdministrator|OperationalReader|Unvalidated'
                $d.AutomaticAccessDiscovery | Should -BeTrue
                $d.AdministratorReadsRestricted | Should -BeFalse
                $d.AdminOperationAccess.ViewAllUsers | Should -Be $(if($status -eq 403){'ReadDenied'}else{'ReadUnavailable'})
                (Test-VbrRunAuthenticationReview $d).Measured.AdminOperationAccess.ViewAllUsers | Should -Be $d.AdminOperationAccess.ViewAllUsers
                $d.VbrId | Should -BeNullOrEmpty
                $script:handler.Requests.Count | Should -Be 3
                $script:handler.Requests[2].Path | Should -Be '/api/v1/jobs?limit=200&skip=0'
                $script:handler.Enqueue(200,$jobs)
                (Invoke-VbrRestRequest ViewAllUsers).Complete | Should -BeTrue
                (Get-VbrConnectionDescription).AdminOperationAccess.ViewAllUsers | Should -Be 'ReadValidated'
                $script:handler.Enqueue(403,'SYNTHETIC_PRIVATE_ERROR')
                {Invoke-VbrRestRequest GetServerInfo} | Should -Throw 'VBR.AdminOperationDenied'
            } $token $jobs $status
        }
    }
    It 'skips all administrator probes in explicit reader; explicit admin rejects denied inventory' {
        & $pack {param($token,$jobs)
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(200,$jobs)
            Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential -Profile OperationalReader
            $d=Get-VbrConnectionDescription
            $d.AutomaticAccessDiscovery | Should -BeFalse
            $d.AdministratorReadsRestricted | Should -BeTrue
            $d.AccessValidation | Should -Be 'ExplicitReaderRestriction'
            $script:tenant | Should -Match 'administrator evidence restricted'
            $script:tenant | Should -Not -Match 'ComprehensiveAdministrator|OperationalReader|Unvalidated'
            $script:handler.Requests.Count | Should -Be 2
            $script:handler.Requests[1].Path | Should -Be '/api/v1/jobs?limit=200&skip=0'
            {Invoke-VbrRestRequest ViewAllUsers} | Should -Throw 'VBR.AdminProfileRequired'
        } $token $jobs
        & $pack {param($token)
            $script:handler=[VbrAuthMockHttpHandler]::new()
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(403,'SYNTHETIC_PRIVATE_ERROR')
            {Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential -Profile ComprehensiveAdministrator} | Should -Throw 'VBR.ConnectionFailed'
            $script:handler.Requests.Count | Should -Be 2
        } $token
    }
    It 'canonicalizes mixed-case legacy restrictions without displaying profile labels' {
        & $pack {param($token,$jobs)
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(200,$jobs)
            Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential -Profile operationalreader
            $d=Get-VbrConnectionDescription
            $d.AutomaticAccessDiscovery | Should -BeFalse
            $d.AdministratorReadsRestricted | Should -BeTrue
            $script:tenant | Should -Match 'administrator evidence restricted'
            $script:tenant | Should -Not -Match 'OperationalReader|ComprehensiveAdministrator'
            {Invoke-VbrRestRequest ViewAllUsers} | Should -Throw 'VBR.AdminProfileRequired'
            $script:handler.Requests.Count | Should -Be 2
        } $token $jobs
        & $pack {param($token,$jobs)
            $script:handler=[VbrAuthMockHttpHandler]::new()
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(403,'SYNTHETIC_PRIVATE_ERROR'); $script:handler.Enqueue(200,$jobs)
            Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential -Profile aUtO
            (Get-VbrConnectionDescription).AutomaticAccessDiscovery | Should -BeTrue
            $script:handler.Enqueue(403,'SYNTHETIC_PRIVATE_ERROR')
            {Invoke-VbrRestRequest ViewAllUsers} | Should -Throw 'VBR.AdminOperationDenied'
        } $token $jobs
    }
    It 'fails closed on malformed envelopes, 401, 429, 5xx, duplicate IDs and bad paging' {
        foreach($scenario in @(
            @{Status=200;Body='{}'}, @{Status=200;Body='{"data":{},"pagination":{}}'},
            @{Status=200;Body='{"data":[],"pagination":{"total":1,"count":0}}'},
            @{Status=200;Body='{"data":[{"id":"a"},{"id":"a"}],"pagination":{"total":2,"count":2}}'},
            @{Status=401;Body='PRIVATE'}, @{Status=429;Body='PRIVATE'}, @{Status=503;Body='PRIVATE'}
        )) {
            & $pack {param($token,$scenario)
                $script:handler=[VbrAuthMockHttpHandler]::new()
                $script:handler.Enqueue(200,$token); $script:handler.Enqueue($scenario.Status,$scenario.Body)
                {Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential} | Should -Throw 'VBR.ConnectionFailed'
                $script:VbrSession | Should -BeNullOrEmpty
                $script:handler.Disposed | Should -BeTrue
            } $token $scenario
        }
        & $pack {param($token)
            $script:handler=[VbrAuthMockHttpHandler]::new()
            $script:handler.Enqueue(200,$token); $script:handler.EnqueueOversizeResponse()
            {Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential} | Should -Throw 'VBR.ConnectionFailed'
            $script:handler.Disposed | Should -BeTrue
        } $token
    }
    It 'marks over-cap inventory incomplete without matching, and rejects changed pagination totals' {
        & $pack {param($token,$info,$user)
            $script:handler.Enqueue(200,$token)
            $script:handler.Enqueue(200,('{"data":['+$user+'],"pagination":{"total":1001,"count":1,"skip":0}}'))
            $script:handler.Enqueue(200,$info)
            Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential
            (Get-VbrConnectionDescription).RoleValidation | Should -Be 'InventoryIncomplete'
            (Get-VbrConnectionDescription).MatchedIdentityId | Should -BeNullOrEmpty
            $script:handler.Requests.Count | Should -Be 3
        } $token $info $user
        & $pack {param($token,$user)
            $script:handler=[VbrAuthMockHttpHandler]::new()
            $script:handler.Enqueue(200,$token)
            $script:handler.Enqueue(200,('{"data":['+$user+'],"pagination":{"total":2,"count":1,"skip":0}}'))
            $script:handler.Enqueue(200,'{"data":[],"pagination":{"total":1,"count":0,"skip":1}}')
            {Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential} | Should -Throw 'VBR.ConnectionFailed'
        } $token $user
    }
    It 'fails closed when a later inventory page becomes denied or unavailable' {
        foreach($status in @(403,404)) {
            $first=New-AutoPage $user 2 1 0
            & $pack {param($token,$first,$status)
                $script:handler=[VbrAuthMockHttpHandler]::new()
                $script:handler.Enqueue(200,$token); $script:handler.Enqueue(200,$first)
                $script:handler.Enqueue($status,'SYNTHETIC_PRIVATE_ERROR')
                {Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential} | Should -Throw 'VBR.ConnectionFailed'
                $script:VbrSession | Should -BeNullOrEmpty
                $script:state | Should -BeNullOrEmpty
                $script:handler.Disposed | Should -BeTrue
                $script:handler.Requests.Count | Should -Be 3
            } $token $first $status
        }
    }
    It 'revalidates an assumed reader during an in-request token renewal without an admin metadata probe' {
        & $pack {param($token,$jobs)
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(403,'SYNTHETIC_PRIVATE_ERROR')
            $script:handler.Enqueue(200,$jobs)
            Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential
            $oldGeneration=$script:VbrSession.AccessGeneration
            $script:VbrSession.ExpiresOn=[DateTimeOffset]::UtcNow.AddSeconds(-1)
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(403,'SYNTHETIC_PRIVATE_ERROR')
            $script:handler.Enqueue(200,$jobs)
            (Invoke-VbrRestRequest GetAllJobs).Complete | Should -BeTrue
            $script:VbrSession.AccessGeneration | Should -Not -Be $oldGeneration
            $script:state.RoleValidation | Should -Be 'AssumedReader'
            $script:state.AutomaticAccessDiscovery | Should -BeTrue
            $script:state.AdministratorReadsRestricted | Should -BeFalse
            $script:handler.Requests.Count | Should -Be 6
            @($script:handler.Requests | Where-Object Path -EQ '/api/v1/serverInfo').Count | Should -Be 0
        } $token $jobs
    }
    It 'stops after six progressing pages without claiming direct assignments' {
        & $pack {param($token,$user,$info)
            $script:handler.Enqueue(200,$token)
            for($i=0;$i -lt 6;$i++) {
                $id=([guid]::NewGuid()).ToString('D')
                $row=$user.Replace('22222222-2222-2222-2222-222222222222',$id)
                $script:handler.Enqueue(200,('{"data":['+$row+'],"pagination":{"total":7,"count":1,"skip":'+$i+'}}'))
            }
            $script:handler.Enqueue(200,$info)
            Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential
            (Get-VbrConnectionDescription).RoleValidation | Should -Be 'InventoryIncomplete'
            (Get-VbrConnectionDescription).AssignedRoles.Count | Should -Be 0
            $script:handler.Requests.Count | Should -Be 8
        } $token $user $info
    }
    It 'does not match groups, ambiguous names, malformed direct roles or whitespace-altered names' {
        foreach($rows in @(
            ($user -replace 'InternalUser','InternalGroup'),
            ($user+','+($user -replace '22222222-2222-2222-2222-222222222222','44444444-4444-4444-4444-444444444444')),
            ($user+','+(($user -replace '22222222-2222-2222-2222-222222222222','44444444-4444-4444-4444-444444444444') -replace 'InternalUser','UnknownUserType')),
            ($user -replace 'Backup Operator','secret:bad'),
            ($user -replace 'synthetic-user',' synthetic-user ')
        )) {
            $count= if($rows.Contains('},{')){2}else{1}
            $page=New-AutoPage $rows $count $count 0
            & $pack {param($token,$page,$info)
                $script:handler=[VbrAuthMockHttpHandler]::new()
                $script:handler.Enqueue(200,$token); $script:handler.Enqueue(200,$page); $script:handler.Enqueue(200,$info)
                Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential
                (Get-VbrConnectionDescription).RoleValidation | Should -Be 'Unavailable'
                (Get-VbrConnectionDescription).AssignedRoles.Count | Should -Be 0
            } $token $page $info
        }
    }
    It 'requires the previously observed GUID on renewal even when inventory becomes denied' {
        $page=New-AutoPage $user 1 1 0
        & $pack {param($token,$page,$info)
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(200,$page); $script:handler.Enqueue(200,$info)
            Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(403,'PRIVATE'); $script:handler.Enqueue(404,'PRIVATE')
            {Update-VbrConnection} | Should -Throw 'VBR.RenewalFailed'
            $script:state.AccessValidation | Should -Be 'Unavailable'
            $script:state.AutomaticAccessDiscovery | Should -BeTrue
            $script:state.AdministratorReadsRestricted | Should -BeFalse
            $script:state.RoleValidation | Should -Be 'Unavailable'
            $script:state.AssignedRoles.Count | Should -Be 0
            $script:VbrSession.ServerIdentity | Should -Be '11111111-1111-1111-1111-111111111111'
        } $token $page $info
    }
    It 'invalidates published capability and direct roles when in-flight expired-token renewal cannot confirm server identity' {
        $page=New-AutoPage $user 1 1 0
        foreach($failure in @(
            @{Status=200;Body='{"vbrId":"99999999-9999-9999-9999-999999999999","buildVersion":"13.2.0.193"}'},
            @{Status=403;Body='PRIVATE'}, @{Status=500;Body='PRIVATE'}
        )) {
            & $pack {param($token,$page,$info,$failure)
                $script:handler=[VbrAuthMockHttpHandler]::new()
                $script:handler.Enqueue(200,$token); $script:handler.Enqueue(200,$page); $script:handler.Enqueue(200,$info)
                Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential
                $script:VbrSession.RoleValidation | Should -Be 'DirectAssignmentMatched'
                $originalId=$script:VbrSession.ServerIdentity
                $script:VbrSession.ExpiresOn=[DateTimeOffset]::UtcNow.AddSeconds(-1)
                $script:handler.Enqueue(200,$token); $script:handler.Enqueue(200,$page)
                $script:handler.Enqueue($failure.Status,$failure.Body)
                {Invoke-VbrRestRequest GetAllJobs} | Should -Throw
                $script:handler.Requests.Count | Should -Be 6
                $script:handler.Requests[4].Path | Should -Be '/api/v1/security/users?limit=200&skip=0'
                $script:handler.Requests[5].Path | Should -Be '/api/v1/serverInfo'
                $script:VbrSession.ServerIdentity | Should -Be $originalId
                $script:VbrSession.AccessMode | Should -Be 'Unvalidated'
                $script:VbrSession.AccessValidation | Should -Be 'Unavailable'
                $script:VbrSession.RoleValidation | Should -Be 'Unavailable'
                $script:VbrSession.RoleSource | Should -BeNullOrEmpty
                $script:VbrSession.MatchedIdentityId | Should -BeNullOrEmpty
                $script:VbrSession.AssignedRoles.Count | Should -Be 0
                $script:VbrSession.AdminOperationAccess.Count | Should -Be 0
                $script:state.AccessValidation | Should -Be 'Unavailable'
                $script:state.AutomaticAccessDiscovery | Should -BeTrue
                $script:state.AdministratorReadsRestricted | Should -BeFalse
                $script:state.AccessValidation | Should -Be 'Unavailable'
                $script:state.RoleValidation | Should -Be 'Unavailable'
                $script:state.AssignedRoles.Count | Should -Be 0
                {Invoke-VbrRestRequest GetAllJobs} | Should -Throw 'VBR.AccessValidationFailed'
                $script:handler.Requests.Count | Should -Be 6
            } $token $page $info $failure
        }
    }
    It 'fails closed when server metadata is malformed despite inventory success' {
        $page=New-AutoPage $user 1 1 0
        foreach($body in @('{}','{"vbrId":"not-a-guid","buildVersion":"13.2.0.193"}','{"vbrId":"11111111-1111-1111-1111-111111111111"}')) {
            & $pack {param($token,$page,$body)
                $script:handler=[VbrAuthMockHttpHandler]::new()
                $script:handler.Enqueue(200,$token); $script:handler.Enqueue(200,$page); $script:handler.Enqueue(200,$body)
                {Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential} | Should -Throw 'VBR.ConnectionFailed'
            } $token $page $body
        }
    }
    It 'clears direct roles after a valid downgrade on renewal and rejects a changed installation GUID' {
        $page=New-AutoPage $user 1 1 0
        & $pack {param($token,$page,$info,$jobs)
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(200,$page); $script:handler.Enqueue(200,$info)
            Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(403,'PRIVATE'); $script:handler.Enqueue(200,$info); $script:handler.Enqueue(200,$jobs)
            Update-VbrConnection
            $d=Get-VbrConnectionDescription
            $d.RoleValidation | Should -Be 'AssumedReader'
            $d.MatchedIdentityId | Should -BeNullOrEmpty
            $d.AssignedRoles.Count | Should -Be 0
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(200,$page)
            $script:handler.Enqueue(200,'{"vbrId":"99999999-9999-9999-9999-999999999999","buildVersion":"13.2.0.193"}')
            {Update-VbrConnection} | Should -Throw 'VBR.RenewalFailed'
            $script:VbrSession.ServerIdentity | Should -Be '11111111-1111-1111-1111-111111111111'
            $script:state.RoleValidation | Should -Be 'Unavailable'
        } $token $page $info $jobs
    }
    It 'recomputes the scoped cache generation after a page-zero 401 renewal' {
        $page=New-AutoPage $user 1 1 0
        & $pack {param($token,$page,$info,$jobs)
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(200,$page); $script:handler.Enqueue(200,$info)
            Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential
            $oldGeneration=$script:VbrSession.AccessGeneration
            $script:handler.Enqueue(401,'PRIVATE'); $script:handler.Enqueue(200,$token)
            $script:handler.Enqueue(200,$page); $script:handler.Enqueue(200,$info); $script:handler.Enqueue(200,$jobs)
            function Invoke-Maester {param($Pack,$SkipBuiltIn,$TestId,$NonInteractive,$DisableTelemetry,$SkipVersionCheck,$PassThru,$Config,$OutputFolder)
                (Invoke-VbrRestRequest GetAllJobs).CacheHit | Should -BeFalse
                (Invoke-VbrRestRequest GetAllJobs).CacheHit | Should -BeTrue
                @($script:VbrScope.Entries.Keys)[0] | Should -Match ([regex]::Escape($script:VbrSession.AccessGeneration))
            }
            Invoke-VbrScopedAssessment
            $script:VbrSession.AccessGeneration | Should -Not -Be $oldGeneration
            $script:handler.Requests.Count | Should -Be 8
        } $token $page $info $jobs
    }
    It 'rejects a 401 on later job pages rather than combining authorization generations' {
        $page=New-AutoPage $user 1 1 0
        & $pack {param($token,$page,$info)
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(200,$page); $script:handler.Enqueue(200,$info)
            Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential
            $first='{"data":[{"id":"11111111-1111-1111-1111-111111111111","type":"VSphereBackup"}],"pagination":{"total":2,"count":1,"skip":0}}'
            $script:handler.Enqueue(200,$first); $script:handler.Enqueue(401,'PRIVATE')
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(200,$page); $script:handler.Enqueue(200,$info)
            function Invoke-Maester {param($Pack,$SkipBuiltIn,$TestId,$NonInteractive,$DisableTelemetry,$SkipVersionCheck,$PassThru,$Config,$OutputFolder)
                {Invoke-VbrRestRequest GetAllJobs} | Should -Throw 'VBR.AuthorizationChangedDuringCollection'
            }
            Invoke-VbrScopedAssessment
            $script:handler.Requests[4].Path | Should -Be '/api/v1/jobs?limit=200&skip=1'
        } $token $page $info
    }
}
}
