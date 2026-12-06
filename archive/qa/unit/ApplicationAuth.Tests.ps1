function Invoke-VbrApplicationAuthTests {
Describe 'Application authentication contracts (offline)' {
BeforeAll {
    Add-Type -Path "$PSScriptRoot/../AuthMockHttp.cs"
    $script:authRoot = [IO.Path]::GetFullPath("$PSScriptRoot/../../../pack")
    $script:authClientId = 'client id:/é+%'
    $script:authSecret = 'synthetic secret:/雪+%'
    $script:authToken = '{"access_token":"SYNTHETIC_APP_ACCESS","token_type":"bearer","expires_in":900}'
    $script:emptyJobs = '{"data":[],"pagination":{"total":0,"count":0}}'
    function New-AppTestPack {
        $module = New-Module -Name VbrOfflineApplicationAuth -ScriptBlock {
            param($root,$id,$secret)
            . "$root/helpers/00.Foundation.ps1"
            . "$root/helpers/10.Transport.ps1"
            . "$root/helpers/20.Capabilities.ps1"
            . "$root/helpers/29.IdentityReview.ps1"
            . "$root/helpers/30.Controls.ps1"
            . "$root/helpers/35.Reporting.ps1"
            . "$root/connectors/Vbr.ps1"
            function Set-MtConnectionState { param($Service,$Value,$Account,$Tenant) $script:state = @{ Value=$Value; Account=$Account; Tenant=$Tenant } }
            function Get-MtConnectionState { param($Service) $script:state.Value }
            function Clear-MtConnectionState { param($Service) $script:state = $null }
            function Get-MtSetting { param($Name) 'https://vbr.example.net:9419' }
            function Get-Credential { throw 'TEST_PROMPT_CALLED' }
            Initialize-VbrCatalog
            $script:handler = [VbrAuthMockHttpHandler]::new()
            $script:ownedPassword = ConvertTo-SecureString $secret -AsPlainText -Force
            $script:VbrSession = @{ Origin=[uri]'https://vbr.example.net:9419'; Client=[Net.Http.HttpClient]::new($script:handler)
                Principal=$id; Profile='OperationalReader'; AccessMode='OperationalReader'; AuthenticationMethod='Application'; ApiRevision='1.3-rev3'
                SupportsApiRevision3=$true; ApplicationCredential=[pscredential]::new($id,$script:ownedPassword)
                Generation=[guid]::NewGuid().ToString(); ServerIdentity='Origin:https://vbr.example.net:9419/'
                ServerName='vbr.example.net'; EndpointLabel='vbr.example.net:9419'; ConnectedAt=[DateTimeOffset]::UtcNow
                TransportSecurity='Verified'; AccessToken='SYNTHETIC_OLD_ACCESS'; RefreshToken=$null
                ExpiresOn=[DateTimeOffset]::UtcNow.AddHours(1); Busy=$false }
            Export-ModuleMember -Function @() -Variable @() -Alias @()
        } -ArgumentList $script:authRoot,$script:authClientId,$script:authSecret
        return $module
    }
}
BeforeEach { $script:appPack = New-AppTestPack }
AfterEach {
    try {
        & $appPack {
            if ($script:VbrSession) {
                if ($script:VbrSession.ApplicationCredential) { $script:VbrSession.ApplicationCredential.Password.Dispose(); $script:VbrSession.ApplicationCredential=$null }
                $script:VbrSession.Client.Dispose(); $script:VbrSession=$null
            }
            if ($script:ownedPassword) { $script:ownedPassword.Dispose(); $script:ownedPassword=$null }
            Clear-VbrCache; $script:VbrScope=$null
        }
    } finally { Remove-Module $appPack -ErrorAction SilentlyContinue }
}

It 'uses encoded Basic client credentials and only client_credentials on rev3 token POST; ordinary jobs GET uses rev2 Bearer' {
    & $appPack { param($id,$secret,$token,$jobs)
        $script:handler.Enqueue(200,$token); $script:handler.Enqueue(200,$jobs)
        Renew-VbrToken $script:VbrSession ([Threading.CancellationToken]::None)
        $request=$script:handler.Requests[0]
        $request.Method | Should -Be 'POST'
        $request.Path | Should -Be '/api/oauth2/token'
        $request.ApiVersion | Should -Be '1.3-rev3'
        $request.AuthorizationScheme | Should -Be 'Basic'
        $encodedId=[Net.WebUtility]::UrlEncode($id); $encodedSecret=[Net.WebUtility]::UrlEncode($secret)
        $request.AuthorizationParameter | Should -Be ([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("${encodedId}:$encodedSecret")))
        ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($request.AuthorizationParameter))) | Should -Be "${encodedId}:$encodedSecret"
        $request.Body | Should -Be 'grant_type=client_credentials'
        $request.Body | Should -Not -Match 'refresh|password|username|secret'
        $script:VbrSession.RefreshToken | Should -BeNullOrEmpty
        Update-VbrAccessValidation $script:VbrSession ([Threading.CancellationToken]::None)
        $script:VbrSession.AccessValidation | Should -Be 'ExplicitReaderRestriction'
        $result=Invoke-VbrRestRequest GetAllJobs
        $result.ApiRevision | Should -Be '1.3-rev2'
        $get=$script:handler.Requests[1]
        $get.Method | Should -Be 'GET'
        $get.Path | Should -Be '/api/v1/jobs?limit=200&skip=0'
        $get.ApiVersion | Should -Be '1.3-rev2'
        $get.AuthorizationScheme | Should -Be 'Bearer'
        $get.AuthorizationParameter | Should -Be 'SYNTHETIC_APP_ACCESS'
        $get.Body | Should -BeNullOrEmpty
    } $authClientId $authSecret $authToken $emptyJobs
}

It 'renews explicitly through the central token lifecycle without refresh grant or stale Bearer' {
    & $appPack { param($token,$jobs)
        $script:handler.Enqueue(200,$token); $script:handler.Enqueue(200,$jobs)
        Update-VbrConnection
        $script:handler.Requests.Count | Should -Be 2
        $script:handler.Requests[0].Body | Should -Be 'grant_type=client_credentials'
        $script:handler.Requests[0].AuthorizationScheme | Should -Be 'Basic'
        $script:VbrSession.RefreshToken | Should -BeNullOrEmpty
    } $authToken $emptyJobs
}

It 'preflights an expired application token before GET and avoids a second token POST' {
    & $appPack { param($token,$jobs)
        $script:VbrSession.ExpiresOn=[DateTimeOffset]::UtcNow.AddSeconds(-1)
        $script:handler.Enqueue(200,$token); $script:handler.Enqueue(200,$jobs)
        (Invoke-VbrRestRequest GetAllJobs).Complete | Should -BeTrue
        $script:handler.Requests.Count | Should -Be 2
        $script:handler.Requests[0].Body | Should -Be 'grant_type=client_credentials'
        $script:handler.Requests[1].AuthorizationParameter | Should -Be 'SYNTHETIC_APP_ACCESS'
    } $authToken $emptyJobs
}

It 'retries one 401 via client credentials, not a refresh grant or password fallback' {
    & $appPack { param($token,$jobs)
        $script:handler.Enqueue(401,''); $script:handler.Enqueue(200,$token); $script:handler.Enqueue(200,$jobs)
        (Invoke-VbrRestRequest GetAllJobs).Complete | Should -BeTrue
        $script:handler.Requests.Count | Should -Be 3
        $script:handler.Requests[0].AuthorizationScheme | Should -Be 'Bearer'
        $script:handler.Requests[1].AuthorizationScheme | Should -Be 'Basic'
        $script:handler.Requests[1].Body | Should -Be 'grant_type=client_credentials'
        $script:handler.Requests[2].AuthorizationParameter | Should -Be 'SYNTHETIC_APP_ACCESS'
    } $authToken $emptyJobs
}

It 'keeps client secret out of public state, connection description, tenancy and assessment cache' {
    & $appPack { param($secret,$jobs)
        Set-VbrMaesterState
        $description=Get-VbrConnectionDescription
        $description.AuthenticationMethod | Should -Be 'Application'
        $description.PSObject.Properties.Name | Should -Not -Contain 'ApplicationCredential'
        $description.PSObject.Properties.Name | Should -Not -Contain 'RefreshToken'
        $script:handler.Enqueue(200,$jobs)
        function Invoke-Maester { param($Pack,$SkipBuiltIn,$TestId,$NonInteractive,$DisableTelemetry,$SkipVersionCheck,$PassThru,$Config,$OutputFolder)
            $null=Invoke-VbrRestRequest GetAllJobs
            $script:capturedCache=@($script:VbrScope.Entries.Values | ForEach-Object { $_.Json }) -join ''
        }
        Invoke-VbrScopedAssessment
        $serialized=ConvertTo-Json -InputObject @{ Description=$description; State=$script:state } -Depth 6 -Compress
        $serialized | Should -Not -Match ([regex]::Escape($secret))
        $script:capturedCache | Should -Not -Match ([regex]::Escape($secret))
        $script:state.Value.Keys | Should -Not -Contain 'ApplicationCredential'
        $script:state.Account | Should -Be $script:VbrSession.Principal
        $script:state.Tenant | Should -Not -Match ([regex]::Escape($secret))
        $script:VbrScope | Should -BeNullOrEmpty
    } $authSecret $emptyJobs
}

It 'copies caller SecureString on connect and keeps only the session-private copy until disconnect' {
    & $appPack { param($id,$secret,$token,$jobs)
        $callerPassword=ConvertTo-SecureString $secret -AsPlainText -Force
        $credential=[pscredential]::new($id,$callerPassword)
        $script:VbrSession.Client.Dispose(); $script:VbrSession.ApplicationCredential.Password.Dispose()
        $script:VbrSession=$null
        $script:connectHandler=[VbrAuthMockHttpHandler]::new()
        function New-VbrHttpClientHandler { param([switch]$SkipCertificateCheck) $script:connectHandler }
        $script:connectHandler.Enqueue(200,$token); $script:connectHandler.Enqueue(403,'SYNTHETIC_PRIVATE_ERROR'); $script:connectHandler.Enqueue(200,$jobs)
        try {
            Connect-VbrRest -Server 'https://vbr.example.net:9419' -AuthenticationMethod Application -Credential $credential
            $script:VbrSession.AuthenticationMethod | Should -Be 'Application'
            [object]::ReferenceEquals($script:VbrSession.ApplicationCredential.Password,$callerPassword) | Should -BeFalse
            $script:VbrSession.ApplicationCredential.Password | Should -BeOfType [Security.SecureString]
            $script:VbrSession.RefreshToken | Should -BeNullOrEmpty
            $script:connectHandler.Requests.Count | Should -Be 3
            $script:connectHandler.Requests[0].Body | Should -Be 'grant_type=client_credentials'
            $script:connectHandler.Requests[1].Path | Should -Be '/api/v1/security/applications?limit=200&skip=0'
            $script:connectHandler.Requests[2].Path | Should -Be '/api/v1/jobs?limit=200&skip=0'
            $script:connectHandler.Requests[2].ApiVersion | Should -Be '1.3-rev2'
            $script:connectHandler.Enqueue(200,'{}')
            $owned=$script:VbrSession.ApplicationCredential.Password
            Disconnect-VbrRest
            { $owned.Copy() } | Should -Throw
            $script:connectHandler.Disposed | Should -BeTrue
            $credential.GetNetworkCredential().Password | Should -Be $secret
        } finally {
            if ($script:VbrSession) { $script:VbrSession.ApplicationCredential.Password.Dispose(); $script:VbrSession.Client.Dispose(); $script:VbrSession=$null }
            $callerPassword.Dispose()
        }
    } $authClientId $authSecret $authToken $emptyJobs
}

It 'rejects incompatible application profile, revision and HTTP before prompting, disposal or network' {
    & $appPack {
        { Connect-VbrRest -Server 'https://vbr.example.net:9419' -AuthenticationMethod Application -Profile ComprehensiveAdministrator } | Should -Throw 'VBR.ApplicationAdministratorUnsupported'
        { Connect-VbrRest -Server 'https://vbr.example.net:9419' -AuthenticationMethod Application -ApiRevision '1.3-rev2' } | Should -Throw 'VBR.ApplicationRevisionUnsupported'
        { Connect-VbrRest -Server 'http://vbr.example.net:9419' -AllowHttp -AuthenticationMethod Application } | Should -Throw 'VBR.ApplicationRequiresHttps'
        $script:handler.Requests.Count | Should -Be 0
        $script:handler.Disposed | Should -BeFalse
    }
}

It 'accepts application tokens without refresh_token but rejects missing access, empty bearer or invalid expiry' {
    & $appPack { param($good)
        $script:handler.Enqueue(200,$good)
        Renew-VbrToken $script:VbrSession ([Threading.CancellationToken]::None)
        $script:VbrSession.RefreshToken | Should -BeNullOrEmpty
        foreach ($body in @('{"token_type":"bearer","expires_in":900}', '{"access_token":"","token_type":"bearer","expires_in":900}', '{"access_token":"x","token_type":"bearer","expires_in":0}', '{"access_token":"x","token_type":"bearer","expires_in":"900"}', '{"access_token":"x","token_type":"wrong","expires_in":900}')) {
            $script:handler.Enqueue(200,$body)
            { Renew-VbrToken $script:VbrSession ([Threading.CancellationToken]::None) } | Should -Throw 'VBR.InvalidAuthenticationResponse'
        }
        $script:VbrSession.AuthenticationMethod='Password'; $script:VbrSession.RefreshToken='SYNTHETIC_REFRESH'
        $script:handler.Enqueue(200,$good)
        { Renew-VbrToken $script:VbrSession ([Threading.CancellationToken]::None) } | Should -Throw 'VBR.InvalidAuthenticationResponse'
    } $authToken
}

It 'fails a bad client secret 401 without reading its body or requesting user credentials' {
    & $appPack {
        $script:handler.Enqueue(401,'SYNTHETIC_PRIVATE_ERROR')
        try { Renew-VbrToken $script:VbrSession ([Threading.CancellationToken]::None); throw 'TEST_EXPECTED_FAILURE' }
        catch { $_.Exception.Message | Should -Be 'VBR.AuthenticationFailed'; ($_ | Out-String) | Should -Not -Match 'SYNTHETIC_PRIVATE_ERROR|TEST_PROMPT_CALLED' }
        $script:handler.Requests.Count | Should -Be 1
        $script:handler.Requests[0].AuthorizationScheme | Should -Be 'Basic'
    }
}

It 'fails application connect on token 401 with no data request, fallback prompt or leaked error body' {
    & $appPack { param($id,$secret)
        $caller=ConvertTo-SecureString $secret -AsPlainText -Force
        $credential=[pscredential]::new($id,$caller)
        $script:VbrSession.Client.Dispose(); $script:VbrSession.ApplicationCredential.Password.Dispose(); $script:VbrSession=$null
        $script:connectHandler=[VbrAuthMockHttpHandler]::new()
        function New-VbrHttpClientHandler { param([switch]$SkipCertificateCheck) $script:connectHandler }
        $script:connectHandler.Enqueue(401,'SYNTHETIC_PRIVATE_ERROR')
        try {
            { Connect-VbrRest -Server 'https://vbr.example.net:9419' -AuthenticationMethod Application -Credential $credential } | Should -Throw 'VBR.ConnectionFailed'
            $script:connectHandler.Requests.Count | Should -Be 1
            $script:connectHandler.Requests[0].Path | Should -Be '/api/oauth2/token'
            $script:connectHandler.Disposed | Should -BeTrue
            $script:VbrSession | Should -BeNullOrEmpty
            $credential.GetNetworkCredential().Password | Should -Be $secret
        } finally {
            if ($script:VbrSession) { $script:VbrSession.ApplicationCredential.Password.Dispose(); $script:VbrSession.Client.Dispose(); $script:VbrSession=$null }
            $caller.Dispose()
        }
    } $authClientId $authSecret
}

It 'gates rev3 applications on a typed true flag and denies reader admin GETs before HTTP' {
    & $appPack { param($jobs)
        foreach ($flag in @($null,$false,'true',1)) {
            $script:VbrSession.SupportsApiRevision3=$flag
            { Invoke-VbrRestRequest ViewAllApplications } | Should -Throw 'VBR.AdminProfileRequired'
            $script:VbrSession.Profile='ComprehensiveAdministrator'
            $script:VbrSession.AccessMode='ComprehensiveAdministrator'
            { Invoke-VbrRestRequest ViewAllApplications } | Should -Throw 'VBR.ApiRevisionUnsupported'
            $script:VbrSession.Profile='OperationalReader'
            $script:VbrSession.AccessMode='OperationalReader'
        }
        { Invoke-VbrRestRequest ViewAllUsers } | Should -Throw 'VBR.AdminProfileRequired'
        $script:handler.Requests.Count | Should -Be 0
        $script:VbrSession.Profile='ComprehensiveAdministrator'; $script:VbrSession.SupportsApiRevision3=$true
        $script:VbrSession.AccessMode='ComprehensiveAdministrator'
        $script:handler.Enqueue(200,'{"data":[],"pagination":{"total":0,"count":0},"apiRevision":"1.3-rev2"}')
        $apps=Invoke-VbrRestRequest ViewAllApplications
        $apps.ApiRevision | Should -Be '1.3-rev3'
        $script:handler.Requests[0].ApiVersion | Should -Be '1.3-rev3'
        $script:handler.Requests[0].Path | Should -Be '/api/v1/security/applications?limit=200&skip=0'
        $script:handler.Enqueue(200,$jobs)
        (Invoke-VbrRestRequest GetAllJobs).ApiRevision | Should -Be '1.3-rev2'
        $script:handler.Requests[1].ApiVersion | Should -Be '1.3-rev2'
    } $emptyJobs
}

It 'fails identity collection total overflow after one page and rejects a mismatched evidence envelope revision' {
    & $appPack {
        $script:VbrSession.Profile='ComprehensiveAdministrator'
        $script:VbrSession.AccessMode='ComprehensiveAdministrator'
        foreach ($operation in @('ViewAllUsers','ViewAllApplications')) {
            $script:handler.Enqueue(200,'{"data":[{"id":"11111111-1111-1111-1111-111111111111"}],"pagination":{"total":1001,"count":1}}')
            { Invoke-VbrRestRequest $operation } | Should -Throw 'VBR.CollectionLimit'
        }
        $script:handler.Requests.Count | Should -Be 2
        function Invoke-VbrRestRequest { param($OperationId,$Parameters,$BypassCache,$TimeoutSeconds,$CancellationToken)
            [pscustomobject]@{ Complete=$true; ApiRevision='1.3-rev2'; Data=@(); AcquiredAt='2026-12-01T00:00:00Z'; CompletedAt='2026-12-01T00:00:01Z' }
        }
        { Get-VbrAssessmentEvidence ViewAllApplications } | Should -Throw 'VBR.CollectionIncomplete'
    }
}

It 'validates server name strings and uses the origin host when serverInfo name is hostile' {
    & $appPack {
        foreach ($safe in @('backup.example.net','192.0.2.10','2001:db8::10')) { (Test-VbrSafeServerName $safe) | Should -BeTrue }
        foreach ($unsafe in @('bad host','<img src=x>','bad|host',"bad`nname",'evil.example/path')) { (Test-VbrSafeServerName $unsafe) | Should -BeFalse }
        $script:VbrSession.Client.Dispose(); $script:VbrSession.ApplicationCredential.Password.Dispose(); $script:VbrSession=$null
        $script:connectHandler=[VbrAuthMockHttpHandler]::new()
        function New-VbrHttpClientHandler { param([switch]$SkipCertificateCheck) $script:connectHandler }
        $credential=[pscredential]::new('synthetic-admin',(ConvertTo-SecureString 'SYNTHETIC_PASSWORD' -AsPlainText -Force))
        try {
            $script:connectHandler.Enqueue(200,'{"access_token":"SYNTHETIC_ADMIN_ACCESS","refresh_token":"SYNTHETIC_REFRESH","token_type":"bearer","expires_in":900}')
            $script:connectHandler.Enqueue(200,'{"data":[],"pagination":{"total":0,"count":0}}')
            $script:connectHandler.Enqueue(200,'{"vbrId":"11111111-1111-1111-1111-111111111111","buildVersion":"13.2.0.193","name":"<script>alert(1)</script>"}')
            Connect-VbrRest -Server 'https://vbr.example.net:9419' -Profile ComprehensiveAdministrator -AllowAdministrator -Credential $credential
            (Get-VbrConnectionDescription).ServerName | Should -Be 'vbr.example.net'
            $script:connectHandler.Requests.Count | Should -Be 3
            $script:connectHandler.Requests[1].Path | Should -Be '/api/v1/security/users?limit=200&skip=0'
            $script:connectHandler.Requests[2].Path | Should -Be '/api/v1/serverInfo'
            $script:connectHandler.Enqueue(200,'{}')
            Disconnect-VbrRest
        } finally {
            if ($script:VbrSession) { $script:VbrSession.Client.Dispose(); $script:VbrSession=$null }
            $credential.Password.Dispose()
        }
    }
}
}
}
