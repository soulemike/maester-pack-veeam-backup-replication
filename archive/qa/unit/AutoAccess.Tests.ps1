function Invoke-VbrAutoAccessTests {
Describe 'Automatic access detection (offline synthetic HTTP)' {
    BeforeAll {
        if (-not ('VbrAuthMockHttpHandler' -as [type])) { Add-Type -Path "$PSScriptRoot/../AuthMockHttp.cs" }
        $script:autoRoot=[IO.Path]::GetFullPath("$PSScriptRoot/../../../pack")
        $script:autoToken='{"access_token":"SYNTHETIC_AUTO_ACCESS","refresh_token":"SYNTHETIC_AUTO_REFRESH","token_type":"bearer","expires_in":900}'
        $script:autoInfo='{"vbrId":"11111111-1111-1111-1111-111111111111","buildVersion":"13.2.0.193","name":"backup.example.net"}'
        $script:autoJobs='{"data":[],"pagination":{"total":0,"count":0}}'
        function New-AutoPack {
            New-Module -Name VbrAutoAccess -ScriptBlock {
                param($root)
                foreach($file in Get-ChildItem (Join-Path $root 'helpers') -Filter '*.ps1' -File | Sort-Object Name){. $file.FullName}
                . "$root/connectors/Vbr.ps1"
                function Set-MtConnectionState { param($Service,$Value,$Account,$Tenant) $script:state=$Value }
                function Get-MtConnectionState { param($Service) $script:state }
                function Clear-MtConnectionState { param($Service) $script:state=$null }
                function Add-MtTestResultDetail { param([switch]$Investigate,[string]$Result) $script:investigateResult=$Result }
                function New-VbrHttpClientHandler { param([switch]$SkipCertificateCheck) $script:handler }
                $script:handler=[VbrAuthMockHttpHandler]::new()
                $script:credential=[pscredential]::new('synthetic-user',(ConvertTo-SecureString 'SYNTHETIC_PASSWORD' -AsPlainText -Force))
                Export-ModuleMember -Function @() -Variable @() -Alias @()
            } -ArgumentList $script:autoRoot
        }
    }
    BeforeEach {$script:autoPack=New-AutoPack}
    AfterEach {
        try {
            & $autoPack {
                if ($script:VbrSession) {$script:VbrSession.AccessToken=$null; $script:VbrSession.Client.Dispose(); $script:VbrSession=$null}
                if ($script:credential){$script:credential.Password.Dispose()}
            }
        } finally {Remove-Module $autoPack -ErrorAction SilentlyContinue}
    }
    It 'automatically validates a password admin GET, gates by capability, and reports no verified role' {
        & $autoPack {param($token,$info)
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(200,$info)
            Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential
            $script:handler.Requests.Count | Should -Be 2
            $script:handler.Requests[1].Method | Should -Be 'GET'
            $script:handler.Requests[1].Path | Should -Be '/api/v1/serverInfo'
            $script:handler.Requests[1].ApiVersion | Should -Be '1.3-rev2'
            $description=Get-VbrConnectionDescription
            $description.Profile | Should -Be 'Auto'
            $description.AccessMode | Should -Be 'ComprehensiveAdministrator'
            $description.AccessValidation | Should -Be 'ServerInfoReadValidated'
            $description.RoleValidation | Should -Be 'Unavailable'
            $description.AccessValidatedAt | Should -BeOfType [DateTimeOffset]
            $script:state.AccessMode | Should -Be 'ComprehensiveAdministrator'
            $verdict=Test-VbrRunAuthenticationReview $description
            $verdict.Measured.AccessMode | Should -Be 'ComprehensiveAdministrator'
            $verdict.Measured.RoleValidation | Should -Be 'Unavailable'
            (ConvertTo-VbrIdentityReviewFinding $verdict '4032') | Should -Match 'Veeam role validation: Unavailable'
            $script:VbrSession.AccessMode='OperationalReader'
            $script:VbrSession.AccessValidation='ExplicitReaderRestriction'
            $script:VbrSession.Profile='ComprehensiveAdministrator'
            {Invoke-VbrRestRequest GetServerInfo} | Should -Throw 'VBR.AdminProfileRequired'
            $script:handler.Requests.Count | Should -Be 2
        } $autoToken $autoInfo
    }
    It 'downgrades automatic password and application 403 to reader after a jobs smoke GET' {
        & $autoPack {param($token,$jobs)
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(403,'SYNTHETIC_PRIVATE_ERROR'); $script:handler.Enqueue(200,$jobs)
            Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential
            $description=Get-VbrConnectionDescription
            $description.AccessValidation | Should -Be 'ServerInfoReadDenied'
            $description.AccessMode | Should -Be 'OperationalReader'
            $description.RoleValidation | Should -Be 'Unavailable'
            $script:handler.Enqueue(403,'SYNTHETIC_PRIVATE_ERROR')
            {Invoke-VbrRestRequest GetServerInfo} | Should -Throw 'VBR.AdminOperationDenied'
            $script:handler.Requests.Count | Should -Be 4
            $script:handler.Requests[2].Path | Should -Be '/api/v1/jobs?limit=200&skip=0'
            (Get-VbrConnectionDescription).AdminOperationAccess.GetServerInfo | Should -Be 'ReadDenied'
        } $autoToken $autoJobs
        & $autoPack {param($jobs)
            $script:handler=[VbrAuthMockHttpHandler]::new()
            $script:handler.Enqueue(200,'{"access_token":"SYNTHETIC_APP_ACCESS","token_type":"bearer","expires_in":900}')
            $script:handler.Enqueue(403,'SYNTHETIC_PRIVATE_ERROR'); $script:handler.Enqueue(200,$jobs)
            Connect-VbrRest -Server 'https://vbr.example.net:9419' -AuthenticationMethod Application -Credential $script:credential
            (Get-VbrConnectionDescription).AccessMode | Should -Be 'OperationalReader'
            $script:handler.Requests[1].Path | Should -Be '/api/v1/serverInfo'
        } $autoJobs
    }
    It 'keeps explicit reader restriction without probing and explicit admin no longer needs opt-in' {
        & $autoPack {param($token,$jobs)
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(200,$jobs)
            Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential -Profile OperationalReader -AllowAdministrator
            (Get-VbrConnectionDescription).AccessValidation | Should -Be 'ExplicitReaderRestriction'
            $script:handler.Requests[1].Path | Should -Be '/api/v1/jobs?limit=200&skip=0'
        } $autoToken $autoJobs
        & $autoPack {param($token,$info)
            $script:handler=[VbrAuthMockHttpHandler]::new()
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(200,$info)
            Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential -Profile ComprehensiveAdministrator
            (Get-VbrConnectionDescription).AccessMode | Should -Be 'ComprehensiveAdministrator'
            $script:handler.Requests[1].Path | Should -Be '/api/v1/serverInfo'
        } $autoToken $autoInfo
    }
    It 'records an application serverInfo read as capability, not a verified application role' {
        & $autoPack {param($info)
            $script:handler.Enqueue(200,'{"access_token":"SYNTHETIC_APP_ACCESS","token_type":"bearer","expires_in":900}')
            $script:handler.Enqueue(200,$info)
            Connect-VbrRest -Server 'https://vbr.example.net:9419' -AuthenticationMethod Application -Credential $script:credential
            $d=Get-VbrConnectionDescription
            $d.AccessMode | Should -Be 'ComprehensiveAdministrator'
            $d.RoleValidation | Should -Be 'Unavailable'
            $d.AuthenticationMethod | Should -Be 'Application'
            $script:handler.Requests[1].Method | Should -Be 'GET'
        } $autoInfo
    }
    It 'allows an independently validated administrator GET even when serverInfo was denied' {
        & $autoPack {param($token,$jobs)
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(403,'SYNTHETIC_PRIVATE_ERROR'); $script:handler.Enqueue(200,$jobs)
            Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential
            $script:handler.Enqueue(200,$jobs)
            (Invoke-VbrRestRequest ViewAllUsers).Complete | Should -BeTrue
            $d=Get-VbrConnectionDescription
            $d.AccessMode | Should -Be 'OperationalReader'
            $d.AdminOperationAccess.ViewAllUsers | Should -Be 'ReadValidated'
            $d.RoleValidation | Should -Be 'Unavailable'
            $script:handler.Requests[3].Method | Should -Be 'GET'
            $script:handler.Requests[3].Path | Should -Be '/api/v1/security/users?limit=200&skip=0'
        } $autoToken $autoJobs
    }
    It 'reports a denied admin control as Investigate with a permission notice even when serverInfo succeeded' {
        & $autoPack {param($token,$info)
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(200,$info)
            Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential
            $script:handler.Enqueue(403,'SYNTHETIC_PRIVATE_ERROR')
            Invoke-VbrNativeControl '2001' @{} | Should -BeNullOrEmpty
            $script:investigateResult | Should -Match 'Administrator permissions required'
            $script:investigateResult | Should -Match 'denied by the API'
            (Get-VbrConnectionDescription).AdminOperationAccess.GetConfigBackupOptions | Should -Be 'ReadDenied'
            $script:handler.Requests.Count | Should -Be 3
        } $autoToken $autoInfo
    }
    It 'does not show a false reader permission notice for a successfully collected advisory after serverInfo 403' {
        & $autoPack {param($token,$jobs)
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(403,'SYNTHETIC_PRIVATE_ERROR'); $script:handler.Enqueue(200,$jobs)
            Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential
            $script:handler.Enqueue(200,$jobs)
            Invoke-VbrNativeControl '4030' @{} | Should -BeNullOrEmpty
            $script:handler.Requests.Count | Should -Be 4
            (Get-VbrConnectionDescription).AdminOperationAccess.ViewAllUsers | Should -Be 'ReadValidated'
            $script:investigateResult | Should -Match 'VBR user and group access review'
            $script:investigateResult | Should -Not -Match 'Administrator permissions required'
        } $autoToken $autoJobs
    }
    It 'fails closed and disposes on invalid identities, malformed probe JSON, missing build, transient statuses, oversized success and forbidden jobs' {
        foreach ($scenario in @(
            @{Status=200;Body='{"vbrId":"not-a-guid","buildVersion":"13.2.0.193"}'},
            @{Status=200;Body='{}'},
            @{Status=200;Body='{"vbrId":"11111111-1111-1111-1111-111111111111"}'},
            @{Status=200;Body='{"vbrId":'},
            @{Status=200;Oversize=$true},
            @{Status=401;Body='SYNTHETIC_PRIVATE_ERROR'},
            @{Status=429;Body='SYNTHETIC_PRIVATE_ERROR'},
            @{Status=503;Body='SYNTHETIC_PRIVATE_ERROR'},
            @{Status=500;Body='SYNTHETIC_PRIVATE_ERROR'},
            @{Status=302;Body='SYNTHETIC_PRIVATE_ERROR'}, @{Status=403;Body='SYNTHETIC_PRIVATE_ERROR';JobStatus=403}
        )) {
            & $autoPack {param($token,$jobs,$scenario)
                $script:handler=[VbrAuthMockHttpHandler]::new()
                $script:handler.Enqueue(200,$token)
                if($scenario.ContainsKey('Oversize')){$script:handler.EnqueueOversizeResponse()}
                else {$script:handler.Enqueue($scenario.Status,$scenario.Body)}
                if($scenario.ContainsKey('JobStatus')){$script:handler.Enqueue($scenario.JobStatus,'SYNTHETIC_PRIVATE_ERROR')}
                try {Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential; throw 'EXPECTED_FAILURE'}
                catch {$_.Exception.Message | Should -Be 'VBR.ConnectionFailed'; ($_ | Out-String) | Should -Not -Match 'SYNTHETIC_PRIVATE_ERROR|SYNTHETIC_AUTO_ACCESS'}
                $script:VbrSession | Should -BeNullOrEmpty
                $script:handler.Disposed | Should -BeTrue
                $script:state | Should -BeNullOrEmpty
                $script:handler.Requests[1].Path | Should -Be '/api/v1/serverInfo'
                $script:handler.Requests.Count | Should -Be $(if($scenario.ContainsKey('JobStatus')){3}else{2})
            } $autoToken $autoJobs $scenario
        }
        & $autoPack {param($token)
            $script:handler=[VbrAuthMockHttpHandler]::new()
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(403,'SYNTHETIC_PRIVATE_ERROR')
            {Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential -Profile ComprehensiveAdministrator} | Should -Throw 'VBR.ConnectionFailed'
            $script:handler.Requests.Count | Should -Be 2
        } $autoToken
    }
    It 'revalidates on renewal and cannot use a cached or declared admin privilege after downgrade' {
        & $autoPack {param($token,$info,$jobs)
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(200,$info)
            Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential
            $script:VbrSession.ExpiresOn=[DateTimeOffset]::UtcNow.AddSeconds(-1)
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(403,'SYNTHETIC_PRIVATE_ERROR'); $script:handler.Enqueue(403,'SYNTHETIC_PRIVATE_ERROR')
            {Invoke-VbrRestRequest GetServerInfo} | Should -Throw 'VBR.AdminOperationDenied'
            $script:VbrSession.AccessMode | Should -Be 'OperationalReader'
            $script:handler.Enqueue(403,'SYNTHETIC_PRIVATE_ERROR')
            {Invoke-VbrRestRequest GetServerInfo} | Should -Throw 'VBR.AdminOperationDenied'
            $script:handler.Requests.Count | Should -Be 6
            $script:handler.Requests[3].Path | Should -Be '/api/v1/serverInfo'
            $script:state.AccessMode | Should -Be 'OperationalReader'
        } $autoToken $autoInfo $autoJobs
    }
    It 'fails closed on renewal probe errors without preserving a published admin capability' {
        & $autoPack {param($token,$info)
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(200,$info)
            Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(503,'SYNTHETIC_PRIVATE_ERROR')
            {Update-VbrConnection} | Should -Throw 'VBR.RenewalFailed'
            $script:VbrSession.AccessMode | Should -Be 'Unvalidated'
            $script:state.AccessMode | Should -Be 'Unvalidated'
            {Invoke-VbrRestRequest GetServerInfo} | Should -Throw 'VBR.AccessValidationFailed'
            $script:handler.Requests.Count | Should -Be 4
        } $autoToken $autoInfo
    }
    It 'rejects a 401 on a later page after renewal instead of mixing authorization generations' {
        & $autoPack {param($token,$info)
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(200,$info)
            Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential
            $first='{"data":[{"id":"11111111-1111-1111-1111-111111111111","type":"VSphereBackup"}],"pagination":{"total":2,"count":1,"skip":0}}'
            $script:handler.Enqueue(200,$first); $script:handler.Enqueue(401,'SYNTHETIC_PRIVATE_ERROR')
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(200,$info)
            function Invoke-Maester {param($Pack,$SkipBuiltIn,$TestId,$NonInteractive,$DisableTelemetry,$SkipVersionCheck,$PassThru,$Config,$OutputFolder)
                {Invoke-VbrRestRequest GetAllJobs} | Should -Throw 'VBR.AuthorizationChangedDuringCollection'
                @($script:VbrScope.Entries.Keys).Count | Should -Be 0
            }
            Invoke-VbrScopedAssessment
            $script:handler.Requests.Count | Should -Be 6
            $script:handler.Requests[3].Path | Should -Be '/api/v1/jobs?limit=200&skip=1'
            $script:handler.Requests[5].Path | Should -Be '/api/v1/serverInfo'
            $script:VbrScope | Should -BeNullOrEmpty
        } $autoToken $autoInfo
    }
    It 'rejects a changed server identity on renewal without publishing its name or access' {
        & $autoPack {param($token,$info)
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(200,$info)
            Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential
            $originalIdentity=$script:VbrSession.ServerIdentity
            $originalName=$script:VbrSession.ServerName
            $script:handler.Enqueue(200,$token)
            $script:handler.Enqueue(200,'{"vbrId":"22222222-2222-2222-2222-222222222222","buildVersion":"13.2.0.193","name":"changed.example.net"}')
            {Update-VbrConnection} | Should -Throw 'VBR.RenewalFailed'
            $script:VbrSession.ServerIdentity | Should -Be $originalIdentity
            $script:VbrSession.ServerName | Should -Be $originalName
            $script:state.AccessMode | Should -Be 'Unvalidated'
            $script:state.AccessValidation | Should -Be 'Unavailable'
            $script:state.AccessValidatedAt | Should -BeNullOrEmpty
            $script:state.AdminOperationAccess.Count | Should -Be 0
            {Invoke-VbrRestRequest GetServerInfo} | Should -Throw 'VBR.AccessValidationFailed'
        } $autoToken $autoInfo
    }
    It 'recomputes scoped cache identity after 401 renewal on the first page' {
        & $autoPack {param($token,$info,$jobs)
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(200,$info)
            Connect-VbrRest -Server 'https://vbr.example.net:9419' -Credential $script:credential
            $script:handler.Enqueue(401,'SYNTHETIC_PRIVATE_ERROR')
            $script:handler.Enqueue(200,$token); $script:handler.Enqueue(200,$info); $script:handler.Enqueue(200,$jobs)
            $script:handler.Enqueue(200,$jobs) # A cache miss must be visible as an unexpected extra HTTP request.
            $script:oldGeneration=$script:VbrSession.AccessGeneration
            function Invoke-Maester {param($Pack,$SkipBuiltIn,$TestId,$NonInteractive,$DisableTelemetry,$SkipVersionCheck,$PassThru,$Config,$OutputFolder)
                (Invoke-VbrRestRequest GetAllJobs).CacheHit | Should -BeFalse
                $script:VbrSession.AccessGeneration | Should -Not -Be $script:oldGeneration
                $keys=@($script:VbrScope.Entries.Keys)
                $keys.Count | Should -Be 1
                $keys[0] | Should -Match ([regex]::Escape($script:VbrSession.AccessGeneration))
                (Invoke-VbrRestRequest GetAllJobs).CacheHit | Should -BeTrue
            }
            Invoke-VbrScopedAssessment
            $script:handler.Requests.Count | Should -Be 6
            $script:handler.Requests[2].Path | Should -Be '/api/v1/jobs?limit=200&skip=0'
            $script:handler.Requests[4].Path | Should -Be '/api/v1/serverInfo'
            $script:handler.Requests[5].Path | Should -Be '/api/v1/jobs?limit=200&skip=0'
            $script:VbrScope | Should -BeNullOrEmpty
        } $autoToken $autoInfo $autoJobs
    }
}
}
