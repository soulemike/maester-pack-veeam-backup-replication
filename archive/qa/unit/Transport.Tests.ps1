function Invoke-VbrTransportTests {
Describe 'Transport contracts' {
BeforeAll {
    Add-Type -Path "$PSScriptRoot/../MockHttp.cs"
    $script:transportRoot = [IO.Path]::GetFullPath("$PSScriptRoot/../../../pack")
    function New-TestPack {
        $module = New-Module -Name VbrOfflineTransport -ScriptBlock {
            param($root)
            . "$root/helpers/00.Foundation.ps1"
            . "$root/helpers/10.Transport.ps1"
            . "$root/helpers/20.Capabilities.ps1"
            . "$root/helpers/27.SecurityAnalyzer.ps1"
            . "$root/helpers/29.IdentityReview.ps1"
            . "$root/helpers/30.Controls.ps1"
            . "$root/helpers/35.Reporting.ps1"
            . "$root/connectors/Vbr.ps1"
            function Set-MtConnectionState { param($Service,$Value,$Account,$Tenant) $script:state = $Value }
            function Get-MtConnectionState { param($Service) $script:state }
            function Clear-MtConnectionState { param($Service) $script:state = $null }
            function Get-MtSetting { param($Name) if ($Name -eq 'VBR.Server') { $script:testServerSetting } else { $true } }
            function Invoke-Maester { param($Pack,$SkipBuiltIn,$TestId,$NonInteractive,$DisableTelemetry,$SkipVersionCheck,$PassThru,$Config,$OutputFolder) & $script:action }
            Initialize-VbrCatalog
            $script:handler = [VbrMockHttpHandler]::new()
            $script:VbrSession = @{ Origin = [uri]'https://vbr.example.net:9419'; Client = [Net.Http.HttpClient]::new($script:handler)
                Principal = 'synthetic-reader'; Profile = 'OperationalReader'; AccessMode = 'OperationalReader'; ApiRevision = '1.3-rev2'
                AuthenticationMethod = 'Password'; ServerName = 'vbr.example.net'; EndpointLabel = 'vbr.example.net:9419'
                ConnectedAt = [DateTimeOffset]::UtcNow; TransportSecurity = 'Verified'; Generation = [guid]::NewGuid().ToString()
                ServerIdentity = 'synthetic-server'; AccessToken = 'SENTINEL_ACCESS'; RefreshToken = 'SENTINEL_REFRESH'
                ExpiresOn = [DateTimeOffset]::UtcNow.AddHours(1); Busy = $false }
            # New-Module otherwise imports its exports into the caller and can
            # shadow the real Maester commands used by later native validation.
            Export-ModuleMember -Function @() -Variable @() -Alias @()
        } -ArgumentList $script:transportRoot
        return $module
    }
    function New-CollectionJson([string[]]$Ids, [int]$Total, [int]$Skip = 0) {
        $data = @($Ids | ForEach-Object { @{ id = $_; type = 'VSphereBackup' } })
        ConvertTo-Json -InputObject @{ data = $data; pagination = @{ total = $Total; count = $data.Count; skip = $Skip; limit = 200 } } -Compress -Depth 5
    }
    $script:id1 = '11111111-1111-1111-1111-111111111111'
    $script:id2 = '22222222-2222-2222-2222-222222222222'
}
BeforeEach { $script:pack = New-TestPack }
AfterEach {
    & $pack { if ($script:VbrSession) { $script:VbrSession.Client.Dispose() }; Clear-VbrCache; $script:VbrScope = $null }
    Remove-Module $pack -ErrorAction SilentlyContinue
}

Describe 'Declarative transport safety' {
    It 'preserves the best-practices payload envelope through real transport and GetEvidence for 0, 1 and 2 items' {
        & $pack {
            $script:VbrSession.Profile='ComprehensiveAdministrator'
            $script:VbrSession.AccessMode='ComprehensiveAdministrator'
            for($n=0;$n -le 2;$n++){
                $items=@(for($i=0;$i -lt $n;$i++){@{id=([guid]::NewGuid().ToString());bestPractice="Synthetic $i";note='PRIVATE_TRANSPORT_NOTE';status='OK'}})
                $body=ConvertTo-Json -InputObject @{items=$items} -Depth 6 -Compress
                $script:handler.Enqueue(200,$body)
                $e=Get-VbrAssessmentEvidence 'GetBestPracticesComplianceResult' -BypassCache
                $e.Data | Should -BeOfType [System.Collections.IDictionary]
                ($e.Data.items -is [array]) | Should -BeTrue
                $e.Data.items.Count | Should -Be $n
                if($n){$e.Data.items[0].bestPractice | Should -BeOfType [string]; $e.Data.items[0].id | Should -BeOfType [string]}
                $script:handler.Requests[$n] | Should -Be 'GET /api/v1/securityAnalyzer/bestPractices'
            }
            $script:handler.Requests.Count | Should -Be 3
        }
    }
    It 'denies both administrator-only analyzer GETs before network access for the reader profile' {
        & $pack {
            {Get-VbrAssessmentEvidence 'GetSecurityAnalyzerSession' -BypassCache} | Should -Throw 'VBR.AdminProfileRequired'
            {Get-VbrAssessmentEvidence 'GetBestPracticesComplianceResult' -BypassCache} | Should -Throw 'VBR.AdminProfileRequired'
            $script:handler.Requests.Count | Should -Be 0
        }
    }
    It 'retains incomplete finding rows but rejects a missing or non-array findings list' {
        & $pack {
            $script:VbrSession.Profile='ComprehensiveAdministrator'
            $script:VbrSession.AccessMode='ComprehensiveAdministrator'
            $script:handler.Enqueue(200,'{"items":[{"id":"11111111-1111-1111-1111-111111111111","status":"OK"},{"id":"22222222-2222-2222-2222-222222222222","bestPractice":"Synthetic"},null]}')
            $e = Get-VbrAssessmentEvidence 'GetBestPracticesComplianceResult' -BypassCache
            $v = Test-VbrAnalyzerFindings $null $e.Data $null
            $v.Status | Should -Be 'Investigate'
            $v.Measured.SourceItems | Should -Be 3
            $v.Measured.Unresolved | Should -Be 3
            $v.Measured.Items[1].ReportedStatus | Should -Be 'Unknown'
            foreach($body in @('{}','{"items":null}','{"items":{}}')){
                $script:handler.Enqueue(200,$body)
                {Get-VbrAssessmentEvidence 'GetBestPracticesComplianceResult' -BypassCache} | Should -Throw 'VBR.IncompleteSchema'
            }
            $script:handler.Enqueue(404,'not found')
            {Get-VbrAssessmentEvidence 'GetSecurityAnalyzerSession' -BypassCache} | Should -Throw 'VBR.HttpStatus.404'
        }
    }
    It 'rejects unknown operations, invalid path parameters, and administrator collection before HTTP' {
        & $pack {
            { Invoke-VbrRestRequest Unknown } | Should -Throw 'VBR.UnregisteredOperation'
            { Invoke-VbrRestRequest GetJob @{ id = '../oauth2/token' } } | Should -Throw 'VBR.InvalidParameter'
            { Invoke-VbrRestRequest GetJob @{ id = '11111111-1111-1111-1111-111111111111'; injected = 1 } } | Should -Throw 'VBR.InvalidParameter'
            { Invoke-VbrRestRequest GetServerInfo } | Should -Throw 'VBR.AdminProfileRequired'
            $script:handler.Requests.Count | Should -Be 0
        }
    }
    It 'follows server-capped pages by actual count and validates the total' {
        $page1 = New-CollectionJson @($id1) 2
        $page2 = New-CollectionJson @($id2) 2 1
        & $pack { param($a,$b)
            $script:handler.Enqueue(200,$a); $script:handler.Enqueue(200,$b)
            $r = Invoke-VbrRestRequest GetAllJobs
            $r.Data.Count | Should -Be 2
            $r.Complete | Should -BeTrue
            $script:handler.Requests[1] | Should -Be 'GET /api/v1/jobs?limit=200&skip=1'
        } $page1 $page2
    }
    It 'rejects duplicate IDs and changing/empty incomplete pages without returning a partial collection' {
        $page = New-CollectionJson @($id1) 2
        $duplicate = New-CollectionJson @($id1) 2 1
        & $pack { param($a,$b)
            $script:handler.Enqueue(200,$a); $script:handler.Enqueue(200,$b)
            { Invoke-VbrRestRequest GetAllJobs } | Should -Throw 'VBR.DuplicateIdentity'
        } $page $duplicate
        $changed = New-CollectionJson @($id2) 3 1
        $empty = New-CollectionJson @() 2 1
        & $pack { param($a,$changed,$empty)
            $script:handler.Enqueue(200,$a); $script:handler.Enqueue(200,$changed)
            { Invoke-VbrRestRequest GetAllJobs } | Should -Throw 'VBR.ChangingCollection'
            $script:handler.Enqueue(200,$a); $script:handler.Enqueue(200,$empty)
            { Invoke-VbrRestRequest GetAllJobs } | Should -Throw 'VBR.IncompletePagination'
        } $page $changed $empty
    }
    It 'accepts the schema jobIdFilter query and rejects an invented jobId query' {
        & $pack {
            { Invoke-VbrRestRequest GetAllSessions @{ jobId = '11111111-1111-1111-1111-111111111111' } } | Should -Throw 'VBR.InvalidParameter'
            $script:handler.Enqueue(200,'{"data":[],"pagination":{"count":0,"total":0}}')
            $null = Invoke-VbrRestRequest GetAllSessions @{ jobIdFilter = '11111111-1111-1111-1111-111111111111' }
            $script:handler.Requests[0] | Should -Be 'GET /api/v1/sessions?jobIdFilter=11111111-1111-1111-1111-111111111111&limit=200&skip=0'
        }
    }
    It 'does not retry 403 or follow redirects, and never surfaces the error body' {
        & $pack {
            $script:handler.Enqueue(403,'SENTINEL_PASSWORD'); $script:handler.Enqueue(302,'SENTINEL_PASSWORD')
            { Invoke-VbrRestRequest GetAllJobs } | Should -Throw 'VBR.PermissionDenied'
            { Invoke-VbrRestRequest GetAllJobs } | Should -Throw 'VBR.HttpStatus.302'
            $script:handler.Requests.Count | Should -Be 2
        }
    }
    It 'refreshes once per logical paged request and stops a second 401' {
        & $pack {
            $script:handler.Enqueue(401,'')
            $script:handler.Enqueue(200,'{"access_token":"SENTINEL_NEW","refresh_token":"SENTINEL_ROTATED","token_type":"bearer","expires_in":900}')
            $script:handler.Enqueue(401,'')
            { Invoke-VbrRestRequest GetAllJobs } | Should -Throw 'VBR.HttpStatus.401'
            @($script:handler.Requests | Where-Object { $_ -like 'POST*' }).Count | Should -Be 1
        }
    }
    It 'honors cancellation and rejects oversized response staging' {
        & $pack {
            $cancel = [Threading.CancellationTokenSource]::new(); $cancel.Cancel()
            try { { Invoke-VbrRestRequest GetAllJobs -CancellationToken $cancel.Token } | Should -Throw 'VBR.RequestFailed' }
            finally { $cancel.Dispose() }
            $script:handler.Requests.Count | Should -Be 0
            $script:handler.Enqueue(200,('x' * 4194305))
            { Invoke-VbrRestRequest GetAllJobs } | Should -Throw 'VBR.ResponseLimit'
        }
    }
    It 'keeps timestamps as strings and rejects duplicate JSON fields' {
        & $pack {
            (ConvertFrom-VbrJson '{"time":"2026-11-26T12:00:00+01:00"}').time | Should -BeOfType [string]
            { ConvertFrom-VbrJson '{"id":1,"id":2}' } | Should -Throw 'VBR.InvalidJson'
        }
    }
    It 'rejects an untrusted TLS server using the production certificate policy' {
        & $pack {
            $server = [VbrUntrustedTlsServer]::new()
            $handler = New-VbrHttpClientHandler
            $client = [Net.Http.HttpClient]::new($handler)
            $session = @{ Origin = [uri]"https://localhost:$($server.Port)"; Client = $client; AccessToken = 'SENTINEL_ACCESS' }
            $deadline = [Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds(5))
            try { { Invoke-VbrHttp $session ([uri]::new($session.Origin,'/api/v1/jobs')) GET $null $deadline.Token } | Should -Throw 'VBR.TransportFailure' }
            finally { $deadline.Dispose(); $client.Dispose(); $server.Dispose() }
        }
    }
    It 'accepts custom DNS, IPv4, IPv6 and ports without rewriting the configured origin' {
        & $pack {
            foreach ($origin in @('https://backup.example.net:10443','https://192.0.2.10:9419','https://[2001:db8::10]:10443','https://backup.example.net','https://backup.example.net:65535')) {
                $uri = Resolve-VbrServerOrigin $origin
                $session = @{ Origin = $uri }
                $operation = Resolve-VbrOperationUri $session $script:VbrOperations.GetAllJobs @{}
                $operation.GetLeftPart([UriPartial]::Authority) | Should -Be $uri.GetLeftPart([UriPartial]::Authority)
                $operation.AbsolutePath | Should -Be '/api/v1/jobs'
            }
        }
    }
    It 'rejects malformed origins before prompting or disposing the current connection and hides raw values' {
        & $pack {
            foreach ($origin in @('vbr.example.net:9419','https://u:SENTINEL_SECRET@host:99999','https://host:0','https://host/api/v1','https://host/?x=y','https://host/#fragment','ftp://host','https://[fe80::1%251]:9419','https://host\api','')) {
                try { Connect-VbrRest -Server $origin; throw 'Expected rejection' }
                catch { $_.Exception.Message | Should -Be 'VBR.InvalidServerOrigin'; ($_ | Out-String) | Should -Not -Match 'SENTINEL_SECRET' }
            }
            $script:handler.Disposed | Should -BeFalse
            $script:handler.Requests.Count | Should -Be 0
            { Connect-VbrRest -Server 'http://127.0.0.1:9419' } | Should -Throw 'VBR.HttpOptInRequired'
            { Connect-VbrRest -Server 'http://127.0.0.1:9419' -AllowHttp -SkipCertificateCheck } | Should -Throw 'VBR.CertificateBypassRequiresHttps'
            $script:testServerSetting='http://127.0.0.1:9419'
            { Connect-VbrRest } | Should -Throw 'VBR.HttpOptInRequired'
        }
    }
    It 'keeps certificate bypass scoped to the explicitly opted-in handler' {
        & $pack {
            $globalCallback=[Net.ServicePointManager]::ServerCertificateValidationCallback
            $insecure=New-VbrHttpClientHandler -SkipCertificateCheck
            $secure=New-VbrHttpClientHandler
            try {
                $secure.ServerCertificateCustomValidationCallback | Should -BeNullOrEmpty
                $insecure.ServerCertificateCustomValidationCallback | Should -Be ([Net.Http.HttpClientHandler]::DangerousAcceptAnyServerCertificateValidator)
                $insecure.AllowAutoRedirect | Should -BeFalse
                $insecure.UseProxy | Should -BeFalse
                [Net.ServicePointManager]::ServerCertificateValidationCallback | Should -Be $globalCallback
            } finally { $insecure.Dispose(); $secure.Dispose() }
        }
    }
    It 'requires actual boolean HTTP opt-in and rejects foreign scheme, host and port before sending' {
        & $pack {
            $script:VbrSession.Origin=[uri]'http://127.0.0.1:10443'
            foreach($flag in @($null,$false,'true',1)) {
                $script:VbrSession.AllowHttp=$flag
                { Invoke-VbrHttp $script:VbrSession ([uri]'http://127.0.0.1:10443/api/v1/jobs') GET $null ([Threading.CancellationToken]::None) } | Should -Throw 'VBR.UnsafeOrigin'
            }
            $script:VbrSession.AllowHttp=$true
            foreach($uri in @('https://127.0.0.1:10443/api/v1/jobs','http://127.0.0.1:10444/api/v1/jobs','http://localhost:10443/api/v1/jobs','http://u:p@127.0.0.1:10443/api/v1/jobs')) {
                { Invoke-VbrHttp $script:VbrSession ([uri]$uri) GET $null ([Threading.CancellationToken]::None) } | Should -Throw 'VBR.UnsafeOrigin'
            }
            $script:handler.Requests.Count | Should -Be 0
        }
    }
    It 'marks insecure findings and warns again before an assessment without changing its result' {
        & $pack {
            function ConvertTo-VbrReadableFinding { param($Verdict) '### Synthetic finding' }
            $script:VbrSession.TransportSecurity='Plaintext'
            (ConvertTo-VbrVerdictMarkdown ([pscustomobject]@{Status='Pass'})) | Should -Match 'Transport security warning:.*without TLS'
            $script:action={ 'Synthetic result' }
            $result=Invoke-VbrScopedAssessment -WarningVariable warnings -WarningAction SilentlyContinue
            $result | Should -Be 'Synthetic result'
            @($warnings).Count | Should -Be 1
            $script:VbrSession.TransportSecurity='Verified'
            (ConvertTo-VbrVerdictMarkdown ([pscustomobject]@{Status='Pass'})) | Should -Be '### Synthetic finding'
        }
    }
    It 'connects, refreshes and logs out over explicit HTTP or unverified TLS with security metadata' {
        & $pack {
            foreach($tls in @($false,$true)) {
                $server=[VbrConnectionTestServer]::new($tls)
                $credential=[pscredential]::new('synthetic-reader',(ConvertTo-SecureString 'SYNTHETIC_PASSWORD' -AsPlainText -Force))
                $scheme=if($tls){'https'}else{'http'}
                $arguments=@{Server=$scheme+'://127.0.0.1:'+$server.Port;Credential=$credential;Profile='OperationalReader';WarningAction='SilentlyContinue'}
                if($tls){$arguments.SkipCertificateCheck=$true}else{$arguments.AllowHttp=$true}
                try {
                    Connect-VbrRest @arguments
                    $expected=if($tls){'CertificateUnverified'}else{'Plaintext'}
                    (Get-VbrConnectionDescription).TransportSecurity | Should -Be $expected
                    $script:state.TransportSecurity | Should -Be $expected
                    $script:VbrSession.AllowHttp | Should -Be (-not $tls)
                    Update-VbrConnection
                    Disconnect-VbrRest
                    $server.Requests.Count | Should -Be 5
                    $server.Requests[0] | Should -Be 'POST /api/oauth2/token HTTP/1.1'
                    $server.Requests[1] | Should -Be 'GET /api/v1/jobs?limit=200&skip=0 HTTP/1.1'
                    $server.Requests[2] | Should -Be 'POST /api/oauth2/token HTTP/1.1'
                    $server.Requests[3] | Should -Be 'GET /api/v1/jobs?limit=200&skip=0 HTTP/1.1'
                    $server.Requests[4] | Should -Be 'POST /api/oauth2/logout HTTP/1.1'
                } finally { if($script:VbrSession){Disconnect-VbrRest};$server.Dispose() }
            }
        }
    }
    It 'rejects self-signed TLS by default after an insecure client and never follows HTTP redirects' {
        & $pack {
            $insecure=New-VbrHttpClientHandler -SkipCertificateCheck;$insecure.Dispose()
            foreach($tls in @($true,$false)) {
                $server=[VbrConnectionTestServer]::new($tls,(-not $tls))
                $credential=[pscredential]::new('synthetic-reader',(ConvertTo-SecureString 'SYNTHETIC_PASSWORD' -AsPlainText -Force))
                $scheme=if($tls){'https'}else{'http'}
                try {
                    { Connect-VbrRest -Server ($scheme+'://127.0.0.1:'+$server.Port) -Credential $credential -AllowHttp:(-not $tls) -WarningAction SilentlyContinue } | Should -Throw 'VBR.ConnectionFailed'
                    $script:VbrSession | Should -BeNullOrEmpty
                    $server.Requests.Count | Should -Be $(if($tls){0}else{1})
                } finally { $server.Dispose() }
            }
        }
    }
    It 'bounds retry count and Retry-After by the logical deadline' {
        & $pack {
            1..3 | ForEach-Object { $script:handler.Enqueue(503,'') }
            { Invoke-VbrRestRequest GetAllJobs } | Should -Throw 'VBR.HttpStatus.503'
            $script:handler.Requests.Count | Should -Be 3
            $script:handler.Enqueue(429,'',10)
            { Invoke-VbrRestRequest GetAllJobs -TimeoutSeconds 1 } | Should -Throw 'VBR.RetryDeadlineExceeded'
        }
    }
    It 'propagates duplicate restore-point collection faults through the real history dispatcher' {
        $job=Get-Content "$PSScriptRoot/../fixtures/agent-windows.json" -Raw
        & $pack { param($job)
            . "$script:VbrPackRoot/helpers/20.Capabilities.ps1"
            . "$script:VbrPackRoot/helpers/30.Controls.ps1"
            $script:handler.Enqueue(200,'{"data":[{"id":"11111111-1111-1111-1111-111111111111","type":"WindowsAgentBackup"}],"pagination":{"total":1,"count":1}}')
            $script:handler.Enqueue(200,$job)
            $script:handler.Enqueue(200,'{"data":[{"id":"33333333-3333-3333-3333-333333333333","jobId":"11111111-1111-1111-1111-111111111111"}],"pagination":{"total":1,"count":1}}')
            $script:handler.Enqueue(200,'{"data":[{"id":"88888888-8888-8888-8888-888888888888","backupId":"33333333-3333-3333-3333-333333333333","creationTime":"2026-11-30T12:00:00Z"},{"id":"88888888-8888-8888-8888-888888888888","backupId":"33333333-3333-3333-3333-333333333333","creationTime":"2026-11-30T12:00:00Z"}],"pagination":{"total":2,"count":2}}')
            {Invoke-VbrNativeControl '3006' @{ExpectedJobIds=@('11111111-1111-1111-1111-111111111111');ExpectedProtectedObjectIds=@('22222222-2222-2222-2222-222222222222')}}|Should -Throw 'VBR.AssessmentError: VBR.DuplicateIdentity'
            $script:handler.Requests.Count|Should -Be 4
        } $job
    }
}

Describe 'Assessment cache isolation' {
    It 'copies cached evidence, bypasses explicitly, and leaves direct calls uncached after a wrapper run' {
        $page = New-CollectionJson @($id1) 1
        & $pack { param($json)
            1..3 | ForEach-Object { $script:handler.Enqueue(200,$json) }
            $script:action = {
                $a = Invoke-VbrRestRequest GetAllJobs
                $a.Data[0].type = 'mutated'
                $b = Invoke-VbrRestRequest GetAllJobs
                $b.CacheHit | Should -BeTrue
                $b.Data[0].type | Should -Be 'VSphereBackup'
                (Invoke-VbrRestRequest GetAllJobs -BypassCache).CacheHit | Should -BeFalse
            }
            Invoke-VbrScopedAssessment
            $script:VbrScope | Should -BeNullOrEmpty
            (Invoke-VbrRestRequest GetAllJobs).CacheHit | Should -BeFalse
            $script:handler.Requests.Count | Should -Be 3
        } $page
    }
    It 'disposes a failing scope and rejects nested assessment' {
        & $pack {
            $script:action = { Invoke-VbrScopedAssessment }
            { Invoke-VbrScopedAssessment } | Should -Throw 'VBR.NestedAssessmentUnsupported'
            $script:VbrScope | Should -BeNullOrEmpty
        }
    }
    It 'extends an endpoint and adapter without changing the handler and isolates operation/path identities' {
        $page = New-CollectionJson @($id1) 1
        & $pack { param($json)
            # This registration exists only in the private offline test module, not a shipped hook.
            function ConvertFrom-VbrFutureCollection { param($Payload,$Definition,$Offset) ConvertFrom-VbrSkipLimit $Payload $Definition $Offset }
            $def = ConvertFrom-VbrJson ($script:VbrOperations.GetAllJobs | ConvertTo-Json -Depth 8)
            $def.Id = 'FutureRead'; $def.Path = '/api/v1/future'; $def.Adapter = 'FutureCollection'
            $script:VbrOperations.FutureRead = $def
            $script:VbrAdapterCommands.FutureRead = @{ Request = $script:VbrAdapterCommands.GetAllJobs.Request; Response = (Get-Command ConvertFrom-VbrFutureCollection) }
            $before = (Get-Command Invoke-VbrRestRequest).ScriptBlock.ToString()
            $script:handler.Enqueue(200,$json); $script:handler.Enqueue(200,$json)
            $script:action = {
                (Invoke-VbrRestRequest GetAllJobs).CacheHit | Should -BeFalse
                (Invoke-VbrRestRequest FutureRead).CacheHit | Should -BeFalse
                (Invoke-VbrRestRequest FutureRead).CacheHit | Should -BeTrue
            }
            Invoke-VbrScopedAssessment
            $script:handler.Requests[1] | Should -Be 'GET /api/v1/future?limit=200&skip=0'
            (Get-Command Invoke-VbrRestRequest).ScriptBlock.ToString() | Should -Be $before
        } $page
    }
    It 'supports a new cursor pagination convention through adapters, without handler edits' {
        & $pack {
            function Get-VbrFutureCursorParameters {
                param($Parameters,$PageState)
                $p = @{} + $Parameters
                if ($PageState) { $p.cursor = [string]$PageState }
                $p
            }
            function ConvertFrom-VbrFutureCursor {
                param($Payload,$Definition,$PageState)
                @{ Data = $Payload.data; Total = $Payload.total; Done = ($null -eq $Payload.next); NextState = $Payload.next }
            }
            $def = ConvertFrom-VbrJson ($script:VbrOperations.GetAllJobs | ConvertTo-Json -Depth 8)
            $def.Id = 'FutureCursor'; $def.Path = '/api/v1/cursor'
            $def.Adapter = 'FutureCursor'; $def.RequestAdapter = 'FutureCursor'
            $def.Parameters = @{ cursor = @{ Type = 'String'; Location = 'Query'; Pattern = '^c[0-9]+$'; MaximumLength = 32 } }
            $script:VbrOperations.FutureCursor = $def
            $script:VbrAdapterCommands.FutureCursor = @{ Request = (Get-Command Get-VbrFutureCursorParameters); Response = (Get-Command ConvertFrom-VbrFutureCursor) }
            $before = (Get-Command Invoke-VbrRestRequest).ScriptBlock.ToString()
            $script:handler.Enqueue(200,'{"data":[{"id":"one"}],"total":2,"next":"c2"}')
            $script:handler.Enqueue(200,'{"data":[{"id":"two"}],"total":2,"next":null}')
            $r = Invoke-VbrRestRequest FutureCursor
            $r.Data.Count | Should -Be 2
            $script:handler.Requests[0] | Should -Be 'GET /api/v1/cursor'
            $script:handler.Requests[1] | Should -Be 'GET /api/v1/cursor?cursor=c2'
            (Get-Command Invoke-VbrRestRequest).ScriptBlock.ToString() | Should -Be $before
        }
    }
}
}
}
