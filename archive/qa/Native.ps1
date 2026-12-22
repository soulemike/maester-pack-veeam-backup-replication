function Invoke-VbrNativeValidation {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Bundle)
    $root = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
    $packRoot = Join-Path $root 'pack'
    . (Join-Path $root 'archive/qa/Coverage.ps1')
    $classificationCatalog=Test-VbrCoverageCatalog -Root $Bundle
    $run = Join-Path $root ('.tools/native/' + [guid]::NewGuid().ToString())
    $null = New-Item -ItemType Directory -Path $run -Force
    $oldHome = $env:MAESTER_PACK_HOME; $oldTelemetry = $env:MAESTER_DISABLE_TELEMETRY
    $module = $null
    Push-Location $run
    try {
        $env:MAESTER_PACK_HOME = Join-Path $run 'packs'; $env:MAESTER_DISABLE_TELEMETRY = '1'
        $lock = Join-Path $run 'maester-packs.lock.json'
        $null = Install-MtPack -Source $Bundle -Scope Project -PackLock $lock -AcceptRisk High -NonInteractive -IncludeRecent
        $installed=Get-MtPack -Id 'soulemike.veeam-backup-replication' -PackLock $lock
        $allowed=@('assets','helpers','connectors','tests','catalog','public','docs','README.md','LICENSE','maester-pack.json','maester-pack.guide.json')
        if($installed.Status -ne 'Ready' -or @(Get-ChildItem -LiteralPath $installed.Path -Force|Where-Object{$_.Name -cnotin $allowed}).Count -or
            @(Get-ChildItem -LiteralPath $installed.Path -Recurse -Force|Where-Object{$_.Name -in @('archive','qa','lab','.private','.tools','implementation-plan.md','build-report.md','testing.md') -or $_.Extension -in @('.iso','.lic','.nupkg')}).Count){throw 'Installed pack includes non-runtime archive or private content'}
        foreach($asset in @('banner.png','banner.svg')){
            $relative=Join-Path 'assets' $asset
            $sourceAsset=Join-Path $Bundle $relative
            $installedAsset=Join-Path $installed.Path $relative
            if(-not(Test-Path -LiteralPath $installedAsset -PathType Leaf) -or
                (Get-FileHash -LiteralPath $sourceAsset -Algorithm SHA256).Hash -cne
                (Get-FileHash -LiteralPath $installedAsset -Algorithm SHA256).Hash){throw 'Installed pack banner asset missing or changed'}
        }
        # Introspection is QA-only: exercise the same installed private module and
        # native loader used by Connect-Maester and Invoke-Maester, without live login.
        $module = & (Get-Module Maester) {
            param($lock)
            $set = @(Initialize-MtPackSet -PackLock $lock)
            $pack = $set | Where-Object Id -EQ 'soulemike.veeam-backup-replication'
            if (-not $pack -or $pack.Status -ne 'Ready') { throw 'Installed pack is not Ready.' }
            Import-MtPackModule -Pack $pack -PackSet $set
        } $lock
        Add-Type -Path (Join-Path $PSScriptRoot 'MockHttp.cs')
        # Real native connector forwarding, against bounded loopback fixtures only.
        foreach ($tls in @($false,$true)) {
            $server = [VbrConnectionTestServer]::new($tls)
            $credential = [pscredential]::new('synthetic-reader',(ConvertTo-SecureString 'SYNTHETIC_PASSWORD' -AsPlainText -Force))
            $scheme = if ($tls) { 'https' } else { 'http' }
            $settings = @{ Server = $scheme+'://127.0.0.1:'+$server.Port; Credential = $credential; Profile = 'OperationalReader' }
            if ($tls) { $settings.SkipCertificateCheck = $true } else { $settings.AllowHttp = $true }
            try {
                Connect-Maester -Service VBR.RestApi -ServiceSetting $settings -WarningAction SilentlyContinue | Out-Null
                $description = & $module { Get-VbrConnectionDescription }
                $expectedSecurity = if ($tls) { 'CertificateUnverified' } else { 'Plaintext' }
                if (-not $description -or $description.TransportSecurity -cne $expectedSecurity) { throw 'Native transport switch forwarding failed.' }
                & $module { Update-VbrConnection; Disconnect-VbrRest }
                if ($server.Requests.Count -ne 5) { throw 'Native connector lifecycle did not complete.' }
            } finally { & $module { Disconnect-VbrRest }; $server.Dispose() }
        }
        $server = [VbrConnectionTestServer]::new($false)
        try {
            Connect-Maester -Service VBR.RestApi -ServiceSetting @{Server=('http://127.0.0.1:'+$server.Port);Credential=$credential;AllowHttp='true'} -WarningAction SilentlyContinue -ErrorAction SilentlyContinue | Out-Null
            if ((& $module { $null -ne $script:VbrSession }) -or $server.Requests.Count -ne 0) { throw 'Native connector accepted a string transport opt-in.' }
        } finally { & $module { Disconnect-VbrRest }; $server.Dispose() }
        $appServer = [VbrConnectionTestServer]::new($true,$false,$true)
        $appCredential = [pscredential]::new('urn:veeam:oauth:client:synthetic-app',(ConvertTo-SecureString 'SYNTHETIC_APP_SECRET' -AsPlainText -Force))
        try {
            Connect-Maester -Service VBR.RestApi -ServiceSetting @{Server=('https://127.0.0.1:'+$appServer.Port);Credential=$appCredential;AuthenticationMethod='Application';SkipCertificateCheck=$true} -WarningAction SilentlyContinue | Out-Null
            $appDescription = & $module { Get-VbrConnectionDescription }
            if($appDescription.AuthenticationMethod -cne 'Application' -or $appDescription.ApiRevision -cne '1.3-rev3'){throw 'Native application-authentication parameters were not forwarded.'}
            & $module { Update-VbrConnection; Disconnect-VbrRest }
            $appPaths=@($appServer.Requests | ForEach-Object { ($_ -split ' ')[1] })
            if($appServer.Requests.Count -ne 7 -or
                ($appPaths -join ',') -cne '/api/oauth2/token,/api/v1/security/applications?limit=200&skip=0,/api/v1/jobs?limit=200&skip=0,/api/oauth2/token,/api/v1/security/applications?limit=200&skip=0,/api/v1/jobs?limit=200&skip=0,/api/oauth2/logout' -or
                ($appServer.AuthorizationSchemes -join ',') -cne 'Basic,Bearer,Bearer,Basic,Bearer,Bearer,Bearer' -or
                ($appServer.ApiRevisions -join ',') -cne '1.3-rev3,1.3-rev3,1.3-rev2,1.3-rev3,1.3-rev3,1.3-rev2,1.3-rev3' -or
                $appServer.TokenBodies.Count -ne 2 -or @($appServer.TokenBodies|Where-Object {$_ -cne 'grant_type=client_credentials'}).Count){throw 'Native application token lifecycle used a wrong grant, path or revision.'}
        } finally { & $module { Disconnect-VbrRest }; $appServer.Dispose(); $appCredential.Password.Dispose() }
        & $module {
            Initialize-VbrCatalog
            $script:handler = [VbrMockHttpHandler]::new()
            $script:VbrSession = @{ Origin = [uri]'https://vbr.example.net:9419'; Client = [Net.Http.HttpClient]::new($script:handler)
                Principal = 'synthetic-account'; Profile = 'ComprehensiveAdministrator'; AccessMode = 'ComprehensiveAdministrator'; Generation = [guid]::NewGuid().ToString()
                ServerIdentity = 'synthetic-server'; AccessToken = 'SENTINEL_ACCESS'; RefreshToken = 'SENTINEL_REFRESH'
                ExpiresOn = [DateTimeOffset]::UtcNow.AddHours(1); Busy = $false
                AuthenticationMethod='Password';ApiRevision='1.3-rev2';SupportsApiRevision3=$true;ServerName='vbr.example.net';EndpointLabel='vbr.example.net:9419';ConnectedAt=[DateTimeOffset]::UtcNow;TransportSecurity='Verified' }
            Set-VbrMaesterState
        }
        $invoke = @{ Pack = 'VBR'; SkipBuiltIn = $true; PackLock = $lock; NonInteractive = $true
            PassThru = $true; DisableTelemetry = $true; SkipVersionCheck = $true; OutputFolder = (Join-Path $run 'reports') }
        $baseline = Get-Content (Join-Path $packRoot 'catalog/build-baseline.json') -Raw | ConvertFrom-Json
        $defaultBuild = [string]$baseline.MinimumVersion
        $previousBuild = [version]$defaultBuild
        if ($previousBuild.Revision -gt 0) {
            $previousBuild = '{0}.{1}.{2}.{3}' -f $previousBuild.Major,$previousBuild.Minor,$previousBuild.Build,($previousBuild.Revision - 1)
        } else {
            $previousBuild = '13.1.0.0'
        }
        & $module { param($build) $script:handler.Enqueue(200,('{"vbrId":"11111111-1111-1111-1111-111111111111","buildVersion":"' + $build + '"}')) } $defaultBuild
        $pass = Invoke-Maester @invoke -TestId MP.VBR.1001 -Config @{}
        & $module { param($build) $script:handler.Enqueue(200,('{"vbrId":"11111111-1111-1111-1111-111111111111","buildVersion":"' + $build + '"}')) } $previousBuild
        $defaultFail = Invoke-Maester @invoke -TestId MP.VBR.1001 -Config @{}
        if (($defaultFail.Tests | Where-Object Id -EQ 'MP.VBR.1001').Result -ne 'Failed') { throw 'Native 1001 default did not reject the preceding build.' }
        & $module { $script:handler.Enqueue(200,'{"isEnabled":false}') }
        $fail = Invoke-Maester @invoke -TestId MP.VBR.2001 -Config @{}
        & $module { $script:VbrSession.Profile = 'OperationalReader'; $script:VbrSession.AccessMode = 'OperationalReader' }
        $investigate = Invoke-Maester @invoke -TestId MP.VBR.2001 -Config @{}
        & $module { $script:VbrSession.Profile = 'ComprehensiveAdministrator'; $script:VbrSession.AccessMode = 'ComprehensiveAdministrator'; $script:handler.Enqueue(403,'SENTINEL_PASSWORD') }
        $errorResult = Invoke-Maester @invoke -TestId MP.VBR.2001 -Config @{}
        $notRun = Invoke-Maester @invoke -TestId MP.VBR.2001 -Config @{} -DryRun
        Clear-MtConnectionState -Service VBR.RestApi
        $skipped = Invoke-Maester @invoke -TestId MP.VBR.2001 -Config @{}
        $actual = @(
            ($pass.Tests | Where-Object Id -EQ 'MP.VBR.1001').Result
            ($fail.Tests | Where-Object Id -EQ 'MP.VBR.2001').Result
            ($investigate.Tests | Where-Object Id -EQ 'MP.VBR.2001').Result
            ($errorResult.Tests | Where-Object Id -EQ 'MP.VBR.2001').Result
            ($skipped.Tests | Where-Object Id -EQ 'MP.VBR.2001').Result
            ($notRun.Tests | Where-Object Id -EQ 'MP.VBR.2001').Result
        )
        $expected = @('Passed','Failed','Investigate','Error','Skipped','NotRun')
        if (($actual -join ',') -ne ($expected -join ',')) { throw "Native outcome mismatch: $($actual -join ',')" }

        # Parameter precedence must be the engine's, not a pack-side overlay implementation.
        & $module { Set-VbrMaesterState; $script:handler.Enqueue(200,'{"vbrId":"11111111-1111-1111-1111-111111111111","buildVersion":"13.1.2.57"}') }
        $explicitPass = Invoke-Maester @invoke -TestId MP.VBR.1001 -Config @{ GlobalSettings = @{ 'VBR.MinimumServerBuild' = '13.1.2.57' } }
        if (($explicitPass.Tests | Where-Object Id -EQ 'MP.VBR.1001').Result -ne 'Passed') { throw 'Native explicit minimum 13.1.2.57 was not applied.' }
        & $module { $script:handler.Enqueue(200,'{"vbrId":"11111111-1111-1111-1111-111111111111","buildVersion":"13.1.2.57"}') }
        $overlay = Invoke-Maester @invoke -TestId MP.VBR.1001 -Config @{ GlobalSettings = @{ 'VBR.MinimumServerBuild' = '13.1.2.58' } }
        if (($overlay.Tests | Where-Object Id -EQ 'MP.VBR.1001').Result -ne 'Failed') { throw 'Native GlobalSettings binding was not applied.' }
        & $module { $script:handler.Enqueue(200,'{"vbrId":"11111111-1111-1111-1111-111111111111","buildVersion":"13.1.2.57"}') }
        $runtime = Invoke-MtTest -Id MP.VBR.1001 -Parameter @{ MinimumServerBuild = '13.1.2.57' } -Config @{ GlobalSettings = @{ 'VBR.MinimumServerBuild' = '13.1.2.58' } }
        if ($runtime.Result -ne 'Passed') { throw 'Native runtime parameter precedence was not applied.' }
        & $module {
            $script:handler.Requests.Clear()
            $script:handler.Enqueue(200,'{"isEnabled":true,"encryption":{"isEnabled":true}}')
            Set-VbrMaesterState
        }
        . (Join-Path $packRoot 'public/Invoke-VbrAssessment.ps1')
        $cached = Invoke-VbrAssessment -TestId MP.VBR.2001,MP.VBR.4001 -Config @{} -OutputFolder (Join-Path $run 'cache-report') -PassThru
        $requests = & $module { $script:handler.Requests.Count }
        if ($requests -ne 1 -or @($cached.Tests | Where-Object { $_.Id -in @('MP.VBR.2001','MP.VBR.4001') -and $_.Result -ne 'Passed' }).Count) { throw 'Native wrapper cache did not span the selected tests.' }
        & $module { $script:handler.Enqueue(200,'{"isEnabled":true,"encryption":{"isEnabled":true}}') }
        $second = Invoke-VbrAssessment -TestId MP.VBR.2001,MP.VBR.4001 -Config @{} -OutputFolder (Join-Path $run 'cache-report-2') -PassThru
        if ((& $module { $script:handler.Requests.Count }) -ne 2) { throw 'A second native assessment reused stale cache.' }
        & $module { $script:handler.Enqueue(200,'{"isEnabled":true}'); $script:handler.Enqueue(200,'{"isEnabled":true}') }
        $null = Invoke-MtTest -Id MP.VBR.2001 -Config @{}
        $null = Invoke-MtTest -Id MP.VBR.2001 -Config @{}
        if ((& $module { $script:handler.Requests.Count }) -ne 4) { throw 'Direct native calls used implicit caching.' }
        # The inventory step goes through the native runner, real transport adapters,
        # and Maester's HTML attachment writer, not through the report icon patcher.
        & $module {
            foreach ($definition in (Get-VbrEnvironmentSections).Values) {
                $operation = $script:VbrOperations[$definition[0]]
                if ($operation.Id -eq 'GetAllManagedServers') {
                    $script:handler.Enqueue(200,'{"data":[{"id":"server-1","name":"<synthetic-host>","description":"PRIVATE_INVENTORY_SENTINEL"}],"pagination":{"count":1,"total":1}}')
                } elseif ($operation.Id -eq 'GetServerInfo') {
                    $script:handler.Enqueue(200,'{"vbrId":"11111111-1111-1111-1111-111111111111","buildVersion":"13.1.2.57","patches":["Patch 1"]}')
                } elseif ($operation.Id -eq 'GetAllProxies') {
                    $script:handler.Enqueue(200,'{"data":[{"id":"proxy-1","name":"Proxy 1","server":{"hostId":"server-1","maxTaskCount":0}},{"id":"proxy-2","name":"Proxy 2","server":{"hostId":"hidden-host","hostName":"Host named by proxy"}},{"id":"proxy-3","name":"<synthetic-host>"}],"pagination":{"count":3,"total":3}}')
                } elseif ($operation.Id -eq 'GetAllJobsStates') {
                    $jobStates = @(@{id='job-1';name='Long running business-critical nightly backup job';type='VSphereBackup';repositoryId='repo-1'}, @{id='job-copy';name='Observed backup copy';type='BackupCopy';repositoryId='repo-copy'})
                    $script:handler.Enqueue(200,(ConvertTo-Json @{data=$jobStates;pagination=@{count=2;total=2}} -Compress))
                } elseif ($operation.Id -eq 'GetAllJobs') {
                    $script:handler.Enqueue(200,'{"data":[{"id":"job-1","type":"VSphereBackup","storage":{"backupProxies":{"proxyIds":["proxy-1"]}}}],"pagination":{"count":1,"total":1}}')
                } elseif ($operation.Id -eq 'GetAllRepositories') {
                    $script:handler.Enqueue(200,'{"data":[{"id":"repo-copy","name":"Observed recovery repository","type":"WinLocal"}],"pagination":{"count":1,"total":1}}')
                } elseif ($operation.Id -eq 'GetAllScaleOutRepositories') {
                    $script:handler.Enqueue(200,'{"data":[{"id":"repo-1","name":"Synthetic SOBR","performanceTier":{"performanceExtents":[{"id":"extent-1"},{"id":"EXTENT-1"}]}}],"pagination":{"count":1,"total":1}}')
                } elseif ($operation.Id -eq 'GetAllBackups') {
                    $items = @(1..101 | ForEach-Object { @{id="backup-$_";jobId='job-1';repositoryId='repo-1'} })
                    $script:handler.Enqueue(200, (ConvertTo-Json @{data=$items;pagination=@{count=101;total=101}} -Compress -Depth 5))
                } elseif ($operation.Id -eq 'GetAllTrafficRules') {
                    $script:handler.Enqueue(200,'{"trafficRules":[]}')
                } elseif ($operation.Paged) {
                    $script:handler.Enqueue(200,'{"data":[],"pagination":{"count":0,"total":0}}')
                } else { $script:handler.Enqueue(403,'PRIVATE_INVENTORY_SENTINEL') }
            }
        }
        $inventoryFolder = Join-Path $run 'inventory-report'
        $inventoryInvoke = $invoke + @{}
        $inventoryInvoke.OutputFolder = $inventoryFolder
        $inventory = Invoke-Maester @inventoryInvoke -TestId MP.VBR.0001 -Config @{}
        $attachment = @($inventory.Attachments | Where-Object Name -CEQ 'Environment Summary')
        $inventoryRow = @($inventory.Tests | Where-Object Id -CEQ 'MP.VBR.0001')
        if ($inventoryRow.Count -ne 1 -or $inventoryRow[0].Result -cne 'Skipped' -or $attachment.Count -ne 1 -or $attachment[0].TestId -cne 'MP.VBR.0001') { throw 'Native inventory step did not attach an unscored report page.' }
        $inventoryFile = Get-ChildItem -LiteralPath $inventoryFolder -Filter '*.html' -File | Select-Object -First 1
        $inventoryHtml = [IO.File]::ReadAllText($inventoryFile.FullName)
        $encoded = [regex]::Match($inventoryHtml, ('id="maester-attachment-' + $attachment[0].Id + '"[^>]*>([A-Za-z0-9+/=]+)</script>')).Groups[1].Value
        if (-not $encoded) { throw 'Native inventory attachment missing from HTML artifact.' }
        $buffer = [IO.MemoryStream]::new([Convert]::FromBase64String($encoded))
        $reader = [IO.StreamReader]::new([IO.Compression.GZipStream]::new($buffer, [IO.Compression.CompressionMode]::Decompress))
        try { $inventoryContent = $reader.ReadToEnd() } finally { $reader.Dispose(); $buffer.Dispose() }
        if ($inventoryContent -notmatch '&lt;synthetic-host&gt;' -or $inventoryContent -notmatch 'Access denied' -or
            $inventoryContent -notmatch '<td>13\.1\.2\.57</td><td>Patch 1</td>' -or
            $inventoryContent -notmatch '<td>server-1</td><td>—</td><td>—</td><td>0</td>' -or
            $inventoryContent -notmatch '<th scope=''row''>Backups</th><td>101</td><td>Showing first 100 rows' -or
            $inventoryContent -notmatch '<td>backup-1</td><td>job-1</td><td>—</td><td>repo-1</td>' -or
            $inventoryContent -notmatch '<th scope=''row''>Traffic rules</th><td>0</td><td>Empty' -or
            $inventoryContent -match 'PRIVATE_INVENTORY_SENTINEL|<synthetic-host>|backup-101') { throw 'Native inventory attachment contents did not match expected safe projection.' }
        $topology = @($inventory.Attachments | Where-Object Name -CEQ 'Environment Topology')
        if ($topology.Count -ne 1 -or $topology[0].TestId -cne 'MP.VBR.0001') { throw 'Native topology is not a separate inventory tab.' }
        $topologyBytes = [regex]::Match($inventoryHtml, ('id="maester-attachment-' + $topology[0].Id + '"[^>]*>([A-Za-z0-9+/=]+)</script>')).Groups[1].Value
        $topologyStream = [IO.MemoryStream]::new([Convert]::FromBase64String($topologyBytes))
        $topologyReader = [IO.StreamReader]::new([IO.Compression.GZipStream]::new($topologyStream, [IO.Compression.CompressionMode]::Decompress))
        try { $topologyContent = $topologyReader.ReadToEnd() } finally { $topologyReader.Dispose(); $topologyStream.Dispose() }
        if ($topologyContent -notmatch 'Runs on · 2' -or $topologyContent -notmatch 'Stored in · 100' -or
            $topologyContent -notmatch 'Performance extent · 1' -or $topologyContent -notmatch 'Synthetic SOBR<br><code>repo-1</code>' -or
            $topologyContent -notmatch '&lt;synthetic-host&gt;<br><code>server-1</code>' -or
            $topologyContent -notmatch 'hidden-host</code><br><small>Not in displayed inventory' -or
            $topologyContent -match 'proxy-3|PRIVATE_INVENTORY_SENTINEL|<synthetic-host>') { throw 'Native topology did not preserve evidence-only, bounded relationship links.' }
        $workshop = @($inventory.Attachments | Where-Object Name -CEQ 'Architecture Workshop')
        if ($workshop.Count -ne 1 -or $workshop[0].TestId -cne 'MP.VBR.0001' -or
            $inventoryHtml -notmatch ('id="maester-attachment-' + $workshop[0].Id + '"')) { throw 'Native workshop is not a separate inventory tab.' }
        & $module {
            function script:Get-VbrEnvironmentEvidence {
                # Later control scenarios do not exercise inventory transport.
                throw 'VBR.HttpStatus.404'
            }
        }
        # QA-only evidence substitution in the installed private module: Invoke-MtTest,
        # the control dispatch, job normalization, and verdict mapping remain real.
        . (Join-Path $root 'archive/qa/ControlScenarios.ps1')
        $allControlIds = @(Get-ChildItem -LiteralPath (Join-Path $Bundle 'tests') -Filter 'Test.MP.VBR.*.ps1' -File|ForEach-Object{$_.BaseName.Substring('Test.MP.VBR.'.Length)}|Sort-Object)
        $alwaysSkipped = @($classificationCatalog.Controls | Where-Object { $_.Execution -ceq 'AlwaysSkipped' } | ForEach-Object { $_.TestId.Substring('MP.VBR.'.Length) })
        $evaluatedCount=$allControlIds.Count-$alwaysSkipped.Count
        if($allControlIds.Count -ne $classificationCatalog.Controls.Count -or $allControlIds.Count -ne 35 -or $alwaysSkipped.Count -ne 7 -or $evaluatedCount -ne 28){throw 'Native catalog must declare 28 active checks and 7 always-skipped host controls'}
        $matrix = @()
        foreach ($control in $allControlIds) {
            if ($control -in $alwaysSkipped) {
                $beforeRequests=& $module {$script:handler.Requests.Count}
                $skippedControl=Invoke-MtTest -Id "MP.VBR.$control" -Config @{}
                if($skippedControl.Result -cne 'Skipped' -or (& $module {$script:handler.Requests.Count}) -ne $beforeRequests -or
                    $skippedControl.ResultDetail.TestResult -notmatch 'Windows|not assessed|Not assessed'){throw "Native $control placeholder must skip without HTTP"}
                $matrix += [pscustomobject]@{Id="MP.VBR.$control";Expected='Skipped';Result=$skippedControl.Result}
                continue
            }
            foreach ($outcome in @('Pass','Fail','Investigate')) {
                $scenario = Get-VbrControlScenario -Control $control -Outcome $outcome
                & $module {
                    param($case)
                    $script:qaScenario = $case
                    $script:qaEvidenceOperations = $null
                    if (-not $script:qaOriginalPqcProbe) { $script:qaOriginalPqcProbe = (Get-Command Get-VbrPqcEndpointEvidence).ScriptBlock }
                    function script:Get-VbrPqcEndpointEvidence {
                        if ($script:qaScenario.PSObject.Properties['PqcEvidence']) { return $script:qaScenario.PqcEvidence }
                        return [pscustomobject]@{ ObservationSucceeded=$false; FailureCode='ObservationUnavailable' }
                    }
                    function script:Get-VbrAssessmentEvidence {
                        param([Parameter(Mandatory)][string]$OperationId, [hashtable]$Parameters = @{}, [switch]$BypassCache)
                        if($script:VbrOperations[$OperationId].AdminOnly -and $script:VbrSession.AccessMode -ne 'ComprehensiveAdministrator' -and
                            -not ($script:VbrSession.Profile -eq 'Auto' -and $script:VbrSession.AccessValidation -in @('IdentityInventoryDenied','IdentityInventoryUnavailable'))){throw 'VBR.AdminProfileRequired'}
                        if($null -ne $script:qaEvidenceOperations){$script:qaEvidenceOperations.Add($OperationId)}
                        if($script:qaScenario.PSObject.Properties['JobsById']){
                            $data = switch($OperationId){
                                'GetJob' {$script:qaScenario.JobsById[$Parameters.id]}
                                'GetAllSessions' {$script:qaScenario.SessionsByJob[$Parameters.jobIdFilter]}
                                'GetBackupObjectRestorePointsWithFiltering' {$script:qaScenario.PointsByObject[$Parameters.id]}
                                'GetBackupObjects' {if($script:qaScenario.PSObject.Properties['ObjectsByBackup']){$script:qaScenario.ObjectsByBackup[$Parameters.id]}else{$script:qaScenario.Operations[$OperationId]}}
                                default {$script:qaScenario.Operations[$OperationId]}
                            }
                            if($null -eq $data){throw 'VBR.UnexpectedFilterScope'}
                            return [pscustomobject]@{Data=$data;Complete=$true;ApiRevision='1.3-rev2';AcquiredAt=$script:qaScenario.AcquiredAt;CompletedAt=$script:qaScenario.AcquiredAt}
                        }
                        if ($OperationId -eq 'GetJob' -and $Parameters.id -ne $script:qaScenario.JobId) { throw 'VBR.UnexpectedFilterScope' }
                        if ($OperationId -eq 'GetAllSessions' -and $Parameters.jobIdFilter -ne $script:qaScenario.JobId) { throw 'VBR.UnexpectedFilterScope' }
                        if ($OperationId -eq 'GetBackupObjectRestorePointsWithFiltering' -and $Parameters.id -ne $script:qaScenario.ObjectId) { throw 'VBR.UnexpectedFilterScope' }
                        if ($OperationId -eq 'GetBackupObjects' -and $script:qaScenario.PSObject.Properties['ObjectsByBackup']) {
                            if (-not $script:qaScenario.ObjectsByBackup.ContainsKey($Parameters.id)) { throw 'VBR.UnexpectedFilterScope' }
                            $data=$script:qaScenario.ObjectsByBackup[$Parameters.id]
                            return [pscustomobject]@{Data=$data;Complete=$true;ApiRevision='1.3-rev2';AcquiredAt=$script:qaScenario.AcquiredAt;CompletedAt=$script:qaScenario.AcquiredAt}
                        }
                        if (-not $script:qaScenario.Operations.ContainsKey($OperationId)) { throw 'VBR.UnregisteredOperation' }
                        [pscustomobject]@{ Data = $script:qaScenario.Operations[$OperationId]; Complete = $true
                            ApiRevision = '1.3-rev2'; AcquiredAt = $script:qaScenario.AcquiredAt; CompletedAt = $script:qaScenario.AcquiredAt }
                    }
                    Set-VbrMaesterState
                } $scenario
                $settings = @{}
                foreach ($key in $scenario.Policy.Keys) {
                    if ($key -ne 'MinimumVersion') { $settings["VBR.$key"] = $scenario.Policy[$key] }
                }
                $result = Invoke-MtTest -Id $scenario.Id -Config @{ GlobalSettings = $settings }
                $expected = @{ Pass = 'Passed'; Fail = 'Failed'; Investigate = 'Investigate'; Skipped = 'Skipped' }[$scenario.ExpectedStatus]
                if ($result.Result -ne $expected) { throw "Native control matrix mismatch: $($scenario.Id) $outcome -> $($result.Result)" }
                if (-not $result.PSObject.Properties['Product'] -or $result.Product -ne 'Veeam Backup & Replication') {
                    throw "Native control product mismatch: $($scenario.Id)"
                }
                if (-not $result.PSObject.Properties['Area'] -or [string]::IsNullOrWhiteSpace($result.Area)) {
                    throw "Native control area missing: $($scenario.Id)"
                }
                $classification=Get-VbrExpectedTestClassification -Catalog $classificationCatalog -TestId $scenario.Id -Root $Bundle
                if((@($result.Control|Where-Object{$_}) -join ',') -cne ($classification.Control -join ',') -or
                    (@($result.Tag|Where-Object{$_}) -join ',') -cne ($classification.Tag -join ',') -or
                    ($null -ne $result.Benchmark -and -not @($classification.Control).Count)){throw "Native framework evidence classification mismatch: $($scenario.Id)"}
                $matrix += [pscustomobject]@{ Id = $scenario.Id; Expected = $outcome; Result = $result.Result }
            }
        }
        if ($matrix.Count -ne (3*$evaluatedCount+$alwaysSkipped.Count) -or @($matrix.Id | Select-Object -Unique).Count -ne $allControlIds.Count) { throw 'Native control matrix coverage incomplete.' }
        $designReports=@()
        foreach($control in @('2014','2015','2016')) {
            $case=Get-VbrControlScenario -Control $control -Outcome Pass
            & $module {param($scenario)$script:qaScenario=$scenario;$script:qaEvidenceOperations=[collections.generic.List[string]]::new();Set-VbrMaesterState} $case
            $settings=@{'VBR.ExpectedJobIds'=$case.Policy.ExpectedJobIds}
            $default=Invoke-MtTest -Id $case.Id -Config @{GlobalSettings=$settings}
            $requests=& $module {$script:qaEvidenceOperations.Count}
            if($default.Result -cne 'Investigate' -or $requests -ne 0){throw "Native $control opt-in default collected jobs or changed status"}
            $name=switch($control){'2014'{'PreferredVmwareAssignment'}'2015'{'ServiceClassPolicyJson'}'2016'{'CatchAllJobName'}}
            $settings['VBR.'+$name]=$case.Policy[$name]
            $configured=Invoke-MtTest -Id $case.Id -Config @{GlobalSettings=$settings}
            if($configured.Result -cne 'Passed'){throw "Native $control GlobalSettings opt-in was not applied"}
            $testParameters=@{};$testParameters[$name]=$case.Policy[$name]
            $testConfig=@{GlobalSettings=@{'VBR.ExpectedJobIds'=$case.Policy.ExpectedJobIds};TestSettings=@(@{Id=$case.Id;Parameters=$testParameters})}
            $testSpecific=Invoke-MtTest -Id $case.Id -Config $testConfig
            if($testSpecific.Result -cne 'Passed'){throw "Native $control documented TestSettings shape did not bind"}
            $runtime=@{};$runtime[$name]=if($control -eq '2014'){'Unconfigured'}else{''}
            $override=Invoke-MtTest -Id $case.Id -Parameter $runtime -Config @{GlobalSettings=$settings}
            if($control -eq '2016') {
                # The single-name opt-out has no ID in this test's settings.
                if($override.Result -cne 'Investigate'){throw 'Native 2016 name runtime opt-out did not take precedence'}
                $byId=@{'VBR.CatchAllJobId'=$case.Policy.CatchAllJobId}
                $idResult=Invoke-MtTest -Id $case.Id -Config @{GlobalSettings=$byId}
                if($idResult.Result -cne 'Passed'){throw 'Native 2016 ID-only designation failed'}
                $idOverride=Invoke-MtTest -Id $case.Id -Parameter @{CatchAllJobId='';CatchAllJobName=$case.Policy.CatchAllJobName} -Config @{GlobalSettings=@{'VBR.CatchAllJobId'='ffffffff-ffff-ffff-ffff-ffffffffffff'}}
                if($idOverride.Result -cne 'Passed'){throw 'Native 2016 runtime name/ID precedence failed'}
            } elseif($override.Result -cne 'Investigate'){throw "Native $control runtime opt-out did not take precedence"}
            & $module {$script:qaEvidenceOperations=$null}
            $designFolder=Join-Path $run ('design-'+$control)
            $design=Invoke-VbrAssessment -TestId $case.Id -Config @{GlobalSettings=$settings} -OutputFolder $designFolder -PassThru
            $designRow=@($design.Tests|Where-Object Id -CEQ $case.Id)
            if($designRow.Count -ne 1 -or $designRow[0].Result -cne 'Passed'){throw "Native $control design report was not Passed"}
            $designReports+=@(Get-ChildItem -LiteralPath $designFolder -Filter '*.html' -File|ForEach-Object FullName)
        }
        $hyper=Get-VbrControlScenario -Control 2014 -Outcome Pass
        $hyper.Operations.GetJob.type='HyperVBackup'
        $hyper.Operations.GetJob.virtualMachines.includes=@([pscustomobject]@{platform='HyperV';type='Tag';name='Synthetic SCVMM tag';hostName='Synthetic SCVMM';objectId='tag-1'})
        & $module {param($case)$script:qaScenario=$case;$script:qaEvidenceOperations=[collections.generic.List[string]]::new();Set-VbrMaesterState} $hyper
        $hyperSettings=@{'VBR.ExpectedJobIds'=@($hyper.JobId);'VBR.PreferredVmwareAssignment'='Tags';'VBR.PreferredHypervisorAssignment'='Tags'}
        $hyperResult=Invoke-MtTest -Id MP.VBR.2014 -Config @{GlobalSettings=$hyperSettings}
        if($hyperResult.Result -cne 'Passed'){throw 'Native generic Hyper-V tag preference did not bind'}
        $hyperOptOut=Invoke-MtTest -Id MP.VBR.2014 -Parameter @{PreferredHypervisorAssignment='Unconfigured'} -Config @{GlobalSettings=$hyperSettings}
        if($hyperOptOut.Result -cne 'Investigate'){throw 'Native generic Unconfigured did not override Tags'}
        $hyperLegacy=Invoke-MtTest -Id MP.VBR.2014 -Config @{GlobalSettings=@{'VBR.ExpectedJobIds'=@($hyper.JobId);'VBR.PreferredVmwareAssignment'='Tags'}}
        if($hyperLegacy.Result -cne 'Investigate'){throw 'Legacy VMware preference accidentally promoted Hyper-V'}
        & $module {$script:qaEvidenceOperations=$null}
        $hyperFolder=Join-Path $run 'design-2014-hyperv'
        $hyperReport=Invoke-VbrAssessment -TestId MP.VBR.2014 -Config @{GlobalSettings=$hyperSettings} -OutputFolder $hyperFolder -PassThru
        if(($hyperReport.Tests|Where-Object Id -CEQ MP.VBR.2014).Result -cne 'Passed'){throw 'Native Hyper-V design report failed'}
        $designReports+=@(Get-ChildItem -LiteralPath $hyperFolder -Filter '*.html' -File|ForEach-Object FullName)
        $inventoryCase=Get-VbrControlScenario -Control 3007 -Outcome Pass
        $inventoryCase.Operations.GetAllJobs=@([pscustomobject]@{id=$inventoryCase.JobId;name='Synthetic job';type='WindowsAgentBackup'})
        $inventoryCase.Operations.GetBackupObjects=@([pscustomobject]@{id=$inventoryCase.ObjectId;name='Synthetic protected object'})
        & $module {param($case)$script:qaScenario=$case;Set-VbrMaesterState} $inventoryCase
        . (Join-Path $packRoot 'public/Get-VbrInventory.ps1')
        $inventory=Get-VbrInventory -JobId @($inventoryCase.JobId)
        if(-not $inventory.Complete -or $inventory.ProtectedObjects.Count -ne 1 -or $inventory.ProtectedObjects[0].Id -cne $inventoryCase.ObjectId){throw 'Native public inventory callback failed'}
        if(($inventory|ConvertTo-Json -Depth 8) -match '(SENTINEL|SYNTHETIC)_(ACCESS|REFRESH|PASSWORD)|AccessToken|RefreshToken|HttpClient'){throw 'Inventory exposed private connection data'}
        $inventoryCase.Policy.ExpectedProtectedObjectIds=@($inventory.ProtectedObjects.Id)
        $inventorySettings=@{};foreach($key in $inventoryCase.Policy.Keys){if($key -ne 'MinimumVersion'){$inventorySettings['VBR.'+$key]=$inventoryCase.Policy[$key]}}
        $inventoryAssessment=Invoke-MtTest -Id MP.VBR.3007 -Config @{GlobalSettings=$inventorySettings}
        if($inventoryAssessment.Result -cne 'Passed'){throw 'Inventory IDs did not round-trip through native restore-point correlation'}
        $retentionModeChecks=0
        foreach($control in @('2011','3006','3007')){
            $outcomes=if($control -eq '2011'){@('Pass')}else{@('Pass','Fail','Investigate')}
            foreach($outcome in $outcomes){
                foreach($mode in @('Days','RestorePoints')){
                    foreach($quantity in @(1,90)){
                        $case=Get-VbrControlScenario -Control $control -Outcome $outcome
                        $case.Operations.GetJob.storage.retentionPolicy.type=$mode;$case.Operations.GetJob.storage.retentionPolicy.quantity=$quantity
                        & $module {param($case)$script:qaScenario=$case;Set-VbrMaesterState} $case
                        $settings=@{};foreach($key in $case.Policy.Keys){if($key -ne 'MinimumVersion'){$settings['VBR.'+$key]=$case.Policy[$key]}}
                        $r=Invoke-MtTest -Id $case.Id -Config @{GlobalSettings=$settings}
                        $expected=if($control -eq '2011'){if($mode -eq 'Days'){'Skipped'}else{'Failed'}}else{@{Pass='Passed';Fail='Failed';Investigate='Investigate'}[$outcome]}
                        if($r.Result -cne $expected){throw "Retention mode regression: $($case.Id) $mode $quantity"}
                        $retentionModeChecks++
                    }
                }
            }
        }
        $case=Get-VbrControlScenario -Control 3007 -Outcome Pass
        $case.Operations.GetBackupObjectRestorePointsWithFiltering=@($case.Operations.GetBackupObjectRestorePointsWithFiltering|Select-Object -First 4)
        & $module {param($case)$script:qaScenario=$case;Set-VbrMaesterState} $case
        $settings=@{};foreach($key in $case.Policy.Keys){if($key -notin @('MinimumVersion','RequiredRecoveryDays')){$settings['VBR.'+$key]=$case.Policy[$key]}}
        $defaultDates=Invoke-MtTest -Id MP.VBR.3007 -Config @{GlobalSettings=$settings}
        if($defaultDates.Result -cne 'Failed' -or $defaultDates.ResultDetail.TestResult -notmatch '\*\*14\*\* before today' -or $defaultDates.ResultDetail.TestResult -match 'Not configured|Not collected'){throw 'Native fourteen-date coverage default was not assessed'}
        $shortDates=Invoke-MtTest -Id MP.VBR.3007 -Parameter @{RequiredRecoveryDays=1} -Config @{GlobalSettings=$settings}
        if($shortDates.Result -cne 'Passed'){throw 'Native UTC-date runtime override was not applied'}
        $disabledDates=Invoke-MtTest -Id MP.VBR.3007 -Parameter @{RequiredRecoveryDays=0} -Config @{GlobalSettings=$settings}
        if($disabledDates.Result -cne 'Investigate' -or $disabledDates.ResultDetail.TestResult -notmatch 'Not collected'){throw 'Native explicit UTC-date opt-out is unclear'}
        $optoutSettings=$settings.Clone();$optoutSettings['VBR.RequiredRecoveryDays']=0
        & $module {$script:qaEvidenceOperations=[collections.generic.List[string]]::new()}
        try{
            $globalOptout=Invoke-MtTest -Id MP.VBR.3007 -Config @{GlobalSettings=$optoutSettings}
            $requests=& $module {$script:qaEvidenceOperations.Count}
            if($globalOptout.Result -cne 'Investigate' -or $globalOptout.ResultDetail.TestResult -notmatch 'Not collected' -or $requests -ne 0){throw 'Native GlobalSettings zero opt-out was not preserved'}
        }finally{& $module {$script:qaEvidenceOperations=$null}}
        $weekdays = @('Monday','Tuesday','Wednesday','Thursday','Friday')
        foreach ($control in @('2003','2012')) {
            $case = Get-VbrControlScenario -Control $control -Outcome Pass
            if ($control -eq '2003') { $case.Operations.GetConfigBackupOptions.schedule.daily.dailyKind = 'WeekDays'; $setting = 'RequiredConfigurationBackupDays' }
            else { $case.Operations.GetJob.schedule.daily.dailyKind = 'WeekDays'; $setting = 'RequiredJobBackupDays' }
            & $module { param($case) $script:qaScenario = $case; Set-VbrMaesterState } $case
            $settings = @{}
            foreach ($key in $case.Policy.Keys) { if ($key -ne 'MinimumVersion') { $settings["VBR.$key"] = $case.Policy[$key] } }
            $defaultSchedule = Invoke-MtTest -Id $case.Id -Config @{GlobalSettings=$settings}
            if ($defaultSchedule.Result -ne 'Failed') { throw 'Native seven-day schedule default was not enforced.' }
            $settings["VBR.$setting"] = $weekdays
            $configuredSchedule = Invoke-MtTest -Id $case.Id -Config @{GlobalSettings=$settings}
            if ($configuredSchedule.Result -ne 'Passed') { throw 'Native required-day setting override was not applied.' }
            $runtimeDays = @{}; $runtimeDays[$setting] = @('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday')
            $runtimeSchedule = Invoke-MtTest -Id $case.Id -Parameter $runtimeDays -Config @{GlobalSettings=$settings}
            if ($runtimeSchedule.Result -ne 'Failed') { throw 'Native runtime schedule override precedence was not applied.' }
        }
        # A complete native report demonstrates good, bad and unresolved states.
        # Synthetic evidence only: this does not replace an authorized live rerun.
        $preview = Get-VbrControlScenario -Control 4011 -Outcome Pass
        $preview.Operations.GetJob.storage.advancedSettings.storageData.encryption.isEnabled = $false
        $preview.Policy.ClassifiedApplicationJobIds = @()
        & $module { param($case) $script:qaScenario = $case; Set-VbrMaesterState } $preview
        $settings = @{}
        foreach ($key in $preview.Policy.Keys) { if ($key -ne 'MinimumVersion') { $settings["VBR.$key"] = $preview.Policy[$key] } }
        $fullReportFolder = Join-Path $run 'full-pack-preview'
        $full = Invoke-VbrAssessment -Config @{ GlobalSettings = $settings } -OutputFolder $fullReportFolder -PassThru
        $fullRows = @($full.Tests | Where-Object { $_.Id -like 'MP.VBR.*' -and $_.Id -ne 'MP.VBR.0001' })
        if (@($full.Attachments | Where-Object Name -CEQ 'Environment Summary').Count -ne 1) { throw 'Full pack report did not include exactly one environment summary.' }
        if ($fullRows.Count -ne $allControlIds.Count -or @($fullRows | Where-Object Result -In 'NotRun','Error').Count -or @($fullRows|Where-Object Result -eq 'Skipped').Count -ne 8) { throw 'Full native report must skip 2011 for all-day-based jobs and all 7 host placeholders.' }
        $expectedFull=@{'1001'='Passed';'1002'='Passed';'2001'='Passed';'2002'='Passed';'2003'='Passed';'2010'='Passed';'2011'='Skipped';'2012'='Passed';'2013'='Passed';'2014'='Investigate';'2015'='Investigate';'2016'='Investigate';'3001'='Passed';'3002'='Passed';'3003'='Passed';'3004'='Passed';'3005'='Passed';'3006'='Failed';'3007'='Failed';'4001'='Passed';'4010'='Failed';'4011'='Investigate'}
        $expectedFull['1003']='Passed';$expectedFull['4020']='Investigate'
        foreach($id in @('4030','4031','4032')){$expectedFull[$id]='Investigate'}
        $expectedFull['4033']='Failed'
        foreach($id in $alwaysSkipped){$expectedFull[$id]='Skipped'}
        foreach ($row in $fullRows) {
            $key=$row.Id.Substring('MP.VBR.'.Length)
            if(-not $expectedFull.ContainsKey($key)){throw "Missing explicit full-report expectation: $($row.Id)"}
            $expected=$expectedFull[$key]
            if ($row.Result -ne $expected -or $row.Product -ne 'Veeam Backup & Replication' -or -not $row.Area) { throw "Full native report mismatch: $($row.Id)" }
            if($row.Result -eq 'Skipped'){continue}
            if ($key -eq '4033') {
                if ($row.ResultDetail.TestResult -notmatch '\| Dimension \| Current \| Required \| Result \| Reason \|' -or $row.ResultDetail.TestResult -notmatch 'not independently verified' -or $row.ResultDetail.TestDescription -notmatch 'rfc8446') { throw 'Native PQC finding mismatch' }
            } elseif ($row.ResultDetail.TestResult -match 'Assessment:|https?://|<br>|\| Item \|' -or $row.ResultDetail.TestResult -notmatch '\*\*Current state(?: / Required state)?\*\*' -or $row.ResultDetail.TestResult -notmatch '\*\*Required state\*\*' -or $row.ResultDetail.TestDescription -notmatch 'https://helpcenter.veeam.com/') { throw "Native finding presentation/Markdown references mismatch: $($row.Id)" }
        }
        $htmlReports = @(Get-ChildItem -LiteralPath $fullReportFolder -Filter '*.html' -File)
        if ($htmlReports.Count -ne 1 -or [IO.File]::ReadAllText($htmlReports[0].FullName) -notmatch 'data:image/svg\+xml;base64,') { throw 'Full native report product icon missing.' }
        $fullEnvelope=Get-Content ([IO.Path]::ChangeExtension($htmlReports[0].FullName,'.json')) -Raw|ConvertFrom-Json
        $nist=@($fullEnvelope.Frameworks|Where-Object Key -CEQ 'nist-800-53-r5')
        if($nist.Count -ne 1 -or $nist[0].Complete -ne $false -or (@($nist[0].Requirements.Id|Sort-Object) -join ',') -cne 'CP-9,CP-9(8)'){throw 'Native NIST framework must use the core catalog and only the mapped subset.'}
        if(@($fullEnvelope.Frameworks|Where-Object { $_.Name -match 'Host|Windows benchmark|Unassessed' }).Count){throw 'Source-only evidence was presented as a host benchmark.'}
        $preview.Operations.GetJob.guestProcessing.appAwareProcessing.isEnabled = $false
        $preview.Operations.GetAllSessions[0].result.isCanceled = $true
        & $module { param($case) $script:qaScenario = $case } $preview
        $adverseFolder = Join-Path $run 'known-failure-preview'
        $adverse = Invoke-VbrAssessment -Config @{ GlobalSettings = $settings } -OutputFolder $adverseFolder -PassThru
        foreach ($id in @('MP.VBR.3002','MP.VBR.4011')) {
            $expected=if($id -eq 'MP.VBR.4011'){'Investigate'}else{'Failed'}
            if (($adverse.Tests | Where-Object Id -EQ $id).Result -ne $expected) { throw 'Known cancellation/advisory review outcome was hidden.' }
        }
        $adverseReport = @(Get-ChildItem -LiteralPath $adverseFolder -Filter '*.html' -File)[0].FullName
        $multi = Get-VbrControlScenario -Control 4010 -Outcome Pass
        $jobIds=@('11111111-1111-1111-1111-111111111111','22222222-2222-2222-2222-222222222222','33333333-3333-3333-3333-333333333333')
        $repoIds=@('44444444-4444-4444-4444-444444444444','55555555-5555-5555-5555-555555555555','66666666-6666-6666-6666-666666666666')
        $objectIds=@('77777777-7777-7777-7777-777777777777','88888888-8888-8888-8888-888888888888','99999999-9999-9999-9999-999999999999')
        $jobsById=@{};$sessionsByJob=@{};$pointsByObject=@{};$objectsByBackup=@{};$repoStates=@();$backups=@()
        for($i=0;$i -lt 3;$i++){
            $case=Get-VbrControlScenario -Control 4010 -Outcome Pass
            $job=$case.Operations.GetJob;$job.id=$jobIds[$i];$job.name='Synthetic multi job '+($i+1)
            $job.storage.retentionPolicy.quantity=@(14,7,28)[$i]
            if($i -eq 1){$job.storage.advancedSettings.storageData.encryption.isEnabled=$false}
            $jobsById[$jobIds[$i]]=$job
            $session=$case.Operations.GetAllSessions[0];$session.id=[guid]::NewGuid().ToString();$session.originalSessionId=$session.id;$session.jobId=$jobIds[$i];$session.name=$job.name
            $sessionsByJob[$jobIds[$i]]=@($session)
            $backupId=[guid]::NewGuid().ToString();$backups+=@([pscustomobject]@{id=$backupId;jobId=$jobIds[$i]})
            $objectsByBackup[$backupId]=@([pscustomobject]@{id=$objectIds[$i];name='Synthetic multi protected resource '+($i+1)})
            $history=@([pscustomobject]@{id=[guid]::NewGuid().ToString();backupId=$backupId;creationTime=$multi.AcquiredAt.AddHours(-2).ToString('o')})
            if($i -lt 2){
                $history+=@(1..14|Where-Object{$i -eq 0 -or $_ -ne 2}|ForEach-Object{[pscustomobject]@{id=[guid]::NewGuid().ToString();backupId=$backupId;creationTime=([DateTimeOffset]::new($multi.AcquiredAt.UtcDateTime.Date,[TimeSpan]::Zero)).AddDays(-$_).AddHours(12).ToString('o')}})
            }else{$history[0].creationTime=$multi.AcquiredAt.AddHours(1).ToString('o')}
            $pointsByObject[$objectIds[$i]]=$history
            $repoStates+=@([pscustomobject]@{id=$repoIds[$i];isOnline=($i -ne 1);isOutOfDate=$false;capacityGB=100;freeGB=25})
        }
        $multi|Add-Member JobsById $jobsById;$multi|Add-Member SessionsByJob $sessionsByJob;$multi|Add-Member PointsByObject $pointsByObject
        $multi|Add-Member ObjectsByBackup $objectsByBackup
        $multi.Operations.GetAllJobs=@($jobIds|ForEach-Object{[pscustomobject]@{id=$_;type='WindowsAgentBackup';name=$jobsById[$_].name}})
        $multi.Operations.GetAllBackups=$backups;$multi.Operations.GetAllRepositoriesStates=$repoStates
        $multi.Operations.GetAllRepositories=@($repoIds|ForEach-Object{[pscustomobject]@{id=$_;name='Synthetic multi repository '+$_.Substring(0,4)}})
        $multi.Operations.GetAllBackupObjects=@($objectIds|ForEach-Object{[pscustomobject]@{id=$_;name='Synthetic multi protected resource '+$_.Substring(0,4)}})
        $multi.Policy.ExpectedJobIds=$jobIds;$multi.Policy.ExpectedRepositoryIds=$repoIds;$multi.Policy.ExpectedProtectedObjectIds=$objectIds
        & $module {param($case)$script:qaScenario=$case;Set-VbrMaesterState} $multi
        $settings=@{};foreach($key in $multi.Policy.Keys){if($key -ne 'MinimumVersion'){$settings['VBR.'+$key]=$multi.Policy[$key]}}
        $multipleFolder=Join-Path $run 'multiple-preview'
        $multiple=Invoke-VbrAssessment -Config @{GlobalSettings=$settings} -OutputFolder $multipleFolder -PassThru
        foreach($id in @('MP.VBR.1002','MP.VBR.2010','MP.VBR.4010')){
            $row=$multiple.Tests|Where-Object Id -EQ $id
            if($row.Result -ne 'Failed' -or $row.ResultDetail.TestResult -notmatch '✅ Passed' -or $row.ResultDetail.TestResult -notmatch '❌ Failed'){throw 'Native multiple-item formatting mismatch'}
        }
        $daily=$multiple.Tests|Where-Object Id -EQ 'MP.VBR.3007'
        if($daily.Result -ne 'Failed' -or $daily.ResultDetail.TestResult -notmatch '✅ Passed' -or $daily.ResultDetail.TestResult -notmatch '❌ Failed' -or $daily.ResultDetail.TestResult -notmatch '🔎 Investigate'){throw 'Native default UTC-date coverage did not preserve per-object outcomes'}
        $multipleReport=@(Get-ChildItem -LiteralPath $multipleFolder -Filter '*.html' -File)[0].FullName
        $long=Get-VbrControlScenario -Control 2010 -Outcome Pass
        $longJobs=@{};$longListing=@();$longIds=@()
        for($i=0;$i -lt 41;$i++){
            $id=('{0:x8}-1111-1111-1111-111111111111' -f ($i+1))
            $job=Get-VbrControlScenario -Control 2010 -Outcome Pass
            $job.Operations.GetJob.id=$id
            $job.Operations.GetJob.name=if($i -eq 20){'Synthetic | [name](https://invalid.example)'}else{'Synthetic long job '+($i+1)}
            $job.Operations.GetJob.storage.retentionPolicy.quantity=if($i -eq 40){13}else{14}
            $longJobs[$id]=$job.Operations.GetJob
            $longListing+=@([pscustomobject]@{id=$id;type='WindowsAgentBackup';name=$job.Operations.GetJob.name})
            $longIds+=@($id)
        }
        $long|Add-Member JobsById $longJobs
        $long.Operations.GetAllJobs=$longListing;$long.Policy.ExpectedJobIds=$longIds
        & $module {param($case)$script:qaScenario=$case;Set-VbrMaesterState} $long
        $longSettings=@{'VBR.ExpectedJobIds'=$longIds}
        $longFolder=Join-Path $run 'long-table-preview'
        $longResult=Invoke-VbrAssessment -TestId MP.VBR.2010 -Config @{GlobalSettings=$longSettings} -OutputFolder $longFolder -PassThru
        $longRow=@($longResult.Tests|Where-Object Id -EQ 'MP.VBR.2010')
        if($longRow.Count -ne 1 -or $longRow[0].Result -cne 'Failed'){throw 'Native long-table evidence did not evaluate all 41 jobs'}
        $longText=$longRow[0].ResultDetail.TestResult
        if(@($longText -split "`n"|Where-Object{$_ -eq '| Job | Result | Retention |'}).Count -ne 3 -or
            @($longText -split "`n"|Where-Object{$_ -eq '| **Required state** | — | at least **14 days** |'}).Count -ne 3 -or
            @($longText -split "`n"|Where-Object{$_ -match '^\| \*\*Synthetic long job'}).Count -ne 40 -or
            $longText -notmatch 'Synthetic \\\|'){throw 'Native long-table chunking or escaped names mismatch'}
        $longReport=@(Get-ChildItem -LiteralPath $longFolder -Filter '*.html' -File)[0].FullName
        # Native no-config execution must discover and actually evaluate reader-visible evidence.
        $minimumCase=Get-VbrControlScenario -Control 4010 -Outcome Pass
        $minimumCase.Operations.GetJob.storage.advancedSettings.storageData.encryption.isEnabled=$false
        $minimumCase.Operations.GetBackupObjects=@([pscustomobject]@{id=$minimumCase.ObjectId;name='Synthetic object'})
        & $module {param($case)$script:qaScenario=$case;Set-VbrMaesterState} $minimumCase
        & $module {$script:VbrSession.Profile='OperationalReader';$script:VbrSession.AccessMode='OperationalReader';$script:VbrSession.AccessValidation='ExplicitReaderRestriction';Set-VbrMaesterState}
        $minimumFolder=Join-Path $run 'minimum-reader-preview'
        $minimum=Invoke-Maester -Pack VBR -SkipBuiltIn -OutputFolder $minimumFolder -PassThru -NonInteractive -DisableTelemetry -SkipVersionCheck
        $minimumRows=@($minimum.Tests|Where-Object { $_.Id -like 'MP.VBR.*' -and $_.Id -ne 'MP.VBR.0001' })
        $expectedMinimum=@{'1002'='Passed';'2010'='Passed';'2011'='Skipped';'2012'='Passed';'2013'='Passed';'2014'='Investigate';'2015'='Investigate';'2016'='Investigate';'3001'='Passed';'3002'='Passed';'3003'='Passed';'3004'='Passed';'3006'='Failed';'3007'='Failed';'4010'='Failed';'4011'='Investigate'}
        foreach($id in @('4030','4031','4032')){$expectedMinimum[$id]='Investigate'}
        $expectedMinimum['4033']='Failed'
        foreach($id in $alwaysSkipped){$expectedMinimum[$id]='Skipped'}
        if($minimumRows.Count -ne $allControlIds.Count){throw 'Native no-config run omitted controls'}
        $noticePermissions=Get-Content -LiteralPath (Join-Path $Bundle 'catalog/permissions.json') -Raw|ConvertFrom-Json
        foreach($row in $minimumRows){
            $key=$row.Id.Substring('MP.VBR.'.Length)
            $expected=if($expectedMinimum.ContainsKey($key)){$expectedMinimum[$key]}else{'Investigate'}
            if($row.Result -cne $expected){throw "Native default All assessment mismatch: $($row.Id) $($row.Result) expected $expected"}
            $permission=@($noticePermissions.Tests|Where-Object TestId -CEQ $row.Id)
            $requiresAdministrator=$permission.Count -eq 1 -and $permission[0].Profile -ceq 'ComprehensiveAdministrator' -and $permission[0].Operations.Count -gt 0
            $hasNotice=[string]$row.ResultDetail.TestResult -match '^\s*> \*\*⚠ Administrator permissions required'
            if($hasNotice -ne $requiresAdministrator){throw "Native reader permission notice mismatch: $($row.Id)"}
        }
        $explicit=Invoke-MtTest -Id MP.VBR.2010 -Config @{GlobalSettings=@{'VBR.ScopeMode'='Explicit'}}
        if($explicit.Result -cne 'Investigate'){throw 'Native Explicit mode without job IDs did not remain Investigate'}
        $minimumReport=@(Get-ChildItem -LiteralPath $minimumFolder -Filter '*.html' -File)[0].FullName
        foreach ($file in Get-ChildItem -Path $run -Recurse -File | Where-Object Extension -In '.json','.html','.md') {
            if ([IO.File]::ReadAllText($file.FullName) -match '(SENTINEL|SYNTHETIC)_(ACCESS|REFRESH|PASSWORD)|PRIVATE_FINDING_NOTE_SENTINEL|SECRET_OTHER_NOTE') { throw 'Synthetic secret or Security Analyzer note appeared in native artifacts.' }
        }
        $description = & $module { Get-VbrConnectionDescription | ConvertTo-Json }
        $state = Get-MtConnectionState -Service VBR.RestApi | ConvertTo-Json -Depth 5
        if (($description + $state) -match '(SENTINEL|SYNTHETIC)_') { throw 'Synthetic secret appeared in connection metadata.' }
        [pscustomobject]@{ NativeOutcomes = $actual; CacheRequestsAcrossTwoRuns = 2
            DirectCallsUncached = $true; NativePrecedence = $true; AllControlScenarios = $matrix.Count
            AllControlIds = @($allControlIds | ForEach-Object { "MP.VBR.$_" }); ControlMatrix = $matrix
            FullReportControlCount = $fullRows.Count; FullReport = $htmlReports[0].FullName; EnvironmentSummaryReport = $inventoryFile.FullName
            KnownFailureReport = $adverseReport
            MultipleReport = $multipleReport
            LongTableReport = $longReport
            MinimumRunWithoutConfig = $true; MinimumReport = $minimumReport
            NativeScheduleOverrides = $true
            RetentionModeRegressionChecks = $retentionModeChecks
            UtcCoverageDefaultChecks = 4
            NativeInventoryRoundTrip = $true
            JobDesignReports = $designReports
            InstalledPackExcludesArchive = $true
            NativeConnectionOptIns = $true; NativeConnectionLifecycleRequests = 8; StringOptInSentNoRequests = $true
            Artifacts = $run; LiveVerified = $false }
    } finally {
        if ($module) { & $module {
            if ($script:qaOriginalPqcProbe) { Set-Item Function:script:Get-VbrPqcEndpointEvidence -Value $script:qaOriginalPqcProbe; $script:qaOriginalPqcProbe = $null }
            if ($script:VbrSession) { $script:VbrSession.Client.Dispose() }; $script:VbrSession = $null; Clear-VbrCache; $script:VbrScope = $null
        } }
        Clear-MtConnectionState -Service VBR.RestApi -ErrorAction SilentlyContinue
        $env:MAESTER_PACK_HOME = $oldHome; $env:MAESTER_DISABLE_TELEMETRY = $oldTelemetry
        Pop-Location
    }
}
