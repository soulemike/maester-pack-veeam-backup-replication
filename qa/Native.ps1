function Invoke-VbrNativeValidation {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Bundle)
    $root = Split-Path $PSScriptRoot -Parent
    $run = Join-Path $root ('.tools/native/' + [guid]::NewGuid().ToString())
    $null = New-Item -ItemType Directory -Path $run -Force
    $oldHome = $env:MAESTER_PACK_HOME; $oldTelemetry = $env:MAESTER_DISABLE_TELEMETRY
    $module = $null
    Push-Location $run
    try {
        $env:MAESTER_PACK_HOME = Join-Path $run 'packs'; $env:MAESTER_DISABLE_TELEMETRY = '1'
        $lock = Join-Path $run 'maester-packs.lock.json'
        $null = Install-MtPack -Source $Bundle -Scope Project -PackLock $lock -AcceptRisk High -NonInteractive -IncludeRecent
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
        & $module {
            Initialize-VbrCatalog
            $script:handler = [VbrMockHttpHandler]::new()
            $script:VbrSession = @{ Origin = [uri]'https://vbr.example.net:9419'; Client = [Net.Http.HttpClient]::new($script:handler)
                Principal = 'synthetic-account'; Profile = 'ComprehensiveAdministrator'; Generation = [guid]::NewGuid().ToString()
                ServerIdentity = 'synthetic-server'; AccessToken = 'SENTINEL_ACCESS'; RefreshToken = 'SENTINEL_REFRESH'
                ExpiresOn = [DateTimeOffset]::UtcNow.AddHours(1); Busy = $false }
            Set-VbrMaesterState
        }
        $invoke = @{ Pack = 'VBR'; SkipBuiltIn = $true; PackLock = $lock; NonInteractive = $true
            PassThru = $true; DisableTelemetry = $true; SkipVersionCheck = $true; OutputFolder = (Join-Path $run 'reports') }
        $baseline = Get-Content (Join-Path $root 'catalog/build-baseline.json') -Raw | ConvertFrom-Json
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
        & $module { $script:VbrSession.Profile = 'OperationalReader' }
        $investigate = Invoke-Maester @invoke -TestId MP.VBR.2001 -Config @{}
        & $module { $script:VbrSession.Profile = 'ComprehensiveAdministrator'; $script:handler.Enqueue(403,'SENTINEL_PASSWORD') }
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
        . (Join-Path $root 'public/Invoke-VbrAssessment.ps1')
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
        # QA-only evidence substitution in the installed private module: Invoke-MtTest,
        # the control dispatch, job normalization, and verdict mapping remain real.
        . (Join-Path $root 'qa/ControlScenarios.ps1')
        $allControlIds = @('1001','1002','2001','2002','2003','2010','2011','2012','2013','3001','3002','3003','3004','3005','4001','4010','4011')
        $matrix = @()
        foreach ($control in $allControlIds) {
            foreach ($outcome in @('Pass','Fail','Investigate')) {
                $scenario = Get-VbrControlScenario -Control $control -Outcome $outcome
                & $module {
                    param($case)
                    $script:qaScenario = $case
                    function script:Get-VbrAssessmentEvidence {
                        param([Parameter(Mandatory)][string]$OperationId, [hashtable]$Parameters = @{}, [switch]$BypassCache)
                        if ($OperationId -eq 'GetJob' -and $Parameters.id -ne $script:qaScenario.JobId) { throw 'VBR.UnexpectedFilterScope' }
                        if ($OperationId -eq 'GetAllSessions' -and $Parameters.jobIdFilter -ne $script:qaScenario.JobId) { throw 'VBR.UnexpectedFilterScope' }
                        if ($OperationId -eq 'GetBackupObjectRestorePointsWithFiltering' -and $Parameters.id -ne $script:qaScenario.ObjectId) { throw 'VBR.UnexpectedFilterScope' }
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
                $expected = @{ Pass = 'Passed'; Fail = 'Failed'; Investigate = 'Investigate' }[$outcome]
                if ($result.Result -ne $expected) { throw "Native control matrix mismatch: $($scenario.Id) $outcome -> $($result.Result)" }
                if (-not $result.PSObject.Properties['Product'] -or $result.Product -ne 'Veeam Backup & Replication') {
                    throw "Native control product mismatch: $($scenario.Id)"
                }
                if (-not $result.PSObject.Properties['Area'] -or [string]::IsNullOrWhiteSpace($result.Area)) {
                    throw "Native control area missing: $($scenario.Id)"
                }
                $matrix += [pscustomobject]@{ Id = $scenario.Id; Expected = $outcome; Result = $result.Result }
            }
        }
        if ($matrix.Count -ne 51 -or @($matrix.Id | Select-Object -Unique).Count -ne 17) { throw 'Native control matrix coverage incomplete.' }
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
        $fullRows = @($full.Tests | Where-Object Id -Like 'MP.VBR.*')
        if ($fullRows.Count -ne 17 -or @($fullRows | Where-Object Result -In 'Skipped','NotRun','Error').Count) { throw 'Full native report did not execute every control.' }
        foreach ($row in $fullRows) {
            $expected = if ($row.Id -eq 'MP.VBR.4010') { 'Failed' } elseif ($row.Id -in @('MP.VBR.2011','MP.VBR.4011')) { 'Investigate' } else { 'Passed' }
            if ($row.Result -ne $expected -or $row.Product -ne 'Veeam Backup & Replication' -or -not $row.Area) { throw "Full native report mismatch: $($row.Id)" }
            if ($row.ResultDetail.TestResult -match 'Assessment:|https?://|<br>|\| Item \|' -or $row.ResultDetail.TestResult -notmatch '\*\*Current state\*\*' -or $row.ResultDetail.TestResult -notmatch '\*\*Required state\*\*' -or $row.ResultDetail.TestDescription -notmatch 'https://helpcenter.veeam.com/') { throw "Native finding presentation/Markdown references mismatch: $($row.Id)" }
        }
        $htmlReports = @(Get-ChildItem -LiteralPath $fullReportFolder -Filter '*.html' -File)
        if ($htmlReports.Count -ne 1 -or [IO.File]::ReadAllText($htmlReports[0].FullName) -notmatch 'data:image/svg\+xml;base64,') { throw 'Full native report product icon missing.' }
        $preview.Operations.GetJob.guestProcessing.appAwareProcessing.isEnabled = $false
        $preview.Operations.GetAllSessions[0].result.isCanceled = $true
        & $module { param($case) $script:qaScenario = $case } $preview
        $adverseFolder = Join-Path $run 'known-failure-preview'
        $adverse = Invoke-VbrAssessment -Config @{ GlobalSettings = $settings } -OutputFolder $adverseFolder -PassThru
        foreach ($id in @('MP.VBR.3002','MP.VBR.4011')) {
            if (($adverse.Tests | Where-Object Id -EQ $id).Result -ne 'Failed') { throw 'Known cancellation/application-aware failure was hidden.' }
        }
        $adverseReport = @(Get-ChildItem -LiteralPath $adverseFolder -Filter '*.html' -File)[0].FullName
        foreach ($file in Get-ChildItem -Path $run -Recurse -File | Where-Object Extension -In '.json','.html','.md') {
            if ([IO.File]::ReadAllText($file.FullName) -match 'SENTINEL_(ACCESS|REFRESH|PASSWORD)') { throw 'Synthetic secret appeared in native artifacts.' }
        }
        $description = & $module { Get-VbrConnectionDescription | ConvertTo-Json }
        $state = Get-MtConnectionState -Service VBR.RestApi | ConvertTo-Json -Depth 5
        if (($description + $state) -match 'SENTINEL_') { throw 'Synthetic secret appeared in connection metadata.' }
        [pscustomobject]@{ NativeOutcomes = $actual; CacheRequestsAcrossTwoRuns = 2
            DirectCallsUncached = $true; NativePrecedence = $true; AllControlScenarios = $matrix.Count
            AllControlIds = @($allControlIds | ForEach-Object { "MP.VBR.$_" }); ControlMatrix = $matrix
            FullReportControlCount = $fullRows.Count; FullReport = $htmlReports[0].FullName
            KnownFailureReport = $adverseReport
            NativeScheduleOverrides = $true
            Artifacts = $run; LiveVerified = $false }
    } finally {
        if ($module) { & $module { if ($script:VbrSession) { $script:VbrSession.Client.Dispose() }; $script:VbrSession = $null; Clear-VbrCache; $script:VbrScope = $null } }
        Clear-MtConnectionState -Service VBR.RestApi -ErrorAction SilentlyContinue
        $env:MAESTER_PACK_HOME = $oldHome; $env:MAESTER_DISABLE_TELEMETRY = $oldTelemetry
        Pop-Location
    }
}
