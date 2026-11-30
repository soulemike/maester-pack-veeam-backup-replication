# Functions only. Entry is called explicitly over the approved SSH connection.
function Test-MpvbrBundleRefresh {
    param([string]$Previous,[string]$Expected,[bool]$FolderPresent)
    return ($Previous -cne $Expected -or -not $FolderPresent)
}

function Initialize-MpvbrRuntime {
    param($Config)
    $ErrorActionPreference = 'Stop'
    if ((Get-Content 'C:\mpvbrstage\owner.json' -Raw | ConvertFrom-Json).RunId -cne $Config.runId) { throw 'Lab.InvalidRuntimeOwner' }
    if ((Get-FileHash 'C:\mpvbrstage\bundle.zip' -Algorithm SHA256).Hash -ine $Config.bundleSha256) { throw 'Lab.BundleIntegrity' }
    $marker='C:\mpvbrstage\bundle.sha256'
    $previous=if(Test-Path $marker){([string](Get-Content $marker -Raw)).Trim()}else{''}
    if (Test-MpvbrBundleRefresh -Previous $previous -Expected $Config.bundleSha256 -FolderPresent (Test-Path 'C:\mpvbrstage\bundle')) {
        # Exact task-owned extracted source folder; owner was validated above.
        if(Test-Path 'C:\mpvbrstage\bundle'){Remove-Item 'C:\mpvbrstage\bundle' -Recurse -Force}
        Expand-Archive -LiteralPath 'C:\mpvbrstage\bundle.zip' -DestinationPath 'C:\mpvbrstage\bundle'
        $Config.bundleSha256 | Set-Content $marker -Encoding ascii
    }
    $pins = Get-Content 'C:\mpvbrstage\bundle\runtime-pins.json' -Raw | ConvertFrom-Json
    $zip = 'C:\mpvbrstage\powershell.zip'
    if (-not (Test-Path $zip)) { Invoke-WebRequest -UseBasicParsing -Uri $pins.PowerShellWindows.Url -OutFile $zip -TimeoutSec 900 }
    if ((Get-FileHash $zip -Algorithm SHA256).Hash -ine $pins.PowerShellWindows.Sha256) { throw 'Lab.PowerShellIntegrity' }
    if (-not (Test-Path 'C:\mpvbrstage\pwsh\pwsh.exe')) { Expand-Archive -LiteralPath $zip -DestinationPath 'C:\mpvbrstage\pwsh' }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $versions = Get-Content 'C:\mpvbrstage\bundle\versions.json' -Raw | ConvertFrom-Json
    foreach ($name in @('Microsoft.Graph.Authentication','Maester','Pester')) {
        $package = "C:\mpvbrstage\bundle\runtime\$name.nupkg"
        if ((Get-FileHash $package -Algorithm SHA256).Hash -ine $versions.$name.Sha256) { throw 'Lab.ModuleIntegrity' }
        $folder = "C:\mpvbrstage\modules\$name"
        if (-not (Test-Path $folder)) { [IO.Compression.ZipFile]::ExtractToDirectory($package,$folder) }
    }
    . 'C:\mpvbrstage\bundle\guest\Initialize-Windows.ps1'
    $candidates = @(Get-CimInstance Win32_DiskDrive | Where-Object { $_.Index -gt 0 -and $_.SCSILogicalUnit -eq 0 } | ForEach-Object { Get-Disk -Number $_.Index } | Where-Object { -not $_.IsBoot -and -not $_.IsSystem })
    if ($candidates.Count -ne 1) { throw 'Lab.AmbiguousRepositoryDisk' }
    Initialize-OwnedWindowsServer -RunId $Config.runId -Purpose Vbr -ExpectedHostname ("mpvbr-s"+$Config.suffix) `
        -DataDiskNumber $candidates[0].Number -ExpectedDataDiskUniqueId $candidates[0].UniqueId `
        -AgentPublicKey $Config.publicKey -PrivateSourceCidr '10.64.30.5/32' -PowerShellExePath 'C:\mpvbrstage\pwsh\pwsh.exe' | Out-Null
}

function Initialize-MpvbrProtectedWindows {
    param($Config)
    $options = @('-i','C:/mpvbrstage/control_key','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',
        '-o','UserKnownHostsFile=C:/mpvbrstage/agent_known_hosts','-o','ConnectTimeout=20')
    $remote = 'opagent@10.64.30.5:C:/mpvbrstage/'
    foreach ($file in @('C:/mpvbrstage/powershell.zip','C:/mpvbrstage/bundle/guest/Initialize-Windows.ps1')) {
        & scp.exe @options $file $remote
        if ($LASTEXITCODE -ne 0) { throw 'Lab.PrivateAgentScpFailed' }
    }
    $pins = Get-Content 'C:\mpvbrstage\bundle\runtime-pins.json' -Raw | ConvertFrom-Json
    $script = @'
$ErrorActionPreference='Stop'
try {
$config=Get-Content C:/mpvbrstage/agent-config.json -Raw|ConvertFrom-Json
if((Get-FileHash C:/mpvbrstage/powershell.zip -Algorithm SHA256).Hash -ine $config.hash){throw 'Lab.AgentRuntimeIntegrity'}
if(-not(Test-Path C:/mpvbrstage/pwsh/pwsh.exe)){Expand-Archive C:/mpvbrstage/powershell.zip C:/mpvbrstage/pwsh}
. C:/mpvbrstage/Initialize-Windows.ps1
Initialize-OwnedWindowsServer -RunId $config.runId -Purpose Agent -ExpectedHostname $config.host -VbrPrivateIp 10.64.30.4 -AgentPublicKey $config.key -PrivateSourceCidr 10.64.30.4/32 -PowerShellExePath C:/mpvbrstage/pwsh/pwsh.exe|Out-Null
if($config.adminPassword){Set-LocalUser -Name opagent -Password (ConvertTo-SecureString $config.adminPassword -AsPlainText -Force)}
$tcp=[Net.Sockets.TcpClient]::new()
try { if(-not $tcp.ConnectAsync('10.64.30.4',10005).Wait(5000) -or -not $tcp.Connected){throw 'Lab.AgentReturnChannelBlocked'} }
finally { $tcp.Dispose() }
} finally { if(Test-Path C:/mpvbrstage/agent-config.json){Remove-Item C:/mpvbrstage/agent-config.json -Force} }
'@
    $script | Set-Content 'C:\mpvbrstage\Agent-Init.ps1' -Encoding UTF8
    $secrets=Get-Content 'C:\mpvbrstage\credentials.json' -Raw|ConvertFrom-Json
    @{ runId=$Config.runId; host=$Config.agentHostname; key=$Config.publicKey; hash=$pins.PowerShellWindows.Sha256; adminPassword=$secrets.agent } | ConvertTo-Json | Set-Content 'C:\mpvbrstage\agent-config.json' -Encoding UTF8
    try {
        & scp.exe @options 'C:/mpvbrstage/Agent-Init.ps1' 'C:/mpvbrstage/agent-config.json' $remote
        if ($LASTEXITCODE -ne 0) { throw 'Lab.AgentInitializerScpFailed' }
        & ssh.exe @options opagent@10.64.30.5 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:/mpvbrstage/Agent-Init.ps1'
        if ($LASTEXITCODE -ne 0) { throw 'Lab.AgentInitializerFailed' }
    } finally { if(Test-Path 'C:\mpvbrstage\agent-config.json'){Remove-Item 'C:\mpvbrstage\agent-config.json' -Force} }
}

function Invoke-MpvbrNativeScenario {
    param($Config,[string]$Scenario)
    $script = @'
param([string]$Scenario)
$ErrorActionPreference='Stop'
$config=Get-Content C:/mpvbrstage/guest-config.json -Raw|ConvertFrom-Json
$seed=Get-Content C:/mpvbrlab/seed.json -Raw|ConvertFrom-Json
$secrets=Get-Content C:/mpvbrstage/credentials.json -Raw|ConvertFrom-Json
Import-Module C:/mpvbrstage/modules/Microsoft.Graph.Authentication/Microsoft.Graph.Authentication.psd1
Import-Module C:/mpvbrstage/modules/Maester/Maester.psd1
$execution='C:/mpvbrlab/execution/'+$config.bundleSha256
$env:MAESTER_PACK_HOME=$execution+'/packs'
$env:MAESTER_DISABLE_TELEMETRY='1'
New-Item $execution -ItemType Directory -Force|Out-Null
Set-Location $execution
if(-not(Test-Path maester-packs.lock.json)){Install-MtPack -Source C:/mpvbrstage/bundle/pack -Scope Project -NonInteractive -AcceptRisk High -IncludeRecent|Out-Null}
. C:/mpvbrstage/bundle/guest/Initialize-Windows.ps1
. C:/mpvbrstage/bundle/guest/Invoke-NativeAssessment.ps1
$credential=[pscredential]::new(($env:COMPUTERNAME+'\vbrsvc'),(ConvertTo-SecureString $secrets.vbrService -AsPlainText -Force))
$summary=Invoke-MpvbrLabNativeAssessment -PackFolder C:/mpvbrstage/bundle/pack -Credential $credential -ServerUri $seed.ServerUri -ExpectedJobIds @($seed.JobId) -ExpectedRepositoryIds @($seed.RepositoryId) -ExpectedProtectedObjectIds @($seed.BackupObjectIds) -RunId $config.runId -ExpectedWorkload AgentWindows -RetentionUnit $seed.RetentionUnit -Scenario ($Scenario+'-'+$config.attemptId)
$summary|ConvertTo-Json -Depth 8|Set-Content ('C:/mpvbrlab/'+$Scenario+'-summary.json') -Encoding UTF8
'@
    $file = 'C:\mpvbrstage\Run-Native.ps1'
    $script | Set-Content $file -Encoding UTF8
    & 'C:\mpvbrstage\pwsh\pwsh.exe' -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $file -Scenario $Scenario | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Lab.NativeScenarioFailed' }
    Get-Content ("C:\mpvbrlab\$Scenario-summary.json") -Raw | ConvertFrom-Json
}

function Invoke-MpvbrNegativeScenarios {
    param($Config,$Seed)
    $secrets = Get-Content 'C:\mpvbrstage\credentials.json' -Raw | ConvertFrom-Json
    $client = New-MpvbrLabRestClient
    $snapshot = $null
    try {
        $session = Get-MpvbrLabRestSession -Client $client -ServerPassword $secrets.server
        $path = '/api/v1/jobs/' + $Seed.JobId
        $snapshot = Invoke-MpvbrLabRest -Client $client -Origin $session.Origin -Method GET -Path $path -Token $session.Token
        if ($snapshot.name -cne ('mpvbr-'+$Config.suffix+'-job') -or $snapshot.type -cne 'WindowsAgentBackup') { throw 'Lab.ForeignJobMutationForbidden' }
        foreach ($scenario in @('encryption-disabled','retention-reduced')) {
            $desired = $snapshot | ConvertTo-Json -Depth 64 | ConvertFrom-Json
            if ($scenario -eq 'encryption-disabled') { $desired.storage.advancedSettings.storageData.encryption.isEnabled = $false; $expected='MP.VBR.4010' }
            else { $desired.storage.retentionPolicy.quantity = 1; $expected=if($Seed.RetentionUnit -eq 'Days'){'MP.VBR.2010'}else{'MP.VBR.2011'} }
            try {
                $null = Invoke-MpvbrLabRest -Client $client -Origin $session.Origin -Method PUT -Path $path -Token $session.Token -Body $desired
                $result = Invoke-MpvbrNativeScenario -Config $Config -Scenario $scenario
                $row = @($result.ControlMatrix | Where-Object Id -EQ $expected)
                if ($row.Count -ne 1 -or $row[0].Result -ne 'Failed' -or @($result.ControlMatrix | Where-Object { $_.Id -ne $expected -and $_.Result -ne 'Passed' }).Count) { throw 'Lab.NegativeVerdictMismatch' }
            } finally {
                $session = Get-MpvbrLabRestSession -Client $client -ServerPassword $secrets.server
                $null = Invoke-MpvbrLabRest -Client $client -Origin $session.Origin -Method PUT -Path $path -Token $session.Token -Body $snapshot
            }
        }
    } finally {
        try {
            if ($snapshot) {
                $session = Get-MpvbrLabRestSession -Client $client -ServerPassword $secrets.server
                $null = Invoke-MpvbrLabRest -Client $client -Origin $session.Origin -Method PUT -Path ('/api/v1/jobs/'+$Seed.JobId) -Token $session.Token -Body $snapshot
            }
        } finally { $client.Dispose() }
    }
}

function Test-MpvbrReaderPermissions {
    param($Seed)
    $secrets = Get-Content 'C:\mpvbrstage\credentials.json' -Raw | ConvertFrom-Json
    $client = New-MpvbrLabRestClient
    $request = $null; $response = $null
    try {
        $origin = $Seed.ServerUri.TrimEnd('/')
        Assert-MpvbrLabApiTls -Client $client -Origin $origin
        $form = 'grant_type=password&username={0}&password={1}' -f [uri]::EscapeDataString(($env:COMPUTERNAME+'\vbrread')),[uri]::EscapeDataString($secrets.vbrReader)
        $auth = Invoke-MpvbrLabRest -Client $client -Origin $origin -Method POST -Path /api/oauth2/token -Form $form
        $jobs = Invoke-MpvbrLabRest -Client $client -Origin $origin -Method GET -Path /api/v1/jobs -Token $auth.access_token
        if (@($jobs.data | Where-Object id -EQ $Seed.JobId).Count -ne 1) { throw 'Lab.ReaderJobVisibilityMissing' }
        $request = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get,[uri]($origin+'/api/v1/configBackup'))
        $request.Headers.Add('x-api-version','1.3-rev2')
        $request.Headers.Authorization = [Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer',$auth.access_token)
        $response = $client.SendAsync($request).GetAwaiter().GetResult()
        if ([int]$response.StatusCode -ne 403) { throw 'Lab.ReaderAdminRestrictionMismatch' }
        @{ JobVisible=$true; ConfigurationBackupStatus=403; Profile='OperationalReader' } | ConvertTo-Json | Set-Content 'C:\mpvbrlab\reports\reader-permissions.json' -Encoding UTF8
    } finally {
        if ($response) { $response.Dispose() }; if ($request) { $request.Dispose() }; $client.Dispose()
    }
}

function Invoke-MpvbrE2EEntry {
    $ErrorActionPreference = 'Stop'
    $config = Get-Content 'C:\mpvbrstage\guest-config.json' -Raw | ConvertFrom-Json
    if ((Get-Content 'C:\mpvbrstage\owner.json' -Raw | ConvertFrom-Json).RunId -cne $config.runId) { throw 'Lab.InvalidEntryOwner' }
    $state = 'Failed'
    if(Test-Path 'C:\mpvbrstage\failure.json'){Remove-Item 'C:\mpvbrstage\failure.json' -Force}
    if(Test-Path 'C:\mpvbrstage\seed-failure.json'){Remove-Item 'C:\mpvbrstage\seed-failure.json' -Force}
    if(Test-Path 'C:\mpvbrstage\backup-execution.json'){Remove-Item 'C:\mpvbrstage\backup-execution.json' -Force}
    if(Test-Path 'C:\mpvbrstage\agent-readiness.json'){Remove-Item 'C:\mpvbrstage\agent-readiness.json' -Force}
    if(Test-Path 'C:\mpvbrstage\agent-discovery.json'){Remove-Item 'C:\mpvbrstage\agent-discovery.json' -Force}
    if(Test-Path 'C:\mpvbrlab\reports\reader-permissions.json'){Remove-Item 'C:\mpvbrlab\reports\reader-permissions.json' -Force}
    try {
        Initialize-MpvbrRuntime $config
        $secrets=Get-Content 'C:\mpvbrstage\credentials.json' -Raw|ConvertFrom-Json
        Set-LocalUser -Name opvbradmin -Password (ConvertTo-SecureString $secrets.server -AsPlainText -Force)
        . 'C:\mpvbrstage\bundle\guest\Install-Vbr.ps1'
        . 'C:\mpvbrstage\bundle\guest\Seed-Vbr.ps1'
        $install = Install-MpvbrLabVbr -RunId $config.runId -DeadlineUtc ([datetime]$config.testDeadlineUtc) -EulaAccepted $true
        if ($install.State -in @('RestartRequired','LogoffRequired')) { $install | ConvertTo-Json -Compress; return }
        Wait-MpvbrSdkServices -RunId $config.runId -DeadlineUtc ([datetime]$config.testDeadlineUtc)
        Initialize-MpvbrProtectedWindows $config
        # VBR 13.1's installed SDK requires PowerShell 7.6+, not the bootstrap's 5.1.
        $seedCommand = @'
$ErrorActionPreference='Stop'
$config=Get-Content C:/mpvbrstage/guest-config.json -Raw|ConvertFrom-Json
. C:/mpvbrstage/bundle/guest/Seed-Vbr.ps1
Seed-MpvbrLabVbr -RunId $config.runId -AgentHostName $config.agentHostname -DeadlineUtc ([datetime]$config.testDeadlineUtc) -SdkCertificateSha256 $config.sdkCertificateSha256|Out-Null
'@
        & 'C:\mpvbrstage\pwsh\pwsh.exe' -NoProfile -NonInteractive -Command $seedCommand | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Lab.SeedFailed' }
        $seed = Get-Content 'C:\mpvbrlab\seed.json' -Raw | ConvertFrom-Json
        Assert-MpvbrSeedDeadline -DeadlineUtc ([datetime]$config.testDeadlineUtc)
        $baseline = Invoke-MpvbrNativeScenario $config baseline
        if ($baseline.Status -ne 'Passed') { throw 'Lab.BaselineDidNotPass' }
        Test-MpvbrReaderPermissions $seed
        Invoke-MpvbrNegativeScenarios $config $seed
        Assert-MpvbrSeedDeadline -DeadlineUtc ([datetime]$config.testDeadlineUtc)
        $restored = Invoke-MpvbrNativeScenario $config restored
        if ($restored.Status -ne 'Passed') { throw 'Lab.RestoredBaselineDidNotPass' }
        $state = 'Complete'
    } catch {
        # Keep private diagnostic evidence; never propagate credential-bearing exceptions.
        $message=[string]$_.Exception.Message
        if(Test-Path 'C:\mpvbrstage\credentials.json'){
            $known=Get-Content 'C:\mpvbrstage\credentials.json' -Raw|ConvertFrom-Json
            foreach($value in $known.PSObject.Properties.Value){if($value -is [string] -and $value){$message=$message.Replace($value,'[REDACTED]')}}
        }
        @{ State='Failed'; Code=if($_.Exception.Message -match '^Lab\.[A-Za-z0-9.]+$'){$_.Exception.Message}else{'Lab.GuestFailure'};
           Message=$message; Script=$_.InvocationInfo.ScriptName; Line=$_.InvocationInfo.ScriptLineNumber; Type=$_.Exception.GetType().FullName } | ConvertTo-Json | Set-Content 'C:\mpvbrstage\failure.json' -Encoding UTF8
    } finally {
        $export = 'C:\mpvbrstage\report-export'
        if(Test-Path $export){Remove-Item $export -Recurse -Force}
        New-Item $export -ItemType Directory -Force | Out-Null
        # Only the current attempt's four owned scenario directories are eligible.
        if ([string]$config.attemptId -cnotmatch '^[a-f0-9]{8}$') { throw 'Lab.InvalidReportAttempt' }
        $source = 'C:\mpvbrlab\reports'
        $reports = Join-Path $export 'reports'
        New-Item $reports -ItemType Directory -Force | Out-Null
        foreach ($scenario in @('baseline','encryption-disabled','retention-reduced','restored')) {
            $name = [string]$config.runId + '-' + $scenario + '-' + [string]$config.attemptId
            $owned = Join-Path $source $name
            if (Test-Path -LiteralPath $owned -PathType Container) { Copy-Item -LiteralPath $owned -Destination $reports -Recurse -Force }
        }
        $reader = Join-Path $source 'reader-permissions.json'
        if (Test-Path -LiteralPath $reader -PathType Leaf) { Copy-Item -LiteralPath $reader -Destination $reports -Force }
        if (Test-Path 'C:\mpvbrstage\failure.json') { Copy-Item 'C:\mpvbrstage\failure.json' $export -Force }
        if (Test-Path 'C:\mpvbrstage\seed-failure.json') { Copy-Item 'C:\mpvbrstage\seed-failure.json' $export -Force }
        if (Test-Path 'C:\mpvbrstage\backup-execution.json') { Copy-Item 'C:\mpvbrstage\backup-execution.json' $export -Force }
        if (Test-Path 'C:\mpvbrstage\agent-readiness.json') { Copy-Item 'C:\mpvbrstage\agent-readiness.json' $export -Force }
        if (Test-Path 'C:\mpvbrstage\agent-discovery.json') { Copy-Item 'C:\mpvbrstage\agent-discovery.json' $export -Force }
        @{ State=$state; RunId=$config.runId; AttemptId=$config.attemptId; BundleSha256=$config.bundleSha256; CompletedUtc=[DateTimeOffset]::UtcNow.ToString('o') } | ConvertTo-Json | Set-Content (Join-Path $export 'run-status.json') -Encoding UTF8
        if ((Get-ChildItem $export -Recurse -File | Measure-Object Length -Sum).Sum -gt 33554432) {
            throw 'Lab.ReportExportLimit'
        }
        Compress-Archive -Path ($export+'\*') -DestinationPath 'C:\mpvbrstage\reports.zip' -Force
        @{ State=$state; RunId=$config.runId } | ConvertTo-Json -Compress
    }
}
