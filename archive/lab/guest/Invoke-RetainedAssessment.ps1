# Report-only: installed GA pack, live inventory and GET diagnostics. No seed/backup calls.
param([Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{8}$')][string]$Attempt)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
try {
$config=Get-Content -LiteralPath ('C:/mpvbrstage/retained-'+$Attempt+'.json') -Raw|ConvertFrom-Json
$owner=Get-Content -LiteralPath C:/mpvbrstage/owner.json -Raw|ConvertFrom-Json
if($config.reportOnly -isnot [bool] -or -not $config.reportOnly -or $config.attemptId -cne $Attempt -or
   $config.runId -cne $owner.RunId -or $owner.Purpose -cne 'Vbr' -or $env:COMPUTERNAME -ine ('mpvbr-s'+$config.suffix) -or
   [datetime]::UtcNow -ge ([datetime]$config.deadlineUtc).ToUniversalTime()){throw 'Lab.RetainedOwnerOrDeadline'}
$source='C:/mpvbrstage/retained-'+$Attempt+'.zip'
if((Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -ine $config.bundleSha256){throw 'Lab.RetainedBundleIntegrity'}
$work='C:/mpvbrstage/retained-'+$Attempt
if(Test-Path -LiteralPath $work){throw 'Lab.RetainedReplay'}
New-Item -Path $work -ItemType Directory|Out-Null
function Set-RetainedAcl([string]$Path,[switch]$File){
    foreach($ace in (Get-Acl -LiteralPath $Path -ErrorAction Stop).Access){
        $sid=$ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
        if(-not $ace.IsInherited -and $sid -notin @('S-1-5-32-544','S-1-5-18')){throw 'Lab.RetainedAclUnowned'}
    }
    $grant=if($File){@('*S-1-5-32-544:F','*S-1-5-18:F')}else{@('*S-1-5-32-544:(OI)(CI)F','*S-1-5-18:(OI)(CI)F')}
    & icacls.exe $Path /inheritance:r /grant:r $grant[0] $grant[1]|Out-Null
    if($LASTEXITCODE -ne 0){throw 'Lab.RetainedAclFailed'}
}
function Set-MpvbrLabAcl {param([string]$Path,[switch]$File) Set-RetainedAcl -Path $Path -File:$File}
Set-RetainedAcl $work
$export=$work+'/export';New-Item $export -ItemType Directory|Out-Null;Set-RetainedAcl $export
$client=$null;$connected=$false
try {
    Expand-Archive -LiteralPath $source -DestinationPath ($work+'/bundle')
    $bundle=$work+'/bundle'
    $versions=Get-Content ($bundle+'/versions.json') -Raw|ConvertFrom-Json
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    foreach($name in @('Microsoft.Graph.Authentication','Maester','Pester')){
        $package=$bundle+'/runtime/'+$name+'.nupkg'
        if((Get-FileHash $package -Algorithm SHA256).Hash -ine $versions.$name.Sha256){throw 'Lab.RetainedModuleIntegrity'}
        [IO.Compression.ZipFile]::ExtractToDirectory($package,($work+'/modules/'+$name))
    }
    Import-Module ($work+'/modules/Microsoft.Graph.Authentication/Microsoft.Graph.Authentication.psd1') -Force
    Import-Module ($work+'/modules/Pester/Pester.psd1') -Force
    Import-Module ($work+'/modules/Maester/Maester.psd1') -Force
    $env:MAESTER_DISABLE_TELEMETRY='1'
    $env:MAESTER_PACK_HOME=$work+'/packs'
    Set-Location $work
    Install-MtPack -Source ($bundle+'/pack') -Scope Project -NonInteractive -AcceptRisk High -IncludeRecent|Out-Null
    $secrets=Get-Content -LiteralPath ('C:/mpvbrstage/retained-'+$Attempt+'-credentials.json') -Raw|ConvertFrom-Json
    if(@($secrets.PSObject.Properties.Name|Sort-Object) -join ',' -cne 'admin,reader'){throw 'Lab.RetainedCredentialScopeInvalid'}
    $seed=Get-Content -LiteralPath C:/mpvbrlab/seed.json -Raw|ConvertFrom-Json
    $pin=Get-Content -LiteralPath C:/mpvbrlab/sdk-trust.json -Raw|ConvertFrom-Json
    if($seed.RunId -cne $config.runId -or $pin.RunId -cne $config.runId -or
       $config.sdkCertificateSha256 -notmatch '^[a-f0-9]{64}$' -or
       $pin.CertificateSha256 -ine $config.sdkCertificateSha256){throw 'Lab.RetainedCertOrSeedMismatch'}
    $trusted=Get-Item -LiteralPath ('Cert:/LocalMachine/Root/'+$pin.Thumbprint) -ErrorAction Stop
    $sha=[Security.Cryptography.SHA256]::Create()
    try{$actual=([BitConverter]::ToString($sha.ComputeHash($trusted.RawData))).Replace('-','').ToLowerInvariant()}
    finally{$sha.Dispose()}
    if($actual -cne $config.sdkCertificateSha256){throw 'Lab.RetainedCertOrSeedMismatch'}
    $origin=[uri]$seed.ServerUri
    if(-not $origin.IsAbsoluteUri -or $origin.Scheme -cne 'https' -or $origin.Host -ine $env:COMPUTERNAME -or
       $origin.Port -notin @(443,9419) -or $origin.AbsolutePath -ne '/' -or $origin.Query -or $origin.Fragment -or $origin.UserInfo){
        throw 'Lab.RetainedOriginMismatch'
    }
    $ready=$false;$readyEnd=[datetime]::UtcNow.AddSeconds(180)
    while([datetime]::UtcNow -lt $readyEnd -and [datetime]::UtcNow -lt ([datetime]$config.deadlineUtc).ToUniversalTime()){
        $service=Get-Service VeeamBackupRESTSvc -ErrorAction SilentlyContinue
        if($service -and $service.Status -eq 'Running'){
            $readinessHandler=$null;$readinessClient=$null;$readinessRequest=$null;$readinessResponse=$null
            try {
                $readinessHandler=[Net.Http.HttpClientHandler]::new()
                $readinessHandler.UseProxy=$false;$readinessHandler.AllowAutoRedirect=$false
                $readinessClient=[Net.Http.HttpClient]::new($readinessHandler,$true)
                $readinessClient.Timeout=[timespan]::FromSeconds(10)
                $readinessRequest=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get,
                    [uri]($origin.AbsoluteUri.TrimEnd('/')+'/api/v1/serverTime'))
                $readinessRequest.Headers.Add('x-api-version','1.3-rev2')
                $readinessResponse=$readinessClient.SendAsync($readinessRequest).GetAwaiter().GetResult()
                if([int]$readinessResponse.StatusCode -eq 200){$ready=$true}
            } catch { } finally {
                if($readinessResponse){$readinessResponse.Dispose()}
                if($readinessRequest){$readinessRequest.Dispose()}
                if($readinessClient){$readinessClient.Dispose()}
                elseif($readinessHandler){$readinessHandler.Dispose()}
            }
            if($ready){break}
        }
        Start-Sleep -Seconds 5
    }
    if(-not $ready){throw 'Lab.RetainedServiceNotReady'}
    $reader=[pscredential]::new(($env:COMPUTERNAME+'\vbrread'),(ConvertTo-SecureString $secrets.reader -AsPlainText -Force))
    $credential=[pscredential]::new(($env:COMPUTERNAME+'\opvbradmin'),(ConvertTo-SecureString $secrets.admin -AsPlainText -Force))
    $expected=$config.scope
    if($expected.RunId -cne $config.runId -or @($expected.JobIds).Count -ne 3 -or
       @($expected.RepositoryIds).Count -ne 3 -or @($expected.BackupObjectIds).Count -ne 2){throw 'Lab.RetainedScopeInvalid'}
    $readerReceipt=[ordered]@{Profile='OperationalReader';Account='vbrread';Connected=$false;
        JobIdsVisible=$false;RepositoryIdsVisible=$false;ProtectedObjectIdsVisible=$false;Complete=$false;
        NativeMaesterVersion=[string](Get-Module Maester).Version;ReaderAllControlsExecuted=$false;
        ReaderAllControlMatrix=@();ReaderReportComplete=$false;ReaderErrorCode=$null}
    try{
        Connect-Maester -Service VBR.RestApi -ServiceSetting @{
            Server=$origin;Credential=$reader;Profile='OperationalReader'
        } -ErrorAction Stop|Out-Null
        $connected=$true;$readerReceipt.Connected=$true
        . ($bundle+'/pack/public/Get-VbrInventory.ps1')
        try{
            $readerInventory=Get-VbrInventory -JobId @($expected.JobIds)
            $readerReceipt.Complete=($readerInventory.Complete -eq $true)
            $readerReceipt.JobIdsVisible=@($expected.JobIds|Where-Object{$_ -notin $readerInventory.Jobs.Id}).Count -eq 0
            $readerReceipt.RepositoryIdsVisible=@($expected.RepositoryIds|Where-Object{$_ -notin $readerInventory.Repositories.Id}).Count -eq 0
            $readerReceipt.ProtectedObjectIdsVisible=@($expected.BackupObjectIds|Where-Object{$_ -notin $readerInventory.ProtectedObjects.Id}).Count -eq 0
        }catch{$readerReceipt.ErrorCode='Lab.ReaderInventoryUnavailable'}
        try{
            . ($bundle+'/pack/public/Invoke-VbrAssessment.ps1')
            $readerIds=@(Get-ChildItem -LiteralPath ($bundle+'/pack/tests') -Filter 'Test.MP.VBR.*.ps1' -File|
                ForEach-Object{$_.BaseName.Substring(5)}|Sort-Object)
            $readerCatalogIds=@((Get-Content -LiteralPath ($bundle+'/pack/catalog/coverage.json') -Raw|ConvertFrom-Json).Controls.TestId)
            if(-not $readerIds.Count -or $readerIds.Count -ne $readerCatalogIds.Count -or
                @($readerCatalogIds|Select-Object -Unique).Count -ne $readerCatalogIds.Count -or
                @($readerCatalogIds|Where-Object{$_ -cnotin $readerIds}).Count){throw 'Lab.ReaderTestInventoryMismatch'}
            $readerOutput='C:/mpvbrlab/reports/'+$config.runId+'-reader-'+$Attempt
            if(Test-Path -LiteralPath $readerOutput){throw 'Lab.ReaderReportReplay'}
            New-Item -Path $readerOutput -ItemType Directory|Out-Null;Set-RetainedAcl $readerOutput
            $readerConfig=@{GlobalSettings=@{
                'VBR.Server'=$origin.AbsoluteUri;'VBR.ExpectedJobIds'=@($expected.JobIds)
                'VBR.ExpectedRepositoryIds'=@($expected.RepositoryIds)
                'VBR.ExpectedProtectedObjectIds'=@($expected.BackupObjectIds)
                'VBR.ClassifiedApplicationJobIds'=@()
                'VBR.ServiceClassPolicyJson'=[string]$config.serviceClassPolicyJson
                'VBR.MinimumConfigurationBackupRestorePoints'=14
                'VBR.MinimumRetentionDays'=14;'VBR.MinimumRestorePoints'=14
                'VBR.MinimumAvailableRestorePoints'=14;'VBR.RequiredRecoveryDays'=14
                'VBR.MaximumRestorePointAgeHours'=26;'VBR.MaximumConfigurationBackupAgeHours'=48
            }}
            $readerNative=Invoke-VbrAssessment -TestId $readerIds -Config $readerConfig -OutputFolder $readerOutput -PassThru -ErrorAction Stop
            $readerMatrix=@(foreach($id in $readerIds){
                $found=@($readerNative.Tests|Where-Object{$_.Id -ceq $id})
                [pscustomobject]@{Id=$id;Result=if($found.Count -eq 1 -and $found[0].Result -cin @('Passed','Failed','Investigate','Error')){[string]$found[0].Result}else{'MissingOrAmbiguous'}}
            })
            $readerReceipt.ReaderAllControlMatrix=$readerMatrix
            $readerReceipt.ReaderAllControlsExecuted=(@($readerMatrix|Where-Object{$_.Result -eq 'MissingOrAmbiguous'}).Count -eq 0)
            $readerReceipt.ReaderReportComplete=$readerReceipt.ReaderAllControlsExecuted
            Copy-Item -LiteralPath $readerOutput -Destination $export -Recurse
        }catch{$readerReceipt.ReaderErrorCode='Lab.ReaderAssessmentIncomplete'}
    }catch{$readerReceipt.ErrorCode='Lab.ReaderConnectionUnavailable'}
    finally{
        if($connected){Disconnect-Maester -ErrorAction Stop|Out-Null;$connected=$false}
    }
    [pscustomobject]$readerReceipt|ConvertTo-Json -Depth 4|Set-Content ($export+'/reader-receipt.json') -Encoding utf8
    Connect-Maester -Service VBR.RestApi -ServiceSetting @{
        Server=$origin;Credential=$credential;Profile='ComprehensiveAdministrator';AllowAdministrator=$true
    } -ErrorAction Stop|Out-Null
    $connected=$true
    . ($bundle+'/pack/public/Get-VbrInventory.ps1')
    $inventory=Get-VbrInventory -JobId @($expected.JobIds)
    if(-not $inventory.Complete -or -not $inventory.ProtectedObjectsRequested){throw 'Lab.RetainedInventoryIncomplete'}
    foreach($pair in @(@($expected.JobIds,$inventory.Jobs),@($expected.RepositoryIds,$inventory.Repositories),@($expected.BackupObjectIds,$inventory.ProtectedObjects))){
        foreach($id in $pair[0]){
            if(@($pair[1]|Where-Object { [string]$_.Id -ieq [string]$id }).Count -ne 1){throw 'Lab.RetainedInventoryMismatch'}
        }
    }
    foreach($id in $expected.BackupObjectIds){
        $object=@($inventory.ProtectedObjects|Where-Object Id -EQ $id)[0]
        if(-not @($object.JobIds|Where-Object {$_ -in $expected.JobIds}).Count){throw 'Lab.RetainedObjectJobMismatch'}
    }
    [pscustomobject]@{RunId=$config.runId;AttemptId=$Attempt;Scope='ApprovedRetainedIdsOnly';
       JobIds=@($expected.JobIds);RepositoryIds=@($expected.RepositoryIds);ProtectedObjectIds=@($expected.BackupObjectIds);
       InventoryComplete=$true;GlobalAssetCoverageClaimed=$false;VerifiedUtc=[datetime]::UtcNow.ToString('o')}|
       ConvertTo-Json -Depth 6|Set-Content ($export+'/scope.json') -Encoding utf8
    # Strict OS TLS and approved cert trust only. Do not persist bearer tokens or response bodies.
    $handler=[Net.Http.HttpClientHandler]::new()
    $handler.UseProxy=$false;$handler.AllowAutoRedirect=$false
    $client=[Net.Http.HttpClient]::new($handler,$true)
    $client.Timeout=[timespan]::FromSeconds(20)
    $restOrigin=$origin.AbsoluteUri.TrimEnd('/')
    $probe=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get,[uri]($restOrigin+'/api/v1/jobs?skip=0&limit=1'))
    $challenge=$null
    try{
        $probe.Headers.Add('x-api-version','1.3-rev2')
        $challenge=$client.SendAsync($probe).GetAwaiter().GetResult()
        if([int]$challenge.StatusCode -ne 401){throw 'Lab.RetainedTlsChallengeFailed'}
    }finally{if($challenge){$challenge.Dispose()};$probe.Dispose()}
    $form='grant_type=password&username={0}&password={1}' -f `
        [uri]::EscapeDataString(($env:COMPUTERNAME+'\opvbradmin')),[uri]::EscapeDataString($secrets.admin)
    $login=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Post,[uri]($restOrigin+'/api/oauth2/token'))
    $loginResponse=$null;$token=$null
    try{
        $login.Headers.Add('x-api-version','1.3-rev2')
        $login.Content=[Net.Http.StringContent]::new($form,[Text.Encoding]::UTF8,'application/x-www-form-urlencoded')
        $loginResponse=$client.SendAsync($login).GetAwaiter().GetResult()
        if(-not $loginResponse.IsSuccessStatusCode){throw 'Lab.RetainedAuthenticationFailed'}
        $body=$loginResponse.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        if($body.Length -gt 16384){throw 'Lab.RetainedAuthenticationFailed'}
        $token=[string](ConvertFrom-Json -InputObject $body).access_token
    }finally{if($loginResponse){$loginResponse.Dispose()};$login.Dispose()}
    if([string]::IsNullOrWhiteSpace($token)){throw 'Lab.RetainedAuthenticationFailed'}
    $routes=@('/api/v1/serverInfo','/api/v1/jobs?skip=0&limit=1',
        '/api/v1/backupInfrastructure/repositories?skip=0&limit=1','/api/v1/backups?skip=0&limit=1',
        '/api/v1/sessions?skip=0&limit=1','/api/v1/backupObjects?skip=0&limit=1',
        '/api/v1/configBackup','/api/v1/backupInfrastructure/repositories/states?skip=0&limit=1')
    $receipts=@(foreach($route in $routes){
        $request=$null;$response=$null
        try{
            $request=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get,[uri]($restOrigin+$route))
            $request.Headers.Add('x-api-version','1.3-rev2')
            $request.Headers.Authorization=[Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer',$token)
            $response=$client.SendAsync($request).GetAwaiter().GetResult()
            $revision=$null;$build=$null
            if($response.Headers.Contains('x-api-version')){
                $value=@($response.Headers.GetValues('x-api-version'))
                if($value.Count -eq 1 -and $value[0] -match '^1\.3-rev[0-9]+$'){$revision=[string]$value[0]}
            }
            if($route -eq '/api/v1/serverInfo' -and $response.IsSuccessStatusCode){
                $body=$response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                if($body.Length -le 16384){
                    $info=ConvertFrom-Json -InputObject $body -ErrorAction SilentlyContinue
                    if([string]$info.buildVersion -match '^[0-9]{1,5}(?:\.[0-9]{1,5}){3}$'){$build=[string]$info.buildVersion}
                }
            }
            [pscustomobject]@{Route=$route;Method='GET';RequestedRevision='1.3-rev2';StatusCode=[int]$response.StatusCode;
                ResponseRevision=$revision;ServerBuildVersion=$build}
        }catch{[pscustomobject]@{Route=$route;Method='GET';RequestedRevision='1.3-rev2';StatusCode=0;ResponseRevision=$null;ServerBuildVersion=$null}}
        finally{if($response){$response.Dispose()};if($request){$request.Dispose()}}
    })
    ConvertTo-Json -InputObject $receipts -Depth 4|Set-Content ($export+'/rest-get-receipts.json') -Encoding utf8
    [pscustomobject]@{Engine=[string](Get-Module Maester).Version;PowerShell=[string]$PSVersionTable.PSVersion;
        ApiRevision='1.3-rev2';ServerBuildVersion=@($receipts|Where-Object{$_.Route -eq '/api/v1/serverInfo'}|
            Select-Object -First 1 -ExpandProperty ServerBuildVersion)}|
        ConvertTo-Json -Depth 4|Set-Content ($export+'/runtime-receipt.json') -Encoding utf8
    Disconnect-Maester -ErrorAction Stop|Out-Null
    $connected=$false
    . ($bundle+'/guest/Invoke-NativeAssessment.ps1')
    $summary=Invoke-MpvbrLabNativeAssessment -PackFolder ($bundle+'/pack') -Credential $credential -ServerUri $origin `
        -ExpectedJobIds @($expected.JobIds) -ExpectedRepositoryIds @($expected.RepositoryIds) `
        -ExpectedProtectedObjectIds @($expected.BackupObjectIds) -RunId $config.runId `
        -ExpectedWorkload AgentWindows -RetentionUnit Days -Scenario ('retained-'+$Attempt) `
        -ServiceClassPolicyJson ([string]$config.serviceClassPolicyJson)
    $summary|ConvertTo-Json -Depth 8|Set-Content ($export+'/summary.json') -Encoding utf8
    $report='C:/mpvbrlab/reports/'+$config.runId+'-retained-'+$Attempt
    if(Test-Path $report){Copy-Item -LiteralPath $report -Destination $export -Recurse}
    foreach($item in Get-ChildItem -LiteralPath $export -Recurse -File){Set-RetainedAcl -Path $item.FullName -File}
    $archive='C:/mpvbrstage/retained-'+$Attempt+'-reports.zip'
    Compress-Archive -Path ($export+'/*') -DestinationPath $archive
    if((Get-Item $archive).Length -gt 33554432){throw 'Lab.RetainedReportTooLarge'}
    [pscustomobject]@{RunId=$config.runId;AttemptId=$Attempt;ReportReady=$true;
       CoreStatus=$summary.Status;AllControlsExecuted=$summary.AllControlsExecuted}|ConvertTo-Json -Compress
 }finally{
    if($connected){try{Disconnect-Maester -ErrorAction Stop|Out-Null}catch{}}
    if($client -and -not [string]::IsNullOrWhiteSpace($token) -and $restOrigin){
        $logout=$null;$logoutResponse=$null
        try{
            $logout=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Post,[uri]($restOrigin+'/api/oauth2/logout'))
            $logout.Headers.Add('x-api-version','1.3-rev2')
            $logout.Headers.Authorization=[Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer',$token)
            $logoutResponse=$client.SendAsync($logout).GetAwaiter().GetResult()
        }catch{}finally{if($logoutResponse){$logoutResponse.Dispose()};if($logout){$logout.Dispose()}}
    }
    if($client){$client.Dispose()}
    $secrets=$null;$reader=$null;$credential=$null;$token=$null;$body=$null;$form=$null
    $ownedCredentials='C:/mpvbrstage/retained-'+$Attempt+'-credentials.json'
    if(Test-Path -LiteralPath $ownedCredentials){Remove-Item -LiteralPath $ownedCredentials -Force -ErrorAction Stop}
    if(Test-Path -LiteralPath $ownedCredentials){throw 'Lab.RetainedGuestCredentialDeletionFailed'}
 }
} catch {
    $message=[string]$_.Exception.Message
    $code=if($message -cmatch '^Lab\.[A-Za-z0-9.]+$'){$message}else{'Lab.RetainedGuestException'}
    $type=$_.Exception.GetType().Name
    if($type -cnotmatch '^[A-Za-z0-9]{1,64}$'){$type='Unknown'}
    [pscustomobject]@{Code=$code;Line=[int]$_.InvocationInfo.ScriptLineNumber;Type=$type}|
        ConvertTo-Json -Compress
    exit 1
}
