# Task-owned API-only qualification. Windows-host placeholder tests stay skipped.
param([Parameter(Mandatory)][string]$TaskFolder,[pscredential]$AssessmentCredential)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$credential=$null;$connected=$false;$rsa=$null
$phase='Owner'
function Test-ApiBaselineTlsLeaf {
    param([uri]$Origin,[string]$ExpectedSha256)
    $tcp=[Net.Sockets.TcpClient]::new();$tls=$null
    $deadline=[Threading.CancellationTokenSource]::new([timespan]::FromSeconds(25))
    try {
        $connect=$tcp.ConnectAsync($Origin.Host,$Origin.Port,$deadline.Token)
        $null=$connect.GetAwaiter().GetResult()
        $tls=[Net.Security.SslStream]::new($tcp.GetStream(),$false)
        # No callback: .NET validates the chain and the requested hostname before the leaf pin is inspected.
        $options=[Net.Security.SslClientAuthenticationOptions]::new();$options.TargetHost=$Origin.Host
        $authentication=$tls.AuthenticateAsClientAsync($options,$deadline.Token)
        $null=$authentication.GetAwaiter().GetResult()
        if(-not $tls.IsAuthenticated -or -not $tls.IsEncrypted -or -not $tls.RemoteCertificate){throw 'Lab.ApiBaselineTlsUnverified'}
        $presented=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($tls.RemoteCertificate.GetRawCertData())).ToLowerInvariant()
        if($presented -cne $ExpectedSha256){throw 'Lab.ApiBaselineTlsPinMismatch'}
        return $presented
    }finally{if($tls){$tls.Dispose()};$tcp.Dispose();$deadline.Dispose()}
}
function Get-ApiBaselineConnectionProof {
    param([string]$ExpectedVbrId,[uri]$Origin)
    $state=Get-MtConnectionState -Service VBR.RestApi
    if(-not $state -or $state.AutomaticAccessDiscovery -isnot [bool] -or $state.AutomaticAccessDiscovery -ne $true -or
        $state.AdministratorReadsRestricted -isnot [bool] -or $state.AdministratorReadsRestricted -ne $false -or
        $state.AuthenticationMethod -cne 'Password' -or
        $state.ApiRevision -cne '1.3-rev3' -or $state.TransportSecurity -cne 'Verified' -or
        $state.AccessValidation -cne 'IdentityInventoryReadValidated' -or
        $state.RoleSource -cne 'ViewAllUsers' -or
        $state.AdminOperationAccess.ViewAllUsers -cne 'ReadValidated' -or
        $state.Origin -cne $Origin.AbsoluteUri -or
        -not ($state.VbrId -is [string]) -or $state.VbrId -ine $ExpectedVbrId){throw 'Lab.ApiBaselineConnectionProof'}
    if($state.RoleValidation -cnotin @('DirectAssignmentMatched','Unavailable','InventoryIncomplete')){throw 'Lab.ApiBaselineRoleProof'}
    $roles=@()
    if($state.RoleValidation -ceq 'DirectAssignmentMatched'){
        foreach($role in @($state.AssignedRoles)){
            if($role.Name -isnot [string] -or $role.Name -cnotmatch "^[\p{L}\p{N} ._()/&,+:'-]{1,100}$" -or
                -not ($role.Id -is [string]) -or $role.Id -notmatch '^[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$'){
                throw 'Lab.ApiBaselineRoleProof'
            }
            $roles+=@{name=$role.Name;id=([guid]$role.Id).ToString('D')}
        }
        if($roles.Count -gt 50){throw 'Lab.ApiBaselineRoleProof'}
    }
    $times=@{}
    foreach($key in @('ConnectedAt','AccessValidatedAt')){
        $value=$state.$key
        if($null -eq $value -or $value -isnot [datetime] -and $value -isnot [datetimeoffset]){throw 'Lab.ApiBaselineConnectionTime'}
        $times[$key]=$value.ToUniversalTime().ToString('o')
    }
    $operationTime=$state.AdminOperationValidatedAt.ViewAllUsers
    if($null -eq $operationTime -or $operationTime -isnot [datetime] -and $operationTime -isnot [datetimeoffset]){throw 'Lab.ApiBaselineConnectionTime'}
    return @{automaticAccessDiscovery=$true;administratorReadsRestricted=$false
        authenticationMethod='Password';apiRevision='1.3-rev3';transportSecurity='Verified'
        accessValidation='IdentityInventoryReadValidated';roleSource='ViewAllUsers'
        adminOperationAccess='ReadValidated';vbrId=([guid]$state.VbrId).ToString('D');origin=$Origin.AbsoluteUri
        roleValidation=$state.RoleValidation;assignedRoles=$roles;connectedAt=$times.ConnectedAt
        accessValidatedAt=$times.AccessValidatedAt;adminOperationValidatedAt=$operationTime.ToUniversalTime().ToString('o')}
}
try {
    $taskText=[IO.File]::ReadAllText((Join-Path $TaskFolder 'task.json'))
    $task=$taskText|ConvertFrom-Json
    $taskDoc=[Text.Json.JsonDocument]::Parse($taskText)
    try{$deadline=[DateTimeOffset]::Parse($taskDoc.RootElement.GetProperty('deadlineUtc').GetString(),[cultureinfo]::InvariantCulture)}finally{$taskDoc.Dispose()}
    $owner=Get-Content -LiteralPath 'C:/mpvbrstage/owner.json' -Raw|ConvertFrom-Json
    if($task.runId -cne $owner.RunId -or $owner.Purpose -cne 'Vbr' -or
        $env:COMPUTERNAME -ine $task.hostName -or $task.taskId -notmatch '^[a-f0-9]{16}$' -or
        [DateTimeOffset]::UtcNow -ge $deadline){
        throw 'Lab.ApiBaselineOwnerOrDeadline'
    }
    if($task.operation -cne 'Assessment' -or $task.expectedVbrId -isnot [string] -or
        $task.expectedVbrId -cnotmatch '^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$' -or
        $task.certificateSha256 -cnotmatch '^[a-f0-9]{64}$'){throw 'Lab.ApiBaselineIdentityInput'}
    $phase='Bundle'
    $bundle=Join-Path $TaskFolder 'source.zip'
    if((Get-FileHash -LiteralPath $bundle -Algorithm SHA256).Hash -ine $task.bundleSha256){throw 'Lab.ApiBaselineBundleIntegrity'}
    $expanded=Join-Path $TaskFolder 'bundle'
    if(Test-Path -LiteralPath $expanded){throw 'Lab.ApiBaselineReplay'}
    Expand-Archive -LiteralPath $bundle -DestinationPath $expanded
    # Public artwork is downloaded by immutable commit and verified before use.
    $assets=Get-Content -LiteralPath (Join-Path $expanded 'remote-assets.json') -Raw|ConvertFrom-Json
    $assetHandler=[Net.Http.HttpClientHandler]::new();$assetHandler.UseProxy=$false;$assetHandler.AllowAutoRedirect=$false
    $assetClient=[Net.Http.HttpClient]::new($assetHandler,$true);$assetClient.Timeout=[timespan]::FromSeconds(60)
    try{
        foreach($asset in $assets){
            if($asset.path -cne 'assets/banner.png' -or $asset.url -cnotmatch '^https://raw\.githubusercontent\.com/soulemike/maester-pack-veeam-backup-replication/[a-f0-9]{40}/pack/assets/banner\.png$' -or $asset.sha256 -cnotmatch '^[a-f0-9]{64}$'){throw 'Lab.ApiBaselineAssetScope'}
            $bytes=$assetClient.GetByteArrayAsync([uri]$asset.url).GetAwaiter().GetResult()
            if($bytes.Length -gt 1000000 -or [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant() -cne $asset.sha256){throw 'Lab.ApiBaselineAssetIntegrity'}
            $path=Join-Path $expanded ('pack/'+$asset.path);[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path))|Out-Null
            [IO.File]::WriteAllBytes($path,$bytes)
        }
    }finally{$assetClient.Dispose()}
    $phase='Modules'
    $moduleHashes=Get-Content -LiteralPath (Join-Path $expanded 'module-hashes.json') -Raw|ConvertFrom-Json -AsHashtable
    $moduleRoot=$null
    foreach($candidate in @(Get-ChildItem -LiteralPath 'C:/mpvbrstage' -Directory -Filter 'retained-*')){
        if($candidate.Name -notmatch '^retained-[a-f0-9]{8}$'){continue}
        $modules=Join-Path $candidate.FullName 'modules'
        $matched=$true
        foreach($relative in $moduleHashes.Keys){
            $file=Join-Path $modules $relative
            if(-not(Test-Path -LiteralPath $file -PathType Leaf) -or
                (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ine $moduleHashes[$relative]){$matched=$false;break}
        }
        if($matched){$moduleRoot=$modules;break}
    }
    if(-not $moduleRoot){throw 'Lab.ApiBaselinePinnedModulesUnavailable'}
    foreach($name in @('Microsoft.Graph.Authentication','Pester','Maester')){
        Import-Module (Join-Path $moduleRoot ($name+'/'+$name+'.psd1')) -Force
    }
    if([string](Get-Module Maester).Version -cne '3.0.0'){throw 'Lab.ApiBaselineEngineMismatch'}
    $phase='Trust'
    $pin=Get-Content -LiteralPath 'C:/mpvbrlab/sdk-trust.json' -Raw|ConvertFrom-Json
    $seed=Get-Content -LiteralPath 'C:/mpvbrlab/seed.json' -Raw|ConvertFrom-Json
    if($pin.RunId -cne $task.runId -or $seed.RunId -cne $task.runId -or
        $pin.CertificateSha256 -ine $task.certificateSha256){throw 'Lab.ApiBaselineTrustMismatch'}
    $certificate=Get-Item -LiteralPath ('Cert:/LocalMachine/Root/'+$pin.Thumbprint) -ErrorAction Stop
    $actual=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($certificate.RawData)).ToLowerInvariant()
    if($actual -cne $task.certificateSha256){throw 'Lab.ApiBaselineTrustMismatch'}
    $origin=[uri]$seed.ServerUri
    if(-not $origin.IsAbsoluteUri -or $origin.Scheme -cne 'https' -or $origin.Host -ine $env:COMPUTERNAME -or
        $origin.Port -notin @(443,9419) -or $origin.AbsolutePath -cne '/' -or $origin.Query -or $origin.Fragment -or $origin.UserInfo){
        throw 'Lab.ApiBaselineOriginMismatch'
    }
    $phase='TlsLeaf'
    $presentedCertificateSha256=Test-ApiBaselineTlsLeaf -Origin $origin -ExpectedSha256 $task.certificateSha256
    # Only ciphertext crossed Azure. Decrypt inside this task-owned process.
    $phase='Credential'
    if($AssessmentCredential){
        if($AssessmentCredential.UserName -ine ($env:COMPUTERNAME+'\opvbradmin') -or
            -not $AssessmentCredential.Password.IsReadOnly() -or $AssessmentCredential.Password.Length -eq 0){throw 'Lab.ApiBaselineCredentialScope'}
        $credential=$AssessmentCredential
    }else{
    Add-Type -AssemblyName System.Security.Cryptography.ProtectedData
    $entropy=[Text.Encoding]::UTF8.GetBytes($task.taskId)
    $privateBytes=[Security.Cryptography.ProtectedData]::Unprotect(
        [IO.File]::ReadAllBytes((Join-Path $TaskFolder 'protected-key.bin')),$entropy,
        [Security.Cryptography.DataProtectionScope]::CurrentUser)
    $rsa=[Security.Cryptography.RSA]::Create()
    $rsa.FromXmlString([Text.Encoding]::UTF8.GetString($privateBytes))
    [Array]::Clear($privateBytes,0,$privateBytes.Length)
    $cipher=[Convert]::FromBase64String([IO.File]::ReadAllText((Join-Path $TaskFolder 'credential-cipher.txt')))
    $clear=$rsa.Decrypt($cipher,[Security.Cryptography.RSAEncryptionPadding]::OaepSHA256)
    $parts=[Text.Encoding]::UTF8.GetString($clear).Split([char[]]@([char]10),2,[StringSplitOptions]::None)
    [Array]::Clear($clear,0,$clear.Length)
    if($parts.Length -ne 2 -or $parts[0] -ine ($env:COMPUTERNAME+'\opvbradmin') -or -not $parts[1]){throw 'Lab.ApiBaselineCredentialScope'}
    $secure=[Security.SecureString]::new()
    foreach($character in $parts[1].ToCharArray()){$secure.AppendChar($character)}
    $secure.MakeReadOnly()
    $credential=[pscredential]::new($parts[0],$secure)
    $parts=$null
    $rsa.Dispose();$rsa=$null
    }
    $env:MAESTER_DISABLE_TELEMETRY='1'
    $env:MAESTER_PACK_HOME=Join-Path $TaskFolder 'packs'
    Set-Location $TaskFolder
    $pack=Join-Path $expanded 'pack'
    $phase='Install'
    Install-MtPack -Source $pack -Scope Project -NonInteractive -AcceptRisk High -IncludeRecent|Out-Null
    $phase='Connect'
    $ready=$false;$lastStatus=$null;$readyError=$null;$readyMessage=$null;$readyEnd=[DateTimeOffset]::UtcNow.AddSeconds(120)
    $readyHandler=[Net.Http.HttpClientHandler]::new()
    $readyHandler.UseProxy=$false;$readyHandler.AllowAutoRedirect=$false
    $readyClient=[Net.Http.HttpClient]::new($readyHandler,$true)
    $readyClient.Timeout=[timespan]::FromSeconds(10)
    try{
        while([DateTimeOffset]::UtcNow -lt $readyEnd -and [DateTimeOffset]::UtcNow -lt $deadline.AddMinutes(-30)){
            $request=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get,[uri]($origin.AbsoluteUri.TrimEnd('/')+'/api/v1/serverTime'))
            $response=$null
            try{$request.Headers.Add('x-api-version','1.3-rev3');$response=$readyClient.SendAsync($request).GetAwaiter().GetResult();$lastStatus=[int]$response.StatusCode;if($lastStatus -in @(200,401,403)){$ready=$true;break}}catch{$readyError=$_.Exception.GetType().Name;$readyMessage=$_.Exception.GetBaseException().Message}finally{if($response){$response.Dispose()};$request.Dispose()}
            Start-Sleep -Seconds 2
        }
    }finally{$readyClient.Dispose()}
    if(-not $ready){[IO.File]::WriteAllText((Join-Path $TaskFolder 'readiness-diagnostic.json'),(@{status=$lastStatus;errorType=$readyError;message=$readyMessage}|ConvertTo-Json -Compress));throw 'Lab.ApiBaselineRestNotReady'}
    Connect-Maester -Service VBR.RestApi -ServiceSetting @{
        Server=$origin.AbsoluteUri;Credential=$credential
        Profile='Auto';ApiRevision='1.3-rev3'
    }|Out-Null
    $connected=$true;$credential=$null
    $connectProof=Get-ApiBaselineConnectionProof -ExpectedVbrId $task.expectedVbrId -Origin $origin
    $output=Join-Path $TaskFolder 'reports'
    $phase='Assess'
    $includeSummary=$task.includeEnvironmentSummary -is [bool] -and $task.includeEnvironmentSummary
    $selection=@{}
    if(-not $includeSummary){$selection.ExcludeTestId='MP.VBR.0001'}
    $result=Invoke-Maester -Pack VBR -SkipBuiltIn @selection -NonInteractive -PassThru -DisableTelemetry -SkipVersionCheck -OutputFolder $output
    $postRunProof=Get-ApiBaselineConnectionProof -ExpectedVbrId $task.expectedVbrId -Origin $origin
    $expected=@((Get-Content (Join-Path $pack 'catalog/coverage.json') -Raw|ConvertFrom-Json).Controls.TestId)
    $actualIds=@($result.Tests.Id)
    $sourceIds=@(Get-ChildItem -LiteralPath (Join-Path $pack 'tests') -Filter 'Test.MP.VBR.*.ps1' -File|ForEach-Object{$_.BaseName.Substring('Test.'.Length)})
    if($includeSummary){
        $expected+='MP.VBR.0001'
        if(Test-Path -LiteralPath (Join-Path $pack 'tests/inventory/Test.MP.VBR.0001.ps1') -PathType Leaf){$sourceIds+='MP.VBR.0001'}
        $summary=@($result.Attachments|Where-Object {$_.Name -ceq 'Environment Summary' -and $_.TestId -ceq 'MP.VBR.0001' -and $_.ContentType -ceq 'text/html'})
        $summaryRow=@($result.Tests|Where-Object Id -CEQ 'MP.VBR.0001')
        if($summary.Count -ne 1 -or $summaryRow.Count -ne 1 -or $summaryRow[0].Result -cne 'Skipped' -or $summaryRow[0].Benchmark){throw 'Lab.ApiBaselineEnvironmentSummary'}
    }
    if($expected.Count -lt 35 -or $expected.Count -ne $sourceIds.Count -or
        @($expected|Select-Object -Unique).Count -ne $expected.Count -or
        @($sourceIds|Select-Object -Unique).Count -ne $expected.Count -or
        @($sourceIds|Where-Object{$_ -cnotin $expected}).Count -or
        $actualIds.Count -ne $expected.Count -or @($actualIds|Select-Object -Unique).Count -ne $expected.Count -or
        @($expected|Where-Object{$_ -cnotin $actualIds}).Count){throw 'Lab.ApiBaselineTestInventory'}
    $placeholders=@((Get-Content (Join-Path $pack 'catalog/coverage.json') -Raw|ConvertFrom-Json).Controls|
        Where-Object Execution -CEQ 'AlwaysSkipped'|ForEach-Object TestId)
    if($placeholders.Count -ne 7){throw 'Lab.ApiBaselineTestInventory'}
    foreach($id in $placeholders){
        $test=@($result.Tests|Where-Object Id -CEQ $id)
        if($test.Count -ne 1 -or $test[0].Result -cne 'Skipped' -or $test[0].Benchmark){throw 'Lab.ApiBaselinePlaceholderExecuted'}
    }
    $errorCount=@($result.Tests|Where-Object Result -CEQ 'Error').Count
    if($errorCount -ne 0){throw 'Lab.ApiBaselineNativeErrors'}
    $pqc=@($result.Tests|Where-Object Id -CEQ 'MP.VBR.4033')
    if($pqc.Count -ne 1 -or $pqc[0].Result -cnotin @('Passed','Failed')){throw 'Lab.ApiBaselinePqcOutcome'}
    $migration=@($result.Tests|Where-Object Id -CEQ 'MP.VBR.2011')[0]
    if($migration.Result -ceq 'Passed' -or ($migration.Result -ceq 'Skipped' -and $migration.ResultDetail.TestResult -notmatch 'All assessed jobs use day-based retention')){throw 'Lab.ApiBaselineRetentionOutcome'}
    $phase='Report'
    $html=@(Get-ChildItem -LiteralPath $output -Filter '*.html' -File)
    if($html.Count -ne 1){throw 'Lab.ApiBaselineReportMissing'}
    $reportBytes=[IO.File]::ReadAllBytes($html[0].FullName)
    $reportText=[Text.Encoding]::UTF8.GetString($reportBytes)
    $dataMatch=[regex]::Match($reportText,'(?s)(<script[^>]*\bid="maester-report-data"[^>]*>)([^<]*)(</script>)')
    if(-not $dataMatch.Success){throw 'Lab.ApiBaselineReportDatasetMissing'}
    $data=$dataMatch.Groups[2]
    $template=$reportText.Substring(0,$data.Index)+'__MAESTER_DATA__'+$reportText.Substring($data.Index+$data.Length)
    $templateSha=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($template))).ToLowerInvariant()
    $transportBytes=[Text.Encoding]::UTF8.GetBytes($data.Value)
    $gzipPath=Join-Path $TaskFolder 'report.html.gz'
    $stream=[IO.File]::Create($gzipPath)
    try{
        $gzip=[IO.Compression.GZipStream]::new($stream,[IO.Compression.CompressionLevel]::Optimal,$true)
        try{$gzip.Write($transportBytes,0,$transportBytes.Length)}finally{$gzip.Dispose()}
    }finally{$stream.Dispose()}
    $receipt=[ordered]@{
        taskId=$task.taskId;runId=$task.runId;hostName=$env:COMPUTERNAME
        engine=[string](Get-Module Maester).Version;testCount=$actualIds.Count;skippedCount=($placeholders.Count+[int]$includeSummary)
        errorCount=$errorCount;expectedVbrId=$task.expectedVbrId;actualVbrId=$postRunProof.vbrId
        presentedCertificateSha256=$presentedCertificateSha256;connectProof=$connectProof;postRunProof=$postRunProof
        outcomes=@($result.Tests|Select-Object Id,Result,Severity)
        htmlSha256=(Get-FileHash -LiteralPath $html[0].FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        gzipSha256=(Get-FileHash -LiteralPath $gzipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        gzipBytes=(Get-Item -LiteralPath $gzipPath).Length
        templateSha256=$templateSha;transport='EmbeddedData';htmlBytes=$reportBytes.Length
        source='Veeam REST API only; Windows-host tests skipped';analyzerStarted=$false
        certificateBypass=$false;backupOrRestoreCommandsIssued=$false
    }
    $receipt|ConvertTo-Json -Depth 6|Set-Content -LiteralPath (Join-Path $TaskFolder 'receipt.json') -Encoding utf8
    [IO.File]::WriteAllText((Join-Path $TaskFolder 'completed.txt'),'OK')
}catch{
    # Do not serialize raw API responses, secrets, or exception text.
    $code=if($_.Exception.Message -cmatch '^Lab\.[A-Za-z0-9.]{1,96}$'){$_.Exception.Message}else{'Lab.ApiBaselineAssessmentFailed'}
    [IO.File]::WriteAllText((Join-Path $TaskFolder 'failed.txt'),$phase+': '+$code)
    exit 1
}finally{
    if($connected){try{Disconnect-Maester|Out-Null}catch{}}
    if($rsa){$rsa.Dispose()}
    $credential=$null
    foreach($name in @('protected-key.bin','credential-cipher.txt')){
        $path=Join-Path $TaskFolder $name
        if([IO.File]::Exists($path)){[IO.File]::Delete($path)}
    }
}
