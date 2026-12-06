# Read-only upgrade gate. The existing, hash-verifying SSH/RSA bridge invokes this
# file in-process with a credential; this script never installs, starts or changes VBR.
param([Parameter(Mandatory)][string]$TaskFolder,[pscredential]$AssessmentCredential)
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
function Stop-Precheck([string]$Code){throw ('Lab.UpgradePrecheck.'+$Code)}
function Read-SmallFile([string]$Path,[int]$Maximum=65536){
    $file=[IO.FileInfo]::new($Path)
    if(-not $file.Exists -or $file.Length -gt $Maximum){Stop-Precheck 'InputUnavailable'}
    [IO.File]::ReadAllText($Path)
}
function Field($Element,[string]$Name){
    $value=[Text.Json.JsonElement]::new()
    if($Element.ValueKind -ne [Text.Json.JsonValueKind]::Object -or -not $Element.TryGetProperty($Name,[ref]$value)){
        Stop-Precheck 'SchemaUnknown'
    }
    return $value
}
function TextField($Element,[string]$Name){
    $value=Field $Element $Name
    if($value.ValueKind -ne [Text.Json.JsonValueKind]::String){Stop-Precheck 'SchemaUnknown'}
    return $value.GetString()
}
function BoolField($Element,[string]$Name){
    $value=Field $Element $Name
    if($value.ValueKind -notin @([Text.Json.JsonValueKind]::True,[Text.Json.JsonValueKind]::False)){Stop-Precheck 'SchemaUnknown'}
    return ($value.ValueKind -eq [Text.Json.JsonValueKind]::True)
}
function Read-Body($Response,[int]$Maximum=4194304){
    if($Response.Content.Headers.ContentLength -gt $Maximum){Stop-Precheck 'ResponseLimit'}
    $stream=$Response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
    $buffer=[byte[]]::new(8192);$memory=[IO.MemoryStream]::new()
    try{
        while(($n=$stream.ReadAsync($buffer,0,$buffer.Length).WaitAsync([timespan]::FromSeconds(25)).GetAwaiter().GetResult()) -gt 0){
            if($memory.Length+$n -gt $Maximum){Stop-Precheck 'ResponseLimit'}
            $memory.Write($buffer,0,$n)
        }
        return ,$memory.ToArray()
    }finally{[Array]::Clear($buffer,0,$buffer.Length);$memory.Dispose();$stream.Dispose()}
}
function Request-Json([string]$Route,[string]$Verb){
    # Routes are constant, or bounded, read-only pagination constructed below.
    if($Verb -cne 'GET' -or
       ($Route -cnotin @('/api/v1/serverInfo','/api/v1/license','/api/v1/configBackup') -and
         $Route -cnotmatch '^/api/v1/sessions\?skip=[0-9]{1,4}&limit=200$' -and
         $Route -cnotmatch '^/api/v1/agents/discoveredEntities\?skip=[0-9]{1,4}&limit=200$')){Stop-Precheck 'RouteScope'}
    $request=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::new($Verb),[uri]($script:origin.AbsoluteUri.TrimEnd('/')+$Route))
    $response=$null;$bytes=$null
    try{
        $request.Headers.Add('x-api-version','1.3-rev2')
        if(-not $script:token){Stop-Precheck 'AuthenticationUnavailable'}
        $request.Headers.Authorization=[Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer',$script:token)
        $response=$script:client.SendAsync($request,[Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
        if([int]$response.StatusCode -ne 200){Stop-Precheck 'ApiUnavailable'}
        if($response.Content.Headers.ContentType.MediaType -ne 'application/json'){Stop-Precheck 'SchemaUnknown'}
        $bytes=Read-Body $response 4194304
        $jsonStream=[IO.MemoryStream]::new($bytes,$false)
        try{return [Text.Json.JsonDocument]::Parse($jsonStream)}finally{$jsonStream.Dispose()}
    }finally{
        if($bytes){[Array]::Clear($bytes,0,$bytes.Length)}
        if($response){$response.Dispose()};$request.Dispose()
    }
}
function Login([pscredential]$Credential){
    # All plaintext and token parsing remain inside this function, never in a
    # PowerShell command argument, output stream, environment variable or file.
    $ptr=[IntPtr]::Zero;$password=$null;$form=$null;$request=$null;$response=$null;$bytes=$null;$doc=$null
    try{
        $ptr=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($Credential.Password)
        $password=[Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
        $form=[collections.generic.Dictionary[string,string]]::new()
        $form.Add('grant_type','password');$form.Add('username',$Credential.UserName);$form.Add('password',$password)
        $readyUntil=[DateTimeOffset]::UtcNow.AddMinutes(3);$attempts=0
        do{
            $attempts++
            $request=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Post,[uri]($script:origin.AbsoluteUri.TrimEnd('/')+'/api/oauth2/token'))
            $request.Headers.Add('x-api-version','1.3-rev2')
            $request.Content=[Net.Http.FormUrlEncodedContent]::new($form)
            $response=$script:client.SendAsync($request,[Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
            $script:measurements.AuthenticationHttpStatus=[int]$response.StatusCode
            if([int]$response.StatusCode -notin @(502,503,504) -or [DateTimeOffset]::UtcNow -ge $readyUntil){break}
            $response.Dispose();$response=$null;$request.Dispose();$request=$null
            [Threading.Thread]::Sleep(2000)
        }while([DateTimeOffset]::UtcNow -lt $readyUntil)
        $script:measurements.BackendReadinessAttempts=$attempts
        if(-not $response){Stop-Precheck 'BackendNotReady'}
        if([int]$response.StatusCode -ne 200){Stop-Precheck 'AuthenticationUnavailable'}
        if($response.Content.Headers.ContentLength -gt 65536){Stop-Precheck 'ResponseLimit'}
        $stream=$response.Content.ReadAsStreamAsync().GetAwaiter().GetResult();$memory=[IO.MemoryStream]::new();$buffer=[byte[]]::new(8192)
        try{
            while(($n=$stream.ReadAsync($buffer,0,$buffer.Length).WaitAsync([timespan]::FromSeconds(25)).GetAwaiter().GetResult()) -gt 0){
                if($memory.Length+$n -gt 65536){Stop-Precheck 'ResponseLimit'}
                $memory.Write($buffer,0,$n)
            }
            $bytes=$memory.ToArray()
        }finally{[Array]::Clear($buffer,0,$buffer.Length);$memory.Dispose();$stream.Dispose()}
        $doc=[Text.Json.JsonDocument]::Parse([ReadOnlyMemory[byte]]::new($bytes))
        $tokenElement=[Text.Json.JsonElement]::new()
        if(-not $doc.RootElement.TryGetProperty('access_token',[ref]$tokenElement) -or
            $tokenElement.ValueKind -ne [Text.Json.JsonValueKind]::String){Stop-Precheck 'AuthenticationUnavailable'}
        $accessToken=$tokenElement.GetString()
        $script:measurements.AccessTokenCharacters=$accessToken.Length
        if(-not $accessToken -or $accessToken.Length -gt 65536){Stop-Precheck 'AuthenticationUnavailable'}
        $script:token=$accessToken
    }finally{
        if($doc){$doc.Dispose()};if($bytes){[Array]::Clear($bytes,0,$bytes.Length)}
        if($response){$response.Dispose()};if($request){$request.Dispose()}
        if($ptr -ne [IntPtr]::Zero){[Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)}
        $password=$null;$form=$null;$accessToken=$null
    }
}
function Mark([string]$Name,[scriptblock]$Action){
    try{
        & $Action
        $script:checks[$Name]=$true
    }catch{
        $script:checks[$Name]=$false
        $code=if($_.Exception.Message -cmatch '^Lab\.UpgradePrecheck\.[A-Za-z0-9.]{1,64}$'){$_.Exception.Message}else{'Lab.UpgradePrecheck.'+$Name+'Unknown'}
        [void]$script:reasons.Add($code)
    }
}
function Atomic-Private([string]$Name,[string]$Contents){
    $target=Join-Path $TaskFolder $Name;$temporary=Join-Path $TaskFolder ($Name+'.tmp')
    if([IO.File]::Exists($target) -or [IO.File]::Exists($temporary)){Stop-Precheck 'Replay'}
    $utf8=[Text.UTF8Encoding]::new($false)
    [IO.File]::WriteAllText($temporary,$Contents,$utf8)
    try{[IO.File]::Move($temporary,$target)}finally{if([IO.File]::Exists($temporary)){[IO.File]::Delete($temporary)}}
}
function Check-RegistryPolicy([string]$Hive,[string]$Engine){
    $result=[ordered]@{}
    foreach($part in @(@('ModuleLogging','EnableModuleLogging'),@('ScriptBlockLogging','EnableScriptBlockLogging'),
            @('ScriptBlockLogging','EnableScriptBlockInvocationLogging'),@('Transcription','EnableTranscripting'),
            @('Transcription','EnableInvocationHeader'))){
        $prefix=if($Engine -ceq 'PowerShellCoreDirect'){'Software\Policies\Microsoft\PowerShellCore'}else{'Software\Policies\Microsoft\Windows\'+$Engine}
        $key=$null
        try{$base=if($Hive -ceq 'HKLM:'){[Microsoft.Win32.Registry]::LocalMachine}else{[Microsoft.Win32.Registry]::CurrentUser};$key=$base.OpenSubKey($prefix+'\'+$part[0],$false)}
        catch{Stop-Precheck 'LoggingPolicyUnknown'}
        $value=$false
        if($key){
            try{
                $raw=$key.GetValue($part[1],$null)
                if($null -ne $raw -and ($raw -isnot [int] -or $raw -notin @(0,1))){Stop-Precheck 'LoggingPolicyUnknown'}
                $value=($null -ne $raw -and $raw -eq 1)
            }finally{$key.Close()}
        }
        $result[$Engine+'.'+$part[0]+'.'+$part[1]]=$value
        if($value){Stop-Precheck 'LoggingEnabled'}
    }
    return $result
}
function Check-StagedPolicy([string]$Path){
    $doc=[Text.Json.JsonDocument]::Parse((Read-SmallFile $Path 65536))
    try{
        $root=$doc.RootElement
        if($root.ValueKind -ne [Text.Json.JsonValueKind]::Object){Stop-Precheck 'StagedPolicyUnknown'}
        $policies=[Text.Json.JsonElement]::new()
        if(-not $root.TryGetProperty('PowerShellPolicies',[ref]$policies)){return $false}
        if($policies.ValueKind -ne [Text.Json.JsonValueKind]::Object){Stop-Precheck 'StagedPolicyUnknown'}
        foreach($policy in $policies.EnumerateObject()){
            if($policy.Name -cnotin @('ModuleLogging','ScriptBlockLogging','Transcription') -or
                $policy.Value.ValueKind -ne [Text.Json.JsonValueKind]::Object){Stop-Precheck 'StagedPolicyUnknown'}
            foreach($setting in $policy.Value.EnumerateObject()){
                if($setting.Name -cnotin @('EnableModuleLogging','EnableScriptBlockLogging','EnableScriptBlockInvocationLogging',
                        'EnableTranscripting','EnableInvocationHeader') -or
                    $setting.Value.ValueKind -notin @([Text.Json.JsonValueKind]::True,[Text.Json.JsonValueKind]::False)){
                    Stop-Precheck 'StagedPolicyUnknown'
                }
                if($setting.Value.ValueKind -eq [Text.Json.JsonValueKind]::True){Stop-Precheck 'LoggingEnabled'}
            }
        }
        return $false
    }finally{$doc.Dispose()}
}
$checks=[ordered]@{};$measurements=[ordered]@{};$reasons=[Collections.Generic.List[string]]::new()
$task=$null;$client=$null;$handler=$null;$token=$null;$origin=$null
try{
    if($TaskFolder -cnotmatch '^C:[/\\]mpvbrstage[/\\]api-baseline-[a-f0-9]{16}$') {Stop-Precheck 'TaskPath'}
    $task=(Read-SmallFile (Join-Path $TaskFolder 'task.json'))|ConvertFrom-Json
    if($task.authorizeAnalyzerQuiescence -eq $true){$checks.analyzerQuiesced=$false}
    if($task.taskId -cnotmatch '^[a-f0-9]{16}$' -or $task.nonce -cnotmatch '^[a-f0-9]{32}$' -or
        $task.runId -cnotmatch '^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12})$' -or
        ($task.operation -cnotin @('UpgradePrecheck','UpgradeExecution') -or ($task.operation -ceq 'UpgradeExecution' -and $task.authorizeUpgrade -ne $true)) -or $task.hostName -ine $env:COMPUTERNAME -or
        $TaskFolder.Replace('\','/') -cne ('C:/mpvbrstage/api-baseline-'+$task.taskId) -or
        $task.certificateSha256 -cnotmatch '^[a-f0-9]{64}$' -or
        $task.expectedAgentHostName -cnotmatch '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$') {Stop-Precheck 'Metadata'}
    $owner=(Read-SmallFile 'C:/mpvbrstage/owner.json')|ConvertFrom-Json
    if($owner.RunId -cne $task.runId -or $owner.Purpose -cne 'Vbr' -or
        -not $AssessmentCredential -or $AssessmentCredential.UserName -ine ($env:COMPUTERNAME+'\opvbradmin') -or
        -not $AssessmentCredential.Password.IsReadOnly() -or $AssessmentCredential.Password.Length -eq 0){Stop-Precheck 'OwnerOrCredential'}
    Mark 'loggingSafe' {
        $policy=[ordered]@{}
        foreach($hive in @('HKLM:','HKCU:')){foreach($engine in @('PowerShell','PowerShellCore','PowerShellCoreDirect')){
            $found=Check-RegistryPolicy $hive $engine
            foreach($key in $found.Keys){$policy[$hive+'.'+$key]=$found[$key]}
        }}
        $script:measurements.LoggingPolicies=$policy
        $paths=@((Join-Path $PSHOME 'powershell.config.json'))
        $script:measurements.StagedPwshConfigPresent=@($paths|Where-Object{[IO.File]::Exists($_)}).Count -gt 0
        foreach($path in $paths){if([IO.File]::Exists($path)){[void](Check-StagedPolicy $path)}}
        $documents=[Environment]::GetFolderPath([Environment+SpecialFolder]::MyDocuments)
        if(-not $documents){$documents=Join-Path $HOME 'Documents'}
        $userConfig=Join-Path $documents 'PowerShell/powershell.config.json'
        $script:measurements.UserPowerShellConfigPresent=[IO.File]::Exists($userConfig)
        # Do not read a protected user configuration without specific approval.
        # Presence is an unknown policy source and blocks credential use.
        if($script:measurements.UserPowerShellConfigPresent){Stop-Precheck 'UserLoggingConfigurationNeedsAuthorization'}
        foreach($module in @(Get-Module)){if($module.LogPipelineExecutionDetails){Stop-Precheck 'LoggingEnabled'}}
    }
    Mark 'trustAndTls' {
        $pin=(Read-SmallFile 'C:/mpvbrlab/sdk-trust.json')|ConvertFrom-Json
        $seed=(Read-SmallFile 'C:/mpvbrlab/seed.json')|ConvertFrom-Json
        if($pin.RunId -cne $task.runId -or $seed.RunId -cne $task.runId -or
            $pin.CertificateSha256 -cne $task.certificateSha256 -or $pin.Thumbprint -cnotmatch '^[a-fA-F0-9]{40,64}$'){
            Stop-Precheck 'TrustMismatch'
        }
        $trusted=Get-Item -LiteralPath ('Cert:/LocalMachine/Root/'+$pin.Thumbprint) -ErrorAction Stop
        if([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($trusted.RawData)).ToLowerInvariant() -cne $task.certificateSha256){Stop-Precheck 'TrustMismatch'}
        $script:origin=[uri]$seed.ServerUri
        if(-not $origin.IsAbsoluteUri -or $origin.Scheme -cne 'https' -or $origin.Host -ine $env:COMPUTERNAME -or
            $origin.Port -notin @(443,9419) -or $origin.AbsolutePath -cne '/' -or $origin.Query -or $origin.Fragment -or $origin.UserInfo){Stop-Precheck 'OriginMismatch'}
        $tcp=[Net.Sockets.TcpClient]::new();$ssl=$null;$cert=$null
        try{
            $tcp.ConnectAsync($origin.Host,$origin.Port).WaitAsync([timespan]::FromSeconds(10)).GetAwaiter().GetResult()
            $ssl=[Net.Security.SslStream]::new($tcp.GetStream(),$false)
            $ssl.AuthenticateAsClientAsync($origin.Host).WaitAsync([timespan]::FromSeconds(20)).GetAwaiter().GetResult()
            if(-not $ssl.IsAuthenticated){Stop-Precheck 'TlsUntrusted'}
            $cert=[Security.Cryptography.X509Certificates.X509Certificate2]::new($ssl.RemoteCertificate)
            $script:measurements.TlsCertificateMatches=([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($cert.RawData)).ToLowerInvariant() -ceq $task.certificateSha256)
            if(-not $script:measurements.TlsCertificateMatches){Stop-Precheck 'TlsPinMismatch'}
        }finally{if($cert){$cert.Dispose()};if($ssl){$ssl.Dispose()};$tcp.Dispose()}
    }
    if($checks.trustAndTls -and $checks.loggingSafe){
        Mark 'restFacts' {
            # A .NET callback avoids PowerShell runspace/thread affinity while
            # retaining normal certificate validation AND the approved DER pin.
            if(-not ('VbrUpgradePinnedTlsHandler' -as [type])){Add-Type -TypeDefinition @'
using System;
using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography;
public sealed class VbrUpgradePinnedTlsHandler : HttpClientHandler {
    public VbrUpgradePinnedTlsHandler(string expected) {
        AllowAutoRedirect=false;UseProxy=false;UseCookies=false;UseDefaultCredentials=false;
        ServerCertificateCustomValidationCallback=(message,certificate,chain,errors) =>
            errors==SslPolicyErrors.None && certificate!=null &&
            String.Equals(Convert.ToHexString(SHA256.HashData(certificate.RawData)),expected,StringComparison.OrdinalIgnoreCase);
    }
}
'@}
            $script:handler=[VbrUpgradePinnedTlsHandler]::new($task.certificateSha256)
            $script:client=[Net.Http.HttpClient]::new($handler,$true)
            $client.Timeout=[timespan]::FromSeconds(25)
            Login $AssessmentCredential
            $info=$null;$license=$null;$config=$null
            try{
                $info=Request-Json '/api/v1/serverInfo' 'GET'
                $license=Request-Json '/api/v1/license' 'GET'
                $config=Request-Json '/api/v1/configBackup' 'GET'
                $build=TextField $info.RootElement 'buildVersion'
                if($build -cnotmatch '^[0-9]{1,5}(\.[0-9]{1,5}){3}$'){Stop-Precheck 'BuildUnknown'}
                $script:measurements.CurrentBuild=$build
                $vbr=TextField $info.RootElement 'vbrId';$parsed=[guid]::Empty
                if(-not [guid]::TryParse($vbr,[ref]$parsed) -or $parsed -eq [guid]::Empty){Stop-Precheck 'ServerIdentityUnknown'}
                $script:measurements.VbrId=$parsed.ToString()
                $server=TextField $info.RootElement 'name'
                if($server -cnotmatch '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$'){Stop-Precheck 'ServerIdentityUnknown'}
                $script:measurements.ServerName=$server
                $status=TextField $license.RootElement 'status';$kind=TextField $license.RootElement 'type'
                if($status -cne 'Valid' -or $kind -cnotin @('Evaluation','NFR','Free','Perpetual','Subscription','Rental')){Stop-Precheck 'LicenseUnknown'}
                $script:measurements.LicenseStatus=$status;$script:measurements.LicenseType=$kind
                $script:measurements.AutoUpdateEnabled=BoolField $license.RootElement 'autoUpdateEnabled'
                $script:measurements.ProactiveSupportEnabled=BoolField $license.RootElement 'proactiveSupportEnabled'
                foreach($summaryName in @('socketLicenseSummary','instanceLicenseSummary')){
                    $summary=[Text.Json.JsonElement]::new()
                    if(-not $license.RootElement.TryGetProperty($summaryName,[ref]$summary) -or $summary.ValueKind -eq [Text.Json.JsonValueKind]::Null){continue}
                    foreach($pair in @(@('expirationDate','LicenseExpirationDate'),@('supportExpirationDate','SupportExpirationDate'))){
                        $field=[Text.Json.JsonElement]::new()
                        if($summary.TryGetProperty($pair[0],[ref]$field) -and $field.ValueKind -ne [Text.Json.JsonValueKind]::Null){
                            if($field.ValueKind -ne [Text.Json.JsonValueKind]::String){Stop-Precheck 'LicenseUnknown'}
                            $date=[DateTimeOffset]::MinValue
                            if(-not [DateTimeOffset]::TryParse($field.GetString(),[cultureinfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal,[ref]$date)){Stop-Precheck 'LicenseUnknown'}
                            if($script:measurements.Contains($pair[1]) -and [DateTimeOffset]$script:measurements[$pair[1]] -lt $date){continue}
                            $script:measurements[$pair[1]]=$date.ToUniversalTime().ToString('o')
                        }
                    }
                }
                if($kind -cin @('Evaluation','NFR','Free') -and -not $script:measurements.LicenseExpirationDate){Stop-Precheck 'LicenseExpirationUnknown'}
                if($script:measurements.LicenseExpirationDate -and [DateTimeOffset]$script:measurements.LicenseExpirationDate -le [DateTimeOffset]::UtcNow){Stop-Precheck 'LicenseExpired'}
                if($kind -cin @('Perpetual','Subscription','Rental') -and (-not $script:measurements.SupportExpirationDate -or [DateTimeOffset]$script:measurements.SupportExpirationDate -lt [DateTimeOffset]::UtcNow)){Stop-Precheck 'LicenseSupportUnverified'}
                if($kind -cin @('Evaluation','NFR','Free') -and
                    (-not $script:measurements.AutoUpdateEnabled -or -not $script:measurements.ProactiveSupportEnabled)){
                    Stop-Precheck 'LicenseUpgradeOptions'
                }
                $script:measurements.ConfigBackupEncryptionEnabled=BoolField (Field $config.RootElement 'encryption') 'isEnabled'
                if(-not $script:measurements.ConfigBackupEncryptionEnabled){Stop-Precheck 'ConfigBackupUnencrypted'}
                $script:measurements.ConfigBackupEnabled=BoolField $config.RootElement 'isEnabled'
                if(-not $script:measurements.ConfigBackupEnabled){Stop-Precheck 'ConfigBackupDisabled'}
                $repository=[Text.Json.JsonElement]::new()
                if($config.RootElement.TryGetProperty('backupRepositoryId',[ref]$repository) -and $repository.ValueKind -ne [Text.Json.JsonValueKind]::Null){
                    if($repository.ValueKind -ne [Text.Json.JsonValueKind]::String){Stop-Precheck 'SchemaUnknown'}
                    $id=[guid]::Empty
                    if(-not [guid]::TryParse($repository.GetString(),[ref]$id) -or $id -eq [guid]::Empty){Stop-Precheck 'SchemaUnknown'}
                    $script:measurements.ConfigBackupRepositoryId=$id.ToString()
                }
            }finally{if($info){$info.Dispose()};if($license){$license.Dispose()};if($config){$config.Dispose()}}
        }
        if($checks.restFacts -and $task.authorizeAnalyzerQuiescence -eq $true){
            Mark 'analyzerQuiesced' {
                $analysisPath=Join-Path $TaskFolder 'analyzer-quiescence.json'
                $analysis=(Read-SmallFile $analysisPath)|ConvertFrom-Json
                if($analysis.taskId -cne $task.taskId -or $analysis.runId -cne $task.runId -or $analysis.nonce -cne $task.nonce -or $analysis.name -cne 'VeeamDataAnalyzerSvc'){Stop-Precheck 'AnalyzerPreparationIdentity'}
                $service=Get-Service -Name $analysis.name
                if([string]$service.StartType -cne $analysis.startType){Stop-Precheck 'AnalyzerStartupChanged'}
                if($service.Status -eq 'Running'){
                    $analysis.initialState='Running';$analysis.stopIssued=$true;$analysis.restored=$false
                    [IO.File]::WriteAllText($analysisPath,($analysis|ConvertTo-Json -Compress))
                    Stop-Service -Name $analysis.name -ErrorAction Stop
                    $service.WaitForStatus('Stopped',[timespan]::FromSeconds(90))
                }elseif($service.Status -ne 'Stopped'){Stop-Precheck 'AnalyzerServiceState'}
                $script:measurements.AnalyzerStoppedAfterBackendReady=$true
            }
        }
        Mark 'sessionsIdle' {
            if(-not $token){Stop-Precheck 'AuthenticationUnavailable'}
            $idleUntil=[DateTimeOffset]::UtcNow.AddMinutes(3);$idleAttempts=0
            do{
            $idleAttempts++
            $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            $types=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            $total=-1;$skip=0;$active=0
            $activeSessions=[Collections.Generic.List[object]]::new()
            do{
                $page=Request-Json ('/api/v1/sessions?skip='+$skip+'&limit=200') 'GET'
                try{
                    $pagination=Field $page.RootElement 'pagination'
                    $count=Field $pagination 'total'
                    $value=0
                    if($count.ValueKind -ne [Text.Json.JsonValueKind]::Number -or -not $count.TryGetInt32([ref]$value) -or $value -lt 0 -or $value -gt 2000 -or ($total -ge 0 -and $value -ne $total)){Stop-Precheck 'SessionInventoryChanged'}
                    $total=$value;$data=Field $page.RootElement 'data'
                    if($data.ValueKind -ne [Text.Json.JsonValueKind]::Array -or $data.GetArrayLength() -gt 200 -or
                        ($skip -lt $total -and $data.GetArrayLength() -eq 0) -or $skip+$data.GetArrayLength() -gt $total){Stop-Precheck 'SessionInventoryChanged'}
                    foreach($row in $data.EnumerateArray()){
                        $id=TextField $row 'id';$guid=[guid]::Empty
                        if(-not [guid]::TryParse($id,[ref]$guid) -or $guid -eq [guid]::Empty -or
                            -not $seen.Add($guid.ToString())){Stop-Precheck 'SessionInventoryChanged'}
                        $state=TextField $row 'state';$type=TextField $row 'sessionType'
                        if($state -cnotmatch '^[A-Za-z]{1,32}$' -or $type -cnotmatch '^[A-Za-z]{1,32}$'){Stop-Precheck 'SessionSchemaUnknown'}
                        if($state -cne 'Stopped'){
                            $creation=TextField $row 'creationTime'
                            if($creation -cnotmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?(?:Z|[+-]\d{2}:\d{2})$'){Stop-Precheck 'SessionSchemaUnknown'}
                            $created=[DateTimeOffset]::MinValue
                            if(-not [DateTimeOffset]::TryParse($creation,[cultureinfo]::InvariantCulture,[Globalization.DateTimeStyles]::None,[ref]$created)){Stop-Precheck 'SessionSchemaUnknown'}
                            $ended=$null;$endField=[Text.Json.JsonElement]::new()
                            if($row.TryGetProperty('endTime',[ref]$endField) -and $endField.ValueKind -ne [Text.Json.JsonValueKind]::Null){
                                if($endField.ValueKind -ne [Text.Json.JsonValueKind]::String){Stop-Precheck 'SessionSchemaUnknown'}
                                $endText=$endField.GetString();$endDate=[DateTimeOffset]::MinValue
                                if($endText -cnotmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?(?:Z|[+-]\d{2}:\d{2})$' -or
                                    -not [DateTimeOffset]::TryParse($endText,[cultureinfo]::InvariantCulture,[Globalization.DateTimeStyles]::None,[ref]$endDate)){Stop-Precheck 'SessionSchemaUnknown'}
                                $ended=$endDate.ToUniversalTime().ToString('o')
                            }
                            $active++;[void]$types.Add($type)
                            $activeSessions.Add([ordered]@{Id=$guid.ToString();SessionType=$type;State=$state
                                CreationTime=$created.ToUniversalTime().ToString('o');EndTime=$ended})
                        }
                    }
                    $skip+=$data.GetArrayLength()
                }finally{$page.Dispose()}
            }while($skip -lt $total)
            if($seen.Count -ne $total){Stop-Precheck 'SessionInventoryChanged'}
            $script:measurements.SessionCount=$total;$script:measurements.ActiveSessionCount=$active
            $script:measurements.ActiveSessionTypes=@($types|Sort-Object)
            $script:measurements.ActiveSessions=@($activeSessions.ToArray())
            if($active -eq 0 -or [DateTimeOffset]::UtcNow -ge $idleUntil){break}
            [Threading.Thread]::Sleep(5000)
            }while([DateTimeOffset]::UtcNow -lt $idleUntil)
            $script:measurements.SessionIdleAttempts=$idleAttempts
            if($active){Stop-Precheck 'SessionsActive'}
        }
    }else{
        $checks.restFacts=$false;$checks.sessionsIdle=$false
        [void]$reasons.Add('Lab.UpgradePrecheck.TrustPrerequisite')
    }
    Mark 'hostReadiness' {
        $analyzerPath=Join-Path $TaskFolder 'analyzer-quiescence.json'
        if([IO.File]::Exists($analyzerPath)){
            $analysis=(Read-SmallFile $analyzerPath)|ConvertFrom-Json
            if($analysis.taskId -cne $task.taskId -or $analysis.runId -cne $task.runId -or $analysis.nonce -cne $task.nonce -or $task.authorizeAnalyzerQuiescence -ne $true){Stop-Precheck 'AnalyzerPreparationIdentity'}
            $script:measurements.AnalyzerQuiescence=@{Authorized=$true;Service=[string]$analysis.name;PriorState=[string]$analysis.initialState;StopIssued=[bool]$analysis.stopIssued;StartupSettingsChanged=$false}
        }
        $preparation=(Read-SmallFile (Join-Path $TaskFolder 'service-preparation.json'))|ConvertFrom-Json
        if($preparation.taskId -cne $task.taskId -or $preparation.runId -cne $task.runId -or $preparation.nonce -cne $task.nonce){Stop-Precheck 'ServicePreparationIdentity'}
        $script:measurements.ServiceStartPreparation=@($preparation.services|ForEach-Object{
            if($_.Name -cnotin @('VeeamBackupSvc','VeeamBackupRESTSvc') -or $_.StartIssued -isnot [bool] -or $_.InitialState -cnotin @('Running','Stopped','StartPending') -or $_.FinalState -cne 'Running' -or ($_.InitialState -ceq 'StartPending' -and $_.StartIssued -eq $true)){Stop-Precheck 'ServicePreparationUnknown'}
            [pscustomobject]@{Name=$_.Name;InitialState=$_.InitialState;FinalState=$_.FinalState;StartIssued=$_.StartIssued;Authorized=($preparation.authorized -eq $true)}
        })
        $os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        if([string]$os.Version -cnotmatch '^\d{1,4}(\.\d{1,5}){1,3}$' -or
            [string]$os.OSArchitecture -cne '64-bit'){Stop-Precheck 'OsUnknown'}
        $script:measurements.OsVersion=[string]$os.Version;$script:measurements.OsArchitecture='64-bit'
        $disk=Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'" -ErrorAction Stop
        if(-not $disk -or [decimal]$disk.FreeSpace -le 0){Stop-Precheck 'DiskUnknown'}
        $script:measurements.CFreeBytes=[long]$disk.FreeSpace
        # 19.5 GiB staged ISO + 15 GiB installation headroom, no new volume.
        if([decimal]$disk.FreeSpace -lt 37044092928){Stop-Precheck 'DiskHeadroom'}
        $reboot=@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
        $pending=@($reboot|Where-Object{Test-Path -LiteralPath $_}).Count -gt 0
        $session=Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction Stop
        if($session.PendingFileRenameOperations){$pending=$true}
        $script:measurements.PendingReboot=$pending
        if($pending){Stop-Precheck 'PendingReboot'}
        $services=[ordered]@{}
        foreach($name in @('VeeamBackupSvc','VeeamBackupRESTSvc')){
            $svc=Get-CimInstance Win32_Service -Filter ("Name='"+$name+"'") -ErrorAction Stop
            if(-not $svc){Stop-Precheck 'ServiceUnknown'}
            $services[$name]=@{State=if($svc.State -cin @('Running','Stopped','Paused','Start Pending','Stop Pending')){[string]$svc.State}else{'Other'}
                StartName=if($svc.StartName -in @('LocalSystem','LocalSystem account')){'LocalSystem'}else{'Other'}}
            if($svc.State -cne 'Running' -or $svc.StartName -notin @('LocalSystem','LocalSystem account')){Stop-Precheck 'ServiceIdentityOrState'}
        }
        $script:measurements.Services=$services
        $all=@(Get-CimInstance Win32_Service -ErrorAction Stop)
        $entra=@($all|Where-Object{($_.Name -match 'Entra' -or $_.DisplayName -match 'Entra') -and $_.PathName -match '(?i)postgres'})
        $script:measurements.EntraPostgresServicePresent=($entra.Count -gt 0)
        $script:measurements.EntraPostgresInstallPathPresent=(Test-Path -LiteralPath 'C:\Program Files\Veeam\Entra ID\PostgreSQL' -PathType Container)
        if($script:measurements.EntraPostgresServicePresent -or $script:measurements.EntraPostgresInstallPathPresent){Stop-Precheck 'EntraPostgresPresent'}
    }
    if($checks.loggingSafe -and $checks.restFacts){
        Mark 'nativeAgentInventory' {
            $script:measurements.AgentInventoryTransport='REST'
            $script:measurements.AgentPresent=$false
            $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            $expected=[string]$task.expectedAgentHostName
            $total=-1;$skip=0;$matchedComputers=0;$agentVersion=$null
            do{
                $page=Request-Json ('/api/v1/agents/discoveredEntities?skip='+$skip+'&limit=200') 'GET'
                try{
                    $pagination=Field $page.RootElement 'pagination';$count=Field $pagination 'total';$value=0
                    if($count.ValueKind -ne [Text.Json.JsonValueKind]::Number -or -not $count.TryGetInt32([ref]$value) -or
                        $value -lt 0 -or $value -gt 2000 -or ($total -ge 0 -and $value -ne $total)){Stop-Precheck 'AgentInventoryChanged'}
                    $total=$value;$data=Field $page.RootElement 'data'
                    if($data.ValueKind -ne [Text.Json.JsonValueKind]::Array -or $data.GetArrayLength() -gt 200 -or
                        ($skip -lt $total -and $data.GetArrayLength() -eq 0) -or $skip+$data.GetArrayLength() -gt $total){Stop-Precheck 'AgentInventoryChanged'}
                    $pageCount=Field $pagination 'count';$returned=0
                    if($pageCount.ValueKind -ne [Text.Json.JsonValueKind]::Number -or
                        -not $pageCount.TryGetInt32([ref]$returned) -or $returned -ne $data.GetArrayLength()){Stop-Precheck 'AgentInventoryChanged'}
                    foreach($row in $data.EnumerateArray()){
                        $id=TextField $row 'id';$guid=[guid]::Empty
                        if(-not [guid]::TryParse($id,[ref]$guid) -or $guid -eq [guid]::Empty -or
                            -not $seen.Add($guid.ToString())){Stop-Precheck 'AgentInventoryChanged'}
                        if((TextField $row 'type') -cne 'Computer'){continue}
                        $name=TextField $row 'name'
                        if($name -cnotmatch '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$'){Stop-Precheck 'AgentInventoryChanged'}
                        if($name.Equals($expected,[StringComparison]::OrdinalIgnoreCase) -or
                            $name.StartsWith($expected+'.',[StringComparison]::OrdinalIgnoreCase)){
                            $matchedComputers++
                            if($matchedComputers -gt 1){Stop-Precheck 'HostAmbiguousOrMissing'}
                            $versionField=[Text.Json.JsonElement]::new()
                            if($row.TryGetProperty('agentVersion',[ref]$versionField) -and
                                $versionField.ValueKind -eq [Text.Json.JsonValueKind]::String){$agentVersion=$versionField.GetString()}
                        }
                    }
                    $skip+=$data.GetArrayLength()
                }finally{$page.Dispose()}
            }while($skip -lt $total)
            if($seen.Count -ne $total){Stop-Precheck 'AgentInventoryChanged'}
            $script:measurements.DiscoveredEntityCount=$total
            if($matchedComputers -ne 1){Stop-Precheck 'HostAmbiguousOrMissing'}
            $script:measurements.AgentPresent=$true
            $script:measurements.AgentVersionSource='DiscoveredComputerEntityModel.agentVersion'
            if($agentVersion -cnotmatch '^\d{1,5}(\.\d{1,5}){2,3}$'){Stop-Precheck 'AgentVersionUnknown'}
            try{$verified=[version]$agentVersion}catch{Stop-Precheck 'AgentVersionUnknown'}
            $script:measurements.AgentVersion=$verified.ToString()
            if($verified -lt [version]'6.3.1'){Stop-Precheck 'AgentTooOld'}
        }
    }else{$checks.nativeAgentInventory=$false;[void]$reasons.Add('Lab.UpgradePrecheck.RestOrLoggingPrerequisite')}
}catch{
    $code=if($_.Exception.Message -cmatch '^Lab\.UpgradePrecheck\.[A-Za-z0-9.]{1,64}$'){$_.Exception.Message}else{'Lab.UpgradePrecheck.PreflightUnknown'}
    [void]$reasons.Add($code)
}finally{
    if($client -and $token -and $origin){
        $logout=$null;$logoutResponse=$null
        try{
            $logout=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Post,[uri]($origin.AbsoluteUri.TrimEnd('/')+'/api/oauth2/logout'))
            $logout.Headers.Add('x-api-version','1.3-rev2');$logout.Headers.Authorization=[Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer',$token)
            $logoutResponse=$client.SendAsync($logout,[Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
        }catch{}finally{if($logoutResponse){$logoutResponse.Dispose()};if($logout){$logout.Dispose()}}
    }
    if($client){$client.Dispose()}elseif($handler){$handler.Dispose()}
    $token=$null;$AssessmentCredential=$null
    if($task -and $task.taskId -cmatch '^[a-f0-9]{16}$' -and
        $TaskFolder.Replace('\','/') -ceq ('C:/mpvbrstage/api-baseline-'+$task.taskId)){
        $safeRunId=if($task.runId -cmatch '^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12})$'){$task.runId}else{$null}
        $safeNonce=if($task.nonce -cmatch '^[a-f0-9]{32}$'){$task.nonce}else{$null}
        $receipt=[ordered]@{operation='UpgradePrecheck';taskId=$task.taskId;runId=$safeRunId
            hostName=$env:COMPUTERNAME;nonce=$safeNonce
            state=if($reasons.Count -eq 0 -and @($checks.Values|Where-Object{$_ -ne $true}).Count -eq 0){'READY'}else{'BLOCKED'}
            checks=$checks;measurements=$measurements;blockedReasons=@($reasons|Select-Object -Unique)}
        try{
            if($measurements.AutoUpdateEnabled -is [bool] -and $measurements.ProactiveSupportEnabled -is [bool]){
                # Preserve observed switches, never silently choose upgrade defaults.
                $answer=[ordered]@{operation='UpgradePrecheck';taskId=$task.taskId;runId=$safeRunId
                    state=$receipt.state;licenseType=$measurements.LicenseType
                    autoUpdateEnabled=$measurements.AutoUpdateEnabled
                    proactiveSupportEnabled=$measurements.ProactiveSupportEnabled}
                Atomic-Private 'upgrade-answer.json' ($answer|ConvertTo-Json -Compress)
            }
            Atomic-Private 'maintenance-receipt.json' ($receipt|ConvertTo-Json -Depth 8 -Compress)
            Atomic-Private 'completed.txt' 'OK'
        }catch{exit 1}
    }else{exit 1}
}
# BLOCKED with a completed receipt means the read-only investigation finished.
exit 0
