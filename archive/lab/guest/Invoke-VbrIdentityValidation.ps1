# Task-owned, one-use identity validation. No fallback credential source or host changes.
param([Parameter(Mandatory)][string]$TaskFolder,[Parameter(Mandatory)][pscredential]$AssessmentCredential)
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
function Stop-Identity([string]$Code){throw ('Lab.IdentityValidation.'+$Code)}
function Small([string]$Path,[int]$Max=65536){
    $info=[IO.FileInfo]::new($Path)
    if(-not $info.Exists -or $info.Length -gt $Max){Stop-Identity 'InputUnavailable'}
    return [IO.File]::ReadAllText($Path)
}
function Property($Node,[string]$Name){
    $value=[Text.Json.JsonElement]::new()
    if($Node.ValueKind -ne [Text.Json.JsonValueKind]::Object -or -not $Node.TryGetProperty($Name,[ref]$value)){Stop-Identity 'ResponseSchema'}
    return $value
}
function StringProperty($Node,[string]$Name){
    $value=Property $Node $Name
    if($value.ValueKind -ne [Text.Json.JsonValueKind]::String){Stop-Identity 'ResponseSchema'}
    return $value.GetString()
}
function GuidProperty($Node,[string]$Name){
    $text=StringProperty $Node $Name;$id=[guid]::Empty
    if(-not [guid]::TryParse($text,[ref]$id) -or $id -eq [guid]::Empty){Stop-Identity 'ResponseSchema'}
    return $id.ToString()
}
function DateProperty($Node,[string]$Name){
    $text=StringProperty $Node $Name;$date=[DateTimeOffset]::MinValue
    if(-not [DateTimeOffset]::TryParse($text,[cultureinfo]::InvariantCulture,[Globalization.DateTimeStyles]::None,[ref]$date)){Stop-Identity 'ResponseSchema'}
    return $date
}
function Atomic([string]$Name,$Value){
    $path=Join-Path $TaskFolder $Name;$tmp=$path+'.tmp'
    if([IO.File]::Exists($tmp)){Stop-Identity 'JournalAmbiguous'}
    $json=ConvertTo-Json -InputObject $Value -Depth 12 -Compress
    [IO.File]::WriteAllText($tmp,$json,[Text.UTF8Encoding]::new($false))
    try{[IO.File]::Move($tmp,$path,$true)}finally{if([IO.File]::Exists($tmp)){[IO.File]::Delete($tmp)}}
}
function RegistryGate([Microsoft.Win32.RegistryKey]$Hive,[string]$Prefix){
    foreach($item in @(@('ModuleLogging','EnableModuleLogging'),@('ScriptBlockLogging','EnableScriptBlockLogging'),
            @('ScriptBlockLogging','EnableScriptBlockInvocationLogging'),@('Transcription','EnableTranscripting'),
            @('Transcription','EnableInvocationHeader'))){
        $key=$null
        try{
            $key=$Hive.OpenSubKey($Prefix+'\'+$item[0],$false)
            if($key){
                $raw=$key.GetValue($item[1],$null)
                if($null -ne $raw -and ($key.GetValueKind($item[1]) -ne [Microsoft.Win32.RegistryValueKind]::DWord -or $raw -isnot [int] -or $raw -notin @(0,1))){Stop-Identity 'LoggingUnknown'}
                if($raw -eq 1){Stop-Identity 'LoggingEnabled'}
            }
        }catch{Stop-Identity 'LoggingUnknown'}finally{if($key){$key.Dispose()}}
    }
}
function LoggingGate {
    foreach($hive in @([Microsoft.Win32.Registry]::LocalMachine,[Microsoft.Win32.Registry]::CurrentUser)){
        foreach($prefix in @('Software\Policies\Microsoft\Windows\PowerShell','Software\Policies\Microsoft\Windows\PowerShellCore','Software\Policies\Microsoft\PowerShellCore')){
            RegistryGate $hive $prefix
        }
    }
    $documents=[Environment]::GetFolderPath([Environment+SpecialFolder]::MyDocuments)
    if(-not $documents){$documents=Join-Path $HOME 'Documents'}
    if([IO.File]::Exists((Join-Path $documents 'PowerShell/powershell.config.json'))){Stop-Identity 'UserConfigPresent'}
    $config=Join-Path $PSHOME 'powershell.config.json'
    if([IO.File]::Exists($config)){
        $doc=[Text.Json.JsonDocument]::Parse((Small $config))
        try{
            $root=$doc.RootElement;$policies=[Text.Json.JsonElement]::new()
            if($root.ValueKind -ne [Text.Json.JsonValueKind]::Object){Stop-Identity 'LoggingUnknown'}
            if($root.TryGetProperty('PowerShellPolicies',[ref]$policies)){
                if($policies.ValueKind -ne [Text.Json.JsonValueKind]::Object){Stop-Identity 'LoggingUnknown'}
                foreach($policy in $policies.EnumerateObject()){
                    if($policy.Name -cnotin @('ModuleLogging','ScriptBlockLogging','Transcription') -or $policy.Value.ValueKind -ne [Text.Json.JsonValueKind]::Object){Stop-Identity 'LoggingUnknown'}
                    foreach($setting in $policy.Value.EnumerateObject()){
                        if($setting.Name -cnotin @('EnableModuleLogging','EnableScriptBlockLogging','EnableScriptBlockInvocationLogging','EnableTranscripting','EnableInvocationHeader') -or
                            $setting.Value.ValueKind -notin @([Text.Json.JsonValueKind]::True,[Text.Json.JsonValueKind]::False)){Stop-Identity 'LoggingUnknown'}
                        if($setting.Value.ValueKind -eq [Text.Json.JsonValueKind]::True){Stop-Identity 'LoggingEnabled'}
                    }
                }
            }
        }finally{$doc.Dispose()}
    }
    foreach($module in @(Get-Module)){if($module.LogPipelineExecutionDetails){Stop-Identity 'LoggingEnabled'}}
}
function Read-Response($Response,[int]$Limit=2097152){
    if($Response.Content.Headers.ContentLength -gt $Limit){Stop-Identity 'ResponseLimit'}
    $stream=$Response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
    $memory=[IO.MemoryStream]::new();$buffer=[byte[]]::new(8192)
    try{
        while(($n=$stream.ReadAsync($buffer,0,$buffer.Length).WaitAsync([timespan]::FromSeconds(25)).GetAwaiter().GetResult()) -gt 0){
            if($memory.Length+$n -gt $Limit){Stop-Identity 'ResponseLimit'}
            $memory.Write($buffer,0,$n)
        }
        return ,$memory.ToArray()
    }finally{[Array]::Clear($buffer,0,$buffer.Length);$memory.Dispose();$stream.Dispose()}
}
function Allowed([string]$Path,[string]$Verb){
    if($Path -cin @('/api/oauth2/token','/api/oauth2/logout')){return ($Verb -ceq 'POST')}
    if($Verb -ceq 'GET'){
        return ($Path -ceq '/api/v1/serverInfo' -or $Path -cmatch '^/api/v1/security/roles\?skip=(?:0|[1-9][0-9]{0,3})&limit=100$' -or
            $Path -cmatch '^/api/v1/security/applications\?nameFilter=maester-auth-[a-f0-9]{16}-[a-f0-9]{8}$' -or
            $Path -cmatch '^/api/v1/security/applications/[a-fA-F0-9-]{36}$')
    }
    if($Verb -ceq 'POST'){return ($Path -ceq '/api/v1/security/applications' -or $Path -cmatch '^/api/v1/security/applications/[a-fA-F0-9-]{36}/secrets$')}
    return ($Verb -ceq 'DELETE' -and $Path -cmatch '^/api/v1/security/applications/[a-fA-F0-9-]{36}$')
}
function Http([string]$Path,[string]$Verb,[string]$Json=$null,[int[]]$Expected=@(200),[switch]$Allow404){
    if(-not (Allowed $Path $Verb)){Stop-Identity 'RouteScope'}
    $request=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::new($Verb),[uri]($script:origin.AbsoluteUri.TrimEnd('/')+$Path))
    $response=$null;$bytes=$null
    try{
        $request.Headers.Add('x-api-version','1.3-rev3')
        if(-not $script:accessToken -or [DateTimeOffset]::UtcNow.AddMinutes(2) -ge $script:tokenExpires){Stop-Identity 'AdminTokenExpired'}
        $request.Headers.Authorization=[Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer',$script:accessToken)
        if($null -ne $Json){$request.Content=[Net.Http.StringContent]::new($Json,[Text.Encoding]::UTF8,'application/json')}
        $response=$script:client.SendAsync($request,[Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
        $status=[int]$response.StatusCode
        if($status -eq 404 -and $Allow404){return $null}
        if($status -notin $Expected){Stop-Identity 'ApiStatus'}
        if($status -eq 204){return $true}
        if($response.Content.Headers.ContentType.MediaType -cne 'application/json'){Stop-Identity 'ResponseSchema'}
        $bytes=Read-Response $response
        $jsonStream=[IO.MemoryStream]::new($bytes,$false)
        try{return [Text.Json.JsonDocument]::Parse($jsonStream)}finally{$jsonStream.Dispose()}
    }finally{
        if($bytes){[Array]::Clear($bytes,0,$bytes.Length)}
        if($response){$response.Dispose()};$request.Dispose()
    }
}
function Login {
    # Password and all bearer/refresh fields are local to this function; no pipeline output.
    $ptr=[IntPtr]::Zero;$password=$null;$form=$null;$request=$null;$response=$null;$bytes=$null;$doc=$null
    try{
        $ptr=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($AssessmentCredential.Password)
        $password=[Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
        $form=[collections.generic.Dictionary[string,string]]::new()
        $form.Add('grant_type','password');$form.Add('username',$AssessmentCredential.UserName);$form.Add('password',$password)
        $readyUntil=[DateTimeOffset]::UtcNow.AddMinutes(3)
        do{
            $request=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Post,[uri]($script:origin.AbsoluteUri.TrimEnd('/')+'/api/oauth2/token'))
            $request.Headers.Add('x-api-version','1.3-rev3');$request.Content=[Net.Http.FormUrlEncodedContent]::new($form)
            $response=$script:client.SendAsync($request,[Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
            if([int]$response.StatusCode -notin @(502,503,504) -or [DateTimeOffset]::UtcNow -ge $readyUntil){break}
            $response.Dispose();$response=$null;$request.Dispose();$request=$null;[Threading.Thread]::Sleep(2000)
        }while([DateTimeOffset]::UtcNow -lt $readyUntil)
        if(-not $response){Stop-Identity 'Rev3AuthenticationUnavailable'}
        if([int]$response.StatusCode -ne 200 -or $response.Content.Headers.ContentType.MediaType -cne 'application/json'){Stop-Identity 'Rev3AuthenticationUnavailable'}
        $bytes=Read-Response $response 65536
        $doc=[Text.Json.JsonDocument]::Parse([ReadOnlyMemory[byte]]::new($bytes))
        $field=[Text.Json.JsonElement]::new();$seconds=[Text.Json.JsonElement]::new()
        if(-not $doc.RootElement.TryGetProperty('access_token',[ref]$field) -or
            $field.ValueKind -ne [Text.Json.JsonValueKind]::String -or
            -not $doc.RootElement.TryGetProperty('expires_in',[ref]$seconds)){Stop-Identity 'Rev3AuthenticationUnavailable'}
        $token=$field.GetString();$ttl=0
        if($seconds.ValueKind -ne [Text.Json.JsonValueKind]::Number -or -not $seconds.TryGetInt32([ref]$ttl) -or $ttl -lt 180 -or $ttl -gt 86400 -or $token.Length -lt 16 -or $token.Length -gt 65536){Stop-Identity 'Rev3AuthenticationUnavailable'}
        # No refresh grant is used; reconnect with the approved in-process credential before writes if necessary.
        $script:accessToken=$token;$script:tokenExpires=[DateTimeOffset]::UtcNow.AddSeconds($ttl)
    }finally{
        if($doc){$doc.Dispose()};if($bytes){[Array]::Clear($bytes,0,$bytes.Length)}
        if($response){$response.Dispose()};if($request){$request.Dispose()}
        if($ptr -ne [IntPtr]::Zero){[Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)}
        $password=$null;$form=$null;$token=$null
    }
}
function Renew-Admin {
    if([DateTimeOffset]::UtcNow.AddMinutes(5) -ge $script:tokenExpires){Login}
}
function Require-ValidationBudget([int]$RemainingSeconds=120){
    if($script:validationClock.Elapsed.TotalSeconds+$RemainingSeconds -ge 3000){Stop-Identity 'TimeBudget'}
}
function Quarantine-SecretOutput([string]$Path){
    if($TaskFolder -and [IO.Directory]::Exists($TaskFolder)){
        $quarantine=Join-Path $TaskFolder 'quarantine-private';[void][IO.Directory]::CreateDirectory($quarantine)
        [IO.File]::Move($Path,(Join-Path $quarantine ([guid]::NewGuid().ToString('N')+'.blocked')))
    }
}
function Page-Items($Page,[ref]$Total,[int]$Skip){
    $pagination=Property $Page.RootElement 'pagination';$totalField=Property $pagination 'total';$countField=Property $pagination 'count'
    $number=0;$count=0
    if($totalField.ValueKind -ne [Text.Json.JsonValueKind]::Number -or -not $totalField.TryGetInt32([ref]$number) -or $number -lt 0 -or $number -gt 1000 -or
        ($Total.Value -ge 0 -and $number -ne $Total.Value) -or $countField.ValueKind -ne [Text.Json.JsonValueKind]::Number -or -not $countField.TryGetInt32([ref]$count)){Stop-Identity 'PaginationChanged'}
    $Total.Value=$number;$data=Property $Page.RootElement 'data'
    if($data.ValueKind -ne [Text.Json.JsonValueKind]::Array -or $data.GetArrayLength() -gt 100 -or $count -ne $data.GetArrayLength() -or
        $Skip+$count -gt $number -or ($Skip -lt $number -and $count -eq 0)){Stop-Identity 'PaginationChanged'}
    return $data
}
function Inspect-Owned($Doc){
    if((GuidProperty $Doc.RootElement 'id') -cne $script:journal.id -or
        (StringProperty $Doc.RootElement 'clientId') -cne $script:journal.clientId -or
        (StringProperty $Doc.RootElement 'name') -cne $script:journal.name){Stop-Identity 'OwnershipAmbiguous'}
    $roles=Property $Doc.RootElement 'roles'
    if($roles.ValueKind -ne [Text.Json.JsonValueKind]::Array -or $roles.GetArrayLength() -ne 1 -or
        (GuidProperty $roles[0] 'id') -cne $script:journal.roleId -or (StringProperty $roles[0] 'name') -cne 'Backup Viewer'){
        Stop-Identity 'OwnershipAmbiguous'
    }
}
function Create-AppSecret([DateTimeOffset]$Requested){
    # The secret POST response and its JSON document never leave this function.
    $body=ConvertTo-Json -InputObject @{expirationTime=$Requested.ToString('o')} -Compress
    $route='/api/v1/security/applications/'+$script:journal.id+'/secrets'
    if(-not (Allowed $route 'POST') -or [DateTimeOffset]::UtcNow.AddMinutes(2) -ge $script:tokenExpires){Stop-Identity 'AdminTokenExpired'}
    $request=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Post,[uri]($script:origin.AbsoluteUri.TrimEnd('/')+$route))
    $request.Headers.Add('x-api-version','1.3-rev3')
    $request.Headers.Authorization=[Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer',$script:accessToken)
    $request.Content=[Net.Http.StringContent]::new($body,[Text.Encoding]::UTF8,'application/json')
    $response=$null;$bytes=$null;$doc=$null;$secure=[Security.SecureString]::new();$value=$null
    try{
        $response=$script:client.SendAsync($request,[Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
        if([int]$response.StatusCode -ne 200 -or $response.Content.Headers.ContentType.MediaType -cne 'application/json'){Stop-Identity 'SecretResponseUnavailable'}
        $bytes=Read-Response $response
        $doc=[Text.Json.JsonDocument]::Parse([ReadOnlyMemory[byte]]::new($bytes))
        $root=$doc.RootElement
        $field=[Text.Json.JsonElement]::new()
        if(-not $root.TryGetProperty('secret',[ref]$field) -or $field.ValueKind -ne [Text.Json.JsonValueKind]::String){Stop-Identity 'SecretSchema'}
        $value=$field.GetString()
        $details=[Text.Json.JsonElement]::new()
        if(-not $root.TryGetProperty('details',[ref]$details) -or $details.ValueKind -ne [Text.Json.JsonValueKind]::Object){Stop-Identity 'SecretSchema'}
        $created=DateProperty $details 'creationTime';$expiry=DateProperty $details 'expirationTime'
        if($value.Length -lt 16 -or $value.Length -gt 65536 -or $created -gt [DateTimeOffset]::UtcNow.AddMinutes(2) -or
            $expiry -lt [DateTimeOffset]::UtcNow.AddMinutes(45) -or $expiry -gt $Requested.AddMinutes(2) -or $expiry -lt $Requested.AddMinutes(-2)){
            Stop-Identity 'SecretLifetimeUnknown'
        }
        foreach($character in $value.ToCharArray()){$secure.AppendChar($character)}
        $secure.MakeReadOnly();$script:appSecret=$secure;$secure=$null
    }finally{
        if($secure){$secure.Dispose()};$value=$null
        if($doc){$doc.Dispose()};if($bytes){[Array]::Clear($bytes,0,$bytes.Length)}
        if($response){$response.Dispose()};$request.Dispose()
    }
}
function Scan-Outputs([string[]]$Paths){
    # This closure knows both credentials; never pass plaintext into a PowerShell parameter.
    $adminPtr=[IntPtr]::Zero;$appPtr=[IntPtr]::Zero;$admin=$null;$secret=$null
    try{
        $adminPtr=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($AssessmentCredential.Password)
        $appPtr=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($script:appSecret)
        $admin=[Runtime.InteropServices.Marshal]::PtrToStringBSTR($adminPtr)
        $secret=[Runtime.InteropServices.Marshal]::PtrToStringBSTR($appPtr)
        $needles=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $leakFound=$false
        foreach($pair in @(@($admin,$AssessmentCredential.UserName),@($secret,$script:journal.clientId))){
            $text=[string]$pair[0];$user=[string]$pair[1]
            if($text.Length -lt 8){Stop-Identity 'ScannerUnavailable'}
            $unicode=[Text.StringBuilder]::new()
            foreach($character in $text.ToCharArray()){
                [void]$unicode.Append('\u');[void]$unicode.Append(([int]$character).ToString('x4'))
            }
            $newtonsoft=$text.Replace('\','\\').Replace('"','\"')
            foreach($variant in @($text,$newtonsoft,[Text.Json.JsonSerializer]::Serialize($text,[string]).Trim('"'),
                [Net.WebUtility]::HtmlEncode($text),[uri]::EscapeDataString($text),[Net.WebUtility]::UrlEncode($text),
                [regex]::Replace([uri]::EscapeDataString($text),'%[A-Fa-f0-9]{2}',{param($m)$m.Value.ToLowerInvariant()}),
                [regex]::Replace([Net.WebUtility]::UrlEncode($text),'%[A-Fa-f0-9]{2}',{param($m)$m.Value.ToLowerInvariant()}),
                [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text)),
                [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($user+':'+$text)),
                [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([Net.WebUtility]::UrlEncode($user)+':'+[Net.WebUtility]::UrlEncode($text))),
                $unicode.ToString(),$unicode.ToString().ToUpperInvariant())){[void]$needles.Add($variant)}
        }
        foreach($path in $Paths){
            if(-not [IO.File]::Exists($path)){Stop-Identity 'ReportMissing'}
            if(([IO.FileInfo]::new($path)).Length -gt 10000000){Stop-Identity 'ReportSize'}
            $contents=[IO.File]::ReadAllText($path)
            $fileLeaked=$false
            foreach($needle in $needles){if($contents.Contains($needle)){Quarantine-SecretOutput $path;$leakFound=$true;$fileLeaked=$true;break}}
            if($fileLeaked){continue}
            if($path.EndsWith('.html',[StringComparison]::OrdinalIgnoreCase)){
                $match=[regex]::Match($contents,'(?s)<script[^>]*\bid="maester-report-data"[^>]*data-encoding="gzip\+base64"[^>]*>([^<]*)</script>')
                if(-not $match.Success){Stop-Identity 'ReportDatasetMissing'}
                $compressed=[Convert]::FromBase64String($match.Groups[1].Value)
                $compressedStream=[IO.MemoryStream]::new($compressed,$false);$gzip=$null;$output=[IO.MemoryStream]::new();$buffer=[byte[]]::new(8192)
                try{
                    $gzip=[IO.Compression.GZipStream]::new($compressedStream,[IO.Compression.CompressionMode]::Decompress)
                    while(($n=$gzip.Read($buffer,0,$buffer.Length)) -gt 0){
                        if($output.Length+$n -gt 10000000){Stop-Identity 'ReportSize'};$output.Write($buffer,0,$n)
                    }
                    $embedded=[Text.Encoding]::UTF8.GetString($output.ToArray())
                    foreach($needle in $needles){if($embedded.Contains($needle)){Quarantine-SecretOutput $path;$leakFound=$true;break}}
                }finally{if($gzip){$gzip.Dispose()};$compressedStream.Dispose();$output.Dispose();[Array]::Clear($buffer,0,$buffer.Length);[Array]::Clear($compressed,0,$compressed.Length)}
            }
        }
        if($leakFound){Stop-Identity 'SecretInReport'}
        return $true
    }finally{
        if($adminPtr -ne [IntPtr]::Zero){[Runtime.InteropServices.Marshal]::ZeroFreeBSTR($adminPtr)}
        if($appPtr -ne [IntPtr]::Zero){[Runtime.InteropServices.Marshal]::ZeroFreeBSTR($appPtr)}
        $admin=$null;$secret=$null
    }
}
function Probe-AppInterop {
    # Direct, bounded application login: no refresh token and rev2 jobs GET.
    # Both the secret and returned token stay local; no response text is logged.
    $pointer=[IntPtr]::Zero;$clear=$null;$token=$null;$form=$null;$request=$null;$response=$null;$bytes=$null;$doc=$null
    try{
        $pointer=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($script:appSecret)
        $clear=[Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
        $form=[collections.generic.Dictionary[string,string]]::new()
        $form.Add('grant_type','client_credentials')
        $request=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Post,[uri]($script:origin.AbsoluteUri.TrimEnd('/')+'/api/oauth2/token'))
        $request.Headers.Add('x-api-version','1.3-rev3');$request.Content=[Net.Http.FormUrlEncodedContent]::new($form)
        $basic=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([Net.WebUtility]::UrlEncode($script:journal.clientId)+':'+[Net.WebUtility]::UrlEncode($clear)))
        $request.Headers.Authorization=[Net.Http.Headers.AuthenticationHeaderValue]::new('Basic',$basic);$basic=$null
        $response=$script:client.SendAsync($request,[Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
        if([int]$response.StatusCode -ne 200 -or $response.Content.Headers.ContentType.MediaType -cne 'application/json'){Stop-Identity 'ApplicationAuthenticationUnavailable'}
        $bytes=Read-Response $response 65536
        $doc=[Text.Json.JsonDocument]::Parse([ReadOnlyMemory[byte]]::new($bytes))
        $access=[Text.Json.JsonElement]::new();$refresh=[Text.Json.JsonElement]::new()
        if(-not $doc.RootElement.TryGetProperty('access_token',[ref]$access) -or $access.ValueKind -ne [Text.Json.JsonValueKind]::String){Stop-Identity 'ApplicationAuthenticationUnavailable'}
        $token=$access.GetString()
        if($token.Length -lt 16 -or $token.Length -gt 65536 -or
            ($doc.RootElement.TryGetProperty('refresh_token',[ref]$refresh) -and $refresh.ValueKind -ne [Text.Json.JsonValueKind]::Null)){
            Stop-Identity 'ApplicationRefreshTokenUnexpected'
        }
        $doc.Dispose();$doc=$null;[Array]::Clear($bytes,0,$bytes.Length);$bytes=$null
        $response.Dispose();$response=$null;$request.Dispose();$request=$null
        $request=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get,[uri]($script:origin.AbsoluteUri.TrimEnd('/')+'/api/v1/jobs?skip=0&limit=1'))
        $request.Headers.Add('x-api-version','1.3-rev2')
        $request.Headers.Authorization=[Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer',$token)
        $response=$script:client.SendAsync($request,[Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
        if([int]$response.StatusCode -ne 200 -or $response.Content.Headers.ContentType.MediaType -cne 'application/json'){Stop-Identity 'ApplicationRev2JobsUnavailable'}
        $bytes=Read-Response $response
        $doc=[Text.Json.JsonDocument]::Parse([ReadOnlyMemory[byte]]::new($bytes))
        $data=[Text.Json.JsonElement]::new()
        if(-not $doc.RootElement.TryGetProperty('data',[ref]$data) -or $data.ValueKind -ne [Text.Json.JsonValueKind]::Array){Stop-Identity 'ApplicationRev2JobsSchema'}
        return [ordered]@{appTokenHasRefresh=$false;rev2JobsGetStatus=200}
    }finally{
        if($token -and $script:client){
            $logout=$null;$logoutResponse=$null
            try{
                $logout=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Post,[uri]($script:origin.AbsoluteUri.TrimEnd('/')+'/api/oauth2/logout'))
                $logout.Headers.Add('x-api-version','1.3-rev3');$logout.Headers.Authorization=[Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer',$token)
                $logoutResponse=$script:client.SendAsync($logout,[Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
            }catch{}finally{if($logoutResponse){$logoutResponse.Dispose()};if($logout){$logout.Dispose()}}
        }
        if($doc){$doc.Dispose()};if($bytes){[Array]::Clear($bytes,0,$bytes.Length)}
        if($response){$response.Dispose()};if($request){$request.Dispose()}
        if($pointer -ne [IntPtr]::Zero){[Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)}
        $clear=$null;$token=$null;$form=$null
    }
}
function Report([string]$Label,[string]$Method,[pscredential]$Credential,[string]$Pack,[string[]]$Expected){
    Require-ValidationBudget 600
    $output=Join-Path $TaskFolder ('report-'+$Label)
    if([IO.Directory]::Exists($output)){Stop-Identity 'ReportReplay'}
    [IO.Directory]::CreateDirectory($output)|Out-Null
    $connected=$false
    try{
        $settings=@{Server=$script:origin.AbsoluteUri;Credential=$Credential;ApiRevision='1.3-rev3'}
        if($Method -ceq 'Password'){$settings.Profile='ComprehensiveAdministrator';$settings.AllowAdministrator=$true}
        else{$settings.AuthenticationMethod='Application'}
        Connect-Maester -Service VBR.RestApi -ServiceSetting $settings -ErrorAction Stop|Out-Null
        $connected=$true
        $result=Invoke-Maester -Pack VBR -SkipBuiltIn -ExcludeTestId MP.VBR.0001 -NonInteractive -PassThru -DisableTelemetry -SkipVersionCheck -OutputFolder $output -ErrorAction Stop
        $ids=@($result.Tests.Id)
        if($Expected.Count -lt 35 -or $ids.Count -ne $Expected.Count -or
            @($ids|Select-Object -Unique).Count -ne $Expected.Count -or
            @($Expected|Where-Object{$_ -cnotin $ids}).Count){Stop-Identity 'TestInventory'}
        foreach($id in 5010..5016){
            $test=@($result.Tests|Where-Object Id -CEQ ('MP.VBR.'+$id))
            if($test.Count -ne 1 -or $test[0].Result -cne 'Skipped' -or $test[0].Benchmark){Stop-Identity 'HostTestExecuted'}
        }
        $pqc=@($result.Tests|Where-Object Id -CEQ 'MP.VBR.4033')
        if($pqc.Count -ne 1 -or $pqc[0].Result -cnotin @('Passed','Failed')){Stop-Identity 'PqcOutcome'}
        $migration=@($result.Tests|Where-Object Id -CEQ 'MP.VBR.2011')[0]
        if($migration.Result -cnotin @('Skipped','Failed')){Stop-Identity 'RetentionOutcome'}
        if($migration.Result -ceq 'Skipped' -and [string]$migration.ResultDetail.TestResult -notmatch 'All assessed jobs use day-based retention'){
            Stop-Identity 'RetentionOutcome'
        }
        foreach($id in @('MP.VBR.4030','MP.VBR.4031','MP.VBR.4032')){
            $test=@($result.Tests|Where-Object Id -CEQ $id)[0]
            if($id -ceq 'MP.VBR.4032' -and $test.Result -cne 'Investigate'){Stop-Identity 'ProvenanceOutcome'}
            if($Method -ceq 'Application' -and $id -cne 'MP.VBR.4032' -and $test.Result -cne 'Investigate'){Stop-Identity 'AdminInventoryRequested'}
        }
        $files=@(Get-ChildItem -LiteralPath $output -File -Recurse)
        if($files.Count -gt 200){Stop-Identity 'ReportFileLimit'}
        $html=@($files|Where-Object Extension -CEQ '.html');$json=@($files|Where-Object Extension -CEQ '.json')
        if($html.Count -ne 1 -or $json.Count -ne 1){Stop-Identity 'NativeExportsMissing'}
        $provenance=[string](@($result.Tests|Where-Object Id -CEQ 'MP.VBR.4032')[0].ResultDetail.TestResult)
        $reportedMethod=[regex]::Match($provenance,'(?m)^- Authentication method: (Application|Password)\s*$')
        $reportedRevision=[regex]::Match($provenance,'(?m)^- API revision: ([^\r\n]{1,40})\s*$')
        $reportedTransport=[regex]::Match($provenance,'(?m)^- Transport security: (Verified)\s*$')
        $reportedServer=[regex]::Match($provenance,'(?m)^- Server identity: ([^\r\n]{1,90})\s*$')
        $unescape='\\([\`*_{}\[\]()+.!|~\-:/])'
        $revision=if($reportedRevision.Success){[regex]::Replace($reportedRevision.Groups[1].Value,$unescape,'$1')}else{$null}
        if(-not $reportedMethod.Success -or $reportedMethod.Groups[1].Value -cne $Method -or
            $revision -cne '1.3-rev3' -or -not $reportedTransport.Success -or -not $reportedServer.Success){Stop-Identity 'NativeProvenanceUnknown'}
        $serverIdentity=[regex]::Replace($reportedServer.Groups[1].Value.Trim(),$unescape,'$1')
        if($Method -ceq 'Application'){
            $principal=[regex]::Match($provenance,'(?m)^- Principal: ([^\r\n]{1,300})\s*$')
            if($serverIdentity -cne '_Unknown_' -or -not $principal.Success -or
                [regex]::Replace($principal.Groups[1].Value.Trim(),$unescape,'$1') -cne $script:journal.clientId){
                Stop-Identity 'ApplicationProvenanceUnknown'
            }
        }else{
            $serverGuid=[guid]::Empty
            if(-not [guid]::TryParse($serverIdentity.Trim('`'),[ref]$serverGuid) -or $serverGuid -eq [guid]::Empty){Stop-Identity 'AdminProvenanceUnknown'}
        }
        $script:scanPaths+=@($files.FullName)
        return [ordered]@{label=$Label;folder=('report-'+$Label);htmlName=$html[0].Name;jsonName=$json[0].Name
            htmlSha=(Get-FileHash -LiteralPath $html[0].FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            jsonSha=(Get-FileHash -LiteralPath $json[0].FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            engine=[string](Get-Module Maester).Version;testCount=$ids.Count;authMethod=$reportedMethod.Groups[1].Value
            reportedServerIdentity=$serverIdentity;reportedApiRevision=$revision
            reportedTransport=$reportedTransport.Groups[1].Value;errorCount=@($result.Tests|Where-Object Result -CEQ 'Error').Count
            outcomes=@($result.Tests|ForEach-Object{[ordered]@{id=$_.Id;result=[string]$_.Result;service=[string]$_.Service}})}
    }finally{if($connected){try{Disconnect-Maester -ErrorAction Stop|Out-Null}catch{}}}
}
$script:origin=$null;$script:client=$null;$script:handler=$null;$script:accessToken=$null;$script:tokenExpires=[DateTimeOffset]::MinValue
$script:journal=$null;$script:appSecret=$null;$script:scanPaths=@();$reports=@();$script:appName=$null
$phase='Owner';$reason=$null;$removed=$false;$scanPassed=$false;$task=$null;$journalPersisted=$false
$script:validationClock=[Diagnostics.Stopwatch]::StartNew()
try{
    if($TaskFolder -cnotmatch '^C:[/\\]mpvbrstage[/\\]api-baseline-[a-f0-9]{16}$'){Stop-Identity 'TaskPath'}
    $task=(Small (Join-Path $TaskFolder 'task.json'))|ConvertFrom-Json
    if($task.taskId -cnotmatch '^[a-f0-9]{16}$' -or $task.nonce -cnotmatch '^[a-f0-9]{32}$' -or
        $task.runId -cnotmatch '^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12})$' -or
        $TaskFolder.Replace('\','/') -cne ('C:/mpvbrstage/api-baseline-'+$task.taskId) -or
        $task.operation -cne 'IdentityValidation' -or $task.authorizeApplicationValidation -cne $true -or
        $task.hostName -ine $env:COMPUTERNAME -or $task.certificateSha256 -cnotmatch '^[a-f0-9]{64}$' -or
        $task.sourceSha256 -cnotmatch '^[a-f0-9]{64}$' -or
        (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash -ine $task.sourceSha256){Stop-Identity 'TaskMetadata'}
    $owner=(Small 'C:/mpvbrstage/owner.json')|ConvertFrom-Json
    if($owner.RunId -cne $task.runId -or $owner.Purpose -cne 'Vbr' -or
        -not $AssessmentCredential -or $AssessmentCredential.UserName -ine ($env:COMPUTERNAME+'\opvbradmin') -or
        -not $AssessmentCredential.Password.IsReadOnly() -or $AssessmentCredential.Password.Length -lt 8){Stop-Identity 'OwnerOrCredential'}
    $deadline=[DateTimeOffset]::Parse([string]$task.deadlineUtc,[cultureinfo]::InvariantCulture)
    if([DateTimeOffset]::UtcNow.AddMinutes(55) -ge $deadline){Stop-Identity 'Deadline'}
    $phase='LoggingAndTrust';LoggingGate
    $pin=(Small 'C:/mpvbrlab/sdk-trust.json')|ConvertFrom-Json
    $seed=(Small 'C:/mpvbrlab/seed.json')|ConvertFrom-Json
    if($pin.RunId -cne $task.runId -or $seed.RunId -cne $task.runId -or $pin.CertificateSha256 -cne $task.certificateSha256 -or
        $pin.Thumbprint -cnotmatch '^[a-fA-F0-9]{40,64}$'){Stop-Identity 'TrustMismatch'}
    $cert=Get-Item -LiteralPath ('Cert:/LocalMachine/Root/'+$pin.Thumbprint) -ErrorAction Stop
    if([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($cert.RawData)).ToLowerInvariant() -cne $task.certificateSha256){Stop-Identity 'TrustMismatch'}
    $script:origin=[uri]$seed.ServerUri
    if(-not $origin.IsAbsoluteUri -or $origin.Scheme -cne 'https' -or $origin.Host -ine $env:COMPUTERNAME -or
        $origin.Port -notin @(9419,443) -or $origin.AbsolutePath -cne '/' -or $origin.Query -or $origin.Fragment -or $origin.UserInfo){Stop-Identity 'OriginMismatch'}
    if(-not ('VbrIdentityPinnedTlsHandler' -as [type])){Add-Type -TypeDefinition @'
using System;
using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography;
public sealed class VbrIdentityPinnedTlsHandler : HttpClientHandler {
    public VbrIdentityPinnedTlsHandler(string expected) {
        AllowAutoRedirect=false; UseProxy=false; UseCookies=false; UseDefaultCredentials=false;
        ServerCertificateCustomValidationCallback=(message,certificate,chain,errors) =>
            errors==SslPolicyErrors.None && certificate!=null &&
            String.Equals(Convert.ToHexString(SHA256.HashData(certificate.RawData)),expected,StringComparison.OrdinalIgnoreCase);
    }
}
'@}
    $script:handler=[VbrIdentityPinnedTlsHandler]::new($task.certificateSha256)
    $script:client=[Net.Http.HttpClient]::new($handler,$true);$client.Timeout=[timespan]::FromSeconds(30)
    $phase='Rev3Authentication';Login
    $info=Http '/api/v1/serverInfo' 'GET'
    try{
        $build=StringProperty $info.RootElement 'buildVersion'
        if($build -cnotmatch '^\d{1,5}(?:\.\d{1,5}){3}$' -or [version]$build -lt [version]'13.2.0.193' -or
            -not (GuidProperty $info.RootElement 'vbrId')){Stop-Identity 'ServerBuildUnsupported'}
        if($task.expectedVbrId -cnotmatch '^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$' -or
            (GuidProperty $info.RootElement 'vbrId') -cne $task.expectedVbrId){Stop-Identity 'InstallationIdentityChanged'}
    }finally{$info.Dispose()}
    $script:appName='maester-auth-'+$task.taskId+'-'+$task.nonce.Substring(0,8)
    $phase='Bundle';$bundle=Join-Path $TaskFolder 'source.zip'
    if((Get-FileHash -LiteralPath $bundle -Algorithm SHA256).Hash -ine $task.bundleSha256){Stop-Identity 'BundleIntegrity'}
    $expanded=Join-Path $TaskFolder 'bundle'
    if(Test-Path -LiteralPath $expanded){Stop-Identity 'Replay'}
    Expand-Archive -LiteralPath $bundle -DestinationPath $expanded
    $pack=Join-Path $expanded 'pack';$catalog=Join-Path $pack 'catalog/coverage.json'
    if(-not [IO.File]::Exists($catalog) -or -not [IO.File]::Exists((Join-Path $pack 'maester-pack.json'))){Stop-Identity 'PackMissing'}
    $expected=@((Small $catalog 2097152|ConvertFrom-Json).Controls.TestId)
    $sourceIds=@(Get-ChildItem -LiteralPath (Join-Path $pack 'tests') -Filter 'Test.MP.VBR.*.ps1' -File|ForEach-Object{$_.BaseName.Substring('Test.'.Length)})
    if($expected.Count -lt 35 -or $expected.Count -ne $sourceIds.Count -or
        @($expected|Select-Object -Unique).Count -ne $expected.Count -or
        @($sourceIds|Select-Object -Unique).Count -ne $sourceIds.Count -or
        @($sourceIds|Where-Object{$_ -cnotin $expected}).Count){Stop-Identity 'CatalogMismatch'}
    $hashes=(Small (Join-Path $expanded 'module-hashes.json') 2097152)|ConvertFrom-Json -AsHashtable
    if($hashes.Count -lt 3 -or $hashes.Count -gt 3000){Stop-Identity 'ModuleManifest'}
    $moduleRoot=$null
    foreach($candidate in @(Get-ChildItem -LiteralPath 'C:/mpvbrstage' -Directory -Filter 'retained-*')){
        if($candidate.Name -cnotmatch '^retained-[a-f0-9]{8}$'){continue}
        $root=Join-Path $candidate.FullName 'modules';$valid=$true
        foreach($relative in $hashes.Keys){
            if($relative -cmatch '(^|[/\\])\.\.([/\\]|$)' -or $hashes[$relative] -cnotmatch '^[a-fA-F0-9]{64}$'){Stop-Identity 'ModuleManifest'}
            $file=Join-Path $root $relative
            if(-not [IO.File]::Exists($file) -or (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ine $hashes[$relative]){$valid=$false;break}
        }
        if($valid){$moduleRoot=$root;break}
    }
    if(-not $moduleRoot){Stop-Identity 'PinnedModulesUnavailable'}
    foreach($name in @('Microsoft.Graph.Authentication','Pester','Maester')){Import-Module (Join-Path $moduleRoot ($name+'/'+$name+'.psd1')) -Force}
    if([string](Get-Module Maester).Version -cne '3.0.0'){Stop-Identity 'EngineMismatch'}
    $env:MAESTER_DISABLE_TELEMETRY='1';$env:MAESTER_PACK_HOME=Join-Path $TaskFolder 'packs'
    Set-Location $TaskFolder
    Install-MtPack -Source $pack -Scope Project -NonInteractive -AcceptRisk High -IncludeRecent|Out-Null
    $phase='ReadOnlyRoleAndCollision';Renew-Admin
    $roleId=$null;$total=-1;$skip=0;$seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    do{
        $page=Http ('/api/v1/security/roles?skip='+$skip+'&limit=100') 'GET'
        try{
            $data=Page-Items $page ([ref]$total) $skip
            foreach($row in $data.EnumerateArray()){
                $id=GuidProperty $row 'id';if(-not $seen.Add($id)){Stop-Identity 'RolesChanged'}
                $name=StringProperty $row 'name';$builtin=Property $row 'isBuiltIn'
                if($builtin.ValueKind -notin @([Text.Json.JsonValueKind]::True,[Text.Json.JsonValueKind]::False)){Stop-Identity 'RoleSchema'}
                if($name -ceq 'Backup Viewer' -and $builtin.ValueKind -eq [Text.Json.JsonValueKind]::True){
                    if($roleId){Stop-Identity 'RoleAmbiguous'};$roleId=$id
                }
            }
            $skip+=$data.GetArrayLength()
        }finally{$page.Dispose()}
    }while($skip -lt $total)
    if($seen.Count -ne $total -or -not $roleId){Stop-Identity 'BackupViewerMissing'}
    $apps=Http ('/api/v1/security/applications?nameFilter='+[uri]::EscapeDataString($appName)) 'GET'
    try{
        $data=Property $apps.RootElement 'data'
        if($data.ValueKind -ne [Text.Json.JsonValueKind]::Array){Stop-Identity 'AppListingUnknown'}
        foreach($app in $data.EnumerateArray()){
            if((StringProperty $app 'name').Equals($appName,[StringComparison]::OrdinalIgnoreCase)){Stop-Identity 'NameCollision'}
        }
        $pagination=Property $apps.RootElement 'pagination';$totalField=Property $pagination 'total';$count=0
        if($totalField.ValueKind -ne [Text.Json.JsonValueKind]::Number -or -not $totalField.TryGetInt32([ref]$count) -or $count -ne $data.GetArrayLength()){Stop-Identity 'AppListingUnknown'}
    }finally{$apps.Dispose()}
    Renew-Admin
    $script:journal=[ordered]@{taskId=$task.taskId;runId=$task.runId;nonce=$task.nonce;name=$appName
        roleId=$roleId;id=$null;clientId=$null;created=$false;removed=$false;state='CREATE_INTENT'}
    Atomic 'app-ownership.json' $journal
    $phase='CreateApplication'
    Require-ValidationBudget 1800
    $createBody=ConvertTo-Json -InputObject @{name=$appName;roles=@(@{id=$roleId;name='Backup Viewer'})} -Depth 5 -Compress
    $creation=Http '/api/v1/security/applications' 'POST' $createBody @(201)
    try{
        $script:journal.id=GuidProperty $creation.RootElement 'id'
        $script:journal.clientId=StringProperty $creation.RootElement 'clientId'
        if([string]::IsNullOrWhiteSpace($journal.clientId) -or $journal.clientId.Length -lt 8 -or
            $journal.clientId.Length -gt 256 -or (StringProperty $creation.RootElement 'name') -cne $appName){Stop-Identity 'CreationUnverified'}
        $roles=Property $creation.RootElement 'roles'
        if($roles.ValueKind -ne [Text.Json.JsonValueKind]::Array -or $roles.GetArrayLength() -ne 1 -or
            (GuidProperty $roles[0] 'id') -cne $roleId -or (StringProperty $roles[0] 'name') -cne 'Backup Viewer'){
            Stop-Identity 'CreationUnverified'
        }
        $journal.created=$true;$journal.state='CREATED';Atomic 'app-ownership.json' $journal;$journalPersisted=$true
    }finally{$creation.Dispose()}
    $owned=Http ('/api/v1/security/applications/'+$journal.id) 'GET'
    try{Inspect-Owned $owned}finally{$owned.Dispose()}
    Renew-Admin
    $requested=[DateTimeOffset]::UtcNow.AddMinutes(60)
    $journal.state='SECRET_INTENT';Atomic 'app-ownership.json' $journal
    $phase='CreateSecret'
    Create-AppSecret $requested
    $journal.state='SECRET_CREATED';Atomic 'app-ownership.json' $journal
    $phase='NativeReports'
    $reports+=Report 'admin' 'Password' $AssessmentCredential $pack $expected
    Require-ValidationBudget 600
    $phase='ApplicationInterop';$interop=Probe-AppInterop
    $appCredential=[pscredential]::new($journal.clientId,$appSecret)
    $reports+=Report 'application' 'Application' $appCredential $pack $expected
    $reports[1]['interop']=$interop
    $phase='SecretScan'
    $script:scanPaths+=@(Join-Path $TaskFolder 'app-ownership.json')
    $scanPassed=Scan-Outputs $scanPaths
    if(@($reports|Where-Object errorCount -GT 0).Count){Stop-Identity 'NativeTestErrors'}
}catch{
    $reason=if($_.Exception.Message -cmatch '^Lab\.IdentityValidation\.[A-Za-z0-9.]{1,80}$'){$_.Exception.Message}else{'Lab.IdentityValidation.Unavailable'}
}finally{
    if($appSecret -and -not $scanPassed){
        try{
            $partial=@($scanPaths|Where-Object{[IO.File]::Exists($_)})
            foreach($label in @('admin','application')){
                $folder=Join-Path $TaskFolder ('report-'+$label)
                if([IO.Directory]::Exists($folder)){
                    $files=@(Get-ChildItem -LiteralPath $folder -File -Recurse)
                    if($files.Count -gt 200){Stop-Identity 'ReportFileLimit'}
                    $partial+=@($files.FullName)
                }
            }
            if($partial.Count){$null=Scan-Outputs @($partial|Select-Object -Unique)}
        }catch{$reason='Lab.IdentityValidation.SecretScanFailed'}
    }
    # Never delete by name or role. An ambiguous create response intentionally leaves an incident for the operator.
    if($journal -and $journalPersisted -and $journal.created -and $journal.id -and $journal.clientId -and -not $journal.removed -and $client){
        try{
            $phase='DeleteOwnedApplication';Renew-Admin
            $owned=Http ('/api/v1/security/applications/'+$journal.id) 'GET'
            try{Inspect-Owned $owned}finally{$owned.Dispose()}
            $journal.state='DELETE_INTENT';Atomic 'app-ownership.json' $journal
            $null=Http ('/api/v1/security/applications/'+$journal.id) 'DELETE' $null @(204)
            $after=Http ('/api/v1/security/applications/'+$journal.id) 'GET' $null @(200) -Allow404
            if($after){$after.Dispose();Stop-Identity 'DeletionUnverified'}
            $journal.removed=$true;$journal.state='REMOVED';Atomic 'app-ownership.json' $journal;$removed=$true
        }catch{$reason='Lab.IdentityValidation.CleanupUnverified'}
    }elseif($journal -and -not $journalPersisted){
        $journal.state='CREATION_UNVERIFIED_NAME';try{Atomic 'app-ownership.json' $journal}catch{}
        $reason='Lab.IdentityValidation.CreationUnverified'
    }
    if($client -and $accessToken -and $origin){
        $request=$null;$response=$null
        try{
            $request=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Post,[uri]($origin.AbsoluteUri.TrimEnd('/')+'/api/oauth2/logout'))
            $request.Headers.Add('x-api-version','1.3-rev3')
            $request.Headers.Authorization=[Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer',$accessToken)
            $response=$client.SendAsync($request,[Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
        }catch{}finally{if($response){$response.Dispose()};if($request){$request.Dispose()}}
    }
    if($client){$client.Dispose()}elseif($handler){$handler.Dispose()}
    if($appSecret){$appSecret.Dispose()};$appCredential=$null;$AssessmentCredential=$null;$script:accessToken=$null
    if($task -and $task.taskId -cmatch '^[a-f0-9]{16}$' -and $TaskFolder.Replace('\','/') -ceq ('C:/mpvbrstage/api-baseline-'+$task.taskId)){
        $receipt=[ordered]@{operation='IdentityValidation';taskId=$task.taskId;runId=$task.runId;hostName=$env:COMPUTERNAME
            nonce=$task.nonce;state=if(-not $reason -and $removed -and $scanPassed -and $reports.Count -eq 2){'COMPLETED'}else{'FAILED'}
            applicationRemoved=$removed;secretScanPassed=$scanPassed;appId=if($journal){$journal.id}else{$null}
            clientId=if($journal){$journal.clientId}else{$null};name=$appName;reports=@($reports);failureCode=$reason}
        try{
            Atomic 'maintenance-receipt.json' $receipt
            [IO.File]::WriteAllText((Join-Path $TaskFolder 'completed.txt'),'OK')
        }catch{exit 1}
    }else{exit 1}
}
exit 0
