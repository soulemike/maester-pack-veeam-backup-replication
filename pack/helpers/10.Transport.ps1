function Resolve-VbrServerOrigin {
    param($Server, [switch] $AllowHttp)
    $origin = $null
    if (($Server -isnot [string] -and $Server -isnot [uri]) -or
        -not [uri]::TryCreate([string]$Server, [UriKind]::Absolute, [ref]$origin) -or
        $origin.Scheme -notin @('https','http') -or -not $origin.Host -or $origin.Port -lt 1 -or
        $origin.UserInfo -or $origin.AbsolutePath -ne '/' -or $origin.Query -or $origin.Fragment -or
        ([string]$Server).Contains('%') -or ([string]$Server).Contains('\')) { throw 'VBR.InvalidServerOrigin' }
    if ($origin.Scheme -eq 'http' -and -not $AllowHttp) { throw 'VBR.HttpOptInRequired' }
    return $origin
}

function New-VbrHttpClientHandler {
    param([switch] $SkipCertificateCheck)
    $handler = [System.Net.Http.HttpClientHandler]::new()
    try {
        $handler.AllowAutoRedirect = $false; $handler.UseCookies = $false; $handler.UseDefaultCredentials = $false
        $handler.UseProxy = $false
        if ($SkipCertificateCheck) {
            $handler.ServerCertificateCustomValidationCallback = [System.Net.Http.HttpClientHandler]::DangerousAcceptAnyServerCertificateValidator
        }
        return $handler
    } catch { $handler.Dispose(); throw 'VBR.ClientPolicyFailed' }
}

function Get-VbrTransportSecurityWarning {
    param([string] $TransportSecurity)
    switch ($TransportSecurity) {
        'Plaintext' { 'HTTP opt-in: reusable passwords, tokens and evidence travel without TLS. Network attackers can impersonate the server or alter assessment results.' }
        'CertificateUnverified' { 'Certificate-validation bypass: TLS does not verify server identity. Network attackers can intercept reusable passwords and tokens or alter assessment results.' }
    }
}

function Test-VbrSafeServerName {
    param($Name)
    if ($Name -isnot [string] -or $Name.Length -lt 1 -or $Name.Length -gt 255 -or
        $Name -match '[\p{Cc}\p{Cf}]') { return $false }
    $address = $null
    if ([System.Net.IPAddress]::TryParse($Name.Trim([char[]]@('[', ']')), [ref]$address)) { return $true }
    return ($Name -cmatch '^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$' -and
        ($Name.Split('.') | Where-Object { $_.Length -gt 63 -or $_ -notmatch '^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$' }).Count -eq 0)
}

function Invoke-VbrHttp {
    # Only called by the transport and the explicit authentication lifecycle.
    param($Session, [uri] $Uri, [string] $Method, $Form,
          [System.Threading.CancellationToken] $CancellationToken, [int] $MaximumBytes = 4194304,
          [ValidateSet('1.3-rev2', '1.3-rev3')][string] $ApiRevision = '1.3-rev2',
          [switch] $ApplicationTokenRequest)
    $httpOptIn = $Session.AllowHttp -is [bool] -and $Session.AllowHttp -eq $true
    if (-not $Uri.IsAbsoluteUri -or ($Uri.Scheme -cne 'https' -and -not ($Uri.Scheme -ceq 'http' -and $httpOptIn)) -or $Uri.GetLeftPart([System.UriPartial]::Authority) -cne
        $Session.Origin.GetLeftPart([System.UriPartial]::Authority) -or $Uri.UserInfo -or $Uri.Fragment) { throw 'VBR.UnsafeOrigin' }
    $request = $null; $response = $null; $stream = $null; $buffer = $null
    try {
        $request = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::new($Method), $Uri)
        $request.Headers.Add('x-api-version', $ApiRevision)
        $request.Headers.Accept.ParseAdd('application/json')
        if ($ApplicationTokenRequest) {
            if ($Uri.Scheme -cne 'https' -or $Method -cne 'POST' -or $Uri.AbsolutePath -cne '/api/oauth2/token' -or $ApiRevision -cne '1.3-rev3' -or
                $Session.AuthenticationMethod -cne 'Application' -or -not $Session.ApplicationCredential) { throw 'VBR.InvalidApplicationTokenRequest' }
            # Construct credentials through .NET methods here, never as a string
            # argument to a PowerShell command that module logging may capture.
            $secret = $null; $encoded = $null; $basic = $null
            try {
                $secret = $Session.ApplicationCredential.GetNetworkCredential().Password
                $encoded = [Net.WebUtility]::UrlEncode($Session.ApplicationCredential.UserName) + ':' + [Net.WebUtility]::UrlEncode($secret)
                $basic = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($encoded))
                $request.Headers.Authorization = [Net.Http.Headers.AuthenticationHeaderValue]::new('Basic', $basic)
            } finally { $secret = $null; $encoded = $null; $basic = $null }
        } elseif ($Session.AccessToken) {
            $request.Headers.Authorization = [System.Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer', $Session.AccessToken)
        }
        if ($Form) {
            $pairs = [System.Collections.Generic.Dictionary[string,string]]::new()
            foreach ($key in $Form.Keys) { $pairs.Add($key, [string]$Form[$key]) }
            $request.Content = [System.Net.Http.FormUrlEncodedContent]::new($pairs)
        }
        $response = $Session.Client.SendAsync($request, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead, $CancellationToken).GetAwaiter().GetResult()
        $status = [int]$response.StatusCode
        $retrySeconds = 0
        if ($response.Headers.RetryAfter) {
            if ($null -ne $response.Headers.RetryAfter.Delta) { $retrySeconds = ([TimeSpan]$response.Headers.RetryAfter.Delta).TotalSeconds }
            elseif ($null -ne $response.Headers.RetryAfter.Date) { $retrySeconds = ([DateTimeOffset]$response.Headers.RetryAfter.Date - [DateTimeOffset]::UtcNow).TotalSeconds }
        }
        # Never read or surface an error/redirect body; it may contain secrets.
        if ($status -lt 200 -or $status -ge 300) { return @{ Status = $status; RetrySeconds = [Math]::Max(0, $retrySeconds); Bytes = $null } }
        if ($response.Content.Headers.ContentLength -gt $MaximumBytes) { throw 'VBR.ResponseLimit' }
        $stream = $response.Content.ReadAsStreamAsync($CancellationToken).GetAwaiter().GetResult()
        $buffer = [System.IO.MemoryStream]::new()
        $chunk = [byte[]]::new(16384)
        while (($read = $stream.ReadAsync($chunk, 0, $chunk.Length, $CancellationToken).GetAwaiter().GetResult()) -gt 0) {
            if ($buffer.Length + $read -gt $MaximumBytes) { throw 'VBR.ResponseLimit' }
            $buffer.Write($chunk, 0, $read)
        }
        @{ Status = $status; RetrySeconds = 0; Bytes = $buffer.ToArray() }
    } catch {
        # Do not attach the original exception, URI, token, form or response as a target/inner exception.
        if ($_.Exception.Message -eq 'VBR.ResponseLimit') { throw 'VBR.ResponseLimit' }
        if ($_.Exception.Message -eq 'VBR.InvalidApplicationTokenRequest') { throw 'VBR.InvalidApplicationTokenRequest' }
        throw 'VBR.TransportFailure'
    } finally {
        if ($buffer) { $buffer.Dispose() }; if ($stream) { $stream.Dispose() }
        if ($response) { $response.Dispose() }; if ($request) { $request.Dispose() }
    }
}

function Set-VbrToken {
    param($Session, $Form, [System.Threading.CancellationToken] $CancellationToken)
    $revision = if ($Session.ApiRevision) { $Session.ApiRevision } else { '1.3-rev2' }
    $method = if ($Session.AuthenticationMethod) { $Session.AuthenticationMethod } else { 'Password' }
    if ($method -eq 'Application') {
        if (-not $Session.ApplicationCredential -or -not $Session.ApplicationCredential.UserName) { throw 'VBR.MissingApplicationCredential' }
        $Form = @{ grant_type = 'client_credentials' }
    }
    $reply = Invoke-VbrHttp $Session ([uri]::new($Session.Origin, '/api/oauth2/token')) POST $Form $CancellationToken 65536 $revision -ApplicationTokenRequest:($method -eq 'Application')
    if ($reply.Status -ne 200) { throw 'VBR.AuthenticationFailed' }
    $document = $null
    try {
        # Never bind a token response string to ConvertFrom-Json or a PowerShell
        # function: module logging may record that parameter's plaintext value.
        $document = [Text.Json.JsonDocument]::Parse([ReadOnlyMemory[byte]]::new([byte[]]$reply.Bytes))
        $root = $document.RootElement
        if ($root.ValueKind -ne [Text.Json.JsonValueKind]::Object) { throw 'VBR.InvalidAuthenticationResponse' }
        $names = [collections.generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($property in $root.EnumerateObject()) { if (-not $names.Add($property.Name)) { throw 'VBR.InvalidAuthenticationResponse' } }
        $access = $root.GetProperty('access_token'); $type = $root.GetProperty('token_type'); $expiry = $root.GetProperty('expires_in')
        if ($access.ValueKind -ne [Text.Json.JsonValueKind]::String -or -not $access.GetString() -or
            $type.ValueKind -ne [Text.Json.JsonValueKind]::String -or $type.GetString() -ine 'bearer' -or
            $expiry.ValueKind -ne [Text.Json.JsonValueKind]::Number) { throw 'VBR.InvalidAuthenticationResponse' }
        $seconds = $expiry.GetDouble()
        if ([double]::IsNaN($seconds) -or [double]::IsInfinity($seconds) -or $seconds -lt 1 -or $seconds -gt 86400) { throw 'VBR.InvalidAuthenticationResponse' }
        $refresh = $null
        if ($method -ne 'Application') {
            $refreshElement = $root.GetProperty('refresh_token')
            if ($refreshElement.ValueKind -ne [Text.Json.JsonValueKind]::String -or -not $refreshElement.GetString()) { throw 'VBR.InvalidAuthenticationResponse' }
            $refresh = $refreshElement.GetString()
        }
        $Session.AccessToken = $access.GetString(); $Session.RefreshToken = $refresh
        $Session.ExpiresOn = [DateTimeOffset]::UtcNow.AddSeconds($seconds)
    } catch { throw 'VBR.InvalidAuthenticationResponse' }
    finally {
        if ($document) { $document.Dispose() }
        if ($reply.Bytes) { [Array]::Clear($reply.Bytes, 0, $reply.Bytes.Length) }
        $refresh = $null
    }
    # The token is not evidence of endpoint access. Publish only after revalidation.
}

function Renew-VbrToken {
    param($Session, [System.Threading.CancellationToken] $CancellationToken)
    $Session.AccessMode = 'Unvalidated'; $Session.AccessValidation = 'Unavailable'
    $Session.AccessValidatedAt = $null; $Session.RoleValidation = 'Unavailable'
    $Session.RoleSource = $null; $Session.AssignedRoles = @(); $Session.MatchedIdentityId = $null
    $Session.AccessGeneration = [guid]::NewGuid().ToString()
    $Session.AdminOperationAccess = @{}
    $Session.AdminOperationValidatedAt = @{}
    Clear-VbrCache
    if ($script:VbrSession -and $script:VbrSession.Generation -eq $Session.Generation) { Set-VbrMaesterState }
    if ($Session.AuthenticationMethod -eq 'Application') {
        Set-VbrToken $Session $null $CancellationToken
    } else {
        Set-VbrToken $Session @{ grant_type = 'refresh_token'; refresh_token = $Session.RefreshToken } $CancellationToken
    }
}

function Get-VbrConnectionInventory {
    # Fixed private read: never use the public request gate, cache, or renewal path.
    param($Session, [System.Threading.CancellationToken]$CancellationToken)
    $operation = if ($Session.AuthenticationMethod -eq 'Application') { 'ViewAllApplications' } else { 'ViewAllUsers' }
    $path = if ($operation -eq 'ViewAllApplications') { '/api/v1/security/applications' } else { '/api/v1/security/users' }
    $revision = if ($operation -eq 'ViewAllApplications') { '1.3-rev3' } else { '1.3-rev2' }
    $definition = $script:VbrOperations[$operation]; $adapters = $script:VbrAdapterCommands[$operation]
    if (-not $definition -or -not $adapters -or $definition.Method -cne 'GET' -or $definition.Path -cne $path -or
        $definition.Revision -cne $revision -or $definition.Adapter -cne 'SkipLimit' -or
        $definition.RequestAdapter -cne 'SkipLimit' -or $definition.IdentityField -cne 'id' -or
        $definition.MaximumRecords -ne 1000 -or -not $definition.Paged) { throw 'VBR.InvalidEndpointCatalog' }
    $items = [collections.generic.List[object]]::new()
    $ids = [collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $progress = [collections.generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $state = $null; $total = -1; $bytes = 0; $complete = $false
    for ($page = 0; $page -lt 6; $page++) {
        $CancellationToken.ThrowIfCancellationRequested()
        $parameters = & $adapters.Request @{} $state
        if ($parameters.limit -ne 200 -or $parameters.skip -ne $(if ($null -eq $state) { 0 } else { $state })) { throw 'VBR.InvalidPagination' }
        $uri = Resolve-VbrOperationUri $Session $definition $parameters
        $reply = Invoke-VbrHttp $Session $uri GET $null $CancellationToken 4194304 $revision
        if ($reply.Status -in @(403,404)) {
            if ($page -gt 0) { throw 'VBR.AccessValidationFailed' }
            return [pscustomobject]@{ Status=$reply.Status; Operation=$operation }
        }
        if ($reply.Status -ne 200) { throw 'VBR.AccessValidationFailed' }
        try {
            $bytes += $reply.Bytes.Length
            if ($bytes -gt 33554432) { throw 'VBR.CollectionLimit' }
            $payload = ConvertFrom-VbrJson ([Text.Encoding]::UTF8.GetString($reply.Bytes))
            $converted = & $adapters.Response $payload $definition $state
            if (@($converted.Data).Count -gt 200) { throw 'VBR.InvalidPagination' }
            if ($converted.Done -isnot [bool] -or $converted.Total -isnot [ValueType] -or
                $converted.Total -is [bool] -or $converted.Total -lt 0 -or $converted.Total % 1 -ne 0 -or
                ($total -ge 0 -and $total -ne $converted.Total)) { throw 'VBR.InvalidPagination' }
            $total = $converted.Total
            foreach ($item in $converted.Data) {
                $id = if (Test-VbrGuid $item.id) { ([guid]$item.id).ToString('D') } else { [string]$item.id }
                if (-not $id -or -not $ids.Add($id)) { throw 'VBR.DuplicateIdentity' }
                if ($items.Count -lt 1000) { $items.Add($item) }
            }
            $complete = $converted.Done
            if ($complete -or $total -gt 1000) { break }
            $next = ConvertTo-Json -InputObject $converted.NextState -Depth 8 -Compress
            if ($null -eq $converted.NextState -or $next.Length -gt 1024 -or -not $progress.Add($next)) { throw 'VBR.NonProgressingPagination' }
            $state = $converted.NextState
        } finally { if ($reply.Bytes) { [Array]::Clear($reply.Bytes, 0, $reply.Bytes.Length) } }
    }
    if (-not $complete -or $total -gt 1000) { return [pscustomobject]@{ Status=200; Operation=$operation; Complete=$false } }
    $kind = if ($operation -eq 'ViewAllUsers') { 'Users' } else { 'Applications' }
    $review = Test-VbrIdentityInventory -Items $items.ToArray() -Kind $kind -AcquiredAt ([DateTimeOffset]::UtcNow)
    $matches = [collections.generic.List[object]]::new()
    for ($index = 0; $index -lt $items.Count; $index++) {
        $raw = $items[$index]
        $candidate = if ($kind -eq 'Users') {
            $raw.type -cnotin @('InternalGroup','ExternalGroup') -and $raw.name -is [string] -and
                [StringComparer]::OrdinalIgnoreCase.Equals($raw.name, $Session.Principal)
        } else {
            $raw.clientId -is [string] -and [StringComparer]::Ordinal.Equals($raw.clientId, $Session.Principal)
        }
        if ($candidate) { $matches.Add($review.Measured.Items[$index]) }
    }
    $match = $null
    if ($matches.Count -eq 1 -and -not $matches[0].Invalid -and -not $matches[0].Duplicate) { $match = $matches[0] }
    return [pscustomobject]@{ Status=200; Operation=$operation; Complete=$true; Match=$match }
}

function Update-VbrAccessValidation {
    # Identity-inventory GET access is a capability category, not proof of effective administrator role.
    param($Session, [System.Threading.CancellationToken] $CancellationToken)
    $Session.AccessMode = 'Unvalidated'; $Session.AccessValidation = 'Unavailable'
    $Session.AccessValidatedAt = $null; $Session.RoleValidation = 'Unavailable'
    $Session.RoleSource = $null; $Session.AssignedRoles = @(); $Session.MatchedIdentityId = $null
    $Session.AccessGeneration = [guid]::NewGuid().ToString()
    $Session.AdminOperationAccess = @{}
    $Session.AdminOperationValidatedAt = @{}
    $Session.SupportsApiRevision3 = ($Session.ApiRevision -eq '1.3-rev3')
    Clear-VbrCache
    if ($Session.Profile -eq 'OperationalReader') {
        if (Test-VbrGuid $Session.ServerIdentity) { throw 'VBR.ServerIdentityUnconfirmed' }
        $Session.AccessMode = 'OperationalReader'; $Session.AccessValidation = 'ExplicitReaderRestriction'
        return
    }
    try {
        $inventory = Get-VbrConnectionInventory $Session $CancellationToken
        $Session.RoleSource = $inventory.Operation
        if ($inventory.Status -in @(403,404)) {
            if ($Session.Profile -eq 'ComprehensiveAdministrator') { throw 'VBR.PermissionDenied' }
            $Session.AccessMode = 'OperationalReader'
            $Session.AccessValidation = if ($inventory.Status -eq 403) { 'IdentityInventoryDenied' } else { 'IdentityInventoryUnavailable' }
            $Session.RoleValidation = 'AssumedReader'
            $Session.AdminOperationAccess[$inventory.Operation] = if ($inventory.Status -eq 403) { 'ReadDenied' } else { 'ReadUnavailable' }
            $Session.AdminOperationValidatedAt[$inventory.Operation] = [DateTimeOffset]::UtcNow
        } else {
            $Session.AccessMode = 'ComprehensiveAdministrator'; $Session.AccessValidation = 'IdentityInventoryReadValidated'
            $Session.AdminOperationAccess[$inventory.Operation] = 'ReadValidated'
            $Session.AdminOperationValidatedAt[$inventory.Operation] = [DateTimeOffset]::UtcNow
            $Session.RoleValidation = if ($inventory.Complete) { 'Unavailable' } else { 'InventoryIncomplete' }
            if ($inventory.Match) {
                $Session.MatchedIdentityId = $inventory.Match.Id
                $Session.AssignedRoles = @($inventory.Match.Roles | ForEach-Object { [pscustomobject]@{ Id=$_.Id; Name=$_.Name } })
                $Session.RoleValidation = 'DirectAssignmentMatched'
            }
        }
        $Session.AccessValidatedAt = [DateTimeOffset]::UtcNow
        # A first-time assumed reader does not need another administrator-only probe.
        # A previously recorded installation ID must still be confirmed on renewal.
        if ($inventory.Status -in @(403,404) -and -not (Test-VbrGuid $Session.ServerIdentity)) { return }
        $definition = $script:VbrOperations['GetServerInfo']
        if (-not $definition -or $definition.Method -cne 'GET' -or $definition.Path -cne '/api/v1/serverInfo' -or
            $definition.Revision -cne '1.3-rev2') { throw 'VBR.InvalidEndpointCatalog' }
        $reply = Invoke-VbrHttp $Session (Resolve-VbrOperationUri $Session $definition @{}) GET $null $CancellationToken 4194304 $definition.Revision
        if ($reply.Status -in @(403,404)) {
            $Session.AdminOperationAccess.GetServerInfo = if ($reply.Status -eq 403) { 'ReadDenied' } else { 'ReadUnavailable' }
            $Session.AdminOperationValidatedAt.GetServerInfo = [DateTimeOffset]::UtcNow
            if (Test-VbrGuid $Session.ServerIdentity) { throw 'VBR.ServerIdentityUnconfirmed' }
            return
        }
        if ($reply.Status -ne 200) { throw 'VBR.AccessValidationFailed' }
        try {
            $info = ConvertFrom-VbrJson ([Text.Encoding]::UTF8.GetString($reply.Bytes))
            $null = ConvertFrom-VbrSingleton $info $definition 0
            if (-not (Test-VbrGuid $info.vbrId)) { throw 'VBR.MissingServerIdentity' }
            $identity = ([guid]$info.vbrId).ToString('D')
            if ((Test-VbrGuid $Session.ServerIdentity) -and $Session.ServerIdentity -ine $identity) { throw 'VBR.ServerIdentityChanged' }
            $build = $null
            if ($info.buildVersion -isnot [string] -or -not [version]::TryParse($info.buildVersion, [ref]$build)) { throw 'VBR.InvalidServerBuild' }
            $Session.ServerIdentity = $identity
            if (Test-VbrSafeServerName $info.name) { $Session.ServerName = $info.name }
            if ($build -ge [version]'13.2.0.193') { $Session.SupportsApiRevision3 = $true }
            $Session.AdminOperationAccess.GetServerInfo = 'ReadValidated'
            $Session.AdminOperationValidatedAt.GetServerInfo = [DateTimeOffset]::UtcNow
        } finally { if ($reply.Bytes) { [Array]::Clear($reply.Bytes, 0, $reply.Bytes.Length) } }
    } catch {
        $Session.AccessMode = 'Unvalidated'; $Session.AccessValidation = 'Unavailable'
        $Session.AccessValidatedAt = $null; $Session.RoleValidation = 'Unavailable'
        $Session.RoleSource = $null; $Session.AssignedRoles = @(); $Session.MatchedIdentityId = $null
        $Session.AdminOperationAccess = @{}; $Session.AdminOperationValidatedAt = @{}
        Clear-VbrCache
        if ($script:VbrSession -and $script:VbrSession.Generation -eq $Session.Generation) { Set-VbrMaesterState }
        throw
    }
}

function Update-VbrConnection {
    [CmdletBinding()]
    param()
    if (-not $script:VbrSession) { throw 'VBR.NotConnected' }
    if ($script:VbrSession.Busy) { throw 'VBR.ConcurrentRequestUnsupported' }
    $deadline = [System.Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds(30))
    try {
        $session = $script:VbrSession
        $session.AccessMode = 'Unvalidated'; Clear-VbrCache
        Renew-VbrToken $session $deadline.Token
        Update-VbrAccessValidation $session $deadline.Token
        if ($session.AccessMode -eq 'OperationalReader') {
            $null = Invoke-VbrRestRequest -OperationId GetAllJobs -TimeoutSeconds 30 -CancellationToken $deadline.Token
        }
    }
    catch {
        $script:VbrSession.AccessMode = 'Unvalidated'; $script:VbrSession.AccessValidation = 'Unavailable'
        $script:VbrSession.AccessValidatedAt = $null; $script:VbrSession.RoleValidation = 'Unavailable'
        $script:VbrSession.RoleSource = $null; $script:VbrSession.AssignedRoles = @(); $script:VbrSession.MatchedIdentityId = $null
        $script:VbrSession.AdminOperationAccess = @{}; $script:VbrSession.AdminOperationValidatedAt = @{}
        Clear-VbrCache; Set-VbrMaesterState; throw 'VBR.RenewalFailed'
    }
    finally { $deadline.Dispose() }
    Set-VbrMaesterState
}

function Resolve-VbrOperationUri {
    param($Session, $Definition, [hashtable] $Parameters)
    $path = [string]$Definition.Path; $query = [System.Collections.Generic.List[string]]::new()
    foreach ($name in $Parameters.Keys) {
        if (-not $Definition.Parameters.Contains($name)) { throw 'VBR.InvalidParameter' }
        $rule = $Definition.Parameters[$name]; $value = $Parameters[$name]
        switch ($rule.Type) {
            Guid {
                $parsed = [guid]::Empty
                if (-not [guid]::TryParse([string]$value, [ref]$parsed) -or $parsed -eq [guid]::Empty) { throw 'VBR.InvalidParameter' }
                $encoded = $parsed.ToString('D')
            }
            Integer {
                if ($value -isnot [int] -or $value -lt $rule.Minimum -or $value -gt $rule.Maximum) { throw 'VBR.InvalidParameter' }
                $encoded = $value.ToString([System.Globalization.CultureInfo]::InvariantCulture)
            }
            String {
                if ($value -isnot [string] -or $value.Length -gt $rule.MaximumLength -or
                    -not [regex]::IsMatch($value, $rule.Pattern, [Text.RegularExpressions.RegexOptions]::CultureInvariant, [TimeSpan]::FromMilliseconds(100)) -or
                    ($rule.AllowedValues -and $value -cnotin $rule.AllowedValues) -or $value -in @('.', '..')) { throw 'VBR.InvalidParameter' }
                $encoded = [uri]::EscapeDataString($value)
            }
            Boolean {
                if ($value -isnot [bool]) { throw 'VBR.InvalidParameter' }
                $encoded = $value.ToString().ToLowerInvariant()
            }
            default { throw 'VBR.InvalidParameterContract' }
        }
        if ($rule.Location -eq 'Path') { $path = $path.Replace("{$name}", $encoded) }
        elseif ($rule.Location -eq 'Query') { $query.Add("$name=$encoded") }
        else { throw 'VBR.InvalidParameterContract' }
    }
    if ($path -notmatch '^/api/v1/[A-Za-z0-9/-]+$' -or $path.Contains('//')) { throw 'VBR.InvalidPath' }
    $suffix = if ($query.Count) { '?' + (($query | Sort-Object) -join '&') } else { '' }
    [uri]::new($Session.Origin, $path + $suffix)
}

function Invoke-VbrRestRequest {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $OperationId, [hashtable] $Parameters = @{},
          [switch] $BypassCache, [ValidateRange(1,300)][int] $TimeoutSeconds = 60,
          [System.Threading.CancellationToken] $CancellationToken = [System.Threading.CancellationToken]::None)
    if (-not $script:VbrSession) { throw 'VBR.NotConnected' }
    if (-not $script:VbrOperations.ContainsKey($OperationId)) { throw 'VBR.UnregisteredOperation' }
    $session = $script:VbrSession; $definition = $script:VbrOperations[$OperationId]
    $adapters = $script:VbrAdapterCommands[$OperationId]
    if (-not $adapters) { throw 'VBR.UnregisteredAdapter' }
    if ($session.AccessMode -ceq 'Unvalidated') { throw 'VBR.AccessValidationFailed' }
    if ($definition.AdminOnly -and -not ($session.AccessMode -ceq 'ComprehensiveAdministrator' -or
        ($session.AccessMode -ceq 'OperationalReader' -and $session.AccessValidation -cin @('IdentityInventoryDenied','IdentityInventoryUnavailable') -and $session.Profile -ceq 'Auto'))) { throw 'VBR.AdminProfileRequired' }
    if ($definition.Revision -ceq '1.3-rev3' -and ($session.SupportsApiRevision3 -isnot [bool] -or $session.SupportsApiRevision3 -ne $true)) { throw 'VBR.ApiRevisionUnsupported' }
    if ($session.Busy) { throw 'VBR.ConcurrentRequestUnsupported' }
    $session.Busy = $true
    $deadline = [System.Threading.CancellationTokenSource]::CreateLinkedTokenSource($CancellationToken)
    $deadline.CancelAfter([TimeSpan]::FromSeconds($TimeoutSeconds))
    try {
        $uri = Resolve-VbrOperationUri $session $definition $Parameters
        $acquired = [DateTimeOffset]::UtcNow
        $refreshed = $false
        if ($session.ExpiresOn -lt $acquired.AddSeconds(30)) {
            $session.AccessMode = 'Unvalidated'; Clear-VbrCache
            Renew-VbrToken $session $deadline.Token
            Update-VbrAccessValidation $session $deadline.Token
            Set-VbrMaesterState
            if ($definition.AdminOnly -and ($session.AccessMode -ceq 'Unvalidated' -or $session.AccessValidation -ceq 'ExplicitReaderRestriction')) { throw 'VBR.AdminProfileRequired' }
            if ($definition.Revision -ceq '1.3-rev3' -and $session.SupportsApiRevision3 -ne $true) { throw 'VBR.ApiRevisionUnsupported' }
            $refreshed = $true
        }
        # Only the live wrapper's stack may use a scope; direct native invocations are uncached.
        $scope = $script:VbrScope
        if ($scope -and (-not ((Get-PSCallStack).Command -contains 'Invoke-VbrScopedAssessment') -or
            $scope.Generation -ne $session.Generation)) { $scope = $null }
        $key = "$($session.Generation)|$($session.AccessGeneration)|$($session.Principal)|$($session.AccessMode)|$($session.ServerIdentity)|$($uri.AbsoluteUri)|$OperationId|$($definition.Version)|$($definition.Adapter)|$($definition.AdapterVersion)|$($definition.RequestAdapter)|$($definition.Revision)|$($definition.Method)|$($definition.Representation)"
        if ($scope -and -not $BypassCache -and $scope.Entries.Contains($key)) {
            $cached = $scope.Entries[$key]
            if ([DateTimeOffset]::UtcNow -lt $cached.ExpiresOn) {
                $result = ConvertFrom-VbrJson $cached.Json; $result.CacheHit = $true
                return [pscustomobject]$result
            }
            $scope.Bytes -= $cached.Size; $scope.Entries.Remove($key)
        }
        if ($BypassCache -and $scope -and $scope.Entries.Contains($key)) {
            $scope.Bytes -= $scope.Entries[$key].Size; $scope.Entries.Remove($key)
        }
        $pageState = $null; $total = -1; $aggregateBytes = 0
        $items = [System.Collections.Generic.List[object]]::new()
        $ids = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $progress = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        for ($page = 0; $page -lt 1024; $page++) {
            $deadline.Token.ThrowIfCancellationRequested()
            $pageParameters = & $adapters.Request $Parameters $pageState
            $uri = Resolve-VbrOperationUri $session $definition $pageParameters
            $attempt = 0
            while ($true) {
                $reply = Invoke-VbrHttp $session $uri GET $null $deadline.Token 4194304 $definition.Revision
                if ($reply.Status -eq 401 -and -not $refreshed) {
                    Clear-VbrCache
                    $session.AccessMode = 'Unvalidated'
                    Renew-VbrToken $session $deadline.Token
                    Update-VbrAccessValidation $session $deadline.Token
                    Set-VbrMaesterState
                    if ($definition.AdminOnly -and ($session.AccessMode -ceq 'Unvalidated' -or $session.AccessValidation -ceq 'ExplicitReaderRestriction')) { throw 'VBR.AdminProfileRequired' }
                    if ($definition.Revision -ceq '1.3-rev3' -and $session.SupportsApiRevision3 -ne $true) { throw 'VBR.ApiRevisionUnsupported' }
                    # Do not mix pages collected under different authorization generations.
                    if ($page -gt 0) { throw 'VBR.AuthorizationChangedDuringCollection' }
                    $acquired = [DateTimeOffset]::UtcNow
                    $cacheUri = Resolve-VbrOperationUri $session $definition $Parameters
                    $key = "$($session.Generation)|$($session.AccessGeneration)|$($session.Principal)|$($session.AccessMode)|$($session.ServerIdentity)|$($cacheUri.AbsoluteUri)|$OperationId|$($definition.Version)|$($definition.Adapter)|$($definition.AdapterVersion)|$($definition.RequestAdapter)|$($definition.Revision)|$($definition.Method)|$($definition.Representation)"
                    $refreshed = $true; continue
                }
                if ($reply.Status -eq 403) {
                    if ($definition.AdminOnly -and $session.Profile -ceq 'Auto') {
                        if (-not $session.AdminOperationAccess) { $session.AdminOperationAccess = @{} }
                        $session.AdminOperationAccess[$OperationId] = 'ReadDenied'
                        if (-not $session.AdminOperationValidatedAt) { $session.AdminOperationValidatedAt = @{} }
                        $session.AdminOperationValidatedAt[$OperationId] = [DateTimeOffset]::UtcNow
                        Set-VbrMaesterState
                        throw 'VBR.AdminOperationDenied'
                    }
                    throw 'VBR.PermissionDenied'
                }
                if ($reply.Status -in @(429, 500, 502, 503, 504) -and $attempt -lt 2) {
                    $delay = [Math]::Max([Math]::Pow(2, $attempt), $reply.RetrySeconds)
                    if ($delay -gt $TimeoutSeconds) { throw 'VBR.RetryDeadlineExceeded' }
                    [System.Threading.Tasks.Task]::Delay([TimeSpan]::FromSeconds($delay), $deadline.Token).GetAwaiter().GetResult()
                    $attempt++; continue
                }
                if ($reply.Status -lt 200 -or $reply.Status -ge 300) { throw "VBR.HttpStatus.$($reply.Status)" }
                break
            }
            $aggregateBytes += $reply.Bytes.Length
            if ($aggregateBytes -gt 33554432) { throw 'VBR.CollectionLimit' }
            $payload = switch ($definition.Representation) {
                Json { ConvertFrom-VbrJson ([System.Text.Encoding]::UTF8.GetString($reply.Bytes)) }
                Text { [System.Text.Encoding]::UTF8.GetString($reply.Bytes) }
                Binary { ,$reply.Bytes }
            }
            $converted = & $adapters.Response $payload $definition $pageState
            if ($converted.Done -isnot [bool] -or $converted.Total -isnot [ValueType] -or $converted.Total -is [bool] -or
                $converted.Total -lt 0 -or $converted.Total % 1 -ne 0) { throw 'VBR.InvalidAdapterResult' }
            $maximumRecords = if ($definition.Contains('MaximumRecords')) { $definition.MaximumRecords } else { 100000 }
            if ($converted.Total -gt $maximumRecords) { throw 'VBR.CollectionLimit' }
            if ($total -ge 0 -and $total -ne $converted.Total) { throw 'VBR.ChangingCollection' }
            $total = $converted.Total
            if ($definition.Paged) {
                foreach ($item in $converted.Data) {
                    $id = [string]$item[$definition.IdentityField]
                    if (-not $id -or -not $ids.Add($id)) { throw 'VBR.DuplicateIdentity' }
                    $items.Add($item)
                }
            }
            if ($converted.Done) {
                if ($definition.Paged -and $items.Count -ne $total) { throw 'VBR.IncompletePagination' }
                break
            }
            $next = ConvertTo-Json -InputObject $converted.NextState -Depth 8 -Compress
            if (-not $definition.Paged -or $null -eq $converted.NextState -or $next.Length -gt 1024 -or
                -not $progress.Add($next)) { throw 'VBR.NonProgressingPagination' }
            $pageState = $converted.NextState
        }
        if (-not $converted.Done) { throw 'VBR.PageLimit' }
        if ($definition.AdminOnly) {
            if (-not $session.AdminOperationAccess) { $session.AdminOperationAccess = @{} }
            $session.AdminOperationAccess[$OperationId] = 'ReadValidated'
            if (-not $session.AdminOperationValidatedAt) { $session.AdminOperationValidatedAt = @{} }
            $session.AdminOperationValidatedAt[$OperationId] = [DateTimeOffset]::UtcNow
            Set-VbrMaesterState
        }
        $result = [ordered]@{
            Data = $(if ($definition.Paged) { ,$items.ToArray() } else { $converted.Data })
            Complete = $true; OperationId = $OperationId; ApiRevision = $definition.Revision
            AcquiredAt = $acquired.ToString('o'); CompletedAt = [DateTimeOffset]::UtcNow.ToString('o')
            Profile = $session.Profile; AccessMode = $session.AccessMode; Principal = $session.Principal; ServerIdentity = $session.ServerIdentity
            VerificationStatus = $definition.VerificationStatus; CacheHit = $false
            ResponseBytes = $aggregateBytes
        }
        if ($scope -and $definition.TtlSeconds -gt 0 -and $definition.Representation -eq 'Json') {
            $json = ConvertTo-Json -InputObject $result -Depth 64 -Compress
            $size = [System.Text.Encoding]::UTF8.GetByteCount($json)
            if ($size -le 33554432) {
                while ($scope.Entries.Count -ge 128 -or $scope.Bytes + $size -gt 33554432) {
                    $oldest = $scope.Entries.Keys | Select-Object -First 1
                    $scope.Bytes -= $scope.Entries[$oldest].Size; $scope.Entries.Remove($oldest)
                }
                $scope.Entries[$key] = @{ Json = $json; Size = $size; ExpiresOn = $acquired.AddSeconds($definition.TtlSeconds) }
                $scope.Bytes += $size
            }
        }
        [pscustomobject]$result
    } catch {
        Clear-VbrCache
        $message = $_.Exception.Message
        if ($message -match '^VBR\.[A-Za-z0-9.]+$') { throw $message }
        throw 'VBR.RequestFailed'
    } finally { $deadline.Dispose(); $session.Busy = $false }
}

function Invoke-VbrScopedAssessment {
    [CmdletBinding()]
    param([string[]] $TestId = @('MP.VBR.*'), [object[]] $Config,
          [string] $OutputFolder, [switch] $PassThru)
    if (-not $script:VbrSession) { throw 'VBR.NotConnected' }
    if ($script:VbrScope) { throw 'VBR.NestedAssessmentUnsupported' }
    if ($script:VbrInventoryActive) { throw 'VBR.InventoryInProgress' }
    $warning = Get-VbrTransportSecurityWarning $script:VbrSession.TransportSecurity
    if ($warning) { Write-Warning $warning }
    $script:VbrScope = @{ Id = [guid]::NewGuid().ToString(); Generation = $script:VbrSession.Generation
        Entries = [ordered]@{}; Bytes = 0 }
    try {
        $existingReports = @()
        if ($OutputFolder -and (Test-Path -LiteralPath $OutputFolder)) {
            $existingReports = @(Get-ChildItem -LiteralPath $OutputFolder -Filter '*.html' -File | Select-Object -ExpandProperty FullName)
        }
        $arguments = @{ Pack = 'VBR'; SkipBuiltIn = $true; TestId = $TestId; NonInteractive = $true
            DisableTelemetry = $true; SkipVersionCheck = $true; PassThru = $PassThru }
        if ($PSBoundParameters.ContainsKey('Config')) { $arguments.Config = $Config }
        if ($OutputFolder) { $arguments.OutputFolder = $OutputFolder }
        $result = Invoke-Maester @arguments
        if ($OutputFolder -and (Test-Path -LiteralPath $OutputFolder)) {
            foreach ($report in Get-ChildItem -LiteralPath $OutputFolder -Filter 'TestResults-*.html' -File) {
                if ($report.FullName -notin $existingReports) {
                    try { Set-VbrReportProductIcon -Path $report.FullName }
                    catch { Write-Warning 'VBR product icon could not be applied. The completed assessment results and native report are retained unchanged.' }
                    try { Set-VbrReportAttachmentTheme -Path $report.FullName }
                    catch { Write-Warning 'VBR inventory theme could not be applied. Assessment results are unchanged.' }
                }
            }
        }
        $result
    } finally { Clear-VbrCache; $script:VbrScope = $null }
}
