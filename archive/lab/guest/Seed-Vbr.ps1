# Functions only. This module is intended solely for the owned, temporary lab guest.
function Assert-MpvbrSeedOwner {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$RunId)
    if ($RunId -notmatch '^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12})$' -or
        $env:COMPUTERNAME -notmatch '^mpvbr-s') { throw 'Seed owner validation failed.' }
    try {
        $owner = Get-Content -LiteralPath 'C:\mpvbrlab\owner.json' -Raw -ErrorAction Stop |
            ConvertFrom-Json -ErrorAction Stop
        if ($owner.RunId -cne $RunId -or $owner.Purpose -cne 'Vbr') { throw 'owner mismatch' }
    } catch { throw 'Seed owner validation failed.' }
}

function Assert-MpvbrSeedDeadline {
    param([Parameter(Mandatory)][datetime]$DeadlineUtc)
    if ([datetime]::UtcNow -ge $DeadlineUtc.ToUniversalTime()) { throw 'Seed deadline exceeded.' }
}

function Get-MpvbrSdkService {
    param([Parameter(Mandatory)][ValidateSet('VeeamBackupSvc','VeeamBackupRESTSvc','VeeamBackupUpdateSvc','VeeamUpdaterSvc')][string]$Name)
    Get-Service -Name $Name -ErrorAction Stop
}

function Wait-MpvbrSdkServices {
    param([Parameter(Mandatory)][string]$RunId,[Parameter(Mandatory)][datetime]$DeadlineUtc)
    Assert-MpvbrSeedOwner -RunId $RunId
    Assert-MpvbrSeedDeadline -DeadlineUtc $DeadlineUtc
    $end=[datetime]::UtcNow.AddMinutes(10)
    if ($DeadlineUtc.ToUniversalTime() -lt $end) { $end=$DeadlineUtc.ToUniversalTime() }
    foreach ($name in @('VeeamBackupSvc','VeeamBackupRESTSvc','VeeamBackupUpdateSvc','VeeamUpdaterSvc')) {
        $service=$null
        try {
            $remaining=$end-[datetime]::UtcNow
            if ($remaining -le [timespan]::Zero) { throw 'Lab.SdkServiceReadinessDeadline' }
            $service=Get-MpvbrSdkService -Name $name
            if ($service.StartType -eq 'Disabled') { throw 'Lab.SdkRequiredServiceDisabled' }
            if ($service.Status -eq 'Stopped') { $service.Start() }
            $service.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Running,$remaining)
        } finally { if ($service) { $service.Dispose() } }
    }
}

function Get-MpvbrLabProperty {
    param([Parameter(Mandatory)]$Object, [Parameter(Mandatory)][string]$Name)
    $property = $Object.PSObject.Properties[$Name]
    if ($null -eq $property -or $null -eq $property.Value -or
        ($property.Value -is [string] -and [string]::IsNullOrWhiteSpace($property.Value))) {
        throw ('Required schema field missing: {0}.' -f $Name)
    }
    return $property.Value
}

function Assert-MpvbrBackupSession {
    param([Parameter(Mandatory)]$Session,[Parameter(Mandatory)][guid]$ExpectedJobId,[Parameter(Mandatory)][datetime]$StartedUtc)
    if ([string]$Session.JobId -ine $ExpectedJobId.ToString() -or
        $Session.CreationTime -isnot [datetime] -or $Session.CreationTime.ToUniversalTime() -lt $StartedUtc.AddSeconds(-2)) {
        throw 'Lab.AgentBackupSessionUnverified'
    }
    if ([string]$Session.State -cne 'Stopped' -or [string]$Session.Result -cne 'Success') { throw 'Lab.AgentBackupSessionFailed' }
}

function Assert-MpvbrLabOrigin {
    param([Parameter(Mandatory)][string]$Origin)
    $guestOrigins = @(('https://' + $env:COMPUTERNAME + ':443'),('https://' + $env:COMPUTERNAME + ':9419'))
    if ($Origin -notmatch '^https://localhost:(?:443|9419)$' -and $guestOrigins -inotcontains $Origin) {
        throw 'Lab.RestOriginOutsideOwnedGuest'
    }
    if ($env:COMPUTERNAME -notmatch '^mpvbr-s[a-f0-9]{8}$') { throw 'Lab.RestOriginOutsideOwnedGuest' }
}

function Assert-MpvbrSdkPeer {
    param([Parameter(Mandatory)][Net.IPAddress]$Address)
    if ($Address.IsIPv4MappedToIPv6) { $Address=$Address.MapToIPv4() }
    if ($Address.ToString() -notin @('10.64.30.4','127.0.0.1','::1')) { throw 'Lab.SdkTlsEndpointMismatch' }
}

function Assert-MpvbrSdkTls {
    param([Parameter(Mandatory)][string]$Hostname,
          [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedCertificateSha256)
    if ($Hostname -ine $env:COMPUTERNAME -or $Hostname -notmatch '^mpvbr-s[a-f0-9]{8}$') { throw 'Lab.SdkTlsEndpointMismatch' }
    $tcp = [Net.Sockets.TcpClient]::new(); $ssl=$null; $certificate=$null
    try {
        # Direct loopback socket; authenticate using the real SAN hostname below.
        $tcp.ConnectAsync('127.0.0.1',443).WaitAsync([timespan]::FromSeconds(10)).GetAwaiter().GetResult()
        Assert-MpvbrSdkPeer -Address $tcp.Client.RemoteEndPoint.Address
        # No validation callback: SslStream performs ordinary OS trust and SAN validation.
        $ssl = [Net.Security.SslStream]::new($tcp.GetStream(),$false)
        $ssl.AuthenticateAsClientAsync($Hostname).WaitAsync([timespan]::FromSeconds(30)).GetAwaiter().GetResult()
        if (-not $ssl.IsAuthenticated) { throw 'Lab.SdkTlsUnauthenticated' }
        $certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new($ssl.RemoteCertificate)
        $actual = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($certificate.RawData)).ToLowerInvariant()
        if ($actual -cne $ExpectedCertificateSha256) { throw 'Lab.SdkTlsCertificatePinMismatch' }
    } finally {
        if ($certificate) { $certificate.Dispose() }; if ($ssl) { $ssl.Dispose() }; $tcp.Dispose()
    }
}

function Assert-MpvbrSdkCertificate {
    param([Parameter(Mandatory)][Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
          [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedSha256,
          [Parameter(Mandatory)][string]$ExpectedHostname,
          [switch]$AllowPinnedVeeamAuthority)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $actual = ([BitConverter]::ToString($sha.ComputeHash($Certificate.RawData))).Replace('-','').ToLowerInvariant() }
    finally { $sha.Dispose() }
    if ($actual -cne $ExpectedSha256 -or -not $Certificate.HasPrivateKey -or
        $Certificate.Subject -cne $Certificate.Issuer -or
        $Certificate.NotBefore.ToUniversalTime() -gt [datetime]::UtcNow -or
        $Certificate.NotAfter.ToUniversalTime() -le [datetime]::UtcNow) { throw 'Lab.SdkCertificateIdentityMismatch' }
    $san = @($Certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' })
    if ($san.Count -ne 1) { throw 'Lab.SdkCertificateHostnameMismatch' }
    $dns = [Security.Cryptography.X509Certificates.X509SubjectAlternativeNameExtension]::new($san[0].RawData,$san[0].Critical)
    if (@($dns.EnumerateDnsNames()) -inotcontains $ExpectedHostname) { throw 'Lab.SdkCertificateHostnameMismatch' }
    $constraints = @($Certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' })
    if ($constraints.Count -gt 1) { throw 'Lab.SdkCertificateNotServerLeaf' }
    if ($constraints.Count -eq 1 -and $constraints[0].CertificateAuthority) {
        $marker = @($Certificate.Extensions | Where-Object { $_.Oid.Value -eq '1.3.6.1.4.1.31023.1.1.9000.2' })
        if (-not $AllowPinnedVeeamAuthority -or -not $constraints[0].Critical -or
            -not $constraints[0].HasPathLengthConstraint -or $constraints[0].PathLengthConstraint -ne 0 -or
            $marker.Count -ne 1) { throw 'Lab.SdkCertificateNotServerLeaf' }
        $markerReader = [System.Formats.Asn1.AsnReader]::new([ReadOnlyMemory[byte]]::new($marker[0].RawData),[System.Formats.Asn1.AsnEncodingRules]::DER)
        if ($markerReader.ReadCharacterString([System.Formats.Asn1.UniversalTagNumber]::UTF8String) -cne 'Veeam Backup Server Certificate' -or $markerReader.HasData) {
            throw 'Lab.SdkCertificateNotVeeamAuthority'
        }
    }
    $eku = @($Certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' })
    if ($eku.Count -ne 1 -or @($eku[0].EnhancedKeyUsages | ForEach-Object { $_.Value }) -notcontains '1.3.6.1.5.5.7.3.1') { throw 'Lab.SdkCertificateNotServerLeaf' }
    if ($AllowPinnedVeeamAuthority -and @($eku[0].EnhancedKeyUsages).Count -ne 1) { throw 'Lab.SdkCertificateNotServerLeaf' }
    $reader = [System.Formats.Asn1.AsnReader]::new([ReadOnlyMemory[byte]]::new($Certificate.RawData),[System.Formats.Asn1.AsnEncodingRules]::DER)
    $sequence = $reader.ReadSequence()
    $tbs = $sequence.ReadEncodedValue().ToArray()
    $algorithm = $sequence.ReadSequence().ReadObjectIdentifier()
    $unused = 0; $signature = $sequence.ReadBitString([ref]$unused)
    if ($reader.HasData -or $sequence.HasData -or $unused -ne 0) { throw 'Lab.SdkCertificateSignatureInvalid' }
    $digest = switch ($algorithm) {
        '1.2.840.113549.1.1.11' { [Security.Cryptography.HashAlgorithmName]::SHA256 }
        '1.2.840.113549.1.1.12' { [Security.Cryptography.HashAlgorithmName]::SHA384 }
        '1.2.840.113549.1.1.13' { [Security.Cryptography.HashAlgorithmName]::SHA512 }
        default { throw 'Lab.SdkCertificateSignatureUnsupported' }
    }
    $key = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Certificate)
    try {
        if (-not $key -or -not $key.VerifyData($tbs,$signature,$digest,[Security.Cryptography.RSASignaturePadding]::Pkcs1)) { throw 'Lab.SdkCertificateSignatureInvalid' }
    } finally { if ($key) { $key.Dispose() } }
}

function Initialize-MpvbrSdkTrust {
    param([Parameter(Mandatory)][string]$RunId,
          [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedCertificateSha256)
    Assert-MpvbrSeedOwner -RunId $RunId
    $hostname = 'mpvbr-s' + $RunId.Replace('-','').Substring(0,8)
    if ($env:COMPUTERNAME -ine $hostname) { throw 'Lab.SdkCertificateOwnerMismatch' }
    $matches = @(Get-ChildItem Cert:\LocalMachine\My | Where-Object {
        $sha=[Security.Cryptography.SHA256]::Create()
        try { ([BitConverter]::ToString($sha.ComputeHash($_.RawData))).Replace('-','').ToLowerInvariant() -ceq $ExpectedCertificateSha256 }
        finally { $sha.Dispose() }
    })
    if ($matches.Count -ne 1) { throw 'Lab.SdkBootstrapCertificateMissing' }
    $certificate = $matches[0]
    Assert-MpvbrSdkCertificate -Certificate $certificate -ExpectedSha256 $ExpectedCertificateSha256 -ExpectedHostname $hostname -AllowPinnedVeeamAuthority
    $store = [Security.Cryptography.X509Certificates.X509Store]::new('Root','LocalMachine')
    $public = [Security.Cryptography.X509Certificates.X509Certificate2]::new($certificate.RawData)
    $added = $false
    try {
        $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
        $existing = @($store.Certificates | Where-Object { $_.Thumbprint -ceq $certificate.Thumbprint })
        if (-not $existing.Count) { $store.Add($public); $added=$true }
        Assert-MpvbrSdkTls -Hostname $hostname -ExpectedCertificateSha256 $ExpectedCertificateSha256
        @{ RunId=$RunId; CertificateSha256=$ExpectedCertificateSha256; Thumbprint=$certificate.Thumbprint; Hostname=$hostname; Retention='Explicitly user-approved self-signed trust on owned guest; Veeam CA path length 0, serverAuth only' } |
            ConvertTo-Json | Set-Content C:\mpvbrlab\sdk-trust.json -Encoding UTF8
    } catch {
        if ($added) { $store.Remove($public) }
        $cause=$_.Exception.GetBaseException();$message=[string]$cause.Message
        if ($message.Length -gt 2048) { $message=$message.Substring(0,2048) }
        @{ Type=$cause.GetType().FullName; Message=$message; Line=$_.InvocationInfo.ScriptLineNumber } |
            ConvertTo-Json | Set-Content C:\mpvbrstage\sdk-bootstrap-failure.json -Encoding UTF8 -ErrorAction SilentlyContinue
        throw 'Lab.SdkBootstrapTrustedProbeFailed'
    } finally {
        $public.Dispose(); $store.Close(); $store.Dispose()
    }
}

function Invoke-MpvbrLabRest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Net.Http.HttpClient]$Client,
        [Parameter(Mandatory)][string]$Origin,
        [Parameter(Mandatory)][ValidateSet('GET', 'POST', 'PUT')][string]$Method,
        [Parameter(Mandatory)][string]$Path,
        [string]$Token,
        [string]$Form,
        $Body
    )
    Assert-MpvbrLabOrigin -Origin $Origin
    if ($Path -notmatch '^/api/(?:v1/|oauth2/)[a-zA-Z0-9/?=&._%-]*$' -or
        $Path.Contains('..')) { throw 'REST endpoint outside approved lab scope.' }
    $request = $null
    $response = $null
    try {
        $request = [System.Net.Http.HttpRequestMessage]::new(
            [System.Net.Http.HttpMethod]::new($Method), [uri]($Origin + $Path))
        $request.Headers.TryAddWithoutValidation('x-api-version', '1.3-rev2') | Out-Null
        if ($Token) { $request.Headers.Authorization = [System.Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer', $Token) }
        if ($PSBoundParameters.ContainsKey('Form')) {
            $request.Content = [System.Net.Http.StringContent]::new($Form, [System.Text.Encoding]::UTF8, 'application/x-www-form-urlencoded')
        } elseif ($PSBoundParameters.ContainsKey('Body')) {
            $json = ConvertTo-Json -InputObject $Body -Depth 16 -Compress -ErrorAction Stop
            $request.Content = [System.Net.Http.StringContent]::new($json, [System.Text.Encoding]::UTF8, 'application/json')
        }
        $response = $Client.SendAsync($request).GetAwaiter().GetResult()
        if (-not $response.IsSuccessStatusCode) {
            throw ('Lab REST request failed with HTTP {0}.' -f [int]$response.StatusCode)
        }
        $text = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        if ([string]::IsNullOrWhiteSpace($text)) { return $null }
        return ConvertFrom-Json -InputObject $text -ErrorAction Stop
    } catch {
        # HttpClient exceptions and response bodies may contain URLs or credentials.
        throw 'Lab REST request failed; no response body or request details are exposed.'
    } finally {
        if ($null -ne $response) { $response.Dispose() }
        if ($null -ne $request) { $request.Dispose() }
    }
}

function Get-MpvbrLabRestPageItems {
    param([Parameter(Mandatory)]$Response)
    $field = $Response.PSObject.Properties['data']
    if ($null -eq $field) { throw 'REST page data is missing.' }
    $data = $field.Value
    if ($data -isnot [array]) { throw 'REST page data is not an array.' }
    return $data
}

function Get-MpvbrLabRestCollection {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Net.Http.HttpClient]$Client,
        [Parameter(Mandatory)][string]$Origin,
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Token,
        [Parameter(Mandatory)][datetime]$DeadlineUtc
    )
    $items = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    for ($page = 0; $page -lt 256; $page++) {
        Assert-MpvbrSeedDeadline -DeadlineUtc $DeadlineUtc
        $separator = if ($Path.Contains('?')) { '&' } else { '?' }
        $response = Invoke-MpvbrLabRest -Client $Client -Origin $Origin -Method GET `
            -Path ('{0}{1}skip={2}&limit=100' -f $Path, $separator, ($page * 100)) -Token $Token
        $batch = @(Get-MpvbrLabRestPageItems -Response $response)
        $pagination = Get-MpvbrLabProperty -Object $response -Name 'pagination'
        $total = Get-MpvbrLabProperty -Object $pagination -Name 'total'
        if ($total -isnot [int] -and $total -isnot [long]) { throw 'REST pagination total is invalid.' }
        if ($total -lt 0 -or $total -gt 25600 -or $batch.Count -gt 100) { throw 'REST pagination bound exceeded.' }
        foreach ($item in $batch) {
            $id = [string](Get-MpvbrLabProperty -Object $item -Name 'id')
            $guid = [guid]::Empty
            if (-not [guid]::TryParse($id, [ref]$guid) -or -not $seen.Add($id)) {
                throw 'REST pagination contains invalid or duplicate IDs.'
            }
            $items.Add($item)
        }
        if ($items.Count -ge $total) {
            if ($items.Count -ne $total) { throw 'REST pagination total changed.' }
            return $items.ToArray()
        }
        if ($batch.Count -eq 0) { throw 'REST pagination ended before total.' }
    }
    throw 'REST pagination exceeded 256 pages.'
}

function New-MpvbrLabRestClient {
    $handler = [System.Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect = $false
    $handler.UseProxy = $false
    # OS trust only; no custom ServerCertificateValidationCallback or certificate bypass.
    $client = [System.Net.Http.HttpClient]::new($handler, $true)
    $client.Timeout = [timespan]::FromSeconds(30)
    return $client
}

function Assert-MpvbrLabApiTls {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Net.Http.HttpClient]$Client,
        [Parameter(Mandatory)][string]$Origin
    )
    Assert-MpvbrLabOrigin -Origin $Origin
    $request = $null
    $response = $null
    $probeStage = 'Send'; $status = $null
    try {
        $request = [System.Net.Http.HttpRequestMessage]::new(
            [System.Net.Http.HttpMethod]::Get, [uri]($Origin + '/api/v1/jobs?skip=0&limit=1'))
        $request.Headers.TryAddWithoutValidation('x-api-version', '1.3-rev2') | Out-Null
        # TLS and the known API route must respond before any password is sent.
        $response = $Client.SendAsync($request).GetAwaiter().GetResult()
        $status = [int]$response.StatusCode; $probeStage = 'Challenge'
        if ([int]$response.StatusCode -ne 401) { throw 'Unauthenticated API probe was not challenged.' }
        $probeStage = 'Revision'
        if ($response.Headers.Contains('x-api-version') -and
            '1.3-rev2' -notin @($response.Headers.GetValues('x-api-version'))) {
            throw 'API version challenge header contradicts the requested revision.'
        }
    } catch {
        # This request is credential-free; retain bounded transport metadata only.
        $cause = $_.Exception
        while ($cause.InnerException) { $cause = $cause.InnerException }
        $message = [string]$cause.Message
        if ($message.Length -gt 2048) { $message=$message.Substring(0,2048) }
        @{ Stage=$probeStage; HttpStatus=$status; Type=$cause.GetType().FullName; Message=$message } |
            ConvertTo-Json | Set-Content C:\mpvbrstage\api-tls-probe.json -Encoding UTF8 -ErrorAction SilentlyContinue
        throw 'Trusted unauthenticated localhost API probe failed.'
    } finally {
        if ($null -ne $response) { $response.Dispose() }
        if ($null -ne $request) { $request.Dispose() }
    }
}

function New-MpvbrLabCertificate {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$RunId)
    $friendlyName = 'mpvbr-rest-{0}' -f $RunId
    $existing = @(Get-ChildItem -Path Cert:\LocalMachine\My -ErrorAction Stop |
        Where-Object { $_.FriendlyName -ceq $friendlyName })
    if ($existing.Count -gt 1) { throw 'Ambiguous lab REST certificate.' }
    if ($existing.Count -eq 0) {
        $rootName = 'mpvbr-ca-{0}' -f $RunId
        $roots = @(Get-ChildItem -Path Cert:\LocalMachine\My -ErrorAction Stop |
            Where-Object { $_.FriendlyName -ceq $rootName })
        if ($roots.Count -gt 1) { throw 'Ambiguous lab CA certificate.' }
        if ($roots.Count -eq 0) {
            $root = New-SelfSignedCertificate -Type Custom -Subject ('CN={0}' -f $rootName) `
                -FriendlyName $rootName -CertStoreLocation 'Cert:\LocalMachine\My' `
                -KeyExportPolicy NonExportable -KeyUsage CertSign,CRLSign `
                -TextExtension @('2.5.29.19={critical}{text}CA=true&pathlength=0') `
                -NotAfter ([datetime]::UtcNow.AddDays(30)) -ErrorAction Stop
        } else { $root = $roots[0] }
        if (-not $root.HasPrivateKey) { throw 'Lab CA private key missing.' }
        $leaf = New-SelfSignedCertificate -Type SSLServerAuthentication `
            -Subject ('CN={0}' -f $env:COMPUTERNAME) -DnsName @('localhost', $env:COMPUTERNAME) `
            -Signer $root -FriendlyName $friendlyName -CertStoreLocation 'Cert:\LocalMachine\My' `
            -KeyExportPolicy NonExportable -KeyUsage DigitalSignature,KeyEncipherment `
            -NotAfter ([datetime]::UtcNow.AddDays(14)) -ErrorAction Stop
    } else { $leaf = $existing[0] }
    if (-not $leaf.HasPrivateKey) { throw 'Lab REST private key missing.' }
    $ca = @(Get-ChildItem -Path Cert:\LocalMachine\My -ErrorAction Stop |
        Where-Object { $_.FriendlyName -ceq ('mpvbr-ca-{0}' -f $RunId) })
    if ($ca.Count -ne 1) { throw 'Lab CA certificate missing.' }
    $publicPath = 'C:\mpvbrlab\rest-ca.cer'
    Export-Certificate -Cert $ca[0] -FilePath $publicPath -Force -ErrorAction Stop | Out-Null
    Import-Certificate -FilePath $publicPath -CertStoreLocation 'Cert:\LocalMachine\Root' -ErrorAction Stop | Out-Null
    $storeCertificates = @(Get-VBRBackupServerCertificate -FromStore -ErrorAction Stop |
        Where-Object { $_.FriendlyName -ceq $friendlyName })
    if ($storeCertificates.Count -ne 1) { throw 'VBR REST certificate not found in store.' }
    Add-VBRBackupServerCertificate -Certificate $storeCertificates[0] -ErrorAction Stop | Out-Null
}

function Get-MpvbrLabRestSession {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Net.Http.HttpClient]$Client,
        [Parameter(Mandatory)][string]$ServerPassword
    )
    foreach ($origin in @(('https://' + $env:COMPUTERNAME + ':9419'),('https://' + $env:COMPUTERNAME + ':443'),'https://localhost:443','https://localhost:9419')) {
        try {
            Assert-MpvbrLabApiTls -Client $Client -Origin $origin
            # The password is submitted only after a strict-TLS API challenge.
            $form = 'grant_type=password&username={0}&password={1}' -f `
                [uri]::EscapeDataString(('{0}\opvbradmin' -f $env:COMPUTERNAME)),
                [uri]::EscapeDataString($ServerPassword)
            $auth = Invoke-MpvbrLabRest -Client $Client -Origin $origin -Method POST `
                -Path '/api/oauth2/token' -Form $form
            $token = [string](Get-MpvbrLabProperty -Object $auth -Name 'access_token')
            $null = Invoke-MpvbrLabRest -Client $Client -Origin $origin -Method GET `
                -Path '/api/v1/jobs?skip=0&limit=1' -Token $token
            return [pscustomobject]@{ Origin = $origin; Token = $token }
        } catch {
            # Port fallback is permitted only after a fresh strict-TLS + API check.
        }
    }
    throw 'No trusted localhost VBR REST API is available.'
}

function Add-MpvbrLabLocalRole {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][ValidateSet('BackupAdmin', 'BackupViewer')][string]$Role)
    $identity = '{0}\{1}' -f $env:COMPUTERNAME, $Name
    $roles = @(Get-VBRUserRoleAssignment -ErrorAction Stop |
        Where-Object { $_.Name -ieq $identity })
    if ($roles.Count -gt 0) {
        if ($roles.Count -ne 1 -or [string]$roles[0].Role -ine $Role) { throw 'Unexpected existing VBR role assignment.' }
        return
    }
    Add-VBRUserRoleAssignment -Name $identity -Role $Role -ErrorAction Stop | Out-Null
}

function Ensure-MpvbrLabLocalAccount {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('vbrsvc','vbrread',IgnoreCase=$false)][string]$Name,
        [Parameter(Mandatory)][string]$Password,
        [Parameter(Mandatory)][string]$RunId
    )
    Assert-MpvbrSeedOwner -RunId $RunId
    $journalPath = 'C:\mpvbrlab\accounts.json'
    $journal = if (Test-Path -LiteralPath $journalPath -PathType Leaf) {
        Get-Content -LiteralPath $journalPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    } else { [pscustomobject]@{ RunId = $RunId; Accounts = @() } }
    if ($journal.RunId -cne $RunId) { throw 'Account journal owner mismatch.' }
    $prior = @($journal.Accounts | Where-Object { $_.Name -ceq $Name })
    $current = Get-LocalUser -Name $Name -ErrorAction SilentlyContinue
    $existingOwned = $null -ne $current
    if ($null -ne $current) {
        if ($prior.Count -ne 1 -or [string]$current.SID -cne [string]$prior[0].SID) {
            throw 'Existing local account is not owned by this run.'
        }
    } else {
        if ($prior.Count -ne 0) { throw 'Journaled account is missing.' }
        $secret = ConvertTo-SecureString -String $Password -AsPlainText -Force
        $current = New-LocalUser -Name $Name -Password $secret -AccountNeverExpires `
            -PasswordNeverExpires -Description ('mpvbr run {0}' -f $RunId) -ErrorAction Stop
        # Journal the SID immediately; an unjournaled account must never be adopted on retry.
        $journal.Accounts = @($journal.Accounts) + @([pscustomobject]@{ Name = $Name; SID = [string]$current.SID })
        $journal | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $journalPath -Encoding UTF8 -ErrorAction Stop
    }
    $admins = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop |
        Where-Object { [string]$_.SID -ceq [string]$current.SID })
    if ($admins.Count -ne 0) { throw 'Lab-only VBR account must not be a local administrator.' }
    $users = @(Get-LocalGroupMember -Group 'Users' -ErrorAction Stop |
        Where-Object { [string]$_.SID -ceq [string]$current.SID })
    if ($users.Count -eq 0) { Add-LocalGroupMember -Group 'Users' -Member $Name -ErrorAction Stop }
    if ($existingOwned) {
        Set-LocalUser -Name $Name -Password (ConvertTo-SecureString $Password -AsPlainText -Force) -ErrorAction Stop
    }
    return $current
}

function Set-MpvbrLabServiceAccountMode {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Net.Http.HttpClient]$Client,
        [Parameter(Mandatory)][string]$Origin,
        [Parameter(Mandatory)][string]$Token,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][datetime]$DeadlineUtc
    )
    $identity = '{0}\{1}' -f $env:COMPUTERNAME, $Name
    $users = @(Get-MpvbrLabRestCollection -Client $Client -Origin $Origin -Token $Token `
        -Path '/api/v1/security/users' -DeadlineUtc $DeadlineUtc)
    $matches = @($users | Where-Object { $_.name -ieq $identity })
    if ($matches.Count -ne 1) { throw 'VBR security user identity is ambiguous or missing.' }
    $id = [string](Get-MpvbrLabProperty -Object $matches[0] -Name 'id')
    $guid = [guid]::Empty
    if (-not [guid]::TryParse($id, [ref]$guid)) { throw 'VBR security user ID is invalid.' }
    Assert-MpvbrSeedDeadline -DeadlineUtc $DeadlineUtc
    $null = Invoke-MpvbrLabRest -Client $Client -Origin $Origin -Token $Token -Method POST `
        -Path ('/api/v1/security/users/{0}/changeServiceAccountMode' -f $guid) `
        -Body @{ isServiceAccountEnable = $true }
}

function Get-MpvbrLabBackupEvidence {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Net.Http.HttpClient]$Client,
        [Parameter(Mandatory)][string]$Origin,
        [Parameter(Mandatory)][string]$Token,
        [Parameter(Mandatory)][string]$JobName,
        [Parameter(Mandatory)][datetime]$DeadlineUtc
    )
    $jobs = @(Get-MpvbrLabRestCollection -Client $Client -Origin $Origin -Token $Token `
        -Path '/api/v1/jobs' -DeadlineUtc $DeadlineUtc)
    $found = @($jobs | Where-Object { $_.name -ceq $JobName })
    if ($found.Count -ne 1) { throw 'Exact lab backup job not found.' }
    $jobId = [string](Get-MpvbrLabProperty -Object $found[0] -Name 'id')
    $job = Invoke-MpvbrLabRest -Client $Client -Origin $Origin -Token $Token -Method GET `
        -Path ('/api/v1/jobs/{0}' -f $jobId)
    if ([string](Get-MpvbrLabProperty -Object $job -Name 'id') -ine $jobId -or
        [string](Get-MpvbrLabProperty -Object $job -Name 'name') -cne $JobName -or
        [string](Get-MpvbrLabProperty -Object $job -Name 'type') -cne 'WindowsAgentBackup') {
        throw 'Job detail does not match the Windows agent job.'
    }
    $storage = Get-MpvbrLabProperty -Object $job -Name 'storage'
    $policy = Get-MpvbrLabProperty -Object $storage -Name 'retentionPolicy'
    $unit = [string](Get-MpvbrLabProperty -Object $policy -Name 'type')
    if ($unit -cnotin @('RestorePoints', 'Days')) { throw 'Unknown retention unit in live job schema.' }
    $backups = @(Get-MpvbrLabRestCollection -Client $Client -Origin $Origin -Token $Token `
        -Path '/api/v1/backups' -DeadlineUtc $DeadlineUtc)
    $mine = @($backups | Where-Object { [string]$_.jobId -ieq $jobId })
    if ($mine.Count -eq 0) { throw 'No backup exists for the exact lab job.' }
    $objects = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $backupIds = [System.Collections.Generic.List[string]]::new()
    foreach ($backup in $mine) {
        $backupId = [string](Get-MpvbrLabProperty -Object $backup -Name 'id')
        $backupIds.Add($backupId)
        $entries = @(Get-MpvbrLabRestCollection -Client $Client -Origin $Origin -Token $Token `
            -Path ('/api/v1/backups/{0}/objects' -f $backupId) -DeadlineUtc $DeadlineUtc)
        foreach ($entry in $entries) {
            $objectId = [string](Get-MpvbrLabProperty -Object $entry -Name 'id')
            $null = $objects.Add($objectId)
        }
    }
    if ($objects.Count -eq 0) { throw 'No actual backup object IDs exist yet.' }
    return [pscustomobject]@{
        JobId = $jobId
        JobType = 'WindowsAgentBackup'
        RetentionUnit = $unit
        BackupIds = @($backupIds.ToArray())
        BackupObjectIds = @($objects | ForEach-Object { [string]$_ })
    }
}

function Get-MpvbrLabGuid {
    param([Parameter(Mandatory)]$Object,[Parameter(Mandatory)][string]$Name)
    $value = Get-MpvbrLabProperty -Object $Object -Name $Name
    $parsed = [guid]::Empty
    if (-not [guid]::TryParse([string]$value,[ref]$parsed) -or $parsed -eq [guid]::Empty) {
        throw ('Lab.AgentCredentialInvalid{0}' -f $Name)
    }
    return $parsed
}

function Get-MpvbrLabAgentJournal {
    param([Parameter(Mandatory)][string]$RunId,[Parameter(Mandatory)][string]$Username,
          [Parameter(Mandatory)][string]$AgentIp)
    $path = 'C:\mpvbrlab\agent-credential.json'
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    try {
        $journal = Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        if ($journal -isnot [pscustomobject] -or
            [string](Get-MpvbrLabProperty $journal 'RunId') -cne $RunId -or
            [string](Get-MpvbrLabProperty $journal 'Username') -cne $Username -or
            [string](Get-MpvbrLabProperty $journal 'AgentIp') -cne $AgentIp -or
            [string](Get-MpvbrLabProperty $journal 'AdoptionProof') -cnotin @('Created','MarkedOrphan','GroupBinding') -or
            $null -eq $journal.PSObject.Properties['ProtectionGroupId']) { throw 'Invalid journal schema.' }
        $null = Get-MpvbrLabGuid $journal 'CredentialId'
        if ($null -ne $journal.ProtectionGroupId) { $null = Get-MpvbrLabGuid $journal 'ProtectionGroupId' }
        return $journal
    } catch { throw 'Lab.AgentCredentialJournalInvalid' }
}

function Save-MpvbrLabAgentJournal {
    param([Parameter(Mandatory)]$Journal)
    Assert-MpvbrSeedOwner -RunId ([string](Get-MpvbrLabProperty $Journal 'RunId'))
    $path = 'C:\mpvbrlab\agent-credential.json'
    $temporary = $path + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    try {
        ConvertTo-Json -InputObject $Journal -Depth 5 -ErrorAction Stop |
            Set-Content -LiteralPath $temporary -Encoding UTF8 -ErrorAction Stop
        Move-Item -LiteralPath $temporary -Destination $path -Force -ErrorAction Stop
    } finally {
        Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue
    }
}

function Assert-MpvbrLabAgentGroupBinding {
    param([Parameter(Mandatory)]$Group,[Parameter(Mandatory)][string]$GroupName,
          [Parameter(Mandatory)][guid]$CredentialId,[Parameter(Mandatory)][string]$Username,
          [Parameter(Mandatory)][string]$AgentIp)
    if ([string](Get-MpvbrLabProperty $Group 'Name') -cne $GroupName) { throw 'Lab.AgentGroupNameMismatch' }
    $groupId = Get-MpvbrLabGuid $Group 'Id'
    $container = Get-MpvbrLabProperty $Group 'Container'
    $entries = @(Get-MpvbrLabProperty $container 'CustomCredentials')
    if ($entries.Count -ne 1 -or
        [string](Get-MpvbrLabProperty $entries[0] 'HostName') -cne $AgentIp) {
        throw 'Lab.AgentGroupBindingMismatch'
    }
    $attached = Get-MpvbrLabProperty $entries[0] 'Credentials'
    if ((Get-MpvbrLabGuid $attached 'Id') -ne $CredentialId -or
        [string](Get-MpvbrLabProperty $attached 'Username') -ine $Username) {
        throw 'Lab.AgentGroupBindingMismatch'
    }
    return $groupId
}

function Get-MpvbrLabAgentCredential {
    param([Parameter(Mandatory)][string]$RunId,[Parameter(Mandatory)][string]$AgentHostName,
          [Parameter(Mandatory)][string]$AgentIp,[Parameter(Mandatory)][string]$Password,
          [Parameter(Mandatory)][string]$GroupName,$Group)
    Assert-MpvbrSeedOwner -RunId $RunId
    $expectedHost = 'mpvbr-a' + $RunId.Replace('-','').Substring(0,8).ToLowerInvariant()
    if ($AgentHostName -cne $expectedHost -or $AgentIp -cne '10.64.30.5' -or
        $GroupName -cne ('mpvbr-' + $RunId.Replace('-','').Substring(0,8).ToLowerInvariant() + '-pg')) {
        throw 'Lab.AgentCredentialTargetMismatch'
    }
    $setter = Get-Command Set-VBRCredentials -ErrorAction Stop
    if ($null -eq $setter.Parameters['Credential'] -or
        $null -eq $setter.Parameters['Password'] -or
        $setter.Parameters['Password'].ParameterType -ne [string]) {
        throw 'Lab.AgentCredentialSetterSchemaUnsupported'
    }
    $username = $AgentHostName + '\opagent'
    $description = 'mpvbr run ' + $RunId
    $journal = Get-MpvbrLabAgentJournal -RunId $RunId -Username $username -AgentIp $AgentIp
    $matches = @(Get-VBRCredentials -ErrorAction Stop | Where-Object { [string]$_.Username -ieq $username })
    if ($matches.Count -gt 1) { throw 'Lab.AgentCredentialAmbiguous' }
    $selected = if ($matches.Count -eq 1) { $matches[0] } else { $null }
    $credentialId = if ($null -ne $selected) { Get-MpvbrLabGuid $selected 'Id' } else { $null }
    if ($journal) {
        if ($null -eq $selected -or $credentialId -ne (Get-MpvbrLabGuid $journal 'CredentialId')) {
            throw 'Lab.AgentCredentialJournalMismatch'
        }
    } elseif ($selected) {
        # An old unjournaled record can only be adopted via its exact group reference,
        # or via the full-run marker left by Add-VBRCredentials before journal creation.
        $proof = if ($null -ne $Group) { 'GroupBinding' } elseif (
            [string](Get-MpvbrLabProperty $selected 'Description') -ceq $description) { 'MarkedOrphan' }
        else { throw 'Lab.AgentCredentialUnowned' }
        if ($null -ne $Group) {
            $null = Assert-MpvbrLabAgentGroupBinding -Group $Group -GroupName $GroupName `
                -CredentialId $credentialId -Username $username -AgentIp $AgentIp
        }
        $journal = [pscustomobject]@{ RunId=$RunId; CredentialId=$credentialId.ToString(); Username=$username
            AgentIp=$AgentIp; ProtectionGroupId=$null; AdoptionProof=$proof }
        Save-MpvbrLabAgentJournal -Journal $journal
    } else {
        if ($null -ne $Group) { throw 'Lab.AgentGroupWithoutCredential' }
        $newCredential = [pscredential]::new($username,(ConvertTo-SecureString $Password -AsPlainText -Force))
        $selected = Add-VBRCredentials -Credential $newCredential -Type Windows -Description $description -ErrorAction Stop
        $credentialId = Get-MpvbrLabGuid $selected 'Id'
        if ([string](Get-MpvbrLabProperty $selected 'Username') -ine $username -or
            [string](Get-MpvbrLabProperty $selected 'Description') -cne $description) {
            throw 'Lab.AgentCredentialCreatedMismatch'
        }
        $journal = [pscustomobject]@{ RunId=$RunId; CredentialId=$credentialId.ToString(); Username=$username
            AgentIp=$AgentIp; ProtectionGroupId=$null; AdoptionProof='Created' }
        Save-MpvbrLabAgentJournal -Journal $journal
    }
    if ($null -ne $journal.ProtectionGroupId -and $null -eq $Group) { throw 'Lab.AgentGroupMissing' }
    if ($null -ne $Group) {
        $groupId = Assert-MpvbrLabAgentGroupBinding -Group $Group -GroupName $GroupName `
            -CredentialId $credentialId -Username $username -AgentIp $AgentIp
        if ($null -ne $journal.ProtectionGroupId -and $groupId -ne (Get-MpvbrLabGuid $journal 'ProtectionGroupId')) {
            throw 'Lab.AgentGroupJournalMismatch'
        }
        if ($null -eq $journal.ProtectionGroupId) {
            $journal.ProtectionGroupId = $groupId.ToString()
            Save-MpvbrLabAgentJournal -Journal $journal
        }
    }
    # Do not rename, replace or delete: SDK references must retain this exact ID.
    Set-VBRCredentials -Credential $selected -Password $Password -ErrorAction Stop | Out-Null
    $after = @(Get-VBRCredentials -ErrorAction Stop | Where-Object { [string]$_.Username -ieq $username })
    if ($after.Count -ne 1 -or (Get-MpvbrLabGuid $after[0] 'Id') -ne $credentialId) {
        throw 'Lab.AgentCredentialChangedDuringRotation'
    }
    return $after[0]
}

function Bind-MpvbrLabAgentGroupJournal {
    param([Parameter(Mandatory)][string]$RunId,[Parameter(Mandatory)][string]$AgentHostName,
          [Parameter(Mandatory)][string]$AgentIp,[Parameter(Mandatory)][string]$GroupName,
          [Parameter(Mandatory)]$Group,[Parameter(Mandatory)]$Credential)
    Assert-MpvbrSeedOwner -RunId $RunId
    $username = $AgentHostName + '\opagent'
    $journal = Get-MpvbrLabAgentJournal -RunId $RunId -Username $username -AgentIp $AgentIp
    if ($null -eq $journal -or $AgentHostName -cne ('mpvbr-a' + $RunId.Replace('-','').Substring(0,8).ToLowerInvariant()) -or
        $AgentIp -cne '10.64.30.5' -or $GroupName -cne ('mpvbr-' + $RunId.Replace('-','').Substring(0,8).ToLowerInvariant() + '-pg') -or
        (Get-MpvbrLabGuid $Credential 'Id') -ne (Get-MpvbrLabGuid $journal 'CredentialId') -or
        [string](Get-MpvbrLabProperty $Credential 'Username') -ine $username) { throw 'Lab.AgentGroupJournalMismatch' }
    $id = Assert-MpvbrLabAgentGroupBinding -Group $Group -GroupName $GroupName `
        -CredentialId (Get-MpvbrLabGuid $journal 'CredentialId') -Username $username -AgentIp $AgentIp
    if ($null -ne $journal.ProtectionGroupId -and $id -ne (Get-MpvbrLabGuid $journal 'ProtectionGroupId')) {
        throw 'Lab.AgentGroupJournalMismatch'
    }
    $journal.ProtectionGroupId = $id.ToString()
    Save-MpvbrLabAgentJournal -Journal $journal
}

function Assert-MpvbrDiscoveredAgent {
    param([Parameter(Mandatory)]$Computer,[Parameter(Mandatory)][datetime]$RescanStartedUtc)
    if (@($Computer.IPAddress) -notcontains '10.64.30.5' -or
        [string]$Computer.State -cne 'Online' -or [string]$Computer.AgentStatus -cne 'Installed' -or
        $Computer.LastConnected -isnot [datetime] -or
        $Computer.LastConnected.ToUniversalTime() -lt $RescanStartedUtc.AddSeconds(-2)) {
        throw 'Lab.AgentRescanNotVerified'
    }
    $null=Get-MpvbrLabGuid -Object $Computer -Name ObjectID
}

function Test-MpvbrAgentControlPort {
    param([Parameter(Mandatory)][ValidateRange(6184,6195)][int]$Port)
    $tcp=[Net.Sockets.TcpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
    try {
        $tcp.ConnectAsync('10.64.30.5',$Port).WaitAsync([timespan]::FromSeconds(3)).GetAwaiter().GetResult()
        return $tcp.Connected
    } catch { return $false }
    finally { $tcp.Dispose() }
}

function Seed-MpvbrLabVbr {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$RunId,
        [Parameter(Mandatory)][string]$AgentHostName,
        [string]$AgentIp = '10.64.30.5',
        [string]$ConfigPath = 'C:\mpvbrstage\credentials.json',
        [string]$SdkCertificateSha256,
        [Parameter(Mandatory)][datetime]$DeadlineUtc
    )
    Assert-MpvbrSeedOwner -RunId $RunId
    if ($PSVersionTable.PSVersion -lt [version]'7.6') { throw 'Lab.SeedPowerShellVersionUnsupported' }
    Assert-MpvbrSeedDeadline -DeadlineUtc $DeadlineUtc
    if (-not $SdkCertificateSha256) { throw 'Lab.SdkBootstrapPinMissing' }
    if ($SdkCertificateSha256 -cnotmatch '^[a-f0-9]{64}$') { throw 'Lab.SdkBootstrapPinInvalid' }
    if ($AgentHostName -cne ('mpvbr-a' + $RunId.Replace('-','').Substring(0,8).ToLowerInvariant()) -or $AgentIp -cne '10.64.30.5' -or
        -not (Test-Path -LiteralPath $ConfigPath -PathType Leaf) -or
        -not (Test-Path -LiteralPath 'R:\VbrRepo' -PathType Container)) {
        throw 'Seed inputs or owned data repository are missing.'
    }
    $client = $null
    try {
        $config = Get-Content -LiteralPath $ConfigPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        $server = Get-MpvbrLabProperty -Object $config -Name 'server'
        $agent = Get-MpvbrLabProperty -Object $config -Name 'agent'
        $vbrService = Get-MpvbrLabProperty -Object $config -Name 'vbrService'
        $vbrReader = Get-MpvbrLabProperty -Object $config -Name 'vbrReader'
        $encryptionPassword = [string](Get-MpvbrLabProperty -Object $config -Name 'encryption')
        $serverPassword = [string]$server
        $agentPassword = [string]$agent
        $servicePassword = [string]$vbrService
        $readerPassword = [string]$vbrReader
        if ($server.PSObject.Properties['username'] -and $server.username -cne 'opvbradmin') {
            throw 'Bootstrap username does not match owned local administrator.'
        }
        $env:PSModulePath = [Environment]::GetEnvironmentVariable('PSModulePath','Machine') + ';' + [Environment]::GetEnvironmentVariable('PSModulePath','User')
        Import-Module Veeam.Backup.PowerShell -ErrorAction Stop
        Wait-MpvbrSdkServices -RunId $RunId -DeadlineUtc $DeadlineUtc
        Initialize-MpvbrSdkTrust -RunId $RunId -ExpectedCertificateSha256 $SdkCertificateSha256
        $sdkCredential = [pscredential]::new(($env:COMPUTERNAME+'\opvbradmin'),(ConvertTo-SecureString $serverPassword -AsPlainText -Force))
        Connect-VBRServer -Server $env:COMPUTERNAME -Port 443 -Credential $sdkCredential -ErrorAction Stop | Out-Null
        Get-VBRUserRoleAssignment -ErrorAction Stop | Out-Null
        Get-VBRSecurityOptions -ErrorAction Stop | Out-Null
        $suffix = $RunId.Replace('-', '').Substring(0, 8).ToLowerInvariant()
        $repositoryName = 'mpvbr-{0}-repo' -f $suffix
        $jobName = 'mpvbr-{0}-job' -f $suffix
        $pgName = 'mpvbr-{0}-pg' -f $suffix

        Assert-MpvbrSeedDeadline -DeadlineUtc $DeadlineUtc
        # Bootstrap role is assigned explicitly before the first REST token request.
        Add-MpvbrLabLocalRole -Name 'opvbradmin' -Role BackupAdmin
        $null = Ensure-MpvbrLabLocalAccount -Name 'vbrsvc' -Password $servicePassword -RunId $RunId
        $null = Ensure-MpvbrLabLocalAccount -Name 'vbrread' -Password $readerPassword -RunId $RunId
        Add-MpvbrLabLocalRole -Name 'vbrsvc' -Role BackupAdmin
        Add-MpvbrLabLocalRole -Name 'vbrread' -Role BackupViewer
        # Retain the exact out-of-band verified self-signed server certificate.
        $client = New-MpvbrLabRestClient
        $session = Get-MpvbrLabRestSession -Client $client -ServerPassword $serverPassword
        Set-MpvbrLabServiceAccountMode -Client $client -Origin $session.Origin -Token $session.Token `
            -Name 'vbrsvc' -DeadlineUtc $DeadlineUtc
        Set-MpvbrLabServiceAccountMode -Client $client -Origin $session.Origin -Token $session.Token `
            -Name 'vbrread' -DeadlineUtc $DeadlineUtc

        Assert-MpvbrSeedDeadline -DeadlineUtc $DeadlineUtc
        $repos = @(Get-VBRBackupRepository -ErrorAction Stop | Where-Object { $_.Name -ceq $repositoryName })
        if ($repos.Count -gt 1) { throw 'Ambiguous lab repository.' }
        if ($repos.Count -eq 0) {
            $localServer = Get-VBRLocalhost -ErrorAction Stop
            $repo = Add-VBRBackupRepository -Name $repositoryName -Server $localServer `
                -Folder 'R:\VbrRepo' -Type WinLocal -ErrorAction Stop
        } else { $repo = $repos[0] }
        if (([string]$repo.Path).TrimEnd('\') -ine 'R:\VbrRepo') { throw 'Repository path does not match owned data disk.' }
        $keys = @(Get-VBREncryptionKey -ErrorAction Stop |
            Where-Object { $_.Description -ceq ('mpvbr-{0}-key' -f $suffix) })
        if ($keys.Count -gt 1) { throw 'Ambiguous lab encryption key.' }
        if ($keys.Count -eq 0) {
            $key = Add-VBREncryptionKey -Password (ConvertTo-SecureString $encryptionPassword -AsPlainText -Force) `
                -Description ('mpvbr-{0}-key' -f $suffix) -ErrorAction Stop
        } else { $key = $keys[0] }
        $groups = @(Get-VBRProtectionGroup -ErrorAction Stop | Where-Object { $_.Name -ceq $pgName })
        if ($groups.Count -gt 1) { throw 'Ambiguous agent protection group.' }
        $existingGroup = if ($groups.Count -eq 1) { $groups[0] } else { $null }
        $windowsCredential = Get-MpvbrLabAgentCredential -RunId $RunId -AgentHostName $AgentHostName `
            -AgentIp $AgentIp -Password $agentPassword -GroupName $pgName -Group $existingGroup
        if ($groups.Count -eq 0) {
            $computer = New-VBRIndividualComputerCustomCredentials -HostName $AgentIp `
                -Credentials $windowsCredential -ErrorAction Stop
            $container = New-VBRIndividualComputerContainer -CustomCredentials @($computer) -ErrorAction Stop
            $group = Add-VBRProtectionGroup -Name $pgName -Container $container -ErrorAction Stop
            Bind-MpvbrLabAgentGroupJournal -RunId $RunId -AgentHostName $AgentHostName `
                -AgentIp $AgentIp -GroupName $pgName -Group $group -Credential $windowsCredential
        } else { $group = $groups[0] }
        Assert-MpvbrSeedDeadline -DeadlineUtc $DeadlineUtc
        $rescanStartedUtc=[datetime]::UtcNow
        Rescan-VBREntity -Entity $group -Wait -ErrorAction Stop | Out-Null
        Assert-MpvbrSeedDeadline -DeadlineUtc $DeadlineUtc
        $discovered=@(Get-VBRDiscoveredComputer -ProtectionGroup $group -ErrorAction Stop | Where-Object { @($_.IPAddress) -contains $AgentIp })
        @{RunId=$RunId;MatchingComputerCount=$discovered.Count;Computers=@($discovered|Select-Object -First 8|ForEach-Object{@{Fields=@($_.PSObject.Properties.Name);ObjectId=[string]$_.ObjectID;ObjectIdType=if($null -ne $_.ObjectID){$_.ObjectID.GetType().FullName}else{$null};IPAddress=@($_.IPAddress);State=[string]$_.State;AgentStatus=[string]$_.AgentStatus;LastConnected=[string]$_.LastConnected;LastConnectedType=if($null -ne $_.LastConnected){$_.LastConnected.GetType().FullName}else{$null}}})} |
            ConvertTo-Json -Depth 6 | Set-Content C:\mpvbrstage\agent-discovery.json -Encoding UTF8
        if ($discovered.Count -ne 1) { throw 'Lab.AgentDiscoveryAmbiguous' }
        Assert-MpvbrDiscoveredAgent -Computer $discovered[0] -RescanStartedUtc $rescanStartedUtc
        $controlPort=$null
        foreach($port in 6184..6195) {
            Assert-MpvbrSeedDeadline -DeadlineUtc $DeadlineUtc
            if(Test-MpvbrAgentControlPort -Port $port){$controlPort=$port;break}
        }
        if(-not $controlPort){throw 'Lab.AgentControlChannelBlocked'}
        @{RunId=$RunId;ObjectId=[string]$discovered[0].ObjectID;State=[string]$discovered[0].State;AgentStatus=[string]$discovered[0].AgentStatus;AgentVersion=[string]$discovered[0].AgentVersion;LastConnectedUtc=$discovered[0].LastConnected.ToUniversalTime().ToString('o');ControlPort=$controlPort} |
            ConvertTo-Json | Set-Content C:\mpvbrstage\agent-readiness.json -Encoding UTF8
        $jobs = @(Get-VBRComputerBackupJob -ErrorAction Stop | Where-Object { $_.Name -ceq $jobName })
        if ($jobs.Count -gt 1) { throw 'Ambiguous lab agent job.' }
        if ($jobs.Count -eq 0) {
            $storage = New-VBRStorageOptions -CompressionLevel Optimal -StorageOptimizationType LocalTarget -EnableEncryption -EncryptionKey $key -ErrorAction Stop
            $daily = New-VBRDailyOptions -Type Everyday -Period '02:00' -ErrorAction Stop
            $schedule = New-VBRServerScheduleOptions -Type Daily -DailyOptions $daily -ErrorAction Stop
            $job = Add-VBRComputerBackupJob -OSPlatform Windows -Type Server -Mode ManagedByBackupServer `
                -Name $jobName -BackupObject $group -BackupType EntireComputer -BackupRepository $repo `
                -RetentionPolicy 14 -StorageOptions $storage -ScheduleOptions $schedule `
                -EnableSchedule -ErrorAction Stop
        } else { $job = $jobs[0] }
        Assert-MpvbrSeedDeadline -DeadlineUtc $DeadlineUtc
        $backupStartedUtc=[datetime]::UtcNow
        Start-VBRComputerBackupJob -Job $job -ErrorAction Stop | Out-Null
        $latest=@(Get-VBRComputerBackupJobSession -Name $jobName -ErrorAction Stop | Sort-Object CreationTime -Descending | Select-Object -First 1)
        if ($latest.Count -ne 1) { throw 'Lab.AgentBackupSessionUnverified' }
        @{RunId=$RunId;JobId=[string]$latest[0].JobId;SessionId=[string]$latest[0].Id;Result=[string]$latest[0].Result;State=[string]$latest[0].State} |
            ConvertTo-Json | Set-Content C:\mpvbrstage\backup-execution.json -Encoding UTF8
        Assert-MpvbrBackupSession -Session $latest[0] -ExpectedJobId $job.Id -StartedUtc $backupStartedUtc
        $configDaily = New-VBRDailyOptions -Type Everyday -Period '03:00' -ErrorAction Stop
        $configSchedule = New-VBRConfigurationBackupScheduleOptions -Type Daily `
            -DailyOptions $configDaily -ErrorAction Stop
        Set-VBRConfigurationBackupJob -Enable -Repository $repo -ScheduleOptions $configSchedule `
            -RestorePointsToKeep 14 -EnableEncryption -EncryptionKey $key -ErrorAction Stop | Out-Null
        Assert-MpvbrSeedDeadline -DeadlineUtc $DeadlineUtc
        Start-VBRConfigurationBackupJob -ErrorAction Stop | Out-Null

        $license = Get-VBRInstalledLicense -ErrorAction Stop
        $instances = Get-VBRInstanceLicenseSummary -License $license -ErrorAction Stop
        if ($null -eq $license -or $null -eq $instances) { throw 'Installed license evidence unavailable.' }
        $licenseFields = @($license.PSObject.Properties.Name | Where-Object {
            $_ -notmatch '(?i)key|serial|password|secret|token|content|data|file'
        })
        $instanceFields = @($instances.PSObject.Properties.Name | Where-Object {
            $_ -notmatch '(?i)key|serial|password|secret|token|content|data|file'
        })
        # Long install/backup operations may outlive the initial 15-minute token.
        $session = Get-MpvbrLabRestSession -Client $client -ServerPassword $serverPassword
        $evidence = Get-MpvbrLabBackupEvidence -Client $client -Origin $session.Origin `
            -Token $session.Token -JobName $jobName -DeadlineUtc $DeadlineUtc
        $repositoryId = [string](Get-MpvbrLabProperty -Object $repo -Name 'Id')
        $parsedRepositoryId = [guid]::Empty
        if (-not [guid]::TryParse($repositoryId, [ref]$parsedRepositoryId)) {
            throw 'Repository ID is invalid.'
        }
        $result = [pscustomobject]@{
            RunId = $RunId
            ServerUri = ($session.Origin + '/')
            JobName = $jobName
            JobId = $evidence.JobId
            JobType = $evidence.JobType
            RepositoryName = $repositoryName
            RepositoryId = $repositoryId
            RetentionUnit = $evidence.RetentionUnit
            BackupIds = $evidence.BackupIds
            BackupObjectIds = $evidence.BackupObjectIds
            LicensePropertyNames = $licenseFields
            InstanceSummaryPropertyNames = $instanceFields
        }
        $result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath 'C:\mpvbrlab\seed.json' `
            -Encoding UTF8 -ErrorAction Stop
        return $result
    } catch {
        # PowerShell and REST failures can include credential arguments or server responses.
        $message = [string]$_.Exception.Message
        if ($config) {
            foreach ($value in $config.PSObject.Properties.Value) {
                if ($value -is [string] -and $value) { $message = $message.Replace($value,'[REDACTED]') }
            }
        }
        $message = [regex]::Replace($message,'(?im)(password|token|secret|licensekey)\s*[:=]\s*[^\r\n]+','$1=[REDACTED]')
        if ($message.Length -gt 4096) { $message = $message.Substring(0,4096) }
        @{ Message=$message; Line=$_.InvocationInfo.ScriptLineNumber; Type=$_.Exception.GetType().FullName } |
            ConvertTo-Json | Set-Content 'C:\mpvbrstage\seed-failure.json' -Encoding UTF8 -ErrorAction SilentlyContinue
        throw 'VBR seed failed; inspect only private, sanitized lab evidence.'
    } finally {
        if ($null -ne $client) { $client.Dispose() }
        if (Get-Command Disconnect-VBRServer -ErrorAction SilentlyContinue) {
            Disconnect-VBRServer -ErrorAction SilentlyContinue | Out-Null
        }
    }
}
