function Connect-VbrRest {
    [CmdletBinding()]
    param($Server, [pscredential] $Credential,
          [ValidateSet('Auto','OperationalReader','ComprehensiveAdministrator')][string] $Profile = 'Auto',
          [switch] $AllowAdministrator, [switch] $SkipCertificateCheck, [switch] $AllowHttp,
          [ValidateSet('Password','Application')][string] $AuthenticationMethod = 'Password',
          [ValidateSet('1.3-rev2','1.3-rev3')][string] $ApiRevision)
    # ValidateSet accepts mixed case; keep legacy restrictions and their metadata consistent.
    $Profile = switch ($Profile) {
        'Auto' { 'Auto' }
        'OperationalReader' { 'OperationalReader' }
        'ComprehensiveAdministrator' { 'ComprehensiveAdministrator' }
    }
    # Reject incompatible choices before prompting or making a network request.
    if ($AuthenticationMethod -eq 'Application' -and $Profile -eq 'ComprehensiveAdministrator') { throw 'VBR.ApplicationAdministratorUnsupported' }
    if (-not $PSBoundParameters.ContainsKey('ApiRevision')) {
        $ApiRevision = if ($AuthenticationMethod -eq 'Application') { '1.3-rev3' } else { '1.3-rev2' }
    }
    if ($AuthenticationMethod -eq 'Application' -and $ApiRevision -ne '1.3-rev3') { throw 'VBR.ApplicationRevisionUnsupported' }
    if ($AllowAdministrator) { Write-Warning 'AllowAdministrator is deprecated and ignored; read access is detected automatically.' }
    if ($null -eq $Server) { $Server = Get-MtSetting -Name 'VBR.Server' }
    $Server = Resolve-VbrServerOrigin $Server -AllowHttp:$AllowHttp
    if ($AuthenticationMethod -eq 'Application' -and $Server.Scheme -ne 'https') { throw 'VBR.ApplicationRequiresHttps' }
    if ($SkipCertificateCheck -and $Server.Scheme -ne 'https') { throw 'VBR.CertificateBypassRequiresHttps' }
    $security = if ($Server.Scheme -eq 'http') { 'Plaintext' } elseif ($SkipCertificateCheck) { 'CertificateUnverified' } else { 'Verified' }
    $warning = Get-VbrTransportSecurityWarning $security
    if ($warning) { Write-Warning $warning }
    if (-not $Credential) {
        $message = if ($AuthenticationMethod -eq 'Application') { 'VBR application client ID and client secret (HTTPS required)' }
                   else { 'Dedicated VBR REST account (never disable human MFA globally)' }
        $Credential = Get-Credential -Message $message
    }
    Disconnect-VbrRest
    $handler = New-VbrHttpClientHandler -SkipCertificateCheck:$SkipCertificateCheck
    $client = [System.Net.Http.HttpClient]::new($handler, $true)
    $client.Timeout = [System.Threading.Timeout]::InfiniteTimeSpan
    $hostName = $Server.IdnHost
    if (-not (Test-VbrSafeServerName $hostName)) { $client.Dispose(); throw 'VBR.InvalidServerOrigin' }
    $label = if ($hostName.Contains(':')) { "[$hostName]:$($Server.Port)" } else { "${hostName}:$($Server.Port)" }
    $session = @{ Origin = $Server; Client = $client; Principal = $Credential.UserName; Profile = $Profile
        AccessMode = 'Unvalidated'; AccessValidation = 'Unavailable'; RoleValidation = 'Unavailable'; AccessValidatedAt = $null
        RoleSource = $null; MatchedIdentityId = $null; AssignedRoles = @()
        AccessGeneration = [guid]::NewGuid().ToString(); AdminOperationAccess = @{}; AdminOperationValidatedAt = @{}
        AuthenticationMethod = $AuthenticationMethod; ApiRevision = $ApiRevision; SupportsApiRevision3 = ($ApiRevision -eq '1.3-rev3')
        ApplicationCredential = $null; ConnectedAt = [DateTimeOffset]::UtcNow
        ServerName = $hostName; EndpointLabel = $label
        Generation = [guid]::NewGuid().ToString(); AccessToken = $null; RefreshToken = $null
        ExpiresOn = [DateTimeOffset]::MinValue; ServerIdentity = ('Origin:' + $Server.AbsoluteUri); Busy = $false
        AllowHttp = ($Server.Scheme -eq 'http' -and $AllowHttp.IsPresent); TransportSecurity = $security }
    $deadline = [System.Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds(30))
    try {
        Initialize-VbrCatalog
        if ($AuthenticationMethod -eq 'Application') {
            # Copy the caller's SecureString; never dispose a caller-owned credential.
            $ownedPassword = $Credential.Password.Copy()
            try { $session.ApplicationCredential = [pscredential]::new($Credential.UserName, $ownedPassword) }
            catch { $ownedPassword.Dispose(); throw }
            $ownedPassword = $null
            Set-VbrToken $session $null $deadline.Token
        } else {
            $password = $Credential.GetNetworkCredential().Password
            Set-VbrToken $session @{ grant_type = 'password'; username = $Credential.UserName; password = $password } $deadline.Token
        }
        $script:VbrSession = $session
        if ($Profile -ne 'OperationalReader') {
            Update-VbrAccessValidation $session $deadline.Token
        } else {
            # Explicit legacy reader restriction: do not send an admin-only probe.
            $session.AccessMode = 'OperationalReader'; $session.AccessValidation = 'ExplicitReaderRestriction'
            $session.AccessValidatedAt = $null
        }
        if ($session.AccessMode -eq 'OperationalReader') {
            $null = Invoke-VbrRestRequest -OperationId GetAllJobs -TimeoutSeconds 30 -CancellationToken $deadline.Token
        }
        if ($session.AccessValidation -ceq 'IdentityInventoryReadValidated') {
            Write-Warning 'Identity inventory read access validated; this identity may have writable Veeam permissions. Direct assignments, if matched, do not verify effective roles or inherited group membership. The pack only reads evidence.'
        }
        Set-VbrMaesterState
    } catch {
        if ($session.AccessToken) {
            $script:VbrSession = $session
            Disconnect-VbrRest
        } else {
            $script:VbrSession = $null; $session.RefreshToken = $null
            if ($session.ApplicationCredential) { $session.ApplicationCredential.Password.Dispose(); $session.ApplicationCredential = $null }
            $client.Dispose(); Clear-VbrCache
        }
        throw 'VBR.ConnectionFailed'
    } finally { $password = $null; $ownedPassword = $null; $Credential = $null; $deadline.Dispose() }
}

function Set-VbrMaesterState {
    # Metadata and bound, non-secret assessment/inventory entry points only. Never expose the
    # HttpClient, credentials, access/refresh tokens, cache, or a general module executor.
    $entryPoint = {
        param([string[]] $TestId = @('MP.VBR.*'), [object[]] $Config, [string] $OutputFolder, [switch] $PassThru)
        Invoke-VbrScopedAssessment @PSBoundParameters
    }
    $inventory = {
        param([string[]]$JobId)
        Get-VbrInventoryData @PSBoundParameters
    }
    $session = $script:VbrSession
    $shortLabel = $session.EndpointLabel
    if ($shortLabel.Length -gt 100) { $shortLabel = $shortLabel.Substring(0, 100) }
    $roleSummary = 'role unknown; effective role unverified'
    if ($session.Profile -ceq 'OperationalReader') { $roleSummary = 'administrator evidence restricted; effective role unverified' }
    elseif ($session.RoleValidation -ceq 'AssumedReader') { $roleSummary = 'assumed reader (not verified Backup Viewer); effective role unverified' }
    elseif ($session.RoleValidation -ceq 'DirectAssignmentMatched') {
        $names = @(Copy-VbrDirectAssignedRoles $session.AssignedRoles | ForEach-Object { $_.Name })
        $summary = $names -join ', '
        if ($summary.Length -gt 120) { $summary = $summary.Substring(0, 120) + '…' }
        $roleSummary = "direct assigned roles: $summary; effective role unverified"
    }
    $display = "$shortLabel | $($session.AuthenticationMethod)/$($session.ApiRevision)/$($session.TransportSecurity) | $roleSummary"
    Set-MtConnectionState -Service VBR.RestApi -Value @{
        Handle = $script:VbrSession.Generation; ExpiresOn = $script:VbrSession.ExpiresOn.UtcDateTime; Assess = $entryPoint
        TransportSecurity = $script:VbrSession.TransportSecurity
        Origin = $session.Origin.AbsoluteUri; ServerName = $session.ServerName; EndpointLabel = $session.EndpointLabel
        VbrId = $(if (Test-VbrGuid $session.ServerIdentity) { $session.ServerIdentity } else { $null })
        AuthenticationMethod = $session.AuthenticationMethod; ApiRevision = $session.ApiRevision
        AutomaticAccessDiscovery = ($session.Profile -ceq 'Auto')
        AdministratorReadsRestricted = ($session.Profile -ceq 'OperationalReader')
        AccessValidation = $session.AccessValidation
        RoleValidation = $session.RoleValidation; RoleSource = $session.RoleSource
        MatchedIdentityId = $session.MatchedIdentityId; AssignedRoles = (Copy-VbrDirectAssignedRoles $session.AssignedRoles)
        AccessValidatedAt = $session.AccessValidatedAt
        AdminOperationAccess = $(if ($session.AdminOperationAccess -is [collections.IDictionary]) { @{} + $session.AdminOperationAccess } else { @{} })
        AdminOperationValidatedAt = $(if ($session.AdminOperationValidatedAt -is [collections.IDictionary]) { @{} + $session.AdminOperationValidatedAt } else { @{} })
        ConnectedAt = $session.ConnectedAt
        Inventory = $inventory
    } -Account $script:VbrSession.Principal -Tenant $display
}

function Test-VbrRest {
    [CmdletBinding()]
    param()
    if (-not $script:VbrSession -or $script:VbrSession.AccessMode -ceq 'Unvalidated') { return $false }
    $state = Get-MtConnectionState -Service VBR.RestApi
    if (-not $state -or $state.Handle -ne $script:VbrSession.Generation) { return $false }
    $true
}

function Disconnect-VbrRest {
    [CmdletBinding()]
    param()
    $session = $script:VbrSession
    $script:VbrSession = $null
    Clear-VbrCache
    if ($session) {
        $deadline = [System.Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds(10))
        try {
            $revision = if ($session.ApiRevision) { $session.ApiRevision } else { '1.3-rev2' }
            $null = Invoke-VbrHttp $session ([uri]::new($session.Origin, '/api/oauth2/logout')) POST $null $deadline.Token 4194304 $revision
        }
        catch { Write-Verbose 'VBR logout unavailable; local connection disposed.' }
        finally {
            $session.AccessToken = $null; $session.RefreshToken = $null
            if ($session.ApplicationCredential) { $session.ApplicationCredential.Password.Dispose(); $session.ApplicationCredential = $null }
            $session.Client.Dispose(); $deadline.Dispose()
        }
    }
    Clear-MtConnectionState -Service VBR.RestApi
}
