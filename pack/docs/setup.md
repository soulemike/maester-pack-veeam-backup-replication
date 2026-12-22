# Setup

Use PowerShell **7.4+** and the documented VBR REST API. Password authentication
uses REST **1.3-rev2** by default; application authentication requires VBR
**13.2.0.193 / REST 1.3-rev3**. Install the latest stable Maester;
[compatibility](compatibility.md) lists supported minimum builds and validation
status.

## Install, connect and run

In a fresh PowerShell session, install Maester and the repository's `pack`
subfolder, connect to the approved endpoint, and run the assessment. This
quickstart automatically validates API read access using the supplied identity.
No profile or administrator opt-in is required. Use only an approved Veeam
identity: a Backup Administrator account can modify VBR even though this pack
only reads evidence. The connector does not grant roles. See
[VBR identity](#vbr-identity) for access detection and optional restrictions.

**For new connections, omit `Profile` and `AllowAdministrator`.** Connection
details display discovered roles or an explicit reader assumption, not the former
profile names. Keep only `Server` and any needed credential/authentication or TLS
settings in the standard connection hashtable below.

```powershell
Install-PSResource -Name Maester -Scope CurrentUser
Install-MtPack -Source 'soulemike/maester-pack-veeam-backup-replication/pack'
# Use an approved Veeam identity with the intended evidence access.
Connect-Maester -Service VBR.RestApi -ServiceSetting @{
    # Replace this with your target Veeam Backup & Replication server's HTTPS address.
    Server = 'https://vbr.example.net'
    # Uncomment only for an approved temporary first run without certificate trust.
    # SkipCertificateCheck = $true
}
Invoke-Maester -Pack VBR -SkipBuiltIn
```

If a trusted certificate has not been configured yet, you can uncomment
`SkipCertificateCheck = $true` inside the connection's `-ServiceSetting`
hashtable for an **explicitly approved temporary first run**, after confirming
the server address with your Veeam administrator. Keep HTTPS enabled. This
disables certificate-chain and hostname verification: it cannot verify the
server's identity, so credentials and findings could be exposed to an
impersonated server. Prefer [configuring certificate trust](#rest-endpoint-and-tls);
remove the bypass and reconnect once trust is configured. Do not persist it as
your normal setup. The example above keeps certificate validation enabled.

The first command installs the latest stable Maester for your user account.
The second downloads and checks the pack; review its approval prompt. The third
connects to the VBR API and prompts for credentials. The last creates the report.
If the pack is blocked by cooldown, use the instructions below before continuing.

On a fresh connection, `Connect-Maester` prompts for the **VBR account username
and password** when `Credential` is omitted. You do not need to define a
credential variable for this interactive run. No `$config` variable, wrapper or
helper loading is required. Maester uses its defaults and any saved
configuration. `VBR.ScopeMode` defaults to **All**:
job, repository-state and protected-object checks discover their API-visible
supported scope automatically. The connector defaults to automatic access
validation when `Profile` is omitted. Assessments include all **35 controls**: 28
active VBR API/TLS/provenance checks and seven Windows-host placeholders that always return
**Skipped**. Permission-denied administrator evidence returns **Investigate**;
no account or role is elevated automatically.
4033 independently observes the configured HTTPS listener's certificate and TLS
handshake for [PQC readiness](pqc-readiness.md). Its strict policy Fails missing,
unverifiable or non-PQC evidence; this exception does not change other controls.
Site-specific tagging, service-class and catch-all policies remain unconfigured
until you supply them. The analyzer controls read Veeam-reported metadata and
findings; they do not directly validate Windows settings or establish that the
operating system is protected. Incomplete or over-limit collection is not
evaluated as a clean pass. The seven Windows-host placeholders do not collect OS
evidence, even when Maester runs on Windows VBR; they make no Windows, network, or
WinRM requests.

## Upgrades and existing installations

For Maester 2.x, follow the [official upgrade guide](https://maester.dev/docs/upgrading-from-2x)
before installing 3.x. Restart PowerShell after changing module versions so a
previously loaded prerelease cannot silently remain active. `Get-Module Maester`
shows the version loaded in the current session.

To reproduce the validated engine instead of using the latest stable release,
install with `Install-PSResource -Name Maester -Version '3.0.0' -Scope CurrentUser`
and load it with `Import-Module Maester -RequiredVersion '3.0.0'` in a fresh session.
This version pin is optional, not a first-run requirement.

If the pack was previously installed from the repository root, reinstall using
the `/pack` source above. Let Maester update its configuration and lock files;
do not edit pinned files by hand.

## Pack installation and cooldown

**Why not `Install-MtPack -Source VBR`?** In Maester 3.0.0, short-name community
pack installation is not supported. `VBR` works with `Invoke-Maester -Pack VBR`
after installation. `Install-MtPack` needs this repository's `/pack` source;
using the repository root would include the archive and miss the manifest.

**Why omit `@main`?** With no branch or version specified, Maester chooses a
stable release when available, otherwise the repository's default branch.

The repository has a published stable [`v0.5` release](https://github.com/soulemike/maester-pack-veeam-backup-replication/releases/tag/v0.5).
It is currently mutable, so a fresh computer still uses the first-seen cooldown
rather than its publication age. Wait through cooldown or use a deliberately
reviewed exception. This is a distribution-policy constraint,
not an API or credential problem. An immutable release older than the cooldown
would allow immediate first installation without `-IncludeRecent`.

An unqualified install can therefore contain the release's older documentation,
not the latest `main` documentation. Updating this repository's guide does not
automatically update an existing installed pack or a previously published release;
check the installed version/commit with `Get-MtPack` when comparing pages.

**If Maester reports a cooldown:** do not treat it as a connection failure.
The default policy waits 72 hours. For a branch or a mutable release, that clock
starts when your computer first sees the commit—not when GitHub says it was
published. Only an eligible immutable release can use its publication age.

Wait for the reported cooldown and retry the same source. If you have reviewed
the source and deliberately accept installing it sooner, use:

```powershell
Install-MtPack -Source 'soulemike/maester-pack-veeam-backup-replication/pack' -IncludeRecent
```

`-IncludeRecent` bypasses cooldown only; pack verification and approval still
apply. Do not disable pack policy or automatically accept high risk to suppress
an installation error. Use `Get-Help Install-MtPack -Examples` or
`Get-Help Install-MtPack -Full` for source, version and policy options.

### Optional: project-local installation

If you want a separate assessment directory and project-local pack registration:

```powershell
New-Item -ItemType Directory -Path './Assessment' -Force | Out-Null
Set-Location './Assessment'
Install-MtPack -Source 'soulemike/maester-pack-veeam-backup-replication/pack' -Scope Project
```

With no explicit `-Scope`, Maester uses an existing project configuration when
present, otherwise the user scope. Neither approach requires an in-memory config
variable for the first run.

## VBR identity

Use an approved, dedicated identity. Automatic connection discovery validates
the same identity inventories used by 4030/4031 after authentication: password
connections read `/api/v1/security/users`; application connections read
`/api/v1/security/applications`. A denied or unavailable endpoint (403/404)
records **assumed reader** and checks jobs visibility instead. Authentication,
transport and malformed-response failures fail the connection rather than being
mislabelled reader access.
Each administrator-only assessment GET validates its own access, so a Security
Administrator is not excluded from analyzer evidence merely because identity inventory
was denied. Denied administrator evidence Investigates; unexpected collection
failures remain errors. No roles or credentials are changed.

VBR's documented REST API has no current-effective-role endpoint. Connection
details record **directly assigned roles** when a complete inventory contains one
unambiguous matching user or application, plus the discovery source and time.
User names are matched case-insensitively without converting a UPN into a
DOMAIN\user name; application client IDs are matched exactly. Group records are
not treated as users. Missing, ambiguous or malformed matches leave roles unknown.
Inventories larger than 1,000 records or requiring more than six pages establish
read access but leave role discovery incomplete. Whole inventories are not retained
in connection details. The effective role remains **unverified**: inherited group
membership is not resolved, and JWT claims are not decoded. See the
[Veeam REST authorization reference](https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev3/tag/SectionOverview/index.html).
The inventory contracts are documented under
[Users and Roles](https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev3/tag/Users-and-Roles/index.html)
and [Applications](https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev3/tag/Applications/index.html).

The connection summary displays discovered direct-role names or **assumed reader**.
Control 4032 records the discovery source and limits alongside authentication,
endpoint and transport details; it remains an informational Investigate review.

### Legacy connection parameters

Profiles have been removed from normal connection setup and displayed connection
details. The `Profile` parameter is accepted for compatibility with existing
scripts; it is not the account's Veeam role. New quickstarts should omit it.
The automatic-discovery flag describes default automatic access selection. A
legacy explicit administrator requirement reports that flag as No, even though
its inventory access is still validated.
For those legacy scripts, `Profile = 'OperationalReader'` explicitly restricts
collection: it sends no administrator-only probe or assessment requests.
`Profile = 'ComprehensiveAdministrator'` requires identity-inventory read access.
`AllowAdministrator` is deprecated and no longer required. Auto mode sends an
administrator-only probe even for readers, which may appear as a 403 in audit
logs; successful discovery reads user/application inventory during connection
and renewal. Use explicit OperationalReader if those requests are prohibited.
ServerInfo is used separately for server ID/build, not role classification.
Once a server GUID is recorded, renewal must confirm that same GUID; losing
access to this verification fails closed rather than retaining stale identity.

Application-role discovery will normally be unavailable to the application
itself: Veeam documents the applications inventory as Backup Administrator-only,
and applications cannot receive that role. Such connections are explicitly
**assumed reader**, not verified Backup Viewer. A separate authorized administrator
connection can still collect application roles in 4031.

Backup Administrator remains a writable Veeam role, not a Windows or Azure
administrator role. Obtain approval for the identity, restrict network sources,
audit access and limit its lifetime. Read access does not guarantee conclusive
results: evidence, inventory and site policies can still be incomplete.

For a separately approved full assessment, use a fresh VBR-only PowerShell
session, import Maester and connect with an
identity that **already** has Backup Administrator:

```powershell
Connect-Maester -Service VBR.RestApi -ServiceSetting @{
    Server = 'https://vbr.example.net'
    Credential = (Get-Credential)
}
Invoke-Maester -Pack VBR -SkipBuiltIn -OutputFolder './reports-admin'
```

Pass `-Config $config` only if you have prepared an explicit scope/policy overlay;
otherwise defaults and saved configuration apply. Never store passwords in it.
Do not silently reuse a reader connection to claim an
administrator run. In Maester 3.0.0 GA, `Disconnect-Maester` has **no `-Service`
parameter** and disconnects the session's Maester services; avoid disrupting
other assessments merely to switch this pack's identity.

REST authentication is noninteractive. Where required, VBR's service-account mode and a specifically approved service account may be needed; an approved exception to MFA applies to that account only. Keep human MFA enabled. Store credentials in an approved secret manager and pass a `PSCredential` in memory; do not put passwords in configuration files, command history, reports, or fixtures. Microsoft Graph credentials and Azure managed identity do not authenticate to VBR.

For the reader alternative, have the VBR administrator add the dedicated
integration user in **Users & Roles**, assign **Backup Viewer**, and verify its
job/repository visibility. For the administrator quickstart above, have the
administrator assign **Backup Administrator** in Veeam Backup & Replication
before connecting. On Windows VBR, configure that user's service-account flag and approved MFA
exception as described in [Veeam's MFA guidance](https://helpcenter.veeam.com/docs/vbr/userguide/mfa.html?ver=13).
An MFA-enabled human account is not a substitute for this noninteractive REST
identity. Use the approved account's UPN or `DOMAIN\user` with `Get-Credential`.

Linux appliance identity and service management differ from Windows VBR. Confirm role and service-account requirements with the appliance administrator and the [HMC maintenance guidance](https://helpcenter.veeam.com/docs/vbr/userguide/hmc_perform_maintenance_tasks.html?ver=13). The appliance REST service is `veeamrestapisvc.service`; use HMC Maintenance Tasks / Manage Services as appropriate. Do not follow Windows service-account instructions for a Linux appliance.

VBR roles are not Windows logon or local-administrator permissions. In particular,
Backup Administrator does not grant Windows access. These checks do not configure
OS security features, credentials, firewall rules, or remote access. Any future
host assessment would require a separately implemented and approved OS collector
with explicit host binding and policy.

## REST endpoint and TLS

The VBR 13 Windows installer includes the REST API service; a separate API
installation is not normally required. Installed does not mean currently
running. On the **VBR server**, confirm its state:

```powershell
Get-Service -Name VeeamBackupRESTSvc | Select-Object Name, DisplayName, Status
```

If it is stopped, an authorized administrator can run
`Start-Service VeeamBackupRESTSvc`. If it is missing or cannot start, verify the
VBR installation with its administrator; do not install Enterprise Manager as
a substitute. See [Veeam's service list](https://helpcenter.veeam.com/docs/vbr/userguide/services_and_components.html?ver=13).

VBR 13.1's preferred REST endpoint uses HTTPS port **443**. Port **9419** remains for backward compatibility and appears in Windows installation configuration. Use the approved FQDN and port, for example `https://vbr.example.net`; do not append an API path. Confirm which listener is enabled with the VBR administrator. The REST service is named **Veeam Backup Server RESTful API Service** in Windows Services and runs as `VeeamBackupRESTSvc`.

Check network reachability from a Windows assessment host:

```powershell
Test-NetConnection vbr.example.net -Port 443
Test-NetConnection vbr.example.net -Port 9419
```

A reachable TCP port does not establish that the REST API is healthy or that authentication works. If you administer the Windows VBR host, inspect listening ports there with `Get-NetTCPConnection -State Listen -LocalPort 443,9419`. Windows Veeam firewall rules are commonly created by setup; third-party firewalls and network firewalls may need a narrowly scoped inbound rule from the assessment host. Do not disable a firewall to troubleshoot.

Use normal certificate-chain and hostname validation. A self-signed certificate will usually fail strict client trust. Prefer an approved CA-issued certificate whose name matches the FQDN and whose issuing CA is trusted on the assessment host. An IP address requires a certificate with a matching IP subject alternative name. If exporting a certificate for an approved trust process, verify its fingerprint out of band before importing the approved certificate; do not blindly download and trust a remote certificate. A trusted certificate can still fail when the connection uses a different name or IP.

For a Windows installation, Veeam's REST documentation lists the service endpoint and API version. A basic unauthenticated API probe is:

```powershell
Invoke-RestMethod 'https://vbr.example.net/api/v1/serverTime' -Headers @{'x-api-version' = '1.3-rev2'} -TimeoutSec 15
```

Use port 9419 in the URL if that is the configured listener. A 401 response means the request reached an API that requires authentication; a 403 means the identity lacks permission. Neither is evidence of an API outage. Do not include credentials or tokens in probe commands. Use certificate bypass only for a controlled diagnostic or explicitly approved temporary first assessment after the endpoint has already been approved; it disables server-identity verification and is not a fix for normal operation.

On a Linux assessment host, the equivalent unauthenticated probe is:

```sh
curl -i --connect-timeout 5 --max-time 15 -H 'x-api-version: 1.3-rev2' https://vbr.example.net/api/v1/serverTime
```

The default Veeam certificate is self-signed. After verifying an administrator-
provided certificate out of band, an approved Windows user-trust deployment can
use:

```powershell
Import-Certificate -FilePath './approved-root-or-self-signed.cer' -CertStoreLocation 'Cert:\CurrentUser\Root'
```

Only an approved CA root or approved self-signed server certificate belongs in
that store, not a CA-issued leaf certificate. Prefer the organization's managed
trust process; trust does not repair a hostname/SAN mismatch.

For an explicitly approved temporary first assessment or certificate diagnostic, add
`SkipCertificateCheck = $true` to the connection's `ServiceSetting` hashtable.
Warnings and findings then identify unverified transport. Reconnect without it
after correcting trust. Do not persist the bypass or use it as the normal setup.

## Supplying credentials

For an interactive run, omit `Credential` and enter the approved VBR account's
username and password at the prompt. The connector does not automatically use
your signed-in Windows, Azure or Microsoft 365 identity.

For unattended runs, retrieve a **PSCredential** from your approved secret
manager and pass it as `Credential` inside `-ServiceSetting`. Supplying it avoids
the credential prompt; do not put passwords in scripts or configuration files.

To supply a credential explicitly in an interactive session, let discovery
determine its available access:

```powershell
$credential = Get-Credential
Connect-Maester -Service VBR.RestApi -ServiceSetting @{
    Server = 'https://vbr.example.net'
    Credential = $credential
}
```

Omit `Profile` for automatic evidence access validation. Avoid persistent credentials or insecure transport settings. For connection failures, see [troubleshooting](troubleshooting.md).

## Application authentication

Application authentication is available for reader automation on VBR **13.2.0.193**
or newer, using REST **1.3-rev3**. Prefer an approved application credential for
unattended reader runs. It uses the existing `PSCredential` input: `UserName` is
the VBR application's client ID (including a `urn:` prefix if present), and
`Password` is its client secret. For example:

```powershell
$applicationCredential = Get-Credential -Message 'VBR application client ID and client secret'
Connect-Maester -Service VBR.RestApi -ServiceSetting @{
    Server = 'https://vbr.example.net'
    AuthenticationMethod = 'Application'
    Credential = $applicationCredential
}
```

`AuthenticationMethod` defaults to `Password` for compatibility. `ApiRevision`
is optional and defaults to `1.3-rev2` for password authentication and
`1.3-rev3` for application authentication. Automatic access validation applies
to applications too. The application must have an approved VBR role; application
roles include Backup Viewer, Security Administrator and Incident Operator, but
not Backup Administrator. Do not grant roles as part of assessment setup.

Application authentication cannot use API revision `1.3-rev2` or `AllowHttp`;
the connector rejects those combinations locally and never falls back to password
authentication. Endpoint capabilities, not a claimed application role, determine
which evidence can be collected.
The legacy explicit `ComprehensiveAdministrator` selection remains unsupported
with application authentication; use Auto to validate application endpoint access.
Keep the existing, separately approved Backup Administrator account for broad
inventory and administrator-only server evidence. Do not replace it with an
application credential or silently grant that role. Application registration
and role configuration are separate VBR administration tasks; the pack does not
create applications or change VBR.

The connector sends a `POST` to the VBR token endpoint with the
`grant_type=client_credentials` form field and HTTP Basic authentication using
the URL-encoded client ID and secret. Tokens are access-only and are not
refreshed; a new request obtains a new token. The connector retains
its private `SecureString` clone only for the connection lifetime and disposes
it on close. PowerShell/.NET cannot guarantee wiping plaintext copies from
process memory, so do not print or persist credentials. Never put secrets in
Maester configuration, command-line arguments, logs or reports. Before using
application credentials, review module logging and PowerShell transcription
policies: the connector avoids placing secret values in command arguments, but
local logging policy still matters. Microsoft Graph application credentials and
managed identity do not authenticate to a VBR application registration.

The new 4030 and 4031 application/user review checks use administrator-gated
GET endpoints; an identity without permission cannot provide their evidence.
4032 reviews the current connection and always Investigates. These Info-severity
advisories are not compliance verdicts and do not infer whether an account is
enabled or whether JWT authentication is configured. The checks collect only
the documented non-secret identity and configuration fields; they never report
secret values. No check establishes whether the underlying operating-system
account is enabled.

## Command help

Use PowerShell's command help for parameter descriptions and additional examples:

```powershell
Get-Help Install-MtPack -Examples
Get-Help Connect-Maester -Full
Get-Help Invoke-Maester -Full
```

## Optional: inventory discovery and scoped policy

You do not need this helper for the default all-object assessment. Use it when
you want to inspect candidates or select a narrower scope. Nonempty expected-ID
lists override automatic discovery for their object type; use `VBR.ScopeMode =
Explicit` if empty lists should mean unconfigured instead of automatic scope.

Load the inventory helper only when you are ready to choose explicit scope:

```powershell
$packPath = (Get-MtPack -Id 'soulemike.veeam-backup-replication').Path
. (Join-Path $packPath 'public/Get-VbrInventory.ps1')
```

Inspect jobs and repositories, then retrieve the candidate protected-object list only for the jobs you are considering. Choose the expected job and repository names, and the protected object names or IDs, explicitly; do not select all discovered inventory automatically. Follow the steps and incomplete-inventory safeguards in [baseline and scope](baseline.md).

After setting the approved expected-scope configuration, run:

```powershell
Invoke-Maester -Pack VBR -SkipBuiltIn -Config $config -OutputFolder './reports'
```

## Optional: report wrapper

`Invoke-VbrAssessment` is not required. It adds the [Veeam icon](../helpers/assets/NOTICE.md)
and shares read evidence within a run; direct `Invoke-Maester` remains supported.
Both report paths include [Environment Summary, Environment Topology, and
Architecture Workshop](environment-summary.md) when the inventory step is
selected (included in a full run). The wrapper applies theme synchronization to
new HTML reports with the validated Maester 3.0.0 renderer.
To use those extras:

```powershell
$packPath = (Get-MtPack -Id 'soulemike.veeam-backup-replication').Path
. (Join-Path $packPath 'public/Invoke-VbrAssessment.ps1')
Invoke-VbrAssessment -OutputFolder './reports' -PassThru
```

Add `-Config $config` if you have an explicit overlay. The wrapper does not
create jobs or backups, change VBR settings, or grant roles.

## When finished

In the dedicated VBR-only session, disconnect when finished with
`Disconnect-Maester`. Maester 3.0.0 GA disconnects **every Maester service** in
that session; it has no `-Service` parameter. Review [baseline defaults](baseline.md)
and [troubleshooting](troubleshooting.md) when interpreting results.
