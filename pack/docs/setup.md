# Setup

Use PowerShell **7.4+** and VBR **13.1 / REST 1.3-rev2**. Install the latest stable
Maester; [compatibility](compatibility.md) lists the versions actually validated
and the pack's minimum-build policy.

## Minimum install, connection and run

In a fresh PowerShell session, install Maester and the repository's `pack`
subfolder, connect to the approved endpoint, and run:

```powershell
Install-PSResource -Name Maester -Scope CurrentUser
Install-MtPack -Source 'soulemike/maester-pack-veeam-backup-replication/pack'
Connect-Maester -Service VBR.RestApi -ServiceSetting @{ Server = 'https://vbr.example.net' }
Invoke-Maester -Pack VBR -SkipBuiltIn
```

The first command installs the latest stable Maester for your user account.
The second downloads and checks the pack; review its approval prompt. The third
connects to the VBR API and prompts for credentials. The last creates the report.
If the pack is blocked by cooldown, use the instructions below before continuing.

On a fresh connection, `Connect-Maester` prompts for the **VBR account username
and password** when `Credential` is omitted. You do not need to define a
credential variable for this interactive run. The default profile is **OperationalReader**.
No `$config` variable, wrapper or helper loading is required. Maester uses its
defaults and any saved configuration. `VBR.ScopeMode` defaults to **All**:
job, repository-state and protected-object checks discover their API-visible
supported scope automatically. The default reader still Investigates
administrator-only checks; no account or role is elevated automatically.
Site-specific tagging, service-class and catch-all policies remain unconfigured
until you supply them. Discovery is not a complete inventory of never-protected
assets, and incomplete or over-limit collection is not evaluated as a clean pass.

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

This repository currently has no GitHub releases. A fresh computer therefore
sees the branch commit for the first time and must wait through cooldown, or
use a deliberately reviewed exception. This is a distribution-policy constraint,
not an API or credential problem. An immutable release older than the cooldown
would allow immediate first installation without `-IncludeRecent`.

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

Use an approved, dedicated identity. **Backup Viewer** is the default OperationalReader profile; verify that the account can see the inventory in scope. Reader-mode checks requiring administrator access investigate without making that request. An actual required read returning 403 is an error, not a reason for the pack to elevate.

Checks requiring administrator evidence use the ComprehensiveAdministrator profile and **Backup Administrator** role only with explicit `AllowAdministrator = $true`. This role can modify VBR even though the assessment uses read requests. Obtain approval, restrict use and network sources, audit access, and limit the account's lifetime where practical. Do not enable this option just to make every check pass.

For a separately approved full assessment, use a fresh VBR-only PowerShell
session, import Maester and connect with an
identity that **already** has Backup Administrator:

```powershell
Connect-Maester -Service VBR.RestApi -ServiceSetting @{
    Server = 'https://vbr.example.net'
    Credential = (Get-Credential)
    Profile = 'ComprehensiveAdministrator'
    AllowAdministrator = $true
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

Have the VBR administrator add the dedicated integration user in **Users &
Roles**, assign **Backup Viewer**, and verify its job/repository visibility. On
Windows VBR, configure that user's service-account flag and approved MFA
exception as described in [Veeam's MFA guidance](https://helpcenter.veeam.com/docs/vbr/userguide/mfa.html?ver=13).
An MFA-enabled human account is not a substitute for this noninteractive REST
identity. Use the approved account's UPN or `DOMAIN\user` with `Get-Credential`.

Linux appliance identity and service management differ from Windows VBR. Confirm role and service-account requirements with the appliance administrator and the [HMC maintenance guidance](https://helpcenter.veeam.com/docs/vbr/userguide/hmc_perform_maintenance_tasks.html?ver=13). The appliance REST service is `veeamrestapisvc.service`; use HMC Maintenance Tasks / Manage Services as appropriate. Do not follow Windows service-account instructions for a Linux appliance.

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

Use port 9419 in the URL if that is the configured listener. A 401 response means the request reached an API that requires authentication; a 403 means the identity lacks permission. Neither is evidence of an API outage. Do not include credentials or tokens in probe commands. Use certificate bypass only for a controlled diagnostic after the endpoint has already been approved; it disables server-identity verification and is not a fix for normal operation.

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

For an explicitly approved temporary certificate diagnostic, add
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

To supply a credential explicitly in an interactive session:

```powershell
$credential = Get-Credential
Connect-Maester -Service VBR.RestApi -ServiceSetting @{
    Server = 'https://vbr.example.net'
    Credential = $credential
    Profile = 'OperationalReader'
}
```

Only for a separately approved administrator assessment, set `Profile = 'ComprehensiveAdministrator'` and `AllowAdministrator = $true`. Avoid persistent credentials or insecure transport settings. For connection failures, see [troubleshooting](troubleshooting.md).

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
