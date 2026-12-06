# Veeam Backup & Replication Checks

![Veeam Backup & Replication — Security checks for stronger resilience](pack/assets/banner.png)

Read-only community Maester Pack with **34 controls**. Not affiliated with or
endorsed by Veeam Software.

![Demo](./mp.vbr.gif)

## 1. Prepare

Use a fresh **PowerShell 7.4+** session, an approved VBR REST account, and a
trusted HTTPS endpoint on **VBR 13.1**. Before running `Connect-Maester`, replace
`https://vbr.example.net` in `Server` with the HTTPS address of the **Veeam Backup
& Replication server you want to assess** (for example, `https://vbr01.contoso.com`).
Include the configured port if needed, such as `https://vbr01.contoso.com:9419`.
Do not leave the example address unchanged or append `/api` to the URL.
The install commands are one-time setup; skip them if already installed.

This quickstart opts in to `ComprehensiveAdministrator` for the broadest available
evidence. Use only an approved **Veeam account** that **already has the Backup
Administrator role assigned in Veeam Backup & Replication**—not merely a Windows
or Azure administrator role. The assessment uses read requests, but this account
can modify VBR. The opt-in
requests administrator evidence; it does not grant a role. See [VBR identity](pack/docs/setup.md#vbr-identity)
for the reader alternative and safeguards.

If `Profile` is omitted, the connector defaults to **OperationalReader**, intended
for a Veeam account with **Backup Viewer**. Both profiles assess without changing
VBR and include all 34 controls: 27 active VBR API checks and seven Windows-host
placeholders that always return **Skipped**. Reader mode returns **Investigate**
for administrator-only evidence. Administrator mode does not guarantee
conclusive results: site-specific policy and sufficient evidence are still
required.

```powershell
# Install the latest stable Maester and the VBR checks.
Install-PSResource -Name Maester -Scope CurrentUser
Install-MtPack -Source 'soulemike/maester-pack-veeam-backup-replication/pack'
# Connect to your VBR server; enter VBR credentials when prompted.
# Use an account already assigned Backup Administrator in Veeam Backup & Replication.
Connect-Maester -Service VBR.RestApi -ServiceSetting @{
    # Replace this with your target Veeam Backup & Replication server's HTTPS address.
    Server = 'https://vbr.example.net'
    # Uncomment only for an approved temporary first run without certificate trust.
    # SkipCertificateCheck = $true
    Profile = 'ComprehensiveAdministrator'
    AllowAdministrator = $true
}
```

**No trusted certificate configured yet?** For an explicitly approved temporary
first run, uncomment `SkipCertificateCheck = $true` inside the `-ServiceSetting`
hashtable above **only after confirming the server address with your Veeam
administrator**. Keep HTTPS enabled. This bypass disables certificate-chain and
hostname verification, so the connection cannot verify the server's identity;
credentials and findings could be exposed to an impersonated server. Prefer
[configuring certificate trust](pack/docs/setup.md#rest-endpoint-and-tls), then
remove the setting and reconnect. Do not save the bypass as your normal setup.

`Connect-Maester` prompts for your **VBR account username and password**; no
credential variable is needed. Use the approved VBR integration account, not
your Azure or Microsoft 365 credentials. For unattended runs, see
[supplying credentials](pack/docs/setup.md#supplying-credentials).
Reader automation can also use application authentication on VBR 13.2.0.193 / REST
1.3-rev3; it does not replace the Backup Administrator account needed for broad
administrator-only evidence. See [application authentication](pack/docs/setup.md#application-authentication).

Review Maester's pack approval prompt before allowing its code to run.
`VBR` selects the installed pack when running tests; installation still needs
the repository source. An unqualified install selects a stable release when
available. The published `v0.5` release is mutable, so a first installation can
still encounter Maester's cooldown. See [pack installation help](pack/docs/setup.md#pack-installation-and-cooldown)
for waiting or a reviewed exception.
For API ports, certificates and account setup, see [connection setup](pack/docs/setup.md#rest-endpoint-and-tls).

## 2. Run

```powershell
Invoke-Maester -Pack VBR -SkipBuiltIn
```

This runs the VBR checks against **all API-visible supported jobs, repository
state records and protected objects** by default. No wrapper, object-ID lists
or `$config` variable is required. Saved scope overrides and policy still apply.

## 3. Read the results

Open the generated HTML report and expand a control to compare **Current state**
with **Required state**.
The required-state row appears before the first evidence row, and column headers
repeat on long tables.

- **Passed:** the assessed items meet this rule.
- **Failed:** known evidence is below policy.
- **Investigate:** advisory review is needed, a site-specific policy is missing, discovery/evidence is incomplete, or administrator access is needed.
- **Skipped:** the seven Windows-host validation placeholders always skip and
  collect no operating-system evidence. Separately, 2011 skips only when its
  complete, nonempty assessed job set has known day-based retention modes; this
  is not a pass or compliance evidence. See [retention guidance](pack/docs/baseline.md#configured-retention-versus-listed-history).
- **Error:** collection or execution failed; use [troubleshooting](pack/docs/troubleshooting.md).

The report identifies its discovered scope and any excluded or unresolved
objects. Assets never backed up may not be discoverable through these API reads.
Passing a rule is not proof that every organizational asset is protected or that
a restore will succeed. Reader mode still Investigates administrator-only checks;
tagging preference, service classes and a catch-all job need explicit site policy.
The Veeam-reported analyzer findings are not direct validation of Windows settings.
The seven host-validation placeholders do not assess the Windows VBR server or any
other host; no OS collector or automatic remote access is used.

4011 is an **Info-severity advisory** and always Investigates application-aware
applicability; it is not a blanket requirement for every job. 3002 checks each
enabled job's latest backup result, not the absence of failures across all history.
4030, 4031 and 4032 are **Info-severity review advisories** and always Investigate;
they do not infer compliance, account-enabled state or JWT configuration. The
first two require administrator-gated API evidence.

## Command help

For examples and parameter descriptions, use PowerShell's help:

```powershell
Get-Help Install-MtPack -Examples
Get-Help Invoke-Maester -Full
```

Use the same commands with `Install-PSResource` or `Connect-Maester` to learn
about installation or connection options.

## Next steps

- [Adjust policy or limit scope](pack/docs/baseline.md); automatic scope is the
  default, while explicit IDs and `VBR.ScopeMode = Explicit` are optional overrides.
- [Detailed setup](pack/docs/setup.md) covers certificate trust, account roles,
  project-local installation, inventory discovery and the optional report wrapper.
- [Job-design checks](pack/docs/job-design.md) cover hypervisor tag preference,
  service classes and an explicitly designated catch-all job.
- [Compatibility and validated versions](pack/docs/compatibility.md).

The install source selects `pack/` and excludes development material in `archive/`.
For an older installation, see [upgrade and migration](pack/docs/setup.md#upgrades-and-existing-installations).
