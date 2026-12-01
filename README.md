# Veeam Backup & Replication Checks

Read-only community Maester Pack with **22 controls**. Not affiliated with or
endorsed by Veeam Software.

## 1. Prepare

Use a fresh **PowerShell 7.4+** session, an approved VBR REST account, and a
trusted HTTPS endpoint on **VBR 13.1**. Replace the example server below.
The install commands are one-time setup; skip them if already installed.

```powershell
# Install the latest stable Maester and the VBR checks.
Install-PSResource -Name Maester -Scope CurrentUser
Install-MtPack -Source 'soulemike/maester-pack-veeam-backup-replication/pack'
# Connect to your VBR server; enter credentials when prompted.
Connect-Maester -Service VBR.RestApi -ServiceSetting @{ Server = 'https://vbr.example.net' }
```

`Connect-Maester` prompts for your **VBR account username and password**; no
credential variable is needed. Use the approved VBR integration account, not
your Azure or Microsoft 365 credentials. For unattended runs, see
[supplying credentials](pack/docs/setup.md#supplying-credentials).

Review Maester's pack approval prompt before allowing its code to run.
`VBR` selects the installed pack when running tests; installation still needs
the repository source. This repository currently has no releases, so a first
installation encounters Maester's cooldown. See [pack installation help](pack/docs/setup.md#pack-installation-and-cooldown)
for waiting or a reviewed exception.
For API ports, certificates and account setup, see [connection setup](pack/docs/setup.md#rest-endpoint-and-tls).

## 2. Run

```powershell
Invoke-Maester -Pack VBR -SkipBuiltIn
```

This runs only the VBR checks and generates an HTML report using defaults and
saved configuration. No wrapper or `$config` variable is required.

## 3. Read the results

Open the generated HTML report and expand a control to compare **Current state**
with **Required state**.

- **Passed:** the assessed items meet this rule.
- **Failed:** known evidence is below policy.
- **Investigate:** scope/policy is missing, evidence is unclear, or administrator access is needed.
- **Error:** collection or execution failed; use [troubleshooting](pack/docs/troubleshooting.md).

If every result is **Investigate**, [declare the intended scope](pack/docs/baseline.md)
and review [account permissions](pack/docs/setup.md#vbr-identity). A first reader
run with no scope can have this outcome. Passing a rule does not prove that every
asset is protected or that a restore will succeed.

## Command help

For examples and parameter descriptions, use PowerShell's help:

```powershell
Get-Help Install-MtPack -Examples
Get-Help Invoke-Maester -Full
```

Use the same commands with `Install-PSResource` or `Connect-Maester` to learn
about installation or connection options.

## Next steps

- [Declare scope and adjust policy](pack/docs/baseline.md) to get evaluated job,
  repository and restore-point findings.
- [Detailed setup](pack/docs/setup.md) covers certificate trust, account roles,
  project-local installation, inventory discovery and the optional report wrapper.
- [Job-design checks](pack/docs/job-design.md) cover hypervisor tag preference,
  service classes and an explicitly designated catch-all job.
- [Compatibility and validated versions](pack/docs/compatibility.md).

The install source selects `pack/` and excludes development material in `archive/`.
For an older installation, see [upgrade and migration](pack/docs/setup.md#upgrades-and-existing-installations).
