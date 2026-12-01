# Veeam Backup & Replication Checks

Read-only community Maester Pack with **22 controls**. Not affiliated with or
endorsed by Veeam Software.

## 1. Prepare

Use a fresh **PowerShell 7.4+** session, an approved VBR REST account, and a
trusted HTTPS endpoint on **VBR 13.1**. Replace the example server below.
The install commands are one-time setup; skip them if already installed.

```powershell
Install-PSResource -Name Maester -Version '3.0.0' -Scope CurrentUser
Install-MtPack -Source 'soulemike/maester-pack-veeam-backup-replication/pack@main' -IncludeRecent
Connect-Maester -Service VBR.RestApi -ServiceSetting @{ Server = 'https://vbr.example.net' }
```

Maester prompts for credentials and pack approval. `-IncludeRecent` allows
immediate installation before its commit cooldown expires. Use `:9419` if that
is your configured API port instead of 443. Connection problems? See [setup and
troubleshooting](pack/docs/setup.md).

## 2. Run

```powershell
Invoke-Maester -Pack VBR -SkipBuiltIn
```

No wrapper, helper loading, `$config` variable, or `-Config` argument is required.
Maester uses defaults and any saved configuration, then generates the report.

## 3. Read the results

Open the generated HTML report and expand a control to compare **Current state**
with **Required state**.

- **Passed:** the assessed items meet this rule.
- **Failed:** known evidence is below policy.
- **Investigate:** scope/policy is missing, evidence is unclear, or administrator access is needed.
- **Error:** collection or execution failed; use [troubleshooting](pack/docs/troubleshooting.md).

A first run with the default reader account can return **Investigate for every
control**: job/repository checks need declared scope, and server-level checks
need separately approved administrator evidence. This is not proof that all
resources are protected. Skipped/NotRun are not passes either.

## Next steps

- [Declare scope and adjust policy](pack/docs/baseline.md) to get evaluated job,
  repository and restore-point findings.
- [Detailed setup](pack/docs/setup.md) covers certificate trust, account roles,
  project-local installation, inventory discovery and the optional report wrapper.
- [Job-design checks](pack/docs/job-design.md) cover hypervisor tag preference,
  service classes and an explicitly designated catch-all job.
- [Compatibility and validated versions](pack/docs/compatibility.md).

Install from `pack/`; `archive/` contains development/lab material and is excluded.
Existing repository-root installations should reinstall using the `/pack@main`
source above, not edit their lock files manually. For Maester 2.x, follow the
[official upgrade guide](https://maester.dev/docs/upgrading-from-2x).
