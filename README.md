# Veeam Backup & Replication Checks

Community Maester Pack; not affiliated with or endorsed by Veeam Software.
Read-only VBR REST assessments with actionable, scoped findings—not a certification
or proof that every resource is recoverable.

## 1. Prepare

Use **PowerShell 7.4+**, **Maester 3.0.0 GA**, and **VBR 13.1 / REST 1.3-rev2**.
Confirm the API service, network path, certificate trust, and dedicated VBR
integration account using [setup](pack/docs/setup.md). No hypervisor login is
required. See [compatibility](pack/docs/compatibility.md) for tested boundaries.

```powershell
Install-PSResource -Name Maester -Version '3.0.0' -Scope CurrentUser
Import-Module Maester -RequiredVersion '3.0.0'
New-Item -ItemType Directory './Assessment' -Force | Out-Null
Set-Location './Assessment'
Install-MtPack -Source 'soulemike/maester-pack-veeam-backup-replication/pack@main' -Scope Project -IncludeRecent

$pack = Get-MtPack -Id 'soulemike.veeam-backup-replication'
if ($pack.Status -ne 'Ready') { throw $pack.Reason }
. (Join-Path $pack.Path 'public/Get-VbrInventory.ps1')
. (Join-Path $pack.Path 'public/Invoke-VbrAssessment.ps1')
Connect-Maester -Service VBR.RestApi -ServiceSetting @{
    Server = 'https://vbr.example.net'
    Credential = (Get-Credential)
    Profile = 'OperationalReader'
}
Get-VbrInventory
```

Replace the server with the approved endpoint: **443** is preferred in VBR 13.1;
**9419** remains compatible. `-IncludeRecent` explicitly bypasses the new-commit
cooldown; review Maester's approval prompt. Do not bypass certificate validation
by default. Follow the [scope-selection example](pack/docs/baseline.md#first-run-scope-selection)
to review jobs/repositories, discover objects for selected jobs, and build `$config`.
Discovery never automatically chooses all resources or writes configuration.

## 2. Invoke the pack

After creating `$config` with your approved expected IDs and policy:

```powershell
Invoke-VbrAssessment -Config $config -OutputFolder './reports' -PassThru
```

The wrapper runs only this pack, shares read evidence within the assessment and
adds the Veeam report icon. The equivalent native command is:

```powershell
Invoke-Maester -Pack VBR -SkipBuiltIn -Config $config -OutputFolder './reports'
```

Open the generated HTML report. Backup Viewer is the default reader role;
administrator-only controls Investigate unless you separately approve and
configure an administrator assessment. The pack never grants roles or runs backups.

## 3. Understand the results

| Result | Meaning / next action |
| --- | --- |
| **Passed** | The visible, expected scope meets this configured rule—not a recovery or global-coverage guarantee. |
| **Failed** | Known evidence is below policy. Expand the control and address its affected items. |
| **Investigate** | Policy/scope is unconfigured, evidence is ambiguous, a capability is not applicable, or more permission is needed. Read the explanation. |
| **Error** | Collection or execution failed. Check API access and [troubleshooting](pack/docs/troubleshooting.md). |
| **Skipped / NotRun** | No assessment conclusion; not passing coverage. |

Compare **Current state** and **Required state**, then inspect each item's result
and full identifier. A healthy default Veeam installation can still fall below
an organization's baseline—for example, seven-day retention versus a fourteen-day
requirement. Approve appropriate policy; do not lower thresholds just to get green.
Days and point counts are not interchangeable. Listed restore points are not
verified restores. [Job-design checks](pack/docs/job-design.md) cover opt-in VMware
tag preference and explicit service classes, with clear catch-all limitations.

## Repository and migration

`pack/` is the complete installable pack; `archive/` preserves lab tooling,
development tests and historical notes outside the installation source. Native
assessment controls stay in `pack/tests/`.

Existing repository-root installs should reinstall using `/pack@main` above.
Let Maester update its lock; do not edit pinned files manually. Older locks can
still refer to their older commit's layout. For Maester 2.x, follow the official
[3.x upgrade guide](https://maester.dev/docs/upgrading-from-2x).
