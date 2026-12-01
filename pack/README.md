# Veeam Backup & Replication Checks

Community project; not affiliated with or endorsed by Veeam Software.
This read-only pack has **21 native controls** grouped under Implementation,
Configuration, Operations and Security.

## 1. Prepare

Use PowerShell **7.4+**, Maester **3.0.0 GA** and VBR **13.1 / REST 1.3-rev2**.
Follow [setup](docs/setup.md) to install this pack, confirm the REST service and
port, establish certificate trust, and connect an approved integration account.
Then use [baseline and scope selection](docs/baseline.md#first-run-scope-selection)
to review candidate IDs and create `$config` with explicit expected scope.
No hypervisor login, automatic asset selection or configuration changes are needed.
See [compatibility](docs/compatibility.md) for exact tested boundaries.

## 2. Invoke

Once the installed helpers are loaded and you are connected:

```powershell
Invoke-VbrAssessment -Config $config -OutputFolder './reports' -PassThru
```

Or run natively:

```powershell
Invoke-Maester -Pack VBR -SkipBuiltIn -Config $config -OutputFolder './reports'
```

The wrapper adds the [Veeam icon](helpers/assets/NOTICE.md) and shares read
evidence within the assessment. It does not modify Maester or existing reports.
It never creates jobs, starts backups, alters VBR settings or grants roles.

## 3. Understand the report

Open the generated HTML and expand each control. Compare **Current state** with
**Required state**, including every item's result and full identifier.

- **Passed:** visible expected items meet this rule—not global coverage or a verified restore.
- **Failed:** known evidence is below the approved policy; remediate the affected items.
- **Investigate:** unconfigured scope/policy, ambiguous evidence, non-applicability or administrator-only evidence. Read the explanation.
- **Error:** collection/execution failed; use [troubleshooting](docs/troubleshooting.md).
- **Skipped/NotRun:** no passing assessment conclusion.

The default reader profile does not elevate. Administrator-only checks require
separate approval and an approved Backup Administrator identity. Keep human MFA
enabled; only the integration account may have an approved noninteractive exception.

[Baseline policy](docs/baseline.md) keeps days and point counts separate, and
checks 14 complete UTC dates by default. Approve site policy rather than changing
thresholds to obtain passes. [Job-design checks](docs/job-design.md) add opt-in
VMware tag preference and explicit service classes; neither asserts catch-all
asset coverage. Framework references are evidence contributions, not certification.
