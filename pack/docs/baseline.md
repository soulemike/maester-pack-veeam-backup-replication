# Baseline and overrides

Thresholds, expected inventory, application classification, warning handling,
and required schedule days are configurable where they change policy scope or
limits. Required enablement, online/current repository state, encryption, and
health-check enablement are the purposes of their controls, not configurable
switches for treating disabled protection as compliant. Use explicit per-test
scope/selection for documented exceptions; missing evidence remains Investigate.

Baseline `VBR.v0.1` is a recommendation, not proof of recoverability or framework compliance. Passed satisfies only the individual configured rule; Error, Investigate, Skipped and NotRun do not. See the [coverage crosswalk and explicit benchmark gaps](coverage.md) for evidence contributions and limitations.

| Setting (`VBR.` prefix) | Default | Meaning |
| --- | --- | --- |
| ScopeMode | All | Automatically discovers API-visible supported inventory for empty ID lists. Explicit requires declared scope; an empty list then Investigates. |
| PreferredHypervisorAssignment | Empty | 2014: `Tags` checks VMware and Hyper-V/SCVMM; `Unconfigured` explicitly opts out; empty preserves the legacy VMware-only setting. |
| PreferredVmwareAssignment | Unconfigured | Legacy VMware-only 2014 preference; retained for existing configurations. |
| ServiceClassPolicyJson | Empty | 2015 explicit JSON classes and job assignments; no inferred tiers. |
| CatchAllJobId / CatchAllJobName | Empty | 2016: explicitly designate one job by UUID or uniquely matched literal name; check configured retention and schedule, not universal coverage. |
| MinimumServerBuild | 13.1.2.57 | Dated four-part pack default from the reviewed build baseline; revalidate patch guidance. |
| MinimumRetentionDays | 14 | 2010: minimum day-based retention. A verified point-based mode fails regardless of quantity; unknown mode or unverified day quantity investigates. |
| MinimumRestorePoints | 14 | Retained for backward compatibility; no longer affects 2011's mode-based legacy migration check. Not equivalent to days. |
| MinimumAvailableRestorePoints | 14 | Actual API-listed points in one correlated job history per expected object (3006); independent of configured retention mode. |
| RequiredRecoveryDays | 14 | Approved complete UTC-date coverage default before today (3007). Explicit zero opts out with Investigate; not derived from VBR retention. |
| MinimumConfigurationBackupRestorePoints | 14 | Configuration-backup points. |
| RequiredConfigurationBackupDays | Monday–Sunday | Weekdays that the enabled configuration-backup schedule must cover (control 2003). |
| RequiredJobBackupDays | Monday–Sunday | Weekdays that each expected enabled, automatically running job schedule must cover (control 2012). |
| MaximumRestorePointAgeHours | 26 | 24-hour target plus explicit two-hour allowance; not strict 24-hour RPO. |
| MaximumConfigurationBackupAgeHours | 48 | Allows one missed daily cycle. |
| MaximumSecurityAnalyzerAgeHours | 48 | Site-policy freshness limit for the latest Veeam-reported analyzer run (1003); not a Veeam standard. |
| MaximumRunningSessionHours | 12 | Running backup session threshold. |
| MinimumFreeSpacePercent / MinimumFreeSpaceGB | 15 / 20 | Both required; API GB, not GiB. |
| WarningHandling | Investigate | Investigate or Fail; no silent warning pass. |

Native parameter ranges are enforced. The pinned engine supports integer policy settings; fractional hour/GB overrides are not exposed by this milestone.

In report tables, the required-state row appears before the first evidence row; column headers repeat on long tables.

Controls 1003 and 4020 use the VBR Security & Compliance Analyzer's reported
metadata and findings. They do not directly validate Windows operating-system
settings. 1003 applies the configurable 48-hour site-policy age limit to the
latest analyzer run; 4020 reviews retrieved findings and cannot associate an
individual finding with a particular run. Neither result is a Windows-host
security verdict. Missing or inaccessible analyzer API evidence is not treated
as a clean run.

Controls 5010–5016 are Windows-host validation placeholders and always return
**Skipped**. They collect no OS evidence or make OS/API requests on any platform,
including when Maester runs on Windows VBR. They do not use WinRM or infer a host
connection from the VBR role. A skipped placeholder is not passed, compliant, or
assessed; the listed Windows states remain unassessed until a host-bound OS
collector and site policy are implemented.

Controls 4030–4032 are **Info-severity review advisories** and always return
**Investigate**. 4030 reviews VBR users through an administrator-gated REST
`1.3-rev2` GET; 4031 reviews registered applications through an
administrator-gated REST `1.3-rev3` GET. 4032 reviews the current run's
connection and authentication context. They expose only review fields such as
names, roles, MFA/service-account flags, application owner, non-secret client ID
and expiry. They do not assess whether an underlying operating-system account is
enabled, infer JWT configuration, or establish compliance. Missing access or
evidence is not a clean result. Never include credential or token values in
reports or configuration.

## Reading the report

Open the generated HTML report and expand a control. Compare **Current state**
(the collected Veeam-reported evidence) with **Required state** (the configured
requirement). Required-state rows precede evidence; long tables repeat their
column headers so each group of rows remains readable.

- **Passed:** the assessed items meet that individual rule.
- **Failed:** known evidence is below the configured requirement.
- **Investigate:** advisory review is needed, policy or evidence is incomplete,
  discovery limits were reached, or required administrator access is unavailable.
- **Skipped:** the seven Windows-host placeholders collected no OS evidence.
  Separately, 2011 skips only for a complete, nonempty, verified all-day-based job
  set; this is not a pass or compliance evidence.
- **Error:** collection or execution failed; follow the
  [troubleshooting guidance](troubleshooting.md).

Review the report's scope disclosure and excluded or unresolved objects. Assets
never backed up may not be discoverable. Passing a rule is not proof of complete
asset protection, usable recovery points, a successful restore or full framework
compliance. Framework views cover mapped supporting evidence only.

4011 is an Info-severity application-aware processing advisory and always
Investigates; it is not a blanket pass/fail requirement for every job. 3002 checks
each enabled job's latest backup result, not the absence of failures across all
history. The identity advisories 4030–4032 also always Investigate; their metadata
does not certify account-enabled state, JWT configuration or effective privileges.

## First-run scope selection

The default `Invoke-Maester -Pack VBR -SkipBuiltIn` assessment discovers **all
API-visible supported inventory** without an ID list or config variable.
`VBR.ScopeMode = All` uses automatic scope independently for jobs, repository
state records and protected objects. A nonempty ID list overrides that axis;
limiting jobs also limits which backups supply automatically discovered objects.
With declared object IDs and automatic jobs, backup membership identifies the
qualified jobs associated with those objects instead of requiring unrelated jobs
to protect them.

To require only declared scope, use `VBR.ScopeMode = Explicit`. Empty expected
lists then Investigate; this is the previous empty-scope behavior. Existing
nonempty scope lists remain overrides. Intentional empty lists must use Explicit
mode now, otherwise they request discovery.

The following steps are **optional manual scope selection**, not pack bootstrap.
Load the [inventory helper](setup.md#optional-inventory-discovery-and-scoped-policy)
before using `Get-VbrInventory`. Save the selected IDs in Maester configuration
or pass them in `$config` for one run.

Inventory is a starting point for operator selection, not an instruction to assess everything returned. The initial inventory returns candidate jobs and repositories. Protected-object candidates are retrieved separately for selected jobs and may include historical objects; they are not an authoritative current-asset inventory. Empty inventory is possible and is Investigate, not evidence that everything is protected.

Display the candidates and record the names you intend to assess:

```powershell
$inventory = Get-VbrInventory
if (-not $inventory.Complete) {
    throw 'Initial inventory is incomplete. Review warnings before selecting names or IDs.'
}
$inventory.Jobs | Format-Table Name, Id
$inventory.Repositories | Format-Table Name, Id

# Replace these with the exact job names selected under your approved scope.
$selectedJobNames = @('Approved job name')
$selectedJobs = @(foreach ($name in $selectedJobNames) {
    $match = @($inventory.Jobs | Where-Object Name -EQ $name)
    if ($match.Count -ne 1) { throw "Job name is missing or ambiguous: $name. Select its exact ID instead." }
    $match[0]
})

$jobDetails = Get-VbrInventory -JobId $selectedJobs.Id
if (-not $jobDetails.Complete) {
    throw 'Protected-object inventory is incomplete. Resolve its warnings before setting assessment scope.'
}
$jobDetails.ProtectedObjects | Format-Table Name, Id, JobIds

# Replace with the exact repository names and protected-object IDs you approved.
$selectedRepositoryNames = @('Approved repository name')
$selectedRepositories = @(foreach ($name in $selectedRepositoryNames) {
    $match = @($inventory.Repositories | Where-Object Name -EQ $name)
    if ($match.Count -ne 1) { throw "Repository name is missing or ambiguous: $name. Select its exact ID instead." }
    $match[0]
})
$selectedProtectedObjectIds = @('Replace with an exact Id from the table above')
if (@($selectedProtectedObjectIds | Where-Object { $_ -notin $jobDetails.ProtectedObjects.Id }).Count) {
    throw 'A selected protected-object ID was not in the reviewed candidate list.'
}
```

Select protected object IDs only after reviewing the displayed candidates. If the detailed inventory is incomplete because of truncation, missing data, or per-backup errors, do not use it to define scope; resolve the cause and retrieve it again. Do not automatically select every candidate or treat candidates as a current asset list.

Apply only the explicitly chosen scope to Maester. The classification list is for jobs independently confirmed as application-aware; do not classify all jobs to silence control 4011.

```powershell
$config = @{
    GlobalSettings = @{
        'VBR.ExpectedJobIds' = @($selectedJobs.Id)
        'VBR.ExpectedRepositoryIds' = @($selectedRepositories.Id)
        'VBR.ExpectedProtectedObjectIds' = $selectedProtectedObjectIds
        # Add only job IDs independently confirmed as application-aware:
        # 'VBR.ClassifiedApplicationJobIds' = @('<confirmed-application-aware-job-guid>')
    }
}
```

In All mode, empty lists select automatic API-visible scope—not a complete
organizational asset universe. In Explicit mode, they are unconfigured.
Revisit manual names and IDs whenever the approved assessment scope changes.

See [job assignment and service classes](job-design.md) for the opt-in tag
preference, explicit class-policy and designated catch-all examples. Their
unconfigured defaults Investigate. The catch-all check uses the existing
MinimumRetentionDays and RequiredJobBackupDays policy for its selected job;
none of these checks prove universal asset protection.

### Configured retention versus listed history

2010 requires configured **day-based retention**; 2011 checks retention mode as a
legacy migration policy, not a restore-point quantity threshold. A complete,
nonempty assessed job set with known day-based modes is natively Skipped by 2011,
not Passed. Any known point-based mode fails; unknown modes or incomplete scope
investigate. Mode detection is independent of quantity, so a known day mode with
unknown quantity may skip 2011 while 2010 investigates. The `MinimumRestorePoints`
setting remains for backward compatibility but no longer changes 2011. Neither
2010 nor 2011 counts listed inventory. 3006 separately counts unique API-listed points
within a single correlated job history, and 3007 checks an explicitly approved
complete-UTC-date window. Multiple daily points, retries, missed jobs and retention
boundaries prevent a general days-to-points equivalence. The UTC calendar window
also differs from elapsed-time retention and local schedules; an edge point can
expire without demonstrating a missed local backup. Listed metadata is not a
usability or restore verification claim.

Veeam v13 deprecates point-based retention for **new jobs**; existing point-based
jobs may continue after upgrade. The pack's 2010/2011 migration policy recommends
reviewing known point-based jobs for an approved upgrade or migration to day-based
retention; it does not claim Veeam requires existing jobs to stop working, and
assessment does not change VBR configuration. No day/point number conversion is
made. Controls 3006/3007 use actual listed IDs/timestamps and are independent of
retention mode. The 14-day retention threshold and 14-listed-point threshold are
separate site policies, not equivalent baselines; Veeam's documented ordinary-job
default is 7 days. See [Veeam's retention guidance](https://helpcenter.veeam.com/docs/vbr/userguide/retention_policy.html).

For an explicitly approved daily UTC policy, select the new controls and set both
requirements independently:

```powershell
Invoke-Maester -Pack VBR -SkipBuiltIn -TestId MP.VBR.3006,MP.VBR.3007 -Config @{
    GlobalSettings = @{
        'VBR.ExpectedJobIds' = @('<expected-job-guid>')
        'VBR.ExpectedProtectedObjectIds' = @('<expected-object-guid>')
        'VBR.MinimumAvailableRestorePoints' = 14
        'VBR.RequiredRecoveryDays' = 14
    }
}
```

Framework evidence can be selected using native tags, for example `-Tag 'Framework:csf'`. Those tests have supporting/partial evidence references, not
framework compliance verdicts. Classification and per-framework explanations
are checked against `catalog/coverage.json`.

Automatic job scope includes the four qualified backup families: VBR-managed
Windows/Linux Agent, VMware and Hyper-V. Known unsupported job types are disclosed
as unassessed; an unknown/malformed type cannot be silently treated as supported.
Empty visible inventory Investigates, never passes. Repository scope covers the
state records returned by the API, not every possible logical repository type.

For application-aware processing (4011), All mode reports the setting and
site-provided classification for all supported jobs. The control is advisory and
always Investigates with Info severity; it does not pass or fail jobs based on
those values. Application-aware processing is relevant only to applicable
workloads; SQL Server and Active Directory are known scenarios, but applicability
must be reviewed for the actual workload. `ClassifiedApplicationJobIds` remains
explicit site input and is never inferred from operating system, job family, or
job name. Do not assign classifications merely to change the result. The reported
setting does not prove application consistency or a successful restore. Unknown
families/properties/enums remain unknown rather than being interpreted as disabled.

### Discovery limits and API load

Automatic discovery is bounded and never treats a truncated subset as complete:
job/repository listings are capped at 1,000, backup-object discovery at 32 backup
lookups and 100 unique objects, and history collection at 100,000 point/session
records with a 32-MB combined session budget. Each control also has a request and
time budget. A limit or unresolved scope is reported as Investigate/Error, not a
partial clean pass. Orphan/imported backups and unsupported job types are
identified as unassessed; never-backed-up assets may be absent entirely.

The control budget is **256 evidence operations and five minutes**. Job-detail
and per-job session reads share that budget: approximately 255 jobs fit a simple
job-setting check, and 127 fit a session check, with fewer possible when other
reads are needed. Protected-object discovery checks at most 32 selected backups
even for a declared object subset. If a legitimate larger inventory exceeds the
budget, narrow it with expected-ID overrides/Explicit mode; do not interpret the
limit error as a policy failure or a successful partial assessment.

Backups belonging to visible jobs intentionally outside the selected scope are
listed as **out of scope**, not unknown. Backups whose job cannot be resolved
are listed separately as **unresolved**, and cannot support a clean pass.
Objects retained in historical backups can include decommissioned machines;
their stale points may Fail freshness in All mode. Use an explicit override for
an approved active-only policy rather than pretending those records do not exist.

Direct native runs collect fresh evidence per control. They do not share a
connection-lifetime cache, so a large inventory can generate many GET requests
and changes during a run may yield different snapshots. The optional wrapper
shares evidence within its existing bounded assessment cache; it is not required.

### Schedule coverage policy (2003 and 2012)

The seven-day default retains the original daily baseline; these are configurable **site-policy** thresholds, not universal vendor requirements. Set one to seven *unique*, correctly spelled weekday names (`Monday` through `Sunday`) independently for configuration backups and expected jobs. A schedule passes only when its actual days include **every** required day; extra scheduled days are fine. A known enabled schedule missing required days, or a disabled schedule (and for jobs, disabled job or automatic execution off), fails. Missing, unknown, or malformed schedule evidence is Investigate; invalid or duplicate policy days cannot produce a pass. The assessment recognizes `Everyday`, `WeekDays` and explicit `SelectedDays` in the documented daily schedule model. Hourly, monthly, manual and chained scheduling are not inferred to cover these days.

For a site-approved weekday schedule, override both independently as needed:

```powershell
Invoke-Maester -Pack VBR -SkipBuiltIn -Config @{
    GlobalSettings = @{
        'VBR.ExpectedJobIds' = @('11111111-1111-1111-1111-111111111111')
        'VBR.RequiredConfigurationBackupDays' = @('Monday','Tuesday','Wednesday','Thursday','Friday')
        'VBR.RequiredJobBackupDays' = @('Monday','Tuesday','Wednesday','Thursday','Friday')
    }
}
```

Scope expected jobs according to the approved automatic-schedule policy. Schedule coverage describes configuration only: separately review actual execution and restore evidence.

```powershell
# Entire selected pack: native configuration overlay
Invoke-Maester -Pack VBR -SkipBuiltIn -Config @{
    GlobalSettings = @{
        'VBR.ExpectedJobIds' = @('11111111-1111-1111-1111-111111111111')
        'VBR.MaximumRestorePointAgeHours' = 24
    }
}

# One selected test: native runtime parameter overrides GlobalSettings
Invoke-MtTest -Id MP.VBR.3001 -Parameter @{ MaximumRestorePointAgeHours = 24 }
```

Precedence is selected-test runtime parameter, native instance/test TestSettings, GlobalSettings, then test default. The native integration suite verifies GlobalSettings and runtime precedence. Persist configuration with Maester's documented TestSettings/GlobalSettings format, not a parallel pack policy engine.

Current limits: health-check control 2013 evaluates enablement only, not weekly frequency. Scope 2012 to jobs subject to the configured automatic weekday-coverage policy via test-specific ExpectedJobIds; do not apply it indiscriminately to approved manual/chained jobs. Encryption checks observe current configuration, not historical backup-file encryption. Restore freshness uses object-scoped reads and backup/job correlations, not the latest job timestamp; incomplete correlations Investigate. This does not prove every undeclared job/object or restore success.

For retention controls 2010/2011, day and point-count units are not interchangeable. 2010 requires day-based retention and fails a verified point-based mode; unknown mode or unverified day quantity investigates. 2011 is a migration-mode check: any known point-based mode fails, a complete nonempty set of known day-based modes skips (not passes), and unknown mode or incomplete/empty scope investigates. Mode detection is independent of quantity. For repository controls 1002/3004, a known offline or outdated state is Fail even when other status or capacity evidence is unknown; missing evidence without a known failing state is Investigate.
