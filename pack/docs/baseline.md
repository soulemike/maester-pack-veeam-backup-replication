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
| PreferredHypervisorAssignment | Empty | 2014: `Tags` checks VMware and Hyper-V/SCVMM; `Unconfigured` explicitly opts out; empty preserves the legacy VMware-only setting. |
| PreferredVmwareAssignment | Unconfigured | Legacy VMware-only 2014 preference; retained for existing configurations. |
| ServiceClassPolicyJson | Empty | 2015 explicit JSON classes and job assignments; no inferred tiers. |
| CatchAllJobId / CatchAllJobName | Empty | 2016: explicitly designate one job by UUID or uniquely matched literal name; check configured retention and schedule, not universal coverage. |
| MinimumServerBuild | 13.1.2.57 | Dated four-part pack default from the reviewed build baseline; revalidate patch guidance. |
| MinimumRetentionDays | 14 | Day-based retention only. |
| MinimumRestorePoints | 14 | Point-count retention only; not equivalent to days. |
| MinimumAvailableRestorePoints | 14 | Actual API-listed points in one correlated job history per expected object (3006); independent of configured retention mode. |
| RequiredRecoveryDays | 14 | Approved complete UTC-date coverage default before today (3007). Explicit zero opts out with Investigate; not derived from VBR retention. |
| MinimumConfigurationBackupRestorePoints | 14 | Configuration-backup points. |
| RequiredConfigurationBackupDays | Monday–Sunday | Weekdays that the enabled configuration-backup schedule must cover (control 2003). |
| RequiredJobBackupDays | Monday–Sunday | Weekdays that each expected enabled, automatically running job schedule must cover (control 2012). |
| MaximumRestorePointAgeHours | 26 | 24-hour target plus explicit two-hour allowance; not strict 24-hour RPO. |
| MaximumConfigurationBackupAgeHours | 48 | Allows one missed daily cycle. |
| MaximumRunningSessionHours | 12 | Running backup session threshold. |
| MinimumFreeSpacePercent / MinimumFreeSpaceGB | 15 / 20 | Both required; API GB, not GiB. |
| WarningHandling | Investigate | Investigate or Fail; no silent warning pass. |

Native parameter ranges are enforced. The pinned engine supports integer policy settings; fractional hour/GB overrides are not exposed by this milestone.

## First-run scope selection

This is optional follow-up to the minimal `Invoke-Maester -Pack VBR -SkipBuiltIn`
run. A config variable is not required to generate a report; explicit scope is
needed to evaluate the intended jobs, repositories and protected objects. Load
the [optional inventory helper](setup.md#optional-inventory-discovery-and-scoped-policy)
before using `Get-VbrInventory` below. The resulting `$config` is an overlay, not
a mandatory pack bootstrap step; saved Maester configuration is also supported.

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

An explicit scope is important: an empty expected list is not an implicit “all assets” selection. Revisit the selected names and IDs whenever the approved assessment scope changes.

See [job assignment and service classes](job-design.md) for the opt-in tag
preference, explicit class-policy and designated catch-all examples. Their
unconfigured defaults Investigate. The catch-all check uses the existing
MinimumRetentionDays and RequiredJobBackupDays policy for its selected job;
none of these checks prove universal asset protection.

### Configured retention versus listed history

2010 checks configured **days**; 2011 checks configured **restore-point quantity**.
Neither counts listed inventory. 3006 separately counts unique API-listed points
within a single correlated job history, and 3007 checks an explicitly approved
complete-UTC-date window. Multiple daily points, retries, missed jobs and retention
boundaries prevent a general days-to-points equivalence. The UTC calendar window
also differs from elapsed-time retention and local schedules; an edge point can
expire without demonstrating a missed local backup. Listed metadata is not a
usability or restore verification claim.

Veeam v13 deprecates point-based retention for **new jobs**, but keeps existing
point-based jobs working after upgrade. Therefore 2011 still checks a configured
`RestorePoints` policy where applicable; `Days` is Investigate/not comparable,
not a numeric conversion. New controls 3006/3007 use actual listed IDs/timestamps
and are independent of that configuration mode. The pack's configurable
14-day/14-point baselines are site policy, not Veeam's documented ordinary-job
default of 7 days. See [Veeam's retention guidance](https://helpcenter.veeam.com/docs/vbr/userguide/retention_policy.html).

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

Explicit `ExpectedJobIds`, `ExpectedRepositoryIds`, and `ExpectedProtectedObjectIds` establish the declared assessment scope. Empty inventory is Investigate, not “everything protected.” For application-aware processing (4011), scope `ExpectedJobIds` to application-bearing jobs; `ClassifiedApplicationJobIds` records explicit classification but does not filter out a known disabled setting. Known disabled processing is Fail even when classification is absent; enabled but unclassified, unknown-family, or missing-setting evidence is Investigate. Do not infer application classification from OS type or include bare OS jobs to satisfy the control. The Agent VSS reference is applicable guidance, not comprehensive guidance for every job family. Unknown job families/properties/enums do not become disabled settings or passes.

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

For retention controls 2010/2011, day and point-count units are not interchangeable; a known value in the other unit is Investigate in the selected control and should be assessed with the corresponding control. For repository controls 1002/3004, a known offline or outdated state is Fail even when other status or capacity evidence is unknown; missing evidence without a known failing state is Investigate.
