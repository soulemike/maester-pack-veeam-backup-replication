# Baseline and overrides

Thresholds, expected inventory, application classification, warning handling,
and required schedule days are configurable where they change policy scope or
limits. Required enablement, online/current repository state, encryption, and
health-check enablement are the purposes of their controls, not configurable
switches for treating disabled protection as compliant. Use explicit per-test
scope/selection for documented exceptions; missing evidence remains Investigate.

Baseline `VBR.v0.1` is a recommendation, not proof of recoverability or compliance. Only Passed counts as compliant; Error, Investigate, Skipped and NotRun do not.

| Setting (`VBR.` prefix) | Default | Meaning |
| --- | --- | --- |
| MinimumServerBuild | 13.1.2.57 | Dated four-part pack default from the reviewed build baseline; revalidate patch guidance. |
| MinimumRetentionDays | 14 | Day-based retention only. |
| MinimumRestorePoints | 14 | Point-count retention only; not equivalent to days. |
| MinimumConfigurationBackupRestorePoints | 14 | Configuration-backup points. |
| RequiredConfigurationBackupDays | Monday–Sunday | Weekdays that the enabled configuration-backup schedule must cover (control 2003). |
| RequiredJobBackupDays | Monday–Sunday | Weekdays that each expected enabled, automatically running job schedule must cover (control 2012). |
| MaximumRestorePointAgeHours | 26 | 24-hour target plus explicit two-hour allowance; not strict 24-hour RPO. |
| MaximumConfigurationBackupAgeHours | 48 | Allows one missed daily cycle. |
| MaximumRunningSessionHours | 12 | Running backup session threshold. |
| MinimumFreeSpacePercent / MinimumFreeSpaceGB | 15 / 20 | Both required; API GB, not GiB. |
| WarningHandling | Investigate | Investigate or Fail; no silent warning pass. |

Native parameter ranges are enforced. The pinned engine supports integer policy settings; fractional hour/GB overrides are not exposed by this milestone.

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
