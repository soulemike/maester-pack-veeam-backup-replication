## What this checks

- Designate one existing job explicitly with `VBR.CatchAllJobId` (UUID) or `VBR.CatchAllJobName` (literal exact name, case-insensitive). Both supplied selectors must identify the same job. Empty defaults are **Investigate** without API requests. This designation is independent of `VBR.ExpectedJobIds`.
- **Pass:** The designated supported job is enabled, runs automatically on each `VBR.RequiredJobBackupDays` weekday and has at least `VBR.MinimumRetentionDays` of day-based retention (defaults: every weekday; 14 days).
- **Fail:** A known retention shortfall, disabled job, manual or disabled daily schedule, or missing required weekday. Known failures dominate other unknown settings.
- **Investigate:** Missing, ambiguous, invalid or renamed designation, unknown job family/settings/schedule, or retention measured in restore points rather than days. No job is auto-selected by a name guess or wildcard.
- This is the configuration of **one user-designated job**, not an API job class, asset-coverage proof, executed backup, restore-point inventory or recoverability assurance.

## Why this matters

- Operational relevance: Configured state of a user-designated catch-all job does not prove effective asset inclusion, complete protection, execution or recovery.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [VBR 13 REST API Jobs, revision 1.3-rev2](https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev2/tag/Jobs)
- [Veeam short-term retention](https://helpcenter.veeam.com/docs/vbr/userguide/retention_policy.html)
- [VBR-managed Agent job scheduling](https://helpcenter.veeam.com/docs/vbr/userguide/agent_job_schedule.html)

## Remediation

1. Designate the intended job by its exact ID or unique name, then check its enabled automatic weekday schedule and day-based retention.
2. Verify effective protected-object membership and recovery separately against an authoritative inventory.

<!--- Results --->
%TestResult%
