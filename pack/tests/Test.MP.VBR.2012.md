## What this checks

- Scope:
  - All API-visible supported backup jobs by default. Nonempty expected job IDs narrow the rule to selected jobs; Explicit mode requires a declared list.
  - Scope `ExpectedJobIds` per test. Approved manual/chained jobs need not be included.
- Observed setting:
  - Expected-job inventory, job enablement, and automatic execution.
  - Schedule enablement, supported schedule kind, and configured days.
- Requirement/default: Each scoped job is enabled, automatic, and scheduled for every `VBR.RequiredJobBackupDays` (default: all seven weekdays). Extra days are allowed.
- Result:
  - **Pass:** All scoped jobs meet the requirement.
  - **Fail:** Any scoped job or its execution or schedule is known to be disabled, or a required day is missing.
  - **Investigate:** Inventory or schedule evidence is missing or unknown, cadence is unsupported, or policy is invalid.
- Not assessed: Whether a scheduled run completed or is recoverable. Manual/chained or other unsupported cadence is not inferred to provide weekday coverage.

## Why this matters

- **NIST Cybersecurity Framework — PR.DS-11 (Partial):** Enabled automatic schedules support recurring backup creation under PR.DS-11; they do not prove successful execution. Source version: 2.0, final 2024-02-26.
- **NIST SP 800-53 — CP-9 (Partial):** Job scheduling contributes to CP-9 frequency arrangements, while organization-approved coverage and RPO remain external requirements. Source version: Revision 5, control catalog Release 5.2.0.
- **NIST SP 1339: OT Backup Quick Start Guide — Regular backup creation (Partial):** For applicable OT workloads, recurring automatic backups support the regular-backup topic. This is not evidence of OT backup tests or recovery exercises. Source version: Final, 2026-06-17.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [Agent Job Schedule](https://helpcenter.veeam.com/docs/vbr/userguide/agent_job_schedule.html)

## Remediation

1. Verify the expected-job inventory, enable automatic execution, and apply approved weekday coverage. Adjust `VBR.RequiredJobBackupDays` to a site-approved baseline where appropriate.
2. Review Veeam's Agent job schedule guidance, then check execution results separately.

<!--- Results --->
%TestResult%
