## What this checks

- Scope:
  - Configuration-backup schedule coverage.
  - Assessment requires authorized read access to configuration-backup settings.
- Observed setting:
  - Schedule enablement, kind, and days.
  - Known disabled is **Fail** even if days are unavailable.
- Requirement/default: Cover `VBR.RequiredConfigurationBackupDays` (default: all seven weekdays). Site policy may set one to seven unique days. This is not a Veeam mandate.
- Result:
  - **Pass:** Scheduling is enabled and covers all required weekdays.
  - **Fail:** Scheduling is disabled, or known schedule days omit a required day.
  - **Investigate:** Access is denied, evidence is missing or malformed, or policy is invalid. Monthly or unsupported cadence is not weekday coverage.
- Not assessed: Whether a run completed or data is recoverable.

## Why this matters

- **NIST Cybersecurity Framework — PR.DS-11 (Partial):** A configured recurring schedule supports regular backup creation under PR.DS-11; scheduled work may still fail or never execute. Source version: 2.0, final 2024-02-26.
- **NIST SP 800-53 — CP-9 (Partial):** Scheduled configuration protection contributes to CP-9 backup frequency arrangements; it does not establish actual RPO performance. Source version: Revision 5, control catalog Release 5.2.0.
- **NIST SP 1339: OT Backup Quick Start Guide — Regular backup creation (Partial):** Where VBR protects OT infrastructure, recurring configuration backups can support the guide's regular-backup topic. OT asset coverage, testing and exercises are separate. Source version: Final, 2026-06-17.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [Configuration Backup Schedule](https://helpcenter.veeam.com/docs/vbr/userguide/vbr_config_schedule.html)

## Remediation

1. Enable configuration-backup scheduling and select the days required by site policy, or adjust `VBR.RequiredConfigurationBackupDays` to an approved one-to-seven-day baseline.
2. Review Veeam's configuration-backup schedule guidance, then verify an actual successful run separately.

<!--- Results --->
%TestResult%
