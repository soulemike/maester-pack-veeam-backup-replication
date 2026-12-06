## What this checks

- Scope:
  - Timestamp of the last successful configuration backup.
  - Assessment requires authorized read access to configuration-backup settings.
- Observed setting:
  - Successful-backup timestamp and its age.
  - Denied access or unusable, future-dated, or invalid-offset timestamp evidence is **Investigate**.
- Requirement/default: A successful configuration backup is within the configured age limit. The pack default is **48 hours**, not a Veeam requirement.
- Result:
  - **Pass:** The timestamp is within the limit.
  - **Fail:** The last successful backup is older than the limit.
  - **Investigate:** Access is denied or usable timestamp evidence is unavailable or invalid.
- Not assessed: Backup recoverability.

## Why this matters

- **NIST Cybersecurity Framework — PR.DS-11 (Supporting):** Configuration-backup freshness supports maintained recovery assets under PR.DS-11, without proving usable restoration or coverage of all dependencies. Source version: 2.0, final 2024-02-26.
- **NIST SP 800-53 — CP-9 (Supporting):** Recent configuration-backup success supports backup-infrastructure recovery arrangements under CP-9, not complete system recovery. Source version: Revision 5, control catalog Release 5.2.0.
- **NIST SP 1339: OT Backup Quick Start Guide — Regular backup creation (Supporting):** For applicable OT infrastructure, recent configuration-backup success supports the regular-backup topic only; change management and exercises remain separate. Source version: Final, 2026-06-17.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [Configuration Backup](https://helpcenter.veeam.com/docs/vbr/userguide/export_vbr_config.html)
- [Configuration Backup Schedule](https://helpcenter.veeam.com/docs/vbr/userguide/vbr_config_schedule.html)

## Remediation

1. Diagnose the latest configuration-backup run and resolve errors or scheduling issues.
2. Review Veeam's configuration backup and schedule guidance, then verify a successful new run.

<!--- Results --->
%TestResult%
