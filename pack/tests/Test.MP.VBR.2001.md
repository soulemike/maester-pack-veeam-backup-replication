## What this checks

- Scope:
  - Current configuration-backup enablement setting.
  - Assessment requires authorized read access to configuration-backup settings.
- Observed setting:
  - Enabled, disabled, or unavailable/ambiguous.
  - Denied access or an explicit reader restriction is **Investigate**.
- Requirement: Configuration backup is enabled.
- Result:
  - **Pass:** Configuration backup is enabled.
  - **Fail:** Configuration backup is disabled.
  - **Investigate:** Access is denied or setting evidence is missing or ambiguous.
- Not assessed: Whether a backup ran or its data is recoverable.

## Why this matters

- **NIST Cybersecurity Framework — PR.DS-11 (Partial):** Enabling configuration backups supports creation of recovery assets under PR.DS-11; execution and recovery testing still need separate evidence. Source version: 2.0, final 2024-02-26.
- **NIST SP 800-53 — CP-9 (Partial):** Backing up the VBR configuration contributes to CP-9 recovery arrangements for the backup infrastructure, not full system-data coverage. Source version: Revision 5, control catalog Release 5.2.0.
- **NIST SP 800-209 — Section 4.2: Data Protection (Partial):** Protection of backup-server settings is one configuration facet of the Data Protection topic; procedures and successful restoration are not demonstrated. Source version: Final, October 2020; not the 2026 Revision 1 draft.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [Configuration Backup](https://helpcenter.veeam.com/docs/vbr/userguide/export_vbr_config.html)

## Remediation

1. Select an approved repository and enable configuration backup.
2. Consult Veeam's configuration backup guidance, then verify execution and recovery procedures separately.

<!--- Results --->
%TestResult%
