## What this checks

- Default scope: All API-visible supported backup jobs. Nonempty expected job IDs override discovery; Explicit mode requires declared IDs. Incomplete scope cannot produce a clean pass.

- Scope:
  - Current encryption settings for expected jobs.
  - The supported common capability model includes Agent, VMware, or Hyper-V backups.
- Observed setting: Encryption is enabled, disabled, or missing/unsupported for an expected job.
- Requirement: Encryption is enabled for each expected supported job.
- Result:
  - **Pass:** Encryption is enabled for every expected supported job.
  - **Fail:** Any known expected job has encryption disabled.
  - **Investigate:** Expected-job, job-family, or setting evidence is missing or unsupported.
- Not assessed: Historical restore-point encryption, successful execution, or recoverability.

## Why this matters

- **NIST Cybersecurity Framework — PR.DS-11 (Partial):** Job encryption supports the protection facet of PR.DS-11; current settings do not establish protection of every historical restore point. Source version: 2.0, final 2024-02-26.
- **NIST SP 800-53 — CP-9(8) (Partial):** Enabled job encryption contributes configuration evidence toward CP-9(8), not complete cryptographic protection, algorithm approval or key management. Source version: Revision 5, control catalog Release 5.2.0.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [Agent Storage Settings](https://helpcenter.veeam.com/docs/vbr/userguide/agent_job_advanced_storage.html)
- [Backup Health Check](https://helpcenter.veeam.com/docs/vbr/userguide/backup_health_check.html)

## Remediation

1. Confirm the supported job type and approved key custody. Enable encryption if required by policy.
2. Review Veeam's Agent storage settings and health-check guidance, then validate subsequent backups.

<!--- Results --->
%TestResult%
