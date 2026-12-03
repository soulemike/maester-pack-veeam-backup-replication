## What this checks

- Default scope: All API-visible supported backup jobs. The test is advisory: application-aware processing is relevant only to applicable workloads, and the pack does not infer which jobs those are. Explicit mode requires declared scope.

- Scope:
  - `ClassifiedApplicationJobIds` records site-provided classification; it is not inferred from operating system, job family, or job name.
  - Use a per-test `ExpectedJobIds` override only when the approved assessment scope is narrower than all visible supported jobs.
- Observed setting:
  - Application-aware setting and its configured state.
  - Site-provided classification, reported separately for each job.
- Requirement: Review the reported setting and classification for each job against the actual workload. This control always returns **Investigate** with **Info** severity; it has no Pass or Fail outcome.
- Not assessed: Whether a workload needs application-aware processing, whether processing is effective, or whether a backup is application-consistent. There is no hypervisor prerequisite. Agent VSS is applicable guidance but is not comprehensive for all job families.

## Why this matters

- **NIST Cybersecurity Framework — PR.DS-11 (Supporting):** Informational review of application-aware settings may inform suitable backups for known SQL Server or Active Directory workloads under PR.DS-11; workload applicability and functioning restored services are not tested. Source version: 2.0, final 2024-02-26.
- **NIST SP 800-53 — CP-9 (Supporting):** Application-processing configuration can inform CP-9 backup arrangements for applicable workloads, but does not prove application consistency, complete dependencies or successful reconstitution. Source version: Revision 5, control catalog Release 5.2.0.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [Application-Aware Processing — VMware vSphere (VBR 13)](https://helpcenter.veeam.com/docs/vbr/userguide/application_aware_processing.html?ver=13)
- [Application-Aware Processing — Microsoft Hyper-V (VBR 13)](https://helpcenter.veeam.com/docs/vbr/userguide/application_aware_processing_hv.html?ver=13)
- [Supported Applications — Managed Agent Backup (VBR 13)](https://helpcenter.veeam.com/docs/vbr/userguide/agents_supported_platforms.html?ver=13)
- [Agent VSS](https://helpcenter.veeam.com/docs/vbr/userguide/agent_job_vss_general.html)

## Remediation

1. Review which workloads need application-aware processing; SQL Server and Active Directory are known relevant scenarios, but applicability depends on the workload. Do not assign classifications merely to change this control's result.
2. For applicable workloads, review the reported setting and Veeam guidance. The Agent VSS reference is not comprehensive for every job family. Test application-consistent restore separately; this control cannot establish it.

<!--- Results --->
%TestResult%
