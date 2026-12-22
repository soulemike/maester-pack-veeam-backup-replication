## What this checks

- Default scope: All API-visible supported backup jobs that are enabled. Known disabled jobs are excluded from assessment and disclosed by name and ID; their history is not collected. Nonempty expected job IDs override discovery; Explicit mode requires them. History collection is bounded across jobs, not just per request.

- Scope: Latest completed backup result in the latest backup run chain for each enabled expected job, following `originalSessionId` retries.
- Observed setting:
  - Latest completed backup result, cancellation status, and warnings.
  - Missing history, a newer attempt that is still running or unresolved, or unknown state is **Investigate**; an older successful result does not replace it.
- Requirement: Each enabled job's latest completed backup result succeeds and is not cancelled. This concerns the latest result, not every historical run or a lifetime failure rate. Warnings follow `VBR.WarningHandling`. The default is **Investigate**, and policy may set **Fail**.
- Result:
  - **Pass:** All assessed enabled jobs have a latest completed backup result that succeeds without cancellation.
  - **Fail:** Any assessed enabled job's latest completed backup failed or was cancelled, even if `Result=Success`, or warnings are configured to fail.
  - **Investigate:** There are no enabled jobs, warnings use the default policy, or history/result evidence is missing or unknown, including an otherwise successful session with no cancellation flag or a newer attempt that is still running.
- Not assessed: Backup freshness, running-attempt duration, disabled-job history, or recoverability.

## Why this matters

- **NIST Cybersecurity Framework — PR.DS-11 (Supporting):** A successful latest backup for each verified enabled supported job supports evidence of backup creation under PR.DS-11; success does not prove that its data can be restored. Source version: 2.0, final 2024-02-26.
- **NIST SP 800-53 — CP-9 (Supporting):** Latest backup results are operational evidence supporting CP-9 arrangements, not sampled restoration or integrity testing. Source version: Revision 5, control catalog Release 5.2.0.
- **NIST SP 1339: OT Backup Quick Start Guide — Regular backup creation (Supporting):** For applicable OT workloads, a successful latest backup is a limited indicator of regular backup execution. OT testing and operational recovery remain unverified. Source version: Final, 2026-06-17.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [Job Statistics (VBR 13)](https://helpcenter.veeam.com/docs/vbr/userguide/history_statistics.html?ver=13)
- [Session Results (VBR 13)](https://helpcenter.veeam.com/docs/vbr/userguide/session_results_web.html?ver=13)

## Remediation

1. Inspect the latest backup run, correlated retry chain, and warnings for each affected enabled job. Resolve the underlying issue; do not rely on an older successful result when a newer attempt is running or incomplete.
2. Review Veeam's job statistics and backup result guidance before rerunning.

<!--- Results --->
%TestResult%
