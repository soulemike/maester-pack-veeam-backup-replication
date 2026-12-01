## What this checks

- Default scope: All API-visible supported backup jobs. Nonempty expected job IDs override discovery; Explicit mode requires them. Session collection is bounded across jobs, not just per request.

- Scope: Latest terminal session in the latest backup run chain for each expected job, following `originalSessionId` retries.
- Observed setting:
  - Latest terminal result and cancellation status.
  - Missing history, running, or unknown state is **Investigate**.
- Requirement: Latest terminal session succeeds and is not cancelled. Warnings follow `VBR.WarningHandling`. The default is **Investigate**, and policy may set **Fail**.
- Result:
  - **Pass:** The latest terminal session succeeds without cancellation.
  - **Fail:** The session failed or was cancelled, even if `Result=Success`, or warnings are configured to fail.
  - **Investigate:** Warnings use the default policy, or history or status is missing or unknown.
- Not assessed: Backup freshness, running-session duration, or recoverability.

## Why this matters

- **NIST Cybersecurity Framework — PR.DS-11 (Supporting):** A successful latest backup session supports evidence of backup creation under PR.DS-11; success does not prove that its data can be restored. Source version: 2.0, final 2024-02-26.
- **NIST SP 800-53 — CP-9 (Supporting):** Terminal backup outcomes are operational evidence supporting CP-9 arrangements, not sampled restoration or integrity testing. Source version: Revision 5, control catalog Release 5.2.0.
- **NIST SP 1339: OT Backup Quick Start Guide — Regular backup creation (Supporting):** For applicable OT workloads, a successful session is a limited indicator of regular backup execution. OT testing and operational recovery remain unverified. Source version: Final, 2026-06-17.

Framework alignment is supporting evidence only, not compliance. See the pack's `docs/coverage.md`; no benchmark verdict is inferred.

## References

- [Job Statistics](https://helpcenter.veeam.com/docs/vbr/userguide/history_statistics.html)
- [Session Results](https://helpcenter.veeam.com/docs/vbr/userguide/session_results_web.html)

## Remediation

1. Inspect the latest run, retry chain, and warnings for each affected job. Resolve the underlying issue.
2. Review Veeam's job statistics and session results guidance before rerunning.

<!--- Results --->
%TestResult%
