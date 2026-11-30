## What this checks

- Scope: Latest terminal session in the latest backup run chain for each expected job, following `originalSessionId` retries.
- Observed setting: Latest terminal result and cancellation status; missing history, running, or unknown state is **Investigate**.
- Requirement: Latest terminal session succeeds and is not cancelled. Warnings follow `VBR.WarningHandling` (default **Investigate**; policy may set **Fail**).
- Result: **Pass** for success without cancellation; **Fail** for failed or cancelled (even if Result=Success), or warnings configured to fail; **Investigate** for default-policy warnings or missing/unknown history/status.
- Not assessed: Backup freshness, running-session duration, or recoverability.

## References

- [job statistics](https://helpcenter.veeam.com/docs/vbr/userguide/history_statistics.html)
- [session results](https://helpcenter.veeam.com/docs/vbr/userguide/session_results_web.html)

## Remediation

1. Inspect the latest run, retry chain, and warnings for each affected job; resolve the underlying issue.
2. Review Veeam's job statistics and session results guidance before rerunning.

<!--- Results --->
%TestResult%
