## What this checks

- Default scope: All API-visible supported backup jobs. Nonempty expected job IDs override discovery; Explicit mode requires them. Session collection is bounded across jobs, not just per request.

- Scope: Active-session duration for expected jobs with visible, typed session history.
- Observed setting: Active session durations and whether session history is available. No visible history is **Investigate**, not a pass.
- Requirement/default: No assessed active session exceeds the configured duration. The pack default is **12 hours**, not a Veeam requirement.
- Result:
  - **Pass:** Visible, complete history shows no active session over the limit.
  - **Fail:** An active session exceeds the limit.
  - **Investigate:** Expected jobs or history are incomplete, unavailable, or ambiguous.
- Not assessed: Latest completed backup result, backup success, or recoverability.

## Why this matters

- Operational relevance: An operational duration alert is not measured recovery time, RTO/RPO attainment or a restore exercise.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [Job Statistics](https://helpcenter.veeam.com/docs/vbr/userguide/history_statistics.html)

## Remediation

1. Inspect long-running sessions and identify the cause before retrying or changing schedules.
2. Review Veeam's job statistics guidance and assess each enabled job's latest backup result separately with 3002.

<!--- Results --->
%TestResult%
