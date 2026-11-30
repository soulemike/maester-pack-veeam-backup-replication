## What this checks

- Scope: Active-session duration for expected jobs with visible, typed session history.
- Observed setting: Active session durations and whether session history is available. No visible history is **Investigate**, not a pass.
- Requirement/default: No assessed active session exceeds the configured duration; pack default is **12 hours** (not a Veeam requirement).
- Result: **Pass** when visible, complete history shows no active session over the limit; **Fail** when an active session exceeds it; **Investigate** when expected jobs or history are incomplete, unavailable, or ambiguous.
- Not assessed: Terminal outcome, backup success, or recoverability.

## References

- [job statistics](https://helpcenter.veeam.com/docs/vbr/userguide/history_statistics.html)

## Remediation

1. Inspect long-running sessions and identify the cause before retrying or changing schedules.
2. Review Veeam's job statistics guidance and assess the latest terminal result separately.

<!--- Results --->
%TestResult%
