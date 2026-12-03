## What this checks

- Default scope: All API-visible supported jobs when a class policy is configured. Every discovered job must be assigned exactly once; nonempty expected job IDs narrow the scope, and Explicit mode requires them. Classes are never inferred.

- Scope: `VBR.ExpectedJobIds`; each ID must belong to exactly one of at least two named, assigned classes with distinct requirements.
- Opt in: `VBR.ServiceClassPolicyJson` defaults to an empty string (**Investigate**, without collecting jobs). Example: `{"Classes":[{"Name":"Priority","MinimumRetentionDays":28,"RequiredJobBackupDays":["Monday","Tuesday","Wednesday","Thursday","Friday","Saturday","Sunday"],"JobIds":["11111111-1111-1111-1111-111111111111"]},{"Name":"Standard","MinimumRetentionDays":14,"RequiredJobBackupDays":["Monday","Wednesday","Friday"],"JobIds":["22222222-2222-2222-2222-222222222222"]}]}`. Replace both illustrative UUIDs with actual expected job IDs.
- The policy has exactly one `Classes` array, with 2–8 classes. Each class has exactly `Name`, `MinimumRetentionDays` (integer 1–9999), `RequiredJobBackupDays` (1–7 unique spelled-out weekdays) and `JobIds` (nonempty UUID array). Class names must be safe unique labels; duplicate assignments, extra IDs, missing IDs, duplicate class requirements, unknown fields or invalid JSON are **Investigate** without collection.
- **Pass:** Every expected supported job meets its assigned day-based retention and enabled automatic schedule on all required class weekdays.
- **Fail:** A known job retention shortfall or disabled/missing required scheduled day. Known failures take precedence over unknown evidence in other jobs.
- **Investigate:** Invalid policy, missing job evidence, unknown job family or incompatible retention unit (restore points are not days).
- This separate policy does not alter controls 2010 or 2012. Not assessed: Actual backup execution, retained restore points, RPO, recoverability or approved service criticality.

## Why this matters

- Operational relevance: User-declared class differentiation does not establish organization-approved criticality, executed backups, measured RPO or recovery assurance.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [VBR 13 REST API Jobs, revision 1.3-rev2](https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev2/tag/Jobs)
- [VMware job scheduling](https://helpcenter.veeam.com/docs/vbr/userguide/backup_job_schedule_vm.html)

## Remediation

1. Confirm the site's service-class requirements and assign each expected job exactly once to a class with different retention or weekday requirements.
2. Configure each job's retention and automatic daily schedule to meet its class policy; separately validate execution and recovery requirements.

<!--- Results --->
%TestResult%
