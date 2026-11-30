## What this checks

- Scope: Current encryption settings for expected jobs using the supported common Agent, VMware, or Hyper-V backup capability model.
- Observed setting: Encryption enabled, disabled, or missing/unsupported for an expected job.
- Requirement: Encryption is enabled for each expected supported job.
- Result: **Pass** when expected supported jobs have encryption enabled; **Fail** when any known expected job has it disabled; **Investigate** when expected-job, job-family, or setting evidence is missing or unsupported.
- Not assessed: Historical restore-point encryption, successful execution, or recoverability.

## References

- [Agent storage settings](https://helpcenter.veeam.com/docs/vbr/userguide/agent_job_advanced_storage.html)
- [health-check](https://helpcenter.veeam.com/docs/vbr/userguide/backup_health_check.html)

## Remediation

1. Confirm the supported job type and approved key custody; enable encryption if required by policy.
2. Review Veeam's Agent storage settings and health-check guidance, then validate subsequent backups.

<!--- Results --->
%TestResult%
