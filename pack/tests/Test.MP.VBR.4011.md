## What this checks

- Default scope: All API-visible supported backup jobs, without inferring application classification. A known disabled setting Fails even if the job is unclassified; use a per-test job-ID override for a policy limited to application-bearing jobs. Explicit mode requires declared scope.

- Scope:
  - Select application-bearing jobs through per-test `ExpectedJobIds`.
  - `ClassifiedApplicationJobIds` records classification.
  - Do not include bare OS jobs just to satisfy the control.
- Observed setting:
  - Application-aware setting (enabled/disabled).
  - Classification (configured/not configured), reported separately.
- Requirement: Each selected application-bearing job is explicitly classified and enabled.
- Result:
  - **Pass:** Each selected job is classified and enabled.
  - **Fail:** Any known setting is disabled, even if the job is unclassified.
  - **Investigate:** A job is enabled but unclassified, or its family or setting is unknown.
- Not assessed: Bare OS does not infer classification. Execution and recovery are not proven. There is no hypervisor prerequisite. Agent VSS is applicable guidance but is not comprehensive for all job families.

## Why this matters

- **NIST Cybersecurity Framework — PR.DS-11 (Supporting):** Application-aware processing and classification are prerequisites for suitable application backups under PR.DS-11; functioning restored services are not tested. Source version: 2.0, final 2024-02-26.
- **NIST SP 800-53 — CP-9 (Supporting):** Application-processing configuration supports CP-9 backup arrangements, but does not prove application consistency, complete dependencies or successful reconstitution. Source version: Revision 5, control catalog Release 5.2.0.

Framework alignment is supporting evidence only, not compliance. See the pack's `docs/coverage.md`; no benchmark verdict is inferred.

## References

- [Agent VSS](https://helpcenter.veeam.com/docs/vbr/userguide/agent_job_vss_general.html)

## Remediation

1. Scope the test to expected application-bearing jobs and classify them. Resolve unknown jobs before interpreting the result.
2. Verify applicable guest-processing prerequisites and review the applicable Veeam guidance. The Agent VSS reference is not comprehensive for every job family. Test application-consistent restore separately.

<!--- Results --->
%TestResult%
