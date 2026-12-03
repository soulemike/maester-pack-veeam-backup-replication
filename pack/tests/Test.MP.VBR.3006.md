## What this checks

- Scope:
  - All API-visible objects from supported jobs' backups by default; at most 100 unique objects. Nonempty expected lists override discovery; Explicit mode requires them. Explicit objects with automatic jobs use qualified backup membership.
  - Combined point collection is capped at 100,000 records; collection-budget errors are not partial coverage.
  - Agent, VMware and Hyper-V use the same documented backup/restore-point ID correlation.
- Observed evidence: Unique point IDs listed by the object-scoped API, joined through backup ID to an expected job.
- Requirement: For each object, at least one complete, clean **single-job history** meets `MinimumAvailableRestorePoints` (default **14 restore points**). Different jobs are never summed.
- Result:
  - **Pass:** A clean single-job history meets the threshold for every object, with correlated evidence for all expected jobs.
  - **Fail:** Every correlated history for an object is clean but below the threshold. This known object failure takes precedence over unresolved other objects.
  - **Investigate:** Inventory/correlation is missing, no points are visible, a potentially adequate history is ambiguous, point values are malformed/future-dated, or the object limit is exceeded.
- Collection failures: Duplicate identities, changing/incomplete pagination and transport/collection limits are **Error**, not a partial count or Pass.
- Not assessed: Point usability, integrity, deletion state, restorability, independent copies, media/location diversity or business RPO/RTO.
- Retention distinction: A **14-day** configuration can contain fewer or more than **14 points**. This is an independent quantity policy, not a days-to-points conversion. Weekly jobs may need a different approved minimum.

## Why this matters

- **NIST Cybersecurity Framework — PR.DS-11 (Supporting):** Counting API-listed points from one correlated job history gives a limited operational indicator of maintained recovery choices under PR.DS-11. The count does not prove usable data or independent copies. Source version: 2.0, final 2024-02-26.
- **NIST SP 800-53 — CP-9 (Supporting):** Observed point quantity supports review of CP-9 backup arrangements, separately from configured retention. It does not establish integrity tests, approved retention or recoverability. Source version: Revision 5, control catalog Release 5.2.0.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [Backup Properties](https://helpcenter.veeam.com/docs/vbr/userguide/view_backup_properties.html)
- [Backup Objects REST API](https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev2/tag/Backup-Objects/index.html)
- [Backups REST API](https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev2/tag/Backups/index.html)

## Remediation

1. Confirm expected jobs/objects and complete API visibility. Review per-job histories rather than adding unrelated jobs or copy histories together.
2. Compare actual listed quantities with the approved point-count requirement. Separately review day retention (2010), configured point retention (2011) and UTC daily coverage (3007).
3. Investigate missing executions, retention changes or ambiguous metadata; validate recoverability through separately approved restore tests.

<!--- Results --->
%TestResult%
