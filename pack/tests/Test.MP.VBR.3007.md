## What this checks

- Scope:
  - All API-visible objects from supported jobs' backups by default; at most 100 unique objects. Nonempty expected lists override discovery; Explicit mode requires them. Explicit objects with automatic jobs use qualified backup membership.
  - Combined point collection is capped at 100,000 records; collection-budget errors are not partial coverage.
  - An explicitly approved `RequiredRecoveryDays` policy, independent of configured retention mode.
- Default: Assess the **14 complete UTC dates before today**. This is the approved pack coverage policy, not a conversion from VBR retention days. Override it for the site; explicit **0** opts out with **Investigate** and no history collection.
- Observed evidence: Point creation timestamps converted to UTC and correlated to a single expected-job history.
- Requirement: For each object, one clean single-job history contains a point on **each of the N complete UTC dates before today**. Today is excluded; freshness remains separate in 3001.
- Result:
  - **Pass:** Every object has a clean qualifying history and all expected jobs have correlated point evidence.
  - **Fail:** All correlated histories for an object are clean but have uncovered required UTC dates.
  - **Investigate:** Policy is unconfigured, inventory/correlation is missing, a potentially qualifying history is ambiguous, dates are malformed/future-dated, or the object limit is exceeded.
- Collection failures: Duplicate identities, changing/incomplete pagination and transport/collection limits are **Error**; incomplete evidence never becomes a complete daily window.
- Not assessed: Local schedule compliance, an exact elapsed-hours window, integrity, functional recovery, independent copies or business RPO/RTO.
- Calendar caveats: Weekday-only schedules can legitimately have weekend gaps. UTC-midnight jitter, retries, local offsets and daylight-saving changes can create UTC gaps even when a local schedule ran. If the default UTC daily policy is inappropriate, set **0** explicitly or exclude this control.
- Quantity distinction: Multiple points on one date cover only that date. Enough points in total do not prove enough covered days.

## Why this matters

- **NIST Cybersecurity Framework — PR.DS-11 (Supporting):** Points on each explicitly required complete UTC date provide a cadence indicator supporting PR.DS-11 backup creation and maintenance, not recovery testing. Source version: 2.0, final 2024-02-26.
- **NIST SP 800-53 — CP-9 (Supporting):** Observed UTC daily coverage supports review of backup frequency under CP-9. It is an explicit site-policy check, not an inferred equivalence between retention days and point counts or a business RPO. Source version: Revision 5, control catalog Release 5.2.0.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [Backup Properties](https://helpcenter.veeam.com/docs/vbr/userguide/view_backup_properties.html)
- [Backup Objects REST API](https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev2/tag/Backup-Objects/index.html)
- [Backups REST API](https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev2/tag/Backups/index.html)

## Remediation

1. Confirm that the approved 14-date UTC default fits the workload; override it when appropriate, or set **0** to opt out. Do not derive it automatically from Days retention.
2. Review missing dates and per-job histories, including retries, timezone/DST changes, retention and job migrations.
3. Evaluate quantity (3006), freshness (3001) and recoverability separately. A gap is not proof of corrupt data, and a covered date is not proof of a successful restore.

<!--- Results --->
%TestResult%
