# Coverage and expansion analysis

Generated from `catalog/coverage.json` and `catalog/permissions.json` by `qa/Coverage.ps1`. Reviewed source basis: **2026-12-01**.

Framework evidence contributions and documented upstream reporting overlap; not certification, control equivalence, or an inventory completeness assessment.

This crosswalk documents evidence contributions, not compliance or certification. A **Passed** VBR test proves only its named rule, not a benchmark outcome. This use of coverage is distinct from protected-asset inventory completeness. Controls 3006 and 3007 add listed-point quantity and explicitly configured complete-UTC-date coverage; they do not establish usable restores or independent copies. No live environment changes are introduced by this revision.

- **Partial:** observes selected configuration attributes relevant to a requirement; the rest remains unverified.
- **Supporting:** observes a prerequisite or operational indicator, not the requirement itself.
- **NotAssessed:** required evidence is not collected; never infer a pass.
- **NoDirectAlignment:** the VBR control remains useful but has no defensible direct match in this selected crosswalk.

## Source and version boundaries

- [NIST Cybersecurity Framework](https://csrc.nist.gov/pubs/cswp/29/the-nist-cybersecurity-framework-csf-20/final): **2.0, final 2024-02-26**.
- [NIST SP 800-53](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final): **Revision 5, control catalog Release 5.2.0**.
- [NIST SP 800-209](https://csrc.nist.gov/pubs/sp/800/209/final): **Final, October 2020; not the 2026 Revision 1 draft**.
- [NIST SP 1339: OT Backup Quick Start Guide](https://csrc.nist.gov/pubs/sp/1339/final): **Final, 2026-06-17**.
- [3-2-1 industry backup practice](https://www.veeam.com/blog/321-backup-rule.html): **Veeam explanation updated 2026-07-03**.
- [Veeam 3-2-1-1-0 backup practice](https://www.veeam.com/blog/321-backup-rule.html): **Veeam explanation updated 2026-07-03**.
- [Secure Controls Framework](https://github.com/securecontrolsframework/securecontrolsframework/blob/d08211314fc7ccfca8e6c84d2b27a2030339ef9c/secure-controls-framework-scf-2026-3.xlsx): **2026.3**.
  - Reference only. Commit `d08211314fc7ccfca8e6c84d2b27a2030339ef9c`; CC BY-ND 4.0; Secure Controls Framework Council, LLC. [Publisher terms](https://securecontrolsframework.com/terms-and-conditions). **Pending manual review**. No SCF control content, identifiers, adapted descriptions or derived crosswalk are distributed. The public terms restrict derivatives, including AI-generated derivatives; obtain appropriate permission before creating or sharing a mapping. Automated identifier checks are a backstop, not licensing approval; content review remains manual.

NIST SP 1339 is the final **2026 OT Backup Quick Start Guide**, not an 800-series control catalog. Its entries below are descriptive topics, not invented control numbers; OT applicability must be decided by the organization. SP 800-209 is mapped only at final-publication section/topic level, not to unverified recommendation identifiers. The 3-2-1 practices are separate industry/vendor guidance, not CSF subcategories.

## Current control evidence

| Test | Evidence kind | Alignment | Observed evidence |
| --- | --- | --- | --- |
| MP.VBR.1001 | PointInTimeState | NoDirectAlignment | Configured minimum-build comparison within the qualified VBR version family. |
| MP.VBR.1002 | PointInTimeState | NoDirectAlignment | Explicit expected repositories are online and have current components. |
| MP.VBR.2001 | Configuration | EvidenceContribution | Server configuration-backup enablement. |
| MP.VBR.2002 | Configuration | EvidenceContribution | Configured server configuration-backup restore-point retention. |
| MP.VBR.2003 | Configuration | EvidenceContribution | Enabled configuration-backup schedule covers configured required weekdays. |
| MP.VBR.2010 | Configuration | EvidenceContribution | Expected supported jobs meet configured day-based retention. |
| MP.VBR.2011 | Configuration | EvidenceContribution | Expected supported jobs meet configured restore-point-count retention. |
| MP.VBR.2012 | Configuration | EvidenceContribution | Expected supported jobs are enabled, automatic and scheduled on required weekdays. |
| MP.VBR.2013 | Configuration | EvidenceContribution | Backup health-check configuration is enabled. |
| MP.VBR.3001 | PointInTimeState | EvidenceContribution | Recent restore points for expected protected objects correlated through actual backup/job IDs. |
| MP.VBR.3002 | PointInTimeState | EvidenceContribution | Latest unambiguous backup-session chain result and cancellation state. |
| MP.VBR.3003 | PointInTimeState | NoDirectAlignment | No observed active expected-job backup session exceeds the configured duration. |
| MP.VBR.3004 | PointInTimeState | NoDirectAlignment | Expected repository availability, component state and both free-space thresholds. |
| MP.VBR.3005 | PointInTimeState | EvidenceContribution | Age of the last successful server configuration backup. |
| MP.VBR.3006 | PointInTimeState | EvidenceContribution | Unique API-listed restore-point quantity in one correlated expected-job history for each expected protected object. |
| MP.VBR.3007 | PointInTimeState | EvidenceContribution | At least one correlated point on each required complete UTC date in a single expected-job history per object; approved default is 14 dates. |
| MP.VBR.4001 | Configuration | EvidenceContribution | Current configuration-backup encryption flag. |
| MP.VBR.4010 | Configuration | EvidenceContribution | Current encryption flags for expected supported backup jobs. |
| MP.VBR.4011 | Configuration | EvidenceContribution | Application-aware processing enablement and explicit application classification. |

## Benchmark requirements and explicit gaps

| Source | Reference | Assessment | Evidence limit / missing evidence |
| --- | --- | --- | --- |
| csf | PR.DS-11 | **Partial** | Only selected backup configuration and point-in-time operational evidence are observed. Complete coverage, protection, maintained copies and tested recovery are not established. |
| csf | RC.RP-03 | **NotAssessed** | Actual pre-restoration integrity verification tied to selected restoration assets. |
| csf | RC.RP-05 | **NotAssessed** | Restored-asset integrity, application/service validation and confirmation of normal operations. |
| 800-53 | CP-9 | **Partial** | Selected VBR backup configuration and outcomes only; organization-defined coverage, objectives, procedures and all backup protection requirements remain outside scope. |
| 800-53 | CP-9(1) | **NotAssessed** | Executed reliability/integrity tests and their results; an enabled health-check flag is insufficient. |
| 800-53 | CP-9(2) | **NotAssessed** | Executed sampled restorations and functional validation. |
| 800-53 | CP-9(3) | **NotAssessed** | Critical-information copy placement and independent storage/failure-domain evidence. |
| 800-53 | CP-9(5) | **NotAssessed** | Verified alternate-site transfers, destination placement and transfer objectives. |
| 800-53 | CP-9(7) | **NotAssessed** | Effective dual-authorization controls governing backup deletion. |
| 800-53 | CP-9(8) | **Partial** | Encryption configuration flags only; historical backup encryption, in-transit protection, approved algorithms and key custody are not verified. |
| 800-53 | CP-10 | **NotAssessed** | Executed recovery/reconstitution, application dependencies and approved RTO/RPO measurements. |
| 800-53 | CP-4 | **NotAssessed** | Approved contingency-plan exercises and documented outcomes. |
| 800-53 | SC-13 | **NotAssessed** | Organization-approved cryptographic uses, algorithms, validation and key-management evidence. |
| 800-209 | Section 4.2: Data Protection | **Partial** | Topic-level contribution from selected configuration only, not a recommendation-by-recommendation assessment. Organizational protection procedures and recovery tests remain unobserved. |
| 800-209 | Section 4.7: Isolation | **NotAssessed** | Effective access isolation, independent cyber-recovery copies and immutable-storage configuration/retention evidence. |
| 800-209 | Section 4.8: Restoration Assurance | **NotAssessed** | Complete recovery dependencies, actual restoration results, copy health and recovery objectives. |
| 1339 | Regular backup creation | **Partial** | OT applicability must be established by the organization. VBR schedule and execution evidence alone do not cover all OT assets or recovery procedures. This is a topic reference, not a numbered control. |
| 1339 | Backup testing | **NotAssessed** | OT backup test execution and documented results. |
| 1339 | Recovery exercises | **NotAssessed** | OT recovery exercises, operational validation and documented review. |
| 1339 | Change management | **NotAssessed** | Backup integration with approved OT change-management processes. |
| 321 | Three copies | **NotAssessed** | Original plus two independent copies, joined to the same protected data. Restore-point quantity is not copy topology. |
| 321 | Two media types | **NotAssessed** | Copy-to-media inventory and independence; repository names/types alone are insufficient. |
| 321 | One offsite copy | **NotAssessed** | Verified copy location and failure-domain separation. |
| 32110 | Three copies | **NotAssessed** | Original plus two independent copies, joined to the same protected data. |
| 32110 | Two media types | **NotAssessed** | Copy-to-media inventory and independence. |
| 32110 | One offsite copy | **NotAssessed** | Verified copy location and failure-domain separation. |
| 32110 | One offline, air-gapped, or immutable copy | **NotAssessed** | Effective isolation or immutability, retention enforcement and independent access/deletion controls. |
| 32110 | Zero errors in recovery verification | **NotAssessed** | Executed recovery verification with documented results. Backup-session Success and health-check enablement do not prove this element. |

Restore-point count is not independent-copy count. Repository availability/free space does not prove different media, offsite placement or immutability. Health-check enablement and backup-session Success do not prove zero errors in recovery verification. Freshness thresholds are site policy, not measured business RPO; active backup duration is not recovery time or RTO.

## Comparison with Veeam Health Check

Pinned [v3.1.0.248-dev (prerelease, not recommended for production)](https://github.com/VeeamHub/veeam-healthcheck/releases/tag/v3.1.0.248-dev), commit `602d2a7d666cf8e29233ae9a6f963f6fbeeb96e3`. This is a prerelease comparison basis, not a production recommendation.

Sources: [feature inventory](https://github.com/VeeamHub/veeam-healthcheck/blob/602d2a7d666cf8e29233ae9a6f963f6fbeeb96e3/docs/features.md), [dated REST feasibility analysis](https://github.com/VeeamHub/veeam-healthcheck/blob/602d2a7d666cf8e29233ae9a6f963f6fbeeb96e3/PS-vs-REST-API-Coverage-Analysis.md), [Agent collection ADR](https://github.com/VeeamHub/veeam-healthcheck/blob/602d2a7d666cf8e29233ae9a6f963f6fbeeb96e3/docs/adr/0012-agent-session-collection-via-get-vbrtasksession.md).

Comparison is based on pinned documented report sections and a collection ADR, not an exhaustive source-rule audit. The upstream PowerShell-versus-REST feasibility paper targets 1.3-rev1, not this pack's 1.3-rev2. Reporting overlap does not establish equivalent thresholds, scope, status logic or rule parity.

| Upstream documented topic | Comparison basis | Related VBR tests | Difference / gap |
| --- | --- | --- | --- |
| Session outcome and duration reporting | DocumentedReportingOverlap | MP.VBR.3002, MP.VBR.3003 | Pack evaluates latest outcomes and current long-running sessions; historical duration, size, wait-time, change-rate and success-rate analytics are not implemented. |
| Concurrency heat maps | PackGap | — | Upstream documents job/task concurrency reporting; pack does not assess concurrency or sizing over history. |
| Repository capacity/free-space summary | DocumentedReportingOverlap | MP.VBR.3004 | Pack enforces explicit free-GB/free-percent thresholds; upstream documentation does not establish equivalent thresholds or component-health rules. |
| Repository immutability, deduplication and compression summary | PackGap | — | Upstream documents these reporting fields; pack has no rule establishing immutable copies, storage independence or deduplication/compression suitability. |
| Proxy inventory and task-capacity sizing | PackGap | — | Not assessed by the pack. Proxy-specific scope must remain conditional so Agent-only deployments are not penalized. |
| Managed-server and platform inventory | PackGap | — | Pack checks the VBR build and explicit expected inventories, not broad managed-server/platform inventory completeness. |
| License and auto-update reporting | PackGap | — | Pack checks a configured minimum build, not licensing, entitlement or auto-update posture. |
| Job configuration and best-practice review | RuleParityUnverified | — | Pack evaluates specific schedule, retention, encryption and application-processing rules; upstream feature documentation does not establish exact rule equivalence, including configuration-backup controls. |
| Agent session collection | CollectionEvidenceOnly | MP.VBR.3002, MP.VBR.3003 | Pinned upstream ADR documents Agent task-session collection. It does not establish equal completeness or evaluation behavior across Agent, VMware and Hyper-V. |

## Prioritized expansion paths

### P1 — Analyzer freshness, findings and suppression visibility

- Readiness: **BlockedEvidenceQualification**.
- Evidence needed: Version-matched response fields/status enums, timestamp meaning, terminal-state semantics, suppression handling, edition capability and RBAC.
- Existing registered operations: `GetSecurityAnalyzerSession`, `GetBestPracticesComplianceResult`
- Guardrail: Registered GETs are not enough to implement a truthful control. Missing/stale/suppressed findings must not become Passed. No analyzer tests are added in this revision.

### P1 — Independent-copy topology, offsite placement and immutable/isolated copy posture

- Readiness: **RequiresAdditionalEvidence**.
- Evidence needed: Per-object original/copy relationships, media and location/failure domains, effective immutability or isolation and retention/access enforcement, including copies outside VBR scope.
- Existing registered operations: None qualified for this candidate.
- Guardrail: Never infer independent copies from restore-point counts, repository names or repository type alone.

### P1 — Executed recovery verification and RTO/RPO evidence

- Readiness: **RequiresAdditionalEvidence**.
- Evidence needed: Existing approved restore-test records, integrity and application/dependency validation, timestamps and business-defined recovery objectives.
- Existing registered operations: None qualified for this candidate.
- Guardrail: Backup Success is not recovery verification. New restore runs require separate operator authorization; this analysis launches none.

### P1 — Human MFA, scoped permissions and service-account exception governance

- Readiness: **RequiresAdditionalEvidence**.
- Evidence needed: Version-matched MFA/role/scope fields, human-versus-service identity classification, approved exception ownership/expiry and effective access.
- Existing registered operations: `ViewAllUsers`
- Guardrail: Do not apply human MFA requirements blindly to approved REST service accounts, grant roles or switch credentials to obtain passing results.

### P1 — Malware-detection settings, unresolved events and exclusions

- Readiness: **RequiresAdditionalEvidence**.
- Evidence needed: Supported revision-specific settings/events, workload applicability, event resolution semantics and approved exception policy.
- Existing registered operations: None qualified for this candidate.
- Guardrail: A configured detector is not proof of a clean backup or restored application.

### P2 — Session trends, concurrency and conditional proxy capacity

- Readiness: **RequiresAdditionalEvidence**.
- Evidence needed: Bounded complete historical sessions/task data, reporting windows, conditional proxy inventory and organization-specific sizing thresholds.
- Existing registered operations: `GetAllSessions`
- Guardrail: Keep current point-in-time checks separate from historical analytics and do not require hypervisors or proxies for Agent-only coverage.

### P2 — Protection scope and recovery dependency completeness

- Readiness: **RequiresAdditionalEvidence**.
- Evidence needed: Authoritative per-workload asset inventory, ownership, exclusions, backup-object joins and business/application dependency classification.
- Existing registered operations: `GetAllJobs`, `GetAllBackups`
- Guardrail: Discovery is not proof of complete protection; unknown families and ambiguous joins must remain Investigate.

### P2 — Notification and audit/syslog delivery posture

- Readiness: **RequiresAdditionalEvidence**.
- Evidence needed: Version-matched settings plus delivery/receipt evidence and approved destination policy.
- Existing registered operations: None qualified for this candidate.
- Guardrail: Enabled configuration alone does not demonstrate successful alert or log delivery.

## Per-test alignment details

### MP.VBR.1001

- Workloads: Server. Operations: `GetServerInfo`.
- **NoDirectAlignment:** Build posture is useful operational context but does not directly measure the selected backup benchmark requirements.

### MP.VBR.1002

- Workloads: Common. Operations: `GetAllRepositoriesStates`, `GetAllRepositories`.
- **NoDirectAlignment:** Availability and component state do not establish copy independence, backup protection or recovery assurance.

### MP.VBR.2001

- Workloads: Server. Operations: `GetConfigBackupOptions`.
- **Partial** — csf: PR.DS-11.
  - Why this matters: Enabling configuration backups supports creation of recovery assets under PR.DS-11; execution and recovery testing still need separate evidence.
- **Partial** — 800-53: CP-9.
  - Why this matters: Backing up the VBR configuration contributes to CP-9 recovery arrangements for the backup infrastructure, not full system-data coverage.
- **Partial** — 800-209: Section 4.2: Data Protection.
  - Why this matters: Protection of backup-server settings is one configuration facet of the Data Protection topic; procedures and successful restoration are not demonstrated.
- Limits: The current enablement flag does not establish execution, full system-data coverage or recoverability.

### MP.VBR.2002

- Workloads: Server. Operations: `GetConfigBackupOptions`.
- **Partial** — csf: PR.DS-11.
  - Why this matters: Retaining configuration versions supports maintained recovery choices under PR.DS-11; the configured number is not actual retained inventory.
- **Partial** — 800-53: CP-9.
  - Why this matters: Configuration-backup retention contributes to the backup arrangements considered by CP-9; approved retention requirements and usable backups remain unverified.
- **Partial** — 800-209: Section 4.2: Data Protection.
  - Why this matters: Configured retention supports data-protection planning, but does not establish independent copies or sufficient recovery history.
- Limits: Configured retention quantity is not actual retained copies, storage diversity or an organization-approved retention policy.

### MP.VBR.2003

- Workloads: Server. Operations: `GetConfigBackupOptions`.
- **Partial** — csf: PR.DS-11.
  - Why this matters: A configured recurring schedule supports regular backup creation under PR.DS-11; scheduled work may still fail or never execute.
- **Partial** — 800-53: CP-9.
  - Why this matters: Scheduled configuration protection contributes to CP-9 backup frequency arrangements; it does not establish actual RPO performance.
- **Partial** — 1339: Regular backup creation.
  - Why this matters: Where VBR protects OT infrastructure, recurring configuration backups can support the guide's regular-backup topic. OT asset coverage, testing and exercises are separate.
- Limits: Scheduling is not execution or an RPO guarantee; OT scope and approved backup frequency remain external decisions.

### MP.VBR.2010

- Workloads: Agent, VMware, HyperV. Operations: `GetAllJobs`, `GetJob`.
- **Partial** — csf: PR.DS-11.
  - Why this matters: Day-based retention supports maintained backup history under PR.DS-11; policy settings alone do not prove the history exists.
- **Partial** — 800-53: CP-9.
  - Why this matters: Configured retention is one input to CP-9 backup arrangements; it is not an organization-approved retention or recovery objective.
- **Partial** — 800-209: Section 4.2: Data Protection.
  - Why this matters: Retention settings contribute to the Data Protection topic, without establishing actual inventory, media diversity or recoverability.
- Limits: Days are not converted to restore points; configuration does not establish actual copy age, coverage or policy sufficiency.

### MP.VBR.2011

- Workloads: Agent, VMware, HyperV. Operations: `GetAllJobs`, `GetJob`.
- **Partial** — csf: PR.DS-11.
  - Why this matters: Point-count retention supports maintained recovery choices under PR.DS-11, but a configured count is not a count of currently listed points.
- **Partial** — 800-53: CP-9.
  - Why this matters: The configured restore-point quantity contributes to CP-9 backup arrangements. Days cannot be substituted for point quantity without an explicit cadence policy.
- **Partial** — 800-209: Section 4.2: Data Protection.
  - Why this matters: Configured point retention is a data-protection setting; actual listed quantities and daily coverage are evaluated separately by 3006 and 3007.
- Limits: Restore-point count is not days, independent copies or storage diversity; configured retention is not proof of retained data.

### MP.VBR.2012

- Workloads: Agent, VMware, HyperV. Operations: `GetAllJobs`, `GetJob`.
- **Partial** — csf: PR.DS-11.
  - Why this matters: Enabled automatic schedules support recurring backup creation under PR.DS-11; they do not prove successful execution.
- **Partial** — 800-53: CP-9.
  - Why this matters: Job scheduling contributes to CP-9 frequency arrangements, while organization-approved coverage and RPO remain external requirements.
- **Partial** — 1339: Regular backup creation.
  - Why this matters: For applicable OT workloads, recurring automatic backups support the regular-backup topic. This is not evidence of OT backup tests or recovery exercises.
- Limits: Schedule coverage does not establish execution, protected-asset completeness or business RPO/RTO; OT applicability is conditional.

### MP.VBR.2013

- Workloads: Agent, VMware, HyperV. Operations: `GetAllJobs`, `GetJob`.
- **Supporting** — csf: PR.DS-11.
  - Why this matters: Health-check enablement is a prerequisite for backup maintenance and testing under PR.DS-11. This test does not establish that a check ran or passed.
- Limits: An enabled health check is a prerequisite only; frequency, successful execution, integrity results and actual restore tests are not assessed.

### MP.VBR.3001

- Workloads: Agent, VMware, HyperV. Operations: `GetAllJobs`, `GetJob`, `GetAllBackups`, `GetAllBackupObjects`, `GetBackupObjects`, `GetBackupObjectRestorePointsWithFiltering`.
- **Supporting** — csf: PR.DS-11.
  - Why this matters: Recent correlated restore points provide an operational indicator of backup creation and maintenance under PR.DS-11, not integrity or recovery-test evidence.
- **Supporting** — 800-53: CP-9.
  - Why this matters: Observed restore-point freshness supports reviewing CP-9 backup operations, but the configured age allowance is not a measured business RPO.
- Limits: Site-defined freshness is not approved business RPO, independent copy count, integrity or tested recovery.

### MP.VBR.3002

- Workloads: Agent, VMware, HyperV. Operations: `GetAllJobs`, `GetJob`, `GetAllSessions`.
- **Supporting** — csf: PR.DS-11.
  - Why this matters: A successful latest backup session supports evidence of backup creation under PR.DS-11; success does not prove that its data can be restored.
- **Supporting** — 800-53: CP-9.
  - Why this matters: Terminal backup outcomes are operational evidence supporting CP-9 arrangements, not sampled restoration or integrity testing.
- **Supporting** — 1339: Regular backup creation.
  - Why this matters: For applicable OT workloads, a successful session is a limited indicator of regular backup execution. OT testing and operational recovery remain unverified.
- Limits: A latest successful backup is not backup integrity, recovery verification, a history success rate or normal restored operations; OT applicability is conditional.

### MP.VBR.3003

- Workloads: Agent, VMware, HyperV. Operations: `GetAllJobs`, `GetJob`, `GetAllSessions`.
- **NoDirectAlignment:** An operational duration alert is not measured recovery time, RTO/RPO attainment or a restore exercise.

### MP.VBR.3004

- Workloads: Common. Operations: `GetAllRepositoriesStates`, `GetAllRepositories`.
- **NoDirectAlignment:** Capacity headroom does not establish capacity sufficient for business retention/recovery objectives, separate copies or immutability.

### MP.VBR.3005

- Workloads: Server. Operations: `GetConfigBackupOptions`.
- **Supporting** — csf: PR.DS-11.
  - Why this matters: Configuration-backup freshness supports maintained recovery assets under PR.DS-11, without proving usable restoration or coverage of all dependencies.
- **Supporting** — 800-53: CP-9.
  - Why this matters: Recent configuration-backup success supports backup-infrastructure recovery arrangements under CP-9, not complete system recovery.
- **Supporting** — 1339: Regular backup creation.
  - Why this matters: For applicable OT infrastructure, recent configuration-backup success supports the regular-backup topic only; change management and exercises remain separate.
- Limits: Configuration-backup freshness does not establish all backup dependencies or successful restoration; OT applicability is conditional.

### MP.VBR.3006

- Workloads: Agent, VMware, HyperV. Operations: `GetAllJobs`, `GetJob`, `GetAllBackups`, `GetBackupObjectRestorePointsWithFiltering`, `GetAllBackupObjects`, `GetBackupObjects`.
- **Supporting** — csf: PR.DS-11.
  - Why this matters: Counting API-listed points from one correlated job history gives a limited operational indicator of maintained recovery choices under PR.DS-11. The count does not prove usable data or independent copies.
- **Supporting** — 800-53: CP-9.
  - Why this matters: Observed point quantity supports review of CP-9 backup arrangements, separately from configured retention. It does not establish integrity tests, approved retention or recoverability.
- Limits: Listed points are not verified usable or independent copies. Counts are not summed across jobs and are never derived from retention days.

### MP.VBR.3007

- Workloads: Agent, VMware, HyperV. Operations: `GetAllJobs`, `GetJob`, `GetAllBackups`, `GetBackupObjectRestorePointsWithFiltering`, `GetAllBackupObjects`, `GetBackupObjects`.
- **Supporting** — csf: PR.DS-11.
  - Why this matters: Points on each explicitly required complete UTC date provide a cadence indicator supporting PR.DS-11 backup creation and maintenance, not recovery testing.
- **Supporting** — 800-53: CP-9.
  - Why this matters: Observed UTC daily coverage supports review of backup frequency under CP-9. It is an explicit site-policy check, not an inferred equivalence between retention days and point counts or a business RPO.
- Limits: Explicit zero opts out with Investigate. UTC cadence is not local scheduling, RPO, recoverability or copy independence; today is excluded and the default is not derived from VBR retention.

### MP.VBR.4001

- Workloads: Server. Operations: `GetConfigBackupOptions`.
- **Partial** — csf: PR.DS-11.
  - Why this matters: Configuration-backup encryption supports the protection facet of PR.DS-11, but a current flag does not prove historical or in-transit protection.
- **Partial** — 800-53: CP-9(8).
  - Why this matters: Enabled configuration-backup encryption contributes configuration evidence toward CP-9(8). Approved cryptography, stored-data protection and key custody are not verified.
- Limits: Historical backup encryption, transport security, approved algorithms, key custody and recovery of keys are not established.

### MP.VBR.4010

- Workloads: Agent, VMware, HyperV. Operations: `GetAllJobs`, `GetJob`.
- **Partial** — csf: PR.DS-11.
  - Why this matters: Job encryption supports the protection facet of PR.DS-11; current settings do not establish protection of every historical restore point.
- **Partial** — 800-53: CP-9(8).
  - Why this matters: Enabled job encryption contributes configuration evidence toward CP-9(8), not complete cryptographic protection, algorithm approval or key management.
- Limits: Current flags do not establish encryption of historical restore points, in-transit protection, approved algorithms or key handling.

### MP.VBR.4011

- Workloads: Agent, VMware, HyperV. Operations: `GetAllJobs`, `GetJob`.
- **Supporting** — csf: PR.DS-11.
  - Why this matters: Application-aware processing and classification are prerequisites for suitable application backups under PR.DS-11; functioning restored services are not tested.
- **Supporting** — 800-53: CP-9.
  - Why this matters: Application-processing configuration supports CP-9 backup arrangements, but does not prove application consistency, complete dependencies or successful reconstitution.
- Limits: Configuration and classification are prerequisites only; application consistency, dependency completeness and functioning restored services are not tested.

## Refresh and validation

Edit the source catalog only after reviewing publication/version changes. Run `Test-VbrCoverageCatalog`, then `Write-VbrCoverageDocument`; CI checks deterministic regeneration, every shipped test, source/reference allowlists, permission evidence, explicit assurance gaps and the SCF reference-only boundary. The catalog is packaged metadata and is not read by the assessment transport.

The companion finding pages point to this packaged document with plain text, not links that may be broken in private HTML reports. Neither the catalog nor the documentation changes evaluator outcomes.

Native `Tag` properties carry framework, source version, evidence-control reference and strength. Published section/topic references use local whitespace-free tokens, not invented official control IDs. Native `Control` is intentionally unpopulated: the pinned renderer derives requirements-met percentages even from unresolved references. Native and browser validation reject benchmark/scoring inference while preserving framework filtering and explicit mappings.

Controls 3001, 3006 and 3007 assess at most 100 case-insensitively deduplicated protected-object IDs. Exceeding that scope is Investigate, not truncated coverage. Combined restore-point collection is capped at 100,000 records per control to bound retained memory; exceeding that budget is Error, never partial coverage.
