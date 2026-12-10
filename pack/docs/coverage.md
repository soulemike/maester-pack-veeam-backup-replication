# Coverage and evidence boundaries

Generated from packaged `catalog/coverage.json` and `catalog/permissions.json`. Reviewed source basis: **2026-12-01**.

Framework evidence contributions and documented upstream reporting overlap; not certification, control equivalence, or an inventory completeness assessment.

This crosswalk documents evidence contributions, not compliance or certification. A **Passed** VBR test proves only its named rule, not a benchmark outcome. Native framework results and any percentages include only the mapped subset; they are not full framework compliance or evidence that unmapped gaps passed. This use of coverage is distinct from protected-asset inventory completeness. Controls 3006 and 3007 add listed-point quantity and explicitly configured complete-UTC-date coverage; they do not establish usable restores or independent copies. No live environment changes are introduced by this revision.

- **Partial:** observes selected configuration attributes relevant to a requirement; the rest remains unverified.
- **Supporting:** observes a prerequisite or operational indicator, not the requirement itself.
- **NotAssessed:** required evidence is not collected; never infer a pass.
- **NoDirectAlignment:** the VBR control remains useful but has no defensible direct match in this selected crosswalk.

Seven Windows-host placeholders (5010–5016) always skip: no OS instance is inspected and none can pass. Their planned relationships are NotAssessed design metadata, not native Control mappings, scored evidence or executed checks. Analyzer 1003 and 4020 use only Veeam-reported API results at collection time; neither independently validates host or benchmark state.

4033 evaluates only the configured HTTPS listener using a fresh TLS handshake. Observed ML-KEM key exchange and PQ certificate-path algorithms do not establish all client capabilities or classical fallback; revocation follows environment TLS validation policy and is not independently verified. Unavailable observations fail rather than passing or certifying SC-13.

2011 is conditionally Skipped when the complete, nonempty assessed job set has verified day-based retention modes; unknown modes or scope never justify a skip. Restore-point-based jobs Fail with migration guidance, regardless of quantity. This is pack policy, not a framework mandate. 2010 separately assesses the day-based minimum, and a 2011 skip is not evidence that the retention duration passed.

Framework references follow Maester core: `Control` uses `<framework-key>:<requirement-id>`. NIST SP 800-53 references use Maester's built-in `nist-800-53-r5` catalog, without a pack override. CSF 2.0 (`nist-csf-2.0`), SP 800-209 (`nist-800-209`) and SP 1339 (`nist-sp-1339`) use pack-supplied definitions because Maester 3.0.0 does not provide them. Their section/topic entries and mapped-subset limits remain explicit; these keys do not imply additional control coverage.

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

| Test | Execution | Evidence kind | Alignment | Observed evidence |
| --- | --- | --- | --- | --- |
| MP.VBR.1001 | Active | PointInTimeState | NoDirectAlignment | Configured minimum-build comparison within the qualified VBR version family. |
| MP.VBR.1002 | Active | PointInTimeState | NoDirectAlignment | API-visible repository state records (or explicitly selected IDs) are online and current. |
| MP.VBR.1003 | Active | PointInTimeState | NoDirectAlignment | API-reported security analyzer session recency and terminal run health at a collection point in time. |
| MP.VBR.2001 | Active | Configuration | EvidenceContribution | Server configuration-backup enablement. |
| MP.VBR.2002 | Active | Configuration | EvidenceContribution | Configured server configuration-backup restore-point retention. |
| MP.VBR.2003 | Active | Configuration | EvidenceContribution | Enabled configuration-backup schedule covers configured required weekdays. |
| MP.VBR.2010 | Active | Configuration | EvidenceContribution | Expected supported jobs meet configured day-based retention. |
| MP.VBR.2011 | Active | Configuration | EvidenceContribution | Verified restore-point-based jobs require migration to day-based retention; conditionally skipped when every assessed job has a verified day-based mode. |
| MP.VBR.2012 | Active | Configuration | EvidenceContribution | Expected supported jobs are enabled, automatic and scheduled on required weekdays. |
| MP.VBR.2013 | Active | Configuration | EvidenceContribution | Backup health-check configuration is enabled. |
| MP.VBR.2014 | Active | Configuration | NoDirectAlignment | Opt-in preference compares VMware and Hyper-V Tag inclusion with explicit VM/template inclusion in selected job configurations; legacy opt-in remains VMware-only. |
| MP.VBR.2015 | Active | Configuration | NoDirectAlignment | Opt-in distinct, explicitly assigned service-class policies compared against per-job retention and schedule settings. |
| MP.VBR.2016 | Active | Configuration | NoDirectAlignment | Explicitly designated single job has day-based retention and enabled automatic required-weekday schedule. |
| MP.VBR.3001 | Active | PointInTimeState | EvidenceContribution | Recent restore points for expected protected objects correlated through actual backup/job IDs. |
| MP.VBR.3002 | Active | PointInTimeState | EvidenceContribution | Latest unambiguous backup result and cancellation state for each API-visible supported job with verified enabled status; known disabled jobs excluded and unknown enablement unresolved. |
| MP.VBR.3003 | Active | PointInTimeState | NoDirectAlignment | No observed active expected-job backup session exceeds the configured duration. |
| MP.VBR.3004 | Active | PointInTimeState | NoDirectAlignment | API-visible repository state records (or explicitly selected IDs): availability, component state and free-space thresholds. |
| MP.VBR.3005 | Active | PointInTimeState | EvidenceContribution | Age of the last successful server configuration backup. |
| MP.VBR.3006 | Active | PointInTimeState | EvidenceContribution | Unique API-listed restore-point quantity in one correlated expected-job history for each expected protected object. |
| MP.VBR.3007 | Active | PointInTimeState | EvidenceContribution | At least one correlated point on each required complete UTC date in a single expected-job history per object; approved default is 14 dates. |
| MP.VBR.4001 | Active | Configuration | EvidenceContribution | Current configuration-backup encryption flag. |
| MP.VBR.4010 | Active | Configuration | EvidenceContribution | Current encryption flags for expected supported backup jobs. |
| MP.VBR.4011 | Active | Configuration | EvidenceContribution | Informational application-aware setting and explicitly listed application-job classification for every assessed job; always Investigate, not a compliance requirement. |
| MP.VBR.4020 | Active | PointInTimeState | NoDirectAlignment | API-reported best-practices analyzer results reviewed as an aggregate, including unresolved, missing or suppressed reporting states. |
| MP.VBR.4030 | Active | PointInTimeState | NoDirectAlignment | VBR-reported users/groups, role assignments, service-account flags and MFA; advisory review only. |
| MP.VBR.4031 | Active | PointInTimeState | NoDirectAlignment | VBR-reported application ownership, roles and client-secret expiry metadata on REST 1.3-rev3; advisory review only. |
| MP.VBR.4032 | Active | PointInTimeState | NoDirectAlignment | Connector-recorded authentication and transport provenance for the current run; application authentication preferred for supported reader automation. |
| MP.VBR.4033 | Active | PointInTimeState | NoDirectAlignment | Fresh configured HTTPS listener TLS observation: authenticated peer, TLS 1.3 AEAD record protection, verified client offer and approved ML-KEM or ML-KEM hybrid group; validated certificate path ML-DSA/SLH-DSA key and signature algorithm structure. Revocation uses environment policy, not independent verification. |
| MP.VBR.5010 | AlwaysSkipped | NotCollected | NoDirectAlignment | Planned WDigest registry and effective OS instance validation; no Windows host inspected. |
| MP.VBR.5011 | AlwaysSkipped | NotCollected | NoDirectAlignment | Planned LSA protected-process runtime validation; no Windows host inspected. |
| MP.VBR.5012 | AlwaysSkipped | NotCollected | NoDirectAlignment | Planned Credential Guard runtime validation; no Windows host inspected. |
| MP.VBR.5013 | AlwaysSkipped | NotCollected | NoDirectAlignment | Planned effective SMB server, client and share configuration validation; no Windows host inspected. |
| MP.VBR.5014 | AlwaysSkipped | NotCollected | NoDirectAlignment | Planned effective Windows Firewall profile and inbound-rule scope validation; no Windows host inspected. |
| MP.VBR.5015 | AlwaysSkipped | NotCollected | NoDirectAlignment | Planned Microsoft Defender runtime status and exclusion or approved alternative validation; no Windows host inspected. |
| MP.VBR.5016 | AlwaysSkipped | NotCollected | NoDirectAlignment | Planned local Administrators membership and approved allowlist validation; no Windows host inspected. |

## Benchmark requirements and explicit gaps

| Source | Reference | Assessment | Evidence limit / missing evidence |
| --- | --- | --- | --- |
| csf | PR.DS-11 | **Partial** | Only selected backup configuration and point-in-time operational evidence are observed. Complete coverage, protection, maintained copies and tested recovery are not established. |
| csf | PR.PS-01 | **NotAssessed** | Effective Windows host configuration, runtime protection and approved policy for the actual VBR server; no OS instance is inspected. |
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
| 800-53 | CM-6 | **NotAssessed** | Approved Windows configuration baseline and effective host settings, including registry, services and SMB configuration. |
| 800-53 | SC-7 | **NotAssessed** | Effective Windows Firewall profiles, inbound rules, network scope and approved boundary policy. |
| 800-53 | SI-3 | **NotAssessed** | Effective Microsoft Defender runtime protection and exclusions or an approved alternative, with applicable policy and monitoring evidence. |
| 800-53 | AC-6 | **NotAssessed** | Actual local Administrators membership compared with an authorized host-specific allowlist and effective access review. |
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

## Per-test alignment details

### MP.VBR.1001

- Workloads: Server. Operations: `GetServerInfo`.
- **NoDirectAlignment:** Build posture is useful operational context but does not directly measure the selected backup benchmark requirements.

### MP.VBR.1002

- Workloads: Common. Operations: `GetAllRepositoriesStates`, `GetAllRepositories`.
- **NoDirectAlignment:** API-visible state records are not a complete logical repository inventory; availability does not establish copy independence or recovery assurance.

### MP.VBR.1003

- Workloads: Server. Operations: `GetSecurityAnalyzerSession`.
- **NoDirectAlignment:** Veeam-reported analyzer run health and age do not validate individual Windows settings, OS instance state or benchmark requirements.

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
  - Why this matters: Reviewing legacy retention modes supports backup maintenance under PR.DS-11; migration to day-based retention is pack policy, not a CSF mandate or proof of retained history.
- **Partial** — 800-53: CP-9.
  - Why this matters: Retention-mode evidence can inform CP-9 backup arrangements, but CP-9 does not mandate the pack's day-based migration policy. Actual retained data and recovery objectives remain unverified.
- **Partial** — 800-209: Section 4.2: Data Protection.
  - Why this matters: Review of configured retention mode contributes to the Data Protection topic. Migration is pack policy; listed quantities and daily coverage are evaluated separately by 3006 and 3007.
- Limits: Day-based migration is pack policy, not a framework mandate. A skip is not a pass; retention-mode evidence does not establish the required duration, retained data, independent copies or storage diversity.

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

### MP.VBR.2014

- Workloads: VMware, HyperV. Operations: `GetAllJobs`, `GetJob`.
- **NoDirectAlignment:** Tag preference is local configuration, not an authoritative protected-asset inventory, effective tag-membership proof or certification of complete coverage.

### MP.VBR.2015

- Workloads: Agent, VMware, HyperV. Operations: `GetAllJobs`, `GetJob`.
- **NoDirectAlignment:** User-declared class differentiation does not establish organization-approved criticality, executed backups, measured RPO or recovery assurance.

### MP.VBR.2016

- Workloads: Agent, VMware, HyperV. Operations: `GetAllJobs`, `GetJob`.
- **NoDirectAlignment:** Configured state of a user-designated catch-all job does not prove effective asset inclusion, complete protection, execution or recovery.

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
  - Why this matters: A successful latest backup for each verified enabled supported job supports evidence of backup creation under PR.DS-11; success does not prove that its data can be restored.
- **Supporting** — 800-53: CP-9.
  - Why this matters: Latest backup results are operational evidence supporting CP-9 arrangements, not sampled restoration or integrity testing.
- **Supporting** — 1339: Regular backup creation.
  - Why this matters: For applicable OT workloads, a successful latest backup is a limited indicator of regular backup execution. OT testing and operational recovery remain unverified.
- Limits: A latest successful backup is not backup integrity, recovery verification, a history success rate or normal restored operations; OT applicability is conditional.

### MP.VBR.3003

- Workloads: Agent, VMware, HyperV. Operations: `GetAllJobs`, `GetJob`, `GetAllSessions`.
- **NoDirectAlignment:** An operational duration alert is not measured recovery time, RTO/RPO attainment or a restore exercise.

### MP.VBR.3004

- Workloads: Common. Operations: `GetAllRepositoriesStates`, `GetAllRepositories`.
- **NoDirectAlignment:** API-visible state records do not prove complete logical repository coverage; headroom does not establish business recovery objectives or independent copies.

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
  - Why this matters: Informational review of application-aware settings may inform suitable backups for known SQL Server or Active Directory workloads under PR.DS-11; workload applicability and functioning restored services are not tested.
- **Supporting** — 800-53: CP-9.
  - Why this matters: Application-processing configuration can inform CP-9 backup arrangements for applicable workloads, but does not prove application consistency, complete dependencies or successful reconstitution.
- Limits: Only known SQL Server or Active Directory workloads merit applicability review; no workload identity is inferred from job type, name or OS. Application consistency, dependency completeness and functioning restored services are not tested.

### MP.VBR.4020

- Workloads: Server. Operations: `GetSecurityAnalyzerSession`, `GetBestPracticesComplianceResult`.
- **NoDirectAlignment:** Aggregate Veeam-reported analyzer results are not independently verified Windows or benchmark evidence; they do not prove OS state or per-practice control equivalence.

### MP.VBR.4030

- Workloads: Server. Operations: `ViewAllUsers`.
- **NoDirectAlignment:** Identity inventory is not an effective-access attestation or underlying OS-account validation; approved access policy remains external.

### MP.VBR.4031

- Workloads: Server. Operations: `ViewAllApplications`.
- **NoDirectAlignment:** Application inventory and expiry metadata do not prove effective permissions, safe secret custody or complete identity governance.

### MP.VBR.4032

- Workloads: Common. Operations: .
- **NoDirectAlignment:** A connector authentication method is operational provenance, not independent identity verification or full security compliance; administrator-only inventory requires a separate authorized user connection.

### MP.VBR.4033

- Workloads: Server. Operations: .
- **NoDirectAlignment:** Observed endpoint algorithm readiness does not prove all clients, fallback routes or complete cryptographic policy and SC-13 certification; revocation is not independently verified.

### MP.VBR.5010

- Workloads: WindowsHost. Operations: .
- **NoDirectAlignment:** No effective OS evidence is collected or assessed.
- **NotAssessed planned relationships only (no executed evidence or native Control):** csf: PR.PS-01; 800-53: CM-6.

### MP.VBR.5011

- Workloads: WindowsHost. Operations: .
- **NoDirectAlignment:** No effective OS evidence is collected or assessed.
- **NotAssessed planned relationships only (no executed evidence or native Control):** csf: PR.PS-01; 800-53: CM-6.

### MP.VBR.5012

- Workloads: WindowsHost. Operations: .
- **NoDirectAlignment:** No effective OS evidence is collected or assessed.
- **NotAssessed planned relationships only (no executed evidence or native Control):** csf: PR.PS-01; 800-53: CM-6.

### MP.VBR.5013

- Workloads: WindowsHost. Operations: .
- **NoDirectAlignment:** No effective OS evidence is collected or assessed.
- **NotAssessed planned relationships only (no executed evidence or native Control):** csf: PR.PS-01; 800-53: CM-6.

### MP.VBR.5014

- Workloads: WindowsHost. Operations: .
- **NoDirectAlignment:** No effective OS evidence is collected or assessed.
- **NotAssessed planned relationships only (no executed evidence or native Control):** 800-53: SC-7.

### MP.VBR.5015

- Workloads: WindowsHost. Operations: .
- **NoDirectAlignment:** No effective OS evidence is collected or assessed.
- **NotAssessed planned relationships only (no executed evidence or native Control):** 800-53: SI-3.

### MP.VBR.5016

- Workloads: WindowsHost. Operations: .
- **NoDirectAlignment:** No effective OS evidence is collected or assessed.
- **NotAssessed planned relationships only (no executed evidence or native Control):** 800-53: AC-6.

The companion finding pages point to this packaged document with plain text, not links that may be broken in private HTML reports. Neither the catalog nor the documentation changes evaluator outcomes.

Finding tags identify the framework, source version, evidence reference and alignment strength. Published section/topic references use local whitespace-free tokens, not invented official control IDs. Native Control references only identify current partial or supporting evidence; native framework results and percentages cover mapped tests only, never benchmark compliance or unmapped requirements. Planned host relationships are excluded from native Controls.

Controls 3001, 3006 and 3007 assess at most 100 case-insensitively deduplicated protected-object IDs. Exceeding that scope is Investigate, not truncated coverage. Combined restore-point collection is capped at 100,000 records per control to bound retained memory; exceeding that budget is Error, never partial coverage.
