# Implementation status

Plan `3a1bc37` was explicitly approved on 2026-11-26. Offline build work and a subsequent bounded private lab are authorized. Additional operating windows require explicit approval. Live environment details and outcomes remain in Git-excluded local reports, not this public document.

## First offline milestone

- Native connector; strict GET-only REST transport and separate authentication lifecycle.
- Declarative endpoints and reviewed request/response adapters; extension does not require REST-handler edits.
- Common capability normalization for managed Windows/Linux Agent, VMware and Hyper-V backup jobs.
- Scoped, bounded, copied evidence cache; direct native invocation uncached.
- 17 paired native controls, explicit inventory, policy settings, permission catalog and generated matrix.
- Pinned offline CI; synthetic unit/contract and installed native-engine validation.

Verified so far: native pack validation, synthetic common/transport contracts, native six-outcome mapping, GlobalSettings/runtime precedence, cache sharing across selected tests, independent assessment runs and uncached direct native calls. Final review and follow-up validation results belong to the build report; this document does not assert complete acceptance.

First-milestone validation passed 27 Pester tests. Current local source checks pass
the Pester and Python suites, plus `Test-MtPack` (17 native controls),
51 installed-native control scenarios, configurable-schedule precedence checks,
and native outcome/cache checks. A synthetic full-pack HTML report contrasts
current and required states and includes verified names, Markdown references, and
the architecture icon. Normal and known-failure previews passed Chromium checks
for all 17 rendered findings. The build-refresh generator was also tested on a simulated
newer baseline through the full offline/native suite. These are offline/source
and browser checks, not full release qualification. See
[the milestone build report](build-report.md). GitHub workflows have been
authored but not run on GitHub.

Opus review returned PASS for this first offline milestone only, not release or Gate B/C/D. Connector lifecycle tests, a TLS positive-control test, repository-source installation and further edge-case qualification remain open. Controlled error codes are preserved; session collection uses the public-schema `jobIdFilter` per expected job, not an assumed `jobId` query.

## Not completed / not qualified

### Coverage analysis

The [coverage and expansion analysis](coverage.md) and packaged
`catalog/coverage.json` describe all 19 controls, explicit benchmark evidence
limits, pinned Veeam Health Check reporting comparisons, and prioritized
expansion candidates. NIST CSF 2.0, SP 800-53, final SP 800-209, and the 2026
SP 1339 OT guide are referenced; 3-2-1 practices remain explicitly unassessed
without independent-copy and recovery-test evidence. SCF is reference-only
pending manual licensing review. No framework verdict or compliance score is
inferred. Aligned native tests now carry evidence-only `Tag` properties
and per-framework explanations. Controls 3006 and 3007 add actual API-listed
point quantity and approved 14-date UTC coverage by default (zero opts out), without
equating days with restore-point counts or claiming recoverability. Discovery,
classification and explicit scenario validation include new controls while the
ten-control live core qualifier remains unchanged. New controls are not live-qualified.

Analyzer, identity, copy/immutability and recovery-verification candidates need
additional schema, permission, topology or executed-test evidence before
implementation. Registered endpoints alone are not sufficient qualification.
This is framework coverage analysis, not proof of complete protected inventory.

Gate B remains partial: the official public `1.3-rev2` schema was recovered from Veeam's versioned reference, but target-installed Swagger, edition capabilities, custom permission IDs and live object visibility are unverified. Agent minimum-core live feasibility is not proven by fixture tests.

Additional planned controls (MFA and service-account exception ownership/expiry, role approvals, malware/prerequisites/updates, notifications, analyzer freshness/findings/suppression and syslog) are not implemented in this milestone. Weekly health scheduling, complete per-job/object coverage mapping, broader outcome/overlay edge cases, full-stream secret redaction and real TLS/mock-server fault testing also need further offline work. Do not treat missing controls as compliant or claim the full plan is built.

The private lab harness now includes a two-VM/new-VNet template, ownership-checked deallocation, key-pinned SCP bootstrap, installation/seed helpers, native assessment and negative-scenario orchestration, and bounded report retrieval. Its presence is not full release or live qualification. See `lab/README.md` for the explicit independent-timer waiver mode and failure limitations. Private run records are excluded from publication; optional restore qualification remains separately gated.
