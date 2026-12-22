# VBR pack architecture and development guide

Reviewed current code at `3ad61a1` against user decisions and selected
checkpoint summaries from the original VBR build session.
This guide carries forward decisions and regressions, not transcripts or lab
approvals. Current baseline: pack `0.8.0`, 35 controls (28 active and seven
unconditional Windows-host skips) plus the unscored inventory step, PowerShell
7.4+, Maester 3+ with 3.0.0 pinned
for QA. See [compatibility](../../pack/docs/compatibility.md) for version floors
and the evidence behind each live claim.

## Runtime map

| Responsibility | Where to start | Contract to preserve |
| --- | --- | --- |
| Install and run | `pack/maester-pack.json`, `pack/tests/suite.json`, `pack/connectors/Vbr.ps1` | Maester owns native loading and outcomes. The minimum path is install `/pack`, connect to `VBR.RestApi`, then `Invoke-Maester -Pack VBR -SkipBuiltIn`. No wrapper or custom config required. |
| Connection and collection | `00.Foundation.ps1`, `10.Transport.ps1` in `pack/helpers/`; `pack/catalog/endpoints.json` and `permissions.json` | Password and rev3 application authentication have different lifecycles. Use the operation's catalog revision, typed parameters, bounded pagination/retries and cancellation, verified origin/TLS, and sanitized errors. No ad hoc URLs, redirects, or generic REST writes. |
| Scope and normalization | `20.Capabilities.ps1`, `25.Inventory.ps1`, `26.AssessmentScope.ps1` | Normalize common capabilities from supported job families. Default `All` means supported **API-visible** inventory; explicit lists override discovery per inventory type. Correlate IDs, not names. Assets never backed up may be invisible. |
| Evaluation | `Test.MP.VBR.*.ps1` pairs dispatch to `30.Controls.ps1` and specialized `27`–`29` helpers | Keep wrappers thin. Evaluate typed evidence separately from policy inputs. Distinguish permission limits, unsupported/inapplicable state, and genuine failures. `Complete-VbrNativeResult` bridges verdicts to Maester. |
| PQC boundary | `31.PqcAssessment.ps1`, `32.PqcPresentation.ps1`, control `4033` | Separate credential-free observation of the configured TLS endpoint, not a REST catalog operation. Require trusted TLS and approved observed key exchange and certificate evidence. Missing proof fails this control; an assessor that cannot offer PQ groups does not prove a classical-only server. |
| Presentation and metadata | `35.Reporting.ps1`, `36.Presentation.ps1`, per-control Markdown, `pack/catalog/coverage.json` | Current vs. Required state, evaluator-derived item verdicts, visible permission/scope limits. Framework mappings are evidence contributions, not compliance. |
| Inventory and workshop | `37.EnvironmentSummary.ps1`, `38.EnvironmentTopology.ps1`, `39.ArchitectureWorkshop.ps1`, inventory step `0001` | Collect once; render three attachments from that snapshot. Workshop drafts are local and never modify VBR or observed evidence. Treat attachment data and saved plans as private. |

**Caching:** The optional `Invoke-VbrAssessment` wrapper binds to the native
connector's private module and opens one assessment-scoped cache; direct native
calls do not use that cache. Keep cache isolation by connection/access generation,
principal, server, operation/revision, adapter and canonical request. Cache only
successfully completed eligible JSON evidence, return fresh copies, respect
TTL and bypass, and invalidate on errors or authorization changes. Do not combine
pages across authorization generations or parallelize reads through the same
busy connection. `Get-VbrInventory` is a discovery aid, not a verdict.
For TTL selection, fresh reads, and request-count tests, use the
[REST client extension guide](api-client.md#choose-a-freshness-policy).

**Authorization:** Auto mode records directly assigned roles when a unique
inventory identity matches. Denied or unavailable identity inventory leads to an
assumed reader; readable inventory without a unique match leaves the role
unverified. None of these proves effective/inherited permissions. An explicitly
restricted reader does not make administrator reads; Auto can validate eligible
evidence reads independently.
A successful login, inventory read, or denial says nothing about another
operation. Preserve per-operation authorization outcomes and give an actionable
notice when evidence is reader-limited. Never escalate or retry as someone else.

## Change workflow

1. **Define the evidence and acceptance criteria.** Identify the relevant control
   ID, evidence source, API revision, roles, scope, required fields, and expected
   outcomes including denied, partial, or unsupported evidence. Verify the
   versioned vendor schema; label documented, synthetic, and live proof separately.
2. **Extend the smallest layer.** For REST, start with the existing operation or
   add a catalog entry and reuse an adapter. Add a reviewed request/response
   adapter only for a new paging or payload shape. Normalize before evaluation;
   preserve typed booleans, units, timestamps and completeness. Add a focused
   regression before spending time on a full report or live run.
3. **Keep the slice in sync.** Update the paired `.ps1`/`.md`, dispatcher,
   setting defaults (manifest, native parameter and evaluator as applicable),
   endpoint/permission mappings, and coverage classification. Regenerate the
   framework files, coverage doc, and test metadata using the commands in the
   [archive README](../README.md), then rerun them with `-Check`.
   Add explicit scenarios in `archive/qa/ControlScenarios.ps1` for a new control;
   register new Pester suites in `Invoke-Offline.ps1`. Discovery of a test ID is
   not execution or validation of its evaluator.
4. **Test the surface that changed.** Use Python checks for packaging, refresh
   automation and lab harnesses; Pester/loopback for policy, transport and faults;
   installed native scenarios for settings precedence, connector dispatch and
   Maester outcomes; Playwright for HTML layout and rendered links. Match a real
   bug with the cheapest test that would have caught it.
5. **Close with evidence.** Report changed IDs and behavior, tests actually run,
   remaining unknowns, and whether any live work occurred. For significant changes
   to architecture, auth/TLS or migrations, use one focused independent review of
   the boundary and test evidence, not repeated broad review passes.
   If publication is requested, check branch divergence and the exact staged
   files first; use the repository's established SSH push rather than changing
   remotes or trying unrelated authentication paths.

## Lessons that prevent repeat work

| What happened | Rule going forward |
| --- | --- |
| Early reports showed seven NotRun tests because the harness selected only ten IDs. Older 21-, 31-, and 34-control runs cover different commits and scenarios. | Record exact commit, engine, build/revision, authentication, scope and executed IDs. Check the all-control matrix separately from the minimum live qualifier; do not reuse a historical run as proof for new controls. 4033 has no live PQC handshake qualification. |
| Reports looked correct as Markdown but rendered literal line breaks, hid references, or buried the requirement below long evidence tables. | Generate a native synthetic report and open it in a browser before asking for a live rerun. Put requirements above evidence, repeat long-table headers, use names first with IDs available, keep references in per-test Markdown, and derive item statuses from the verdict. Exercise mixed outcomes and more than one object. |
| Retention days, configured points, actual listed points, and recovery-date coverage were easy to conflate. | Test each separately. 2011 skips only when complete applicable job evidence confirms day-based mode throughout; known legacy point mode fails. 3006 counts listed correlated points and 3007 uses complete UTC dates before today. Do not infer one measure from another. |
| Repository and pack-page README presentation differ intentionally; a broad parity check and an incomplete asset allowlist broke CI. A bundle test also assumed a warm `.tools/` cache. | Test semantic quickstart parity with narrowly allowed differences, including absolute GitHub links on the pack page. Verify banner bytes in the installed bundle and update the exact packaging allowlists when the runtime layout changes. Use hermetic fixtures for missing/corrupt cache cases. |
| The retained 34-control Auto run produced results, but a PowerShell async completion value made the certificate proof an array and invalidated its receipt. | Suppress incidental success-stream output in producers and assert exact scalar/array shapes. Distinguish assessment execution, report export, qualification, and cleanup; preserve partial evidence and retry only the failed layer when it can be independently verified. |
| Build-refresh automation encountered both supported product families in the vendor table. | Use the checked-in family/review guards. Propose numeric changes only, run offline QA before a review-only PR, and do not promote a family or merge automatically. See [build refresh](build-refresh.md). |

## Run offline QA from the repository root

```bash
python3 -B -m unittest discover -s archive/qa/unit -p 'test_*.py'
```

```powershell
$ErrorActionPreference = 'Stop'
. ./archive/qa/Initialize-Tools.ps1
Initialize-VbrOfflineTools
. ./archive/qa/Invoke-Offline.ps1
. ./archive/qa/Native.ps1
$validation = Invoke-VbrOfflineValidation
$native = Invoke-VbrNativeValidation -Bundle $validation.Bundle
```

Run in a fresh `pwsh -NoProfile` process. The bootstrap verifies pinned packages;
the offline step builds the clean bundle and runs `Test-MtPack` and Pester;
the native step installs that same bundle into an isolated store and exercises
the real loader. For UI work, pass the new `$native.FullReport` to
`archive/qa/check-report-ui.mjs` explicitly, not an old default report pointer.
Use `check-job-design-ui.mjs` and `check-long-table-ui.mjs` for those surfaces.
Use `check-environment-summary-ui.mjs` and `check-architecture-workshop-ui.mjs`
with the native `EnvironmentSummaryReport` output for the inventory surfaces.
Keep browser tooling under `.tools/` and block outbound report requests.
Public CI has no cloud identity, live VBR credentials, or live artifact upload.
Native networking/dynamic-dispatch warnings are review items, not to be hidden.

## When live evidence is necessary

- First exhaust synthetic/native validation. A report-only change normally needs
  no lab access. A core-capable Windows Agent backup is enough for transport and
  common-capability E2E; it does not qualify VMware, Hyper-V, or Linux behavior.
- For an approved live window, distinguish **report-only**, **seeding** and
  **upgrade** runs. Reuse the retained environment and verified staged artifacts
  where permitted; do not run provisioning, seeding, or installer paths for a
  report refresh. Use the [lab runbook](../lab/README.md) for ownership, deadlines,
  exact bundle hashes, host key and certificate checks, and cleanup. Prefer
  bounded, supervised SSH/SCP over repeated managed Run Command jobs when the
  approved SSH path is healthy. Reserve time for export and cleanup.
- An apparent installer stall is not permission to relaunch. Check process,
  receipt and reboot state, then seek approval for any continuation not already
  covered. Bind results to the run and attempt, independently verify exports
  and cleanup, and report the actual final power state. Preserve original private
  evidence; do not publish raw artifacts, even if a secret scan passes.
