# Validation and qualification

Public CI is synthetic/offline only. It has no Azure identity, VBR secret, live capture, or live status callback. Dependency downloads are pinned in `qa/versions.json`; they are not live product assessments.

```powershell
. ./qa/Initialize-Tools.ps1
Initialize-VbrOfflineTools
. ./qa/Invoke-Offline.ps1
. ./qa/Native.ps1
$result = Invoke-VbrOfflineValidation
Invoke-VbrNativeValidation -Bundle $result.Bundle
```

Downloaded modules, synthetic installed-pack stores, locks/configs and reports remain under ignored `.tools/` within this project. `New-VbrValidationBundle` copies only distributable files: `Test-MtPack` scans every file and must not scan local downloaded module trees as pack content.

Pester checks typed normalization and cross-family equivalence, explicit inventory, thresholds/time offsets, correlation/retries, request safety, pagination/completeness, response bounds/cancellation, cache mutation/isolation and endpoint/adapter extensibility. Native validation locally installs the same bundle and verifies all six outcomes, native configuration/runtime precedence, wrapper cache sharing, independent successive assessments, direct uncached calls, and synthetic-secret absence in checked reports/connection metadata. This is not TLS interoperability, full-stream credential-redaction, or live RBAC qualification.

The engine flags direct .NET networking as High risk and adapter dispatch as dynamic code. These findings are expected and must be reviewed, not suppressed: this is trusted PowerShell code, not a sandbox. Review the configured origin, authentication boundaries and every shipped adapter before installing. Bounded loopback fixtures exercise password login, reader smoke, renewal and logout over explicitly opted-in HTTP and self-signed TLS, including native `ServiceSetting` forwarding. Default self-signed rejection, per-client certificate-policy isolation, origin/port restrictions and redirect rejection are also checked. These fixtures do not establish trusted-chain TLS interoperability or live VBR compatibility with custom endpoints.

## Framework metadata checks

The offline suite validates [the coverage analysis](coverage.md), deterministic
document regeneration, all shipped control identifiers, publisher/version
references, explicit copy/recovery gaps and the SCF reference-only licensing
boundary. It also validates the generated document inside the clean distribution
bundle. Companion findings carry a visible non-compliance notice; browser QA
checks it without changing native results. Metadata checks are not new VBR
assessment controls or proof of framework conformity.

To refresh the generated document after reviewing its source catalog:

```powershell
. ./qa/Coverage.ps1
Write-VbrCoverageDocument
Write-VbrCoverageDocument -Check
Write-VbrCoverageTestMetadata
Write-VbrCoverageTestMetadata -Check
```

## Historical report coverage

An earlier lab report marked seven pack controls **Not Run**: 1001, 1002, 2011, 2012, 2013, 3003, and 4011. The lab harness's `TestId` list covered only the ten core controls. These omissions reflect the report's executed scope; they do **not** mean the controls are unsupported, permission-limited, or intentionally skipped. Preserve old live archives as immutable evidence.

Future lab qualification selects every shipped, classified control and records the full matrix separately from the explicit ten-control core qualifier. The current inventory is 19 controls with 57 explicit Pass/Fail/Investigate scenarios through Pester dispatch and installed native `Invoke-MtTest`. Missing scenario implementations or classifications fail validation; discovery does not manufacture a passing evaluator. Unit mismatches, unclassified applications and unconfigured UTC-date policies can correctly Investigate. These are synthetic scenarios, not live qualification of the new controls. Live execution requires a fresh approved window.

The lab harness now selects all shipped controls and records `AllControlMatrix`
and `AllControlsExecuted` separately from required-core success. `Error` means a
test executed but could not be assessed; it is not a compliance result.
Native validation also generates a complete synthetic HTML preview: 14 Passed,
1 Failed (job encryption), and 2 Investigate (opposite retention unit and missing
application classification), with no Skipped or NotRun controls. It asserts
Product, Area, formatted evidence, documentation links, and the embedded icon.
It also checks that Veeam reference URLs come from each test's Markdown-backed
`TestDescription`, not the `TestResult` finding; the References section precedes
Remediation so links remain in the main finding. Actual retention units and
application-classification status remain visible with **Investigate** where
applicability or classification is unresolved. The report path is returned as
`FullReport`. A second `KnownFailureReport` verifies known cancellation and
disabled application-aware processing both fail. Optional browser QA opens all
every shipped finding and verifies framework explanations, rendered lists, visible Markdown references, and verdicts:

```bash
npm install --prefix .tools/report-browser-qa --ignore-scripts --no-audit --no-fund playwright@1.56.1
PLAYWRIGHT_BROWSERS_PATH="$PWD/.tools/browser-cache" node .tools/report-browser-qa/node_modules/playwright/cli.js install chromium
PLAYWRIGHT_BROWSERS_PATH="$PWD/.tools/browser-cache" node qa/check-report-ui.mjs
```

Chromium needs its standard Linux runtime libraries. These tools remain Git-ignored
and are not pack dependencies. Browser QA blocks external HTTP requests and closes
its page/browser; private live reports must never be uploaded by CI.

## Remaining live gates

No Azure resource may be provisioned before the next explicit approval. First resolve budget, identity scope, networking/SSH bootstrap, independent expiry janitor, installer/hash, edition/license/privacy and private evidence access/retention. Then private Azure E2E must exercise a representative core-capable VBR job (Agent preferred) through production collection/evaluation; a hypervisor lab is not required.

Minimum live set: applicable job retention, job encryption, terminal session result, object restore-point freshness, repository capacity, configuration-backup enablement/encryption/freshness. Collect actual Reader/admin/custom-role visibility evidence. No control skipping may substitute for the minimum live coverage contract. Keep live results private; sanitization alone does not satisfy Veeam disclosure terms. The present milestone is not Gate B/C/D completion or a release qualification.
