# Development archive

This folder preserves the lab harness, regression tests, and historical design
and validation notes. It is **not part of the installable Maester Pack**.
Install from the repository's `pack/` subfolder, not the repository root.
For a normal assessment, start with the [pack quickstart](../README.md#quickstart).

- `qa/`: pinned offline checks, fixtures, native Maester and browser validation.
- `lab/`: explicitly authorized lab automation; never needed for normal use.
- `docs/`: historical plans, implementation reports and upstream research.

Start with the [architecture and development guide](docs/agent-development.md)
for current code entry points, change checklists, and lessons from the build.

All generated tools, reports and private evidence stay in repository-root
`.tools/` and `.private/`, which are Git-excluded. Do not publish credentials,
licenses, installers or live report artifacts.

From the repository root:

```powershell
. ./archive/qa/Initialize-Tools.ps1
Initialize-VbrOfflineTools
. ./archive/qa/Coverage.ps1
Write-VbrCoverageFrameworks
Write-VbrCoverageDocument
Write-VbrCoverageTestMetadata
. ./archive/qa/Invoke-Offline.ps1
. ./archive/qa/Native.ps1
$validation = Invoke-VbrOfflineValidation
Invoke-VbrNativeValidation -Bundle $validation.Bundle
```

Python checks: `python3 -m unittest discover -s archive/qa/unit -p 'test_*.py'`.
Optional isolated Playwright checks validate the all-control reports with
`archive/qa/check-report-ui.mjs` and the configured job-design tables with
`archive/qa/check-job-design-ui.mjs`. Browser dependencies remain under `.tools/`;
neither is needed to install or run the pack.
Lab scripts require separate environment approval. Normal pack use never starts,
changes or deallocates VMs.
