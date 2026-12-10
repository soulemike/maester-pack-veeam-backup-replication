## What this checks

- Scope: Observed VBR build compared with the configured minimum.
- Observed setting:
  - Installed VBR build.
  - Missing or uninterpretable evidence is **Investigate**.
- Requirement/default: The pack default is **13.1.2.57** from the reviewed `catalog/build-baseline.json` (Veeam KB2680), not a Veeam requirement or patch-suitability recommendation. Supported family floors are **13.1.2.57** for VBR 13.1 and **13.2.0.193** for VBR 13.2. The higher of the family floor and configured minimum applies; unqualified families Investigate even above minimum.
- Result:
  - **Pass:** At or above the minimum.
  - **Fail:** Below the minimum.
  - **Investigate:** Evidence is missing, or the build belongs to an unqualified family.
- Not assessed: Licensing, live qualification, patch suitability, backup execution, or recoverability.

## Why this matters

- Operational relevance: Build posture is useful operational context but does not directly measure the selected backup benchmark requirements.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [Veeam KB2680](https://www.veeam.com/kb2680)
- [VBR Upgrade](https://helpcenter.veeam.com/docs/vbr/userguide/upgrade_vbr.html)
- [Windows Update](https://helpcenter.veeam.com/docs/vbr/userguide/update_vbr_windows.html)

## Remediation

1. Confirm the approved site baseline and assess a supported upgrade path before changing the server.
2. Review Veeam's VBR upgrade and Windows update guidance. The current guide does not guarantee suitability for a specific patch/build.

<!--- Results --->
%TestResult%
