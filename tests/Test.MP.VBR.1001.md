## What this checks

- Scope: Observed VBR build compared with the configured minimum.
- Observed setting: Installed VBR build; missing or uninterpretable evidence is **Investigate**.
- Requirement/default: The pack default is **13.1.2.57** from the reviewed `catalog/build-baseline.json` (Veeam KB2680), not a Veeam requirement or patch-suitability recommendation. Outside the 13.1 family is **Investigate**, even above minimum.
- Result: **Pass** at/above minimum; **Fail** below; **Investigate** for missing evidence or a build outside the 13.1 family.
- Not assessed: Licensing, live qualification, patch suitability, backup execution, or recoverability.

## References

- [Veeam KB2680](https://www.veeam.com/kb2680)
- [VBR upgrade](https://helpcenter.veeam.com/docs/vbr/userguide/upgrade_vbr.html)
- [Windows update](https://helpcenter.veeam.com/docs/vbr/userguide/update_vbr_windows.html)

## Remediation

1. Confirm the approved site baseline and assess a supported upgrade path before changing the server.
2. Review Veeam's VBR upgrade and Windows update guidance. The current guide does not guarantee suitability for a specific patch/build.

<!--- Results --->
%TestResult%
