# Veeam Backup & Replication Checks

Community project; not affiliated with or endorsed by Veeam Software.

This Maester pack assesses VBR implementation, configuration, operations, and security through the VBR REST API. It is read-only: it does not create jobs or backups, alter configuration, or grant permissions.

## Run an assessment

See [setup](docs/setup.md) for installation and connection steps, [compatibility](docs/compatibility.md) for supported scope, and [troubleshooting](docs/troubleshooting.md) for first-line diagnostics. Before running, review the discovered inventory and explicitly select the expected jobs, repositories, and protected objects as described in [baseline and scope](docs/baseline.md). Candidate protected objects are not an authoritative inventory of current assets.

Once connected and configured, run the pack with an explicit output folder:

```powershell
Invoke-Maester -Pack VBR -SkipBuiltIn -Config $config -OutputFolder './reports'
```

Or use the installed pack's report wrapper, which includes all 19 native controls:

```powershell
. (Join-Path $packPath 'public/Get-VbrInventory.ps1')
. (Join-Path $packPath 'public/Invoke-VbrAssessment.ps1')
Invoke-VbrAssessment -Config $config -OutputFolder './reports' -PassThru
```

`$packPath` is the `Path` returned by `Get-MtPack -Id 'soulemike.veeam-backup-replication'`. The wrapper adds the Veeam architecture icon to newly generated HTML; it does not change Maester or existing reports. Direct `Invoke-Maester` uses the standard renderer. See [the icon notice](helpers/assets/NOTICE.md) for attribution and licensing.

## Policy and results

Baseline `VBR.v0.1` is a site-policy recommendation, not proof of recoverability or framework compliance. The configured retention controls distinguish days from restore-point counts; listed-point count and recovery-window checks are separate. The default recovery window is 14 complete UTC dates, with an explicit zero setting to opt out. Review the [baseline and runtime overrides](docs/baseline.md) before interpreting results.

The pack contains 19 controls grouped as **Implementation**, **Configuration**, **Operations**, and **Security**. A passed result satisfies only that configured rule; Error, Investigate, Skipped, and NotRun are not passes. Results do not establish coverage of undeclared jobs or objects, nor prove restore success.

The default reader profile does not elevate. Administrator-only checks require explicit opt-in and an approved Backup Administrator identity. Noninteractive REST access may require a dedicated account with an approved MFA exception for that account only; never disable human MFA globally. See [setup and security tradeoffs](docs/setup.md) and the [per-test permission matrix](docs/permissions.md).
