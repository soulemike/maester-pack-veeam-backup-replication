function New-VbrValidationBundle {
    [CmdletBinding()]
    param([string] $Root = (Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) 'pack'))
    # Validate a clean distributable, not local downloaded dependencies or test result directories.
    $repoRoot = Split-Path $Root -Parent
    $bundle = Join-Path $repoRoot ('.tools/validation/' + [guid]::NewGuid().ToString())
    $null = New-Item -ItemType Directory -Path $bundle -Force
    foreach ($item in @('assets','helpers','connectors','tests','catalog','public','docs','README.md','LICENSE','maester-pack.json','maester-pack.guide.json')) {
        Copy-Item -LiteralPath (Join-Path $Root $item) -Destination $bundle -Recurse -Force
    }
    $bundle
}

function Invoke-VbrOfflineValidation {
    [CmdletBinding()]
    param()
    $root = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
    if (-not (Get-Module Maester)) { throw 'Import the pinned Maester module before validation.' }
    if (-not (Get-Module Pester)) { throw 'Import pinned Pester 5.7.1 before validation.' }
    $bundle = New-VbrValidationBundle -Root (Join-Path $root 'pack')
    $allowed=@('assets','helpers','connectors','tests','catalog','public','docs','README.md','LICENSE','maester-pack.json','maester-pack.guide.json')
    $unexpected=@(Get-ChildItem -LiteralPath $bundle -Force | Where-Object { $_.Name -cnotin $allowed })
    if ($unexpected.Count -or @(Get-ChildItem -LiteralPath $bundle -Recurse -Force | Where-Object { $_.Name -in @('archive','qa','lab','.private','.tools') }).Count) {
        throw 'Validation bundle contains non-packaged files.'
    }
    . "$root/archive/qa/Coverage.ps1"
    Write-VbrCoverageDocument -Root $bundle -Check
    Write-VbrCoverageTestMetadata -Root $bundle -Check
    $pack = Test-MtPack -Path $bundle
    if (-not $pack.IsValid) { $pack.Errors | Format-Table -AutoSize | Out-String | Write-Host; throw 'Native pack validation failed.' }
    $container = New-PesterContainer -ScriptBlock {
        . "$root/archive/qa/unit/Capabilities.Tests.ps1"
        . "$root/archive/qa/unit/Transport.Tests.ps1"
        . "$root/archive/qa/unit/LabGuest.Tests.ps1"
        . "$root/archive/qa/unit/LabInstall.Tests.ps1"
        . "$root/archive/qa/unit/CredentialRepair.Tests.ps1"
        . "$root/archive/qa/unit/ControlMatrix.Tests.ps1"
        . "$root/archive/qa/unit/SchedulePolicy.Tests.ps1"
        . "$root/archive/qa/unit/VerdictConsistency.Tests.ps1"
        . "$root/archive/qa/unit/MultiObject.Tests.ps1"
        . "$root/archive/qa/unit/LabMultiScope.Tests.ps1"
        . "$root/archive/qa/unit/Coverage.Tests.ps1"
        . "$root/archive/qa/unit/RestoreHistory.Tests.ps1"
        . "$root/archive/qa/unit/Inventory.Tests.ps1"
        . "$root/archive/qa/unit/JobDesign.Tests.ps1"
        . "$root/archive/qa/unit/AssessmentScope.Tests.ps1"
        . "$root/archive/qa/unit/ApiBaselineSsh.Tests.ps1"
        . "$root/archive/qa/unit/ApplicationAuth.Tests.ps1"
        . "$root/archive/qa/unit/AutoAccess.Tests.ps1"
        . "$root/archive/qa/unit/IdentityReview.Tests.ps1"
        . "$root/archive/qa/unit/UpgradePrecheck.Tests.ps1"
        . "$root/archive/qa/unit/UpgradeWorkflow.Tests.ps1"
        . "$root/archive/qa/unit/IdentityValidation.Tests.ps1"
        . "$root/archive/qa/unit/ReaderPermissionNotice.Tests.ps1"
        . "$root/archive/qa/unit/PqcEndpoint.Tests.ps1"
        . "$root/archive/qa/unit/PqcPresentation.Tests.ps1"
        Invoke-VbrCapabilityTests
        Invoke-VbrTransportTests
        Invoke-VbrLabGuestTests
        InvokeVbrLabInstallTests
        InvokeVbrCredentialRepairTests
        InvokeVbrControlMatrixTests
        InvokeVbrSchedulePolicyTests
        InvokeVbrVerdictConsistencyTests
        InvokeVbrMultiObjectTests
        InvokeVbrLabMultiScopeTests
        InvokeVbrCoverageTests
        InvokeVbrRestoreHistoryTests
        InvokeVbrInventoryTests
        InvokeVbrJobDesignTests
        InvokeVbrAssessmentScopeTests
        InvokeVbrApiBaselineSshTests
        Invoke-VbrApplicationAuthTests
        Invoke-VbrAutoAccessTests
        Invoke-VbrIdentityReviewTests
        Invoke-VbrUpgradePrecheckTests
        Invoke-VbrUpgradeWorkflowTests
        Invoke-VbrIdentityValidationTests
        Invoke-VbrReaderPermissionNoticeTests
        Invoke-VbrPqcEndpointTests
        Invoke-VbrPqcPresentationTests
    } -Data @{ root = $root }
    $result = Invoke-Pester -Container $container -Output Detailed -PassThru
    if ($result.Result -ne 'Passed') { throw 'Offline unit/contract tests failed.' }
    [pscustomobject]@{ PackValid = $pack.IsValid; NativeTestCount = $pack.TestIds.Count
        UnitPassed = $result.PassedCount; UnitFailed = $result.FailedCount; Bundle = $bundle
        FrameworkCoverageValidated = $true; LiveVerified = $false; AzureProvisioned = $false }
}
