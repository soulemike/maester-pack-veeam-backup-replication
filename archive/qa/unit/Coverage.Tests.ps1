function InvokeVbrCoverageTests {
    Describe 'Evidence-bounded framework and upstream coverage metadata' {
        BeforeAll {
            $script:coverageRoot=[IO.Path]::GetFullPath("$PSScriptRoot/../../../pack")
            . "$PSScriptRoot/../Coverage.ps1"
            function Copy-TestCoverage {
                Get-Content "$coverageRoot/catalog/coverage.json" -Raw | ConvertFrom-Json -AsHashtable
            }
        }
        It 'describes every shipped control without requiring invented direct mappings' {
            $catalog=Test-VbrCoverageCatalog -Root $coverageRoot
            $ids=@(Get-ChildItem "$coverageRoot/tests/Test.MP.VBR.*.ps1" -File|ForEach-Object{$_.BaseName.Substring(5)})
            @($catalog.Controls).Count|Should -Be $ids.Count
            foreach($id in $ids){@($catalog.Controls|Where-Object TestId -CEQ $id).Count|Should -Be 1}
            @($catalog.Controls|Where-Object Alignment -CEQ NoDirectAlignment).Count|Should -BeGreaterThan 0
        }
        It 'rejects unknown, duplicated or omitted control identifiers' {
            $catalog=Copy-TestCoverage;$catalog.Controls[0].TestId='MP.VBR.9999'
            {Test-VbrCoverageCatalog -Root $coverageRoot -Catalog $catalog}|Should -Throw 'Coverage.InvalidControl'
            $catalog=Copy-TestCoverage;$catalog.Controls+=@($catalog.Controls[0])
            {Test-VbrCoverageCatalog -Root $coverageRoot -Catalog $catalog}|Should -Throw 'Coverage.InvalidControl'
            $catalog=Copy-TestCoverage;$catalog.Controls=@($catalog.Controls|Where-Object TestId -CNE MP.VBR.1001)
            {Test-VbrCoverageCatalog -Root $coverageRoot -Catalog $catalog}|Should -Throw 'Coverage.MissingControl'
        }
        It 'rejects unknown references and duplicate mappings' {
            $catalog=Copy-TestCoverage;$catalog.Requirements[0].Reference='PR.DS-999'
            {Test-VbrCoverageCatalog -Root $coverageRoot -Catalog $catalog}|Should -Throw 'Coverage.InvalidRequirementReference'
            $catalog=Copy-TestCoverage;$catalog.Controls[2].Mappings+=@($catalog.Controls[2].Mappings[0])
            {Test-VbrCoverageCatalog -Root $coverageRoot -Catalog $catalog}|Should -Throw 'Coverage.InvalidMapping'
        }
        It 'requires limits and rejects compliance scores or full-strength mappings' {
            $catalog=Copy-TestCoverage;$catalog.Controls[2].Limitations=''
            {Test-VbrCoverageCatalog -Root $coverageRoot -Catalog $catalog}|Should -Throw 'Coverage.MissingControlLimitations'
            $catalog=Copy-TestCoverage;$catalog.Controls[2].Mappings[0].Strength='Full'
            {Test-VbrCoverageCatalog -Root $coverageRoot -Catalog $catalog}|Should -Throw 'Coverage.InvalidMapping'
            $catalog=Copy-TestCoverage;$catalog.CoveragePercentage=100
            {Test-VbrCoverageCatalog -Root $coverageRoot -Catalog $catalog}|Should -Throw 'Coverage.ComplianceInferenceForbidden'
        }
        It 'cannot promote copy topology, isolation, restores or recovery objectives to assessed coverage' {
            $catalog=Copy-TestCoverage
            foreach($gap in @($catalog.Requirements|Where-Object Assessment -CEQ NotAssessed)) {
                $changed=Copy-TestCoverage
                ($changed.Requirements|Where-Object Id -CEQ $gap.Id).Assessment='Partial'
                {Test-VbrCoverageCatalog -Root $coverageRoot -Catalog $changed}|Should -Throw 'Coverage.UnsupportedAssurance'
            }
            $catalog=Copy-TestCoverage;$catalog.Controls[8].Mappings=@(@{RequirementId='32110-zero-errors';Strength='Supporting'})
            {Test-VbrCoverageCatalog -Root $coverageRoot -Catalog $catalog}|Should -Throw 'Coverage.UnsupportedAssurance'
        }
        It 'retains SCF as reference-only pending manual licensing review' {
            $catalog=Copy-TestCoverage;$catalog.Requirements+=@(@{Id='scf-test';SourceId='scf';Reference='anything';Assessment='Partial';Limitations='not proof'})
            {Test-VbrCoverageCatalog -Root $coverageRoot -Catalog $catalog}|Should -Throw 'Coverage.ScfReferenceOnly'
            $catalog=Copy-TestCoverage;$catalog.Notes='BCD-24'
            {Test-VbrCoverageCatalog -Root $coverageRoot -Catalog $catalog}|Should -Throw 'Coverage.ScfReferenceOnly'
            $catalog=Copy-TestCoverage;($catalog.Sources|Where-Object Id -CEQ scf).LicenseReview='Approved'
            {Test-VbrCoverageCatalog -Root $coverageRoot -Catalog $catalog}|Should -Throw 'Coverage.ScfReferenceOnly'
        }
        It 'requires mandatory gap rows even when their source allowlist is also edited' {
            $catalog=Copy-TestCoverage
            $catalog.Requirements=@($catalog.Requirements|Where-Object Id -CNE '32110-zero-errors')
            $source=$catalog.Sources|Where-Object Id -CEQ '32110'
            $source.AllowedReferences=@($source.AllowedReferences|Where-Object{$_ -cne 'Zero errors in recovery verification'})
            {Test-VbrCoverageCatalog -Root $coverageRoot -Catalog $catalog}|Should -Throw 'Coverage.MissingMandatoryGap'
        }
        It 'rejects aggregate requirement strength that exceeds or understates the mapped evidence' {
            $catalog=Copy-TestCoverage;$catalog.Requirements[0].Assessment='Supporting'
            {Test-VbrCoverageCatalog -Root $coverageRoot -Catalog $catalog}|Should -Throw 'Coverage.MappingAssessmentDrift'
        }
        It 'derives operational scopes from the existing permission catalog and bounds backlog evidence' {
            $catalog=Copy-TestCoverage;$catalog.Controls[0].Workloads=@('Invented')
            {Test-VbrCoverageCatalog -Root $coverageRoot -Catalog $catalog}|Should -Throw 'Coverage.DuplicatedPermissionEvidence'
            $catalog=Copy-TestCoverage;$catalog.Backlog[0].EndpointIds=@('InventedOperation')
            {Test-VbrCoverageCatalog -Root $coverageRoot -Catalog $catalog}|Should -Throw 'Coverage.UnknownBacklogEndpoint'
        }
        It 'pins upstream sources and does not claim rule parity from report features' {
            $catalog=Copy-TestCoverage;$catalog.Upstream.Comparison[0].Basis='FullParity'
            {Test-VbrCoverageCatalog -Root $coverageRoot -Catalog $catalog}|Should -Throw 'Coverage.InvalidUpstreamComparison'
            $catalog=Copy-TestCoverage;$catalog.Upstream.FeatureUrl='https://github.com/VeeamHub/veeam-healthcheck/blob/main/docs/features.md'
            {Test-VbrCoverageCatalog -Root $coverageRoot -Catalog $catalog}|Should -Throw 'Coverage.UnpinnedUpstreamSource'
        }
        It 'requires a per-framework explanation and native evidence namespace for every alignment' {
            $catalog=Copy-TestCoverage;$catalog.WhyThisMatters['MP.VBR.2001']['csf']=''
            {Test-VbrCoverageCatalog -Root $coverageRoot -Catalog $catalog}|Should -Throw 'Coverage.MissingFrameworkExplanation'
            $catalog=Copy-TestCoverage;$catalog.NativeFrameworkKeys['scf']='vbr-scf-evidence'
            {Test-VbrCoverageCatalog -Root $coverageRoot -Catalog $catalog}|Should -Throw 'Coverage.ScfReferenceOnly'
        }
        It 'keeps native evidence tags, empty scoring controls and framework explanations synchronized' {
            {Write-VbrCoverageTestMetadata -Root $coverageRoot -Check}|Should -Not -Throw
            $catalog=Copy-TestCoverage
            $classification=Get-VbrExpectedTestClassification $catalog 'MP.VBR.3006' $coverageRoot
            $classification.Control|Should -BeNullOrEmpty
            $classification.Tag|Should -Contain 'ControlEvidence:vbr-csf2-evidence:PR.DS-11'
            $classification.Tag|Should -Contain 'Alignment:Supporting:vbr-csf2-evidence:PR.DS-11'
        }
        It 'regenerates the documentation deterministically without dates or network access' {
            {Write-VbrCoverageDocument -Root $coverageRoot -Check}|Should -Not -Throw
            $first=Get-VbrCoverageMarkdown -Root $coverageRoot
            $first|Should -Be (Get-VbrCoverageMarkdown -Root $coverageRoot)
            $first|Should -Not -Match "`r"
            ($first -cmatch '\b[A-Z]{3}-\d{2}(?:\.\d+)?\b')|Should -BeFalse
            $first|Should -Match 'NIST SP 1339.*2026 OT Backup Quick Start Guide'
            $first|Should -Match 'not compliance or certification'
            $first|Should -Not -Match 'Comparison with Veeam Health Check|Prioritized expansion paths|Refresh and validation|qa/Coverage.ps1'
        }
        It 'keeps the catalog out of runtime and gives every companion finding an unlinked alignment notice' {
            foreach($file in Get-ChildItem "$coverageRoot/helpers" -Filter '*.ps1' -File) {
                (Get-Content $file.FullName -Raw)|Should -Not -Match 'catalog/coverage\.json|catalog\\coverage\.json'
            }
            $notice='Framework alignment is supporting evidence only, not compliance. See the pack''s `docs/coverage.md`; no benchmark verdict is inferred.'
            foreach($file in Get-ChildItem "$coverageRoot/tests" -Filter 'Test.MP.VBR.*.md' -File) {
                (Get-Content $file.FullName -Raw)|Should -Match ([regex]::Escape($notice))
            }
        }
    }
}
