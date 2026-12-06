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
            $catalog=Copy-TestCoverage;$mapped=$catalog.Controls|Where-Object TestId -CEQ MP.VBR.2001;$mapped.Mappings+=@($mapped.Mappings[0])
            {Test-VbrCoverageCatalog -Root $coverageRoot -Catalog $catalog}|Should -Throw 'Coverage.InvalidMapping'
        }
        It 'requires limits and rejects compliance scores or full-strength mappings' {
            $catalog=Copy-TestCoverage;($catalog.Controls|Where-Object TestId -CEQ MP.VBR.2001).Limitations=''
            {Test-VbrCoverageCatalog -Root $coverageRoot -Catalog $catalog}|Should -Throw 'Coverage.MissingControlLimitations'
            $catalog=Copy-TestCoverage;($catalog.Controls|Where-Object TestId -CEQ MP.VBR.2001).Mappings[0].Strength='Full'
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
            $catalog=Copy-TestCoverage;($catalog.Controls|Where-Object TestId -CEQ MP.VBR.2001).Mappings=@(@{RequirementId='32110-zero-errors';Strength='Supporting'})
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
        It 'requires a per-framework explanation and native framework key for every alignment' {
            $catalog=Copy-TestCoverage;$catalog.WhyThisMatters['MP.VBR.2001']['csf']=''
            {Test-VbrCoverageCatalog -Root $coverageRoot -Catalog $catalog}|Should -Throw 'Coverage.MissingFrameworkExplanation'
            $catalog=Copy-TestCoverage;$catalog.NativeFrameworkKeys['scf']='vbr-scf-evidence'
            {Test-VbrCoverageCatalog -Root $coverageRoot -Catalog $catalog}|Should -Throw 'Coverage.ScfReferenceOnly'
        }
        It 'keeps native Controls limited to current mapped evidence and never scores host placeholders or analyzer aggregates' {
            {Write-VbrCoverageTestMetadata -Root $coverageRoot -Check}|Should -Not -Throw
            $catalog=Copy-TestCoverage
            $classification=Get-VbrExpectedTestClassification $catalog 'MP.VBR.3006' $coverageRoot
            $classification.Control|Should -Contain 'nist-csf-2.0:PR.DS-11'
            $classification.Control|Should -Contain 'nist-800-53-r5:CP-9'
            @($classification.Tag|Where-Object{$_ -match '^(ControlEvidence|Framework|FrameworkVersion|Alignment:Supporting):'}).Count|Should -Be 0
            foreach($id in @('MP.VBR.1003','MP.VBR.4020')+@(5010..5016|ForEach-Object{"MP.VBR.$_"})) {
                $unmapped=Get-VbrExpectedTestClassification $catalog $id $coverageRoot
                $unmapped.Control|Should -BeNullOrEmpty
                @($unmapped.Tag|Where-Object{$_ -like 'ControlEvidence:*'}).Count|Should -Be 0
            }
        }
        It 'uses the core NIST catalog without shadowing it and credits every test to the requested GitHub contributor' {
            $suite=Get-Content "$coverageRoot/tests/suite.json" -Raw|ConvertFrom-Json
            $suite.Frameworks.Key|Should -Not -Contain 'nist-800-53-r5'
            Test-Path "$coverageRoot/tests/frameworks/nist-800-53-r5.json"|Should -BeFalse
            foreach($file in Get-ChildItem "$coverageRoot/tests/Test.MP.VBR.*.ps1") {
                $tokens=$null;$errors=$null
                $ast=[Management.Automation.Language.Parser]::ParseFile($file.FullName,[ref]$tokens,[ref]$errors)
                $attribute=$ast.Find({param($node)$node -is [Management.Automation.Language.AttributeAst] -and $node.TypeName.Name -eq 'MaesterTest'},$true)
                @($attribute.NamedArguments|Where-Object ArgumentName -EQ Contributor).Count|Should -Be 1
                ($attribute.NamedArguments|Where-Object ArgumentName -EQ Contributor).Argument.SafeGetValue()|Should -Be 'TidusandYuna'
            }
        }
        It 'keeps planned Windows-host links unassessed and restricts their permissions to zero operations' {
            $catalog=Copy-TestCoverage
            @($catalog.Controls|Where-Object Execution -CEQ AlwaysSkipped).Count|Should -Be 7
            $catalog.Controls|Where-Object Execution -CEQ AlwaysSkipped|ForEach-Object{
                $_.EvidenceKind|Should -Be 'NotCollected'
                $_.Mappings.Count|Should -Be 0
                $_.PlannedMappings.Count|Should -BeGreaterThan 0
            }
            $changed=Copy-TestCoverage;($changed.Controls|Where-Object TestId -CEQ MP.VBR.5010).PlannedMappings=@('csf-backups')
            {Test-VbrCoverageCatalog -Root $coverageRoot -Catalog $changed}|Should -Throw 'Coverage.InvalidPlannedMapping'
            $changed=Copy-TestCoverage;($changed.Controls|Where-Object TestId -CEQ MP.VBR.2001).PlannedMappings=@('csf-host-platform')
            {Test-VbrCoverageCatalog -Root $coverageRoot -Catalog $changed}|Should -Throw 'Coverage.InvalidPlannedMapping'
            $changed=Copy-TestCoverage;($changed.Controls|Where-Object TestId -CEQ MP.VBR.5010).Execution='Active'
            {Test-VbrCoverageCatalog -Root $coverageRoot -Catalog $changed}|Should -Throw 'Coverage.InvalidControl'
            $permissions=Get-Content "$coverageRoot/catalog/permissions.json" -Raw|ConvertFrom-Json -AsHashtable
            foreach($item in $permissions.Tests|Where-Object{$_.TestId -match '^MP\.VBR\.501[0-6]$'}){$item.Operations.Count|Should -Be 0}
            foreach($id in 5010..5016) {
                $body=Get-Content "$coverageRoot/tests/Test.MP.VBR.$id.ps1" -Raw
                $body|Should -Match "-SkippedBecause Custom -SkippedCustomReason 'Windows-host validation is not implemented; no OS instance was inspected\.'"
                $body|Should -Match 'Current state: Not assessed\.'
                $body|Should -Match 'return \$null'
                $body|Should -Not -Match 'Invoke-Vbr|Get-Item|Get-Cim|Get-Mp|Get-Smb|Get-NetFirewall|Get-LocalGroupMember|Get-Vbr|Invoke-RestMethod'
            }
        }
        It 'exports all allowed framework references, including unassessed gaps, without scoring placeholders' {
            {Write-VbrCoverageFrameworks -Root $coverageRoot -Check}|Should -Not -Throw
            $catalog=Copy-TestCoverage
            foreach($source in $catalog.Sources|Where-Object{$catalog.NativeFrameworkKeys[$_.Id] -and $_.Id -cne '800-53'}) {
                $framework=Get-Content "$coverageRoot/tests/frameworks/$($catalog.NativeFrameworkKeys[$source.Id]).json" -Raw|ConvertFrom-Json -AsHashtable
                $framework.Version|Should -Be $source.Version
                $framework.Requirements.Count|Should -Be $source.AllowedReferences.Count
                $framework.Name|Should -Match 'not full.*compliance'
                foreach($requirement in $catalog.Requirements|Where-Object SourceId -CEQ $source.Id) {
                    $token=if($source.ReferenceKind -in @('SectionTopic','TopicNotControlId')){$requirement.Id}else{$requirement.Reference}
                    @($framework.Requirements|Where-Object Id -CEQ $token).Count|Should -Be 1
                    if($requirement.Assessment -ceq 'NotAssessed'){
                        ($framework.Requirements|Where-Object Id -CEQ $token).AssessmentScope|Should -Match 'NotAssessed'
                    }
                }
            }
            $changed=Copy-TestCoverage;($changed.Sources|Where-Object Id -CEQ csf).Version='wrong'
            {Test-VbrCoverageCatalog -Root $coverageRoot -Catalog $changed}|Should -Throw 'Coverage.InvalidFrameworkSuite'
            $changed=Copy-TestCoverage;($changed.Requirements|Where-Object Id -CEQ storage-isolation).Id='storage-isolation-changed'
            {Test-VbrCoverageCatalog -Root $coverageRoot -Catalog $changed}|Should -Throw 'Coverage.FrameworkDrift'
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
            $notice='Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification.'
            foreach($file in Get-ChildItem "$coverageRoot/tests" -Filter 'Test.MP.VBR.*.md' -File) {
                (Get-Content $file.FullName -Raw)|Should -Match ([regex]::Escape($notice))
            }
        }
    }
}
