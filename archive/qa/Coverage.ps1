# Offline metadata validation/generation only. Never read by the REST client.
function Test-VbrCoverageCatalog {
    [CmdletBinding()]
    param([string]$Root = (Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) 'pack'), $Catalog, [switch]$SkipFrameworkValidation)
    if ($null -eq $Catalog) { $Catalog = Get-Content (Join-Path $Root 'catalog/coverage.json') -Raw | ConvertFrom-Json -AsHashtable }
    if ($Catalog.SchemaVersion -cne '2' -or $Catalog.ReviewedOn -notmatch '^\d{4}-\d{2}-\d{2}$' -or -not $Catalog.Scope) { throw 'Coverage.InvalidHeader' }
    if($Catalog.NativeFrameworkKeys.ContainsKey('scf')){throw 'Coverage.ScfReferenceOnly'}
    $sources=@{}; $requirements=@{}; $controls=@{}
    $permissions=Get-Content (Join-Path $Root 'catalog/permissions.json') -Raw | ConvertFrom-Json -AsHashtable
    $endpoints=Get-Content (Join-Path $Root 'catalog/endpoints.json') -Raw | ConvertFrom-Json -AsHashtable
    $endpointIds=@($endpoints.Operations.Id)
    $testIds=@(Get-ChildItem (Join-Path $Root 'tests/Test.MP.VBR.*.ps1') -File | ForEach-Object { $_.BaseName.Substring(5) })
    foreach($source in $Catalog.Sources) {
        $uri=$null
        if (-not $source.Id -or $sources.ContainsKey($source.Id) -or -not $source.Name -or -not $source.Version -or
            -not [uri]::TryCreate($source.Url,[UriKind]::Absolute,[ref]$uri) -or $uri.Scheme -cne 'https' -or $uri.UserInfo) { throw 'Coverage.InvalidSource' }
        if ($source.Id -ceq 'scf') {
            if ($source.LicenseReview -cne 'Pending manual review' -or $source.Commit -cnotmatch '^[a-f0-9]{40}$' -or
                $source.AllowedReferences -or -not $source.License -or -not $source.LicenseUrl) { throw 'Coverage.ScfReferenceOnly' }
        } elseif (-not @($source.AllowedReferences).Count -or @($source.AllowedReferences | Select-Object -Unique).Count -ne $source.AllowedReferences.Count) { throw 'Coverage.InvalidReferenceAllowlist' }
        $sources[$source.Id]=$source
    }
    $requiredSources=@('csf','800-53','800-209','1339','321','32110','scf')
    foreach($id in $requiredSources) { if (-not $sources.ContainsKey($id)) { throw 'Coverage.MissingRequestedSource' } }
    # These outcomes require evidence the current pack does not collect. They cannot
    # be promoted by mapping a retention count, enabled health check or backup Success.
    $unassessed=@{
        csf=@('PR.PS-01','RC.RP-03','RC.RP-05')
        '800-53'=@('CP-9(1)','CP-9(2)','CP-9(3)','CP-9(5)','CP-9(7)','CP-10','CP-4','SC-13','CM-6','SC-7','SI-3','AC-6')
        '800-209'=@('Section 4.7: Isolation','Section 4.8: Restoration Assurance')
        '1339'=@('Backup testing','Recovery exercises','Change management')
        '321'=@('Three copies','Two media types','One offsite copy')
        '32110'=@('Three copies','Two media types','One offsite copy','One offline, air-gapped, or immutable copy','Zero errors in recovery verification')
    }
    $references=[collections.generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($requirement in $Catalog.Requirements) {
        if (-not $requirement.Id -or $requirements.ContainsKey($requirement.Id) -or -not $sources.ContainsKey($requirement.SourceId)) { throw 'Coverage.InvalidRequirement' }
        $source=$sources[$requirement.SourceId]
        if ($source.Id -ceq 'scf') { throw 'Coverage.ScfReferenceOnly' }
        if ($requirement.Reference -cnotin $source.AllowedReferences -or -not $references.Add($source.Id+'|'+$requirement.Reference)) { throw 'Coverage.InvalidRequirementReference' }
        if ($requirement.Assessment -cnotin @('Partial','Supporting','NotAssessed')) { throw 'Coverage.InvalidAssessment' }
        if ($requirement.Reference -cin @($unassessed[$source.Id]) -and $requirement.Assessment -cne 'NotAssessed') { throw 'Coverage.UnsupportedAssurance' }
        if ($requirement.Assessment -ceq 'NotAssessed') {
            if (-not $requirement.MissingEvidence) { throw 'Coverage.MissingGapEvidence' }
        } elseif (-not $requirement.Limitations) { throw 'Coverage.MissingLimitations' }
        $requirements[$requirement.Id]=$requirement
    }
    foreach($sourceId in $unassessed.Keys) {
        foreach($reference in $unassessed[$sourceId]) {
            if ($reference -cnotin $sources[$sourceId].AllowedReferences -or -not $references.Contains($sourceId+'|'+$reference)) { throw 'Coverage.MissingMandatoryGap' }
        }
    }
    foreach($source in $Catalog.Sources) {
        foreach($reference in $source.AllowedReferences) {
            if (-not $references.Contains($source.Id+'|'+$reference)) { throw 'Coverage.MissingRequestedRequirement' }
        }
    }
    foreach($control in $Catalog.Controls) {
        if ($control.TestId -cnotin $testIds -or $controls.ContainsKey($control.TestId) -or -not $control.ObservedEvidence -or
            $control.EvidenceKind -cnotin @('Configuration','PointInTimeState','NotCollected') -or $control.Alignment -cnotin @('NoDirectAlignment','EvidenceContribution') -or
            ($control.Execution -and $control.Execution -cne 'AlwaysSkipped')) { throw 'Coverage.InvalidControl' }
        if ($control.Execution -ceq 'AlwaysSkipped') {
            if ($control.TestId -cnotmatch '^MP\.VBR\.501[0-6]$' -or $control.EvidenceKind -cne 'NotCollected' -or $control.Alignment -cne 'NoDirectAlignment' -or
                @($control.Mappings).Count -or -not @($control.PlannedMappings).Count) { throw 'Coverage.InvalidSkippedControl' }
            $planned=[collections.generic.HashSet[string]]::new([StringComparer]::Ordinal)
            foreach($id in $control.PlannedMappings) {
                if (-not $requirements.ContainsKey($id) -or -not $planned.Add($id) -or $requirements[$id].Assessment -cne 'NotAssessed' -or
                    $id -cnotin @('csf-host-platform','nist-host-configuration','nist-host-boundary','nist-host-malware','nist-host-privilege')) { throw 'Coverage.InvalidPlannedMapping' }
            }
        } elseif ($control.EvidenceKind -ceq 'NotCollected' -or $control.Contains('PlannedMappings')) { throw 'Coverage.InvalidPlannedMapping' }
        if ($control.Alignment -ceq 'NoDirectAlignment') {
            if (@($control.Mappings).Count -or -not $control.Rationale) { throw 'Coverage.InvalidUnmappedControl' }
        } elseif (-not @($control.Mappings).Count -or -not $control.Limitations) { throw 'Coverage.MissingControlLimitations' }
        $mapped=[collections.generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach($mapping in $control.Mappings) {
            if (-not $requirements.ContainsKey($mapping.RequirementId) -or -not $mapped.Add($mapping.RequirementId) -or $mapping.Strength -cnotin @('Partial','Supporting')) { throw 'Coverage.InvalidMapping' }
            if ($requirements[$mapping.RequirementId].Assessment -ceq 'NotAssessed') { throw 'Coverage.UnsupportedAssurance' }
            if ($mapping.Strength -ceq 'Partial' -and $control.EvidenceKind -cne 'Configuration') { throw 'Coverage.InvalidEvidenceStrength' }
            $sourceId=$requirements[$mapping.RequirementId].SourceId
            if (-not $Catalog.NativeFrameworkKeys[$sourceId] -or $Catalog.NativeFrameworkKeys[$sourceId] -cnotmatch '^nist-[a-z0-9.\-]+$' -or
                -not $Catalog.WhyThisMatters[$control.TestId][$sourceId]) { throw 'Coverage.MissingFrameworkExplanation' }
        }
        $permission=@($permissions.Tests | Where-Object TestId -CEQ $control.TestId)
        if ($permission.Count -ne 1 -or @($permission[0].Operations | Where-Object { $_ -cnotin $endpointIds }).Count) { throw 'Coverage.InvalidPermissionEvidence' }
        if ($control.Execution -ceq 'AlwaysSkipped' -and (@($permission[0].Operations).Count -or $permission[0].Workloads.Count -ne 1 -or $permission[0].Workloads[0] -cne 'WindowsHost')) { throw 'Coverage.InvalidSkippedPermission' }
        # Operations/workloads have one authoritative home: permissions.json.
        if ($control.Contains('EndpointIds') -or $control.Contains('Workloads')) { throw 'Coverage.DuplicatedPermissionEvidence' }
        $controls[$control.TestId]=$control
    }
    foreach($id in @('MP.VBR.1003','MP.VBR.4020','MP.VBR.4030','MP.VBR.4031','MP.VBR.4032','MP.VBR.4033')+@(5010..5016|ForEach-Object{"MP.VBR.$_"})) {
        if(-not $controls.ContainsKey($id)){throw 'Coverage.MissingControl'}
    }
    if(@($Catalog.Controls|Where-Object Execution -CEQ AlwaysSkipped).Count -ne 7){throw 'Coverage.InvalidSkippedControl'}
    if ($controls.Count -ne $testIds.Count) { throw 'Coverage.MissingControl' }
    foreach($requirement in $Catalog.Requirements) {
        $strengths=@($Catalog.Controls.Mappings | Where-Object RequirementId -CEQ $requirement.Id | ForEach-Object Strength)
        $assessment=if('Partial' -cin $strengths){'Partial'}elseif('Supporting' -cin $strengths){'Supporting'}else{'NotAssessed'}
        if($requirement.Assessment -cne $assessment){throw 'Coverage.MappingAssessmentDrift'}
    }
    if ($Catalog.Upstream.Commit -cnotmatch '^[a-f0-9]{40}$' -or $Catalog.Upstream.Version -notmatch '-dev' -or -not $Catalog.Upstream.Limitations) { throw 'Coverage.InvalidUpstreamPin' }
    foreach($field in @('FeatureUrl','FeasibilityUrl','AgentCollectionUrl')) {
        if (-not $Catalog.Upstream[$field].Contains('/'+$Catalog.Upstream.Commit+'/')) { throw 'Coverage.UnpinnedUpstreamSource' }
    }
    foreach($comparison in $Catalog.Upstream.Comparison) {
        if ($comparison.Basis -cnotin @('DocumentedReportingOverlap','PackGap','RuleParityUnverified','CollectionEvidenceOnly') -or -not $comparison.Difference) { throw 'Coverage.InvalidUpstreamComparison' }
        foreach($id in $comparison.ControlIds) { if (-not $controls.ContainsKey($id)) { throw 'Coverage.UnknownUpstreamControl' } }
    }
    $backlogIds=[collections.generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($item in $Catalog.Backlog) {
        if (-not $backlogIds.Add($item.Id) -or $item.Priority -cnotin @('P1','P2') -or
            $item.Status -cnotin @('BlockedEvidenceQualification','RequiresAdditionalEvidence') -or -not $item.RequiredEvidence -or -not $item.Guardrail) { throw 'Coverage.InvalidBacklog' }
        foreach($id in $item.EndpointIds) { if ($id -cnotin $endpointIds) { throw 'Coverage.UnknownBacklogEndpoint' } }
    }
    $serialized=$Catalog | ConvertTo-Json -Depth 20
    if ($serialized -cmatch '\b[A-Z]{3}-\d{2}(?:\.\d+)?\b') { throw 'Coverage.ScfReferenceOnly' }
    if ($serialized -match '"(?:Compliant|Satisfies|PassInference|CoveragePercentage|ComplianceScore)"\s*:') { throw 'Coverage.ComplianceInferenceForbidden' }
    if (-not $SkipFrameworkValidation) { Assert-VbrCoverageFrameworks -Root $Root -Catalog $Catalog }
    return $Catalog
}

function Get-VbrCoverageFrameworkArtifacts {
    param([string]$Root = (Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) 'pack'), $Catalog)
    if ($null -eq $Catalog) { $Catalog=Test-VbrCoverageCatalog -Root $Root -SkipFrameworkValidation }
    foreach($source in $Catalog.Sources) {
        $key=$Catalog.NativeFrameworkKeys[$source.Id]
        # NIST 800-53 Rev. 5 is supplied by Maester itself. Never shadow its
        # catalog with the pack's smaller evidence crosswalk.
        if (-not $key -or $key -ceq 'nist-800-53-r5') { continue }
        $rows=[collections.generic.List[object]]::new()
        foreach($requirement in $Catalog.Requirements) {
            if($requirement.SourceId -cne $source.Id){continue}
            $token=if($source.ReferenceKind -in @('SectionTopic','TopicNotControlId')){$requirement.Id}else{$requirement.Reference}
            $scope=if($requirement.Assessment -ceq 'NotAssessed'){'NotAssessed — no mapped test or executed evidence'}else{$requirement.Assessment+' evidence only — not benchmark compliance'}
            $rows.Add([ordered]@{
                Id=$token
                AssessmentScope=$scope
                Limitations=if($requirement.Assessment -ceq 'NotAssessed'){'No currently mapped native Control. This requirement is not assessed by the pack.'}else{$requirement.Limitations}
                MissingEvidence=if($requirement.Assessment -ceq 'NotAssessed'){$requirement.MissingEvidence}else{'Other required benchmark and organizational evidence remains outside these selected tests.'}
                WhyThisMatters=if($requirement.Assessment -ceq 'NotAssessed'){'Explicit gap; a placeholder or absent test cannot establish a benchmark result.'}else{'Selected VBR evidence can contribute to review, but cannot establish the complete requirement.'}
            })
        }
        $framework=[ordered]@{Framework=$key;Name=('VBR evidence contributions — not full '+$source.Name+' compliance');Version=$source.Version;Url=$source.Url;Requirements=$rows.ToArray()}
        [pscustomobject]@{Path=(Join-Path $Root ('tests/frameworks/'+$key+'.json'));Text=(ConvertTo-Json -InputObject $framework -Depth 12)+"`n"}
    }
}

function Assert-VbrCoverageFrameworks {
    param([string]$Root, $Catalog)
    $suite=Get-Content (Join-Path $Root 'tests/suite.json') -Raw | ConvertFrom-Json -AsHashtable
    $artifacts=@(Get-VbrCoverageFrameworkArtifacts -Root $Root -Catalog $Catalog)
    if(@($suite.Frameworks).Count -ne $artifacts.Count -or $artifacts.Count -ne 3){throw 'Coverage.InvalidFrameworkSuite'}
    foreach($artifact in $artifacts) {
        $expected=$artifact.Text|ConvertFrom-Json -AsHashtable
        if(@($suite.Frameworks|Where-Object { $_.Key -ceq $expected.Framework -and $_.Version -ceq $expected.Version }).Count -ne 1){throw 'Coverage.InvalidFrameworkSuite'}
        if(-not [IO.File]::Exists($artifact.Path) -or [IO.File]::ReadAllText($artifact.Path) -cne $artifact.Text){throw 'Coverage.FrameworkDrift'}
    }
}

function Write-VbrCoverageFrameworks {
    [CmdletBinding()]
    param([string]$Root = (Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) 'pack'), [switch]$Check)
    $catalog=Test-VbrCoverageCatalog -Root $Root -SkipFrameworkValidation
    if($Check){Assert-VbrCoverageFrameworks -Root $Root -Catalog $catalog;return}
    $directory=Join-Path $Root 'tests/frameworks'
    if(-not [IO.Directory]::Exists($directory)){[void][IO.Directory]::CreateDirectory($directory)}
    foreach($artifact in Get-VbrCoverageFrameworkArtifacts -Root $Root -Catalog $catalog){
        [IO.File]::WriteAllText($artifact.Path,$artifact.Text,[Text.UTF8Encoding]::new($false))
    }
}

function ConvertTo-VbrCoverageCell {
    param([string]$Text)
    return ($Text -replace '[\r\n]+',' ' -replace '\|','\|')
}

function Get-VbrCoverageMarkdown {
    [CmdletBinding()]
    param([string]$Root = (Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) 'pack'), $Catalog)
    $catalog=Test-VbrCoverageCatalog -Root $Root -Catalog $Catalog
    $permissions=Get-Content (Join-Path $Root 'catalog/permissions.json') -Raw | ConvertFrom-Json -AsHashtable
    $requirements=@{};foreach($item in $catalog.Requirements){$requirements[$item.Id]=$item}
    $controls=@{};foreach($item in $catalog.Controls){$controls[$item.TestId]=$item}
    [string[]]$ids=@($controls.Keys);[Array]::Sort($ids,[StringComparer]::Ordinal)
    $lines=[collections.generic.List[string]]::new()
    $lines.Add('# Coverage and evidence boundaries');$lines.Add('')
    $lines.Add('Generated from packaged `catalog/coverage.json` and `catalog/permissions.json`. Reviewed source basis: **'+$catalog.ReviewedOn+'**.');$lines.Add('')
    $lines.Add($catalog.Scope);$lines.Add('')
    $lines.Add('This crosswalk documents evidence contributions, not compliance or certification. A **Passed** VBR test proves only its named rule, not a benchmark outcome. Native framework results and any percentages include only the mapped subset; they are not full framework compliance or evidence that unmapped gaps passed. This use of coverage is distinct from protected-asset inventory completeness. Controls 3006 and 3007 add listed-point quantity and explicitly configured complete-UTC-date coverage; they do not establish usable restores or independent copies. No live environment changes are introduced by this revision.');$lines.Add('')
    $lines.Add('- **Partial:** observes selected configuration attributes relevant to a requirement; the rest remains unverified.')
    $lines.Add('- **Supporting:** observes a prerequisite or operational indicator, not the requirement itself.')
    $lines.Add('- **NotAssessed:** required evidence is not collected; never infer a pass.')
    $lines.Add('- **NoDirectAlignment:** the VBR control remains useful but has no defensible direct match in this selected crosswalk.');$lines.Add('')
    $lines.Add('Seven Windows-host placeholders (5010–5016) always skip: no OS instance is inspected and none can pass. Their planned relationships are NotAssessed design metadata, not native Control mappings, scored evidence or executed checks. Analyzer 1003 and 4020 use only Veeam-reported API results at collection time; neither independently validates host or benchmark state.');$lines.Add('')
    $lines.Add('4033 evaluates only the configured HTTPS listener using a fresh TLS handshake. Observed ML-KEM key exchange and PQ certificate-path algorithms do not establish all client capabilities or classical fallback; revocation follows environment TLS validation policy and is not independently verified. Unavailable observations fail rather than passing or certifying SC-13.');$lines.Add('')
    $lines.Add('2011 is conditionally Skipped when the complete, nonempty assessed job set has verified day-based retention modes; unknown modes or scope never justify a skip. Restore-point-based jobs Fail with migration guidance, regardless of quantity. This is pack policy, not a framework mandate. 2010 separately assesses the day-based minimum, and a 2011 skip is not evidence that the retention duration passed.');$lines.Add('')
    $lines.Add('Framework references follow Maester core: `Control` uses `<framework-key>:<requirement-id>`. NIST SP 800-53 references use Maester''s built-in `nist-800-53-r5` catalog, without a pack override. CSF 2.0 (`nist-csf-2.0`), SP 800-209 (`nist-800-209`) and SP 1339 (`nist-sp-1339`) use pack-supplied definitions because Maester 3.0.0 does not provide them. Their section/topic entries and mapped-subset limits remain explicit; these keys do not imply additional control coverage.');$lines.Add('')
    $lines.Add('## Source and version boundaries');$lines.Add('')
    foreach($source in $catalog.Sources) {
        $lines.Add('- ['+$source.Name+']('+$source.Url+'): **'+$source.Version+'**.')
        if($source.Id -ceq 'scf') {
            $lines.Add('  - Reference only. Commit `'+$source.Commit+'`; '+$source.License+'. [Publisher terms]('+$source.LicenseUrl+'). **'+$source.LicenseReview+'**. No SCF control content, identifiers, adapted descriptions or derived crosswalk are distributed. The public terms restrict derivatives, including AI-generated derivatives; obtain appropriate permission before creating or sharing a mapping. Automated identifier checks are a backstop, not licensing approval; content review remains manual.')
        }
    }
    $lines.Add('');$lines.Add('NIST SP 1339 is the final **2026 OT Backup Quick Start Guide**, not an 800-series control catalog. Its entries below are descriptive topics, not invented control numbers; OT applicability must be decided by the organization. SP 800-209 is mapped only at final-publication section/topic level, not to unverified recommendation identifiers. The 3-2-1 practices are separate industry/vendor guidance, not CSF subcategories.');$lines.Add('')
    $lines.Add('## Current control evidence');$lines.Add('')
    $lines.Add('| Test | Execution | Evidence kind | Alignment | Observed evidence |');$lines.Add('| --- | --- | --- | --- | --- |')
    foreach($id in $ids) {
        $control=$controls[$id]
        $execution=if($control.Execution){$control.Execution}else{'Active'}
        $lines.Add('| '+$id+' | '+$execution+' | '+$control.EvidenceKind+' | '+$control.Alignment+' | '+(ConvertTo-VbrCoverageCell $control.ObservedEvidence)+' |')
    }
    $lines.Add('');$lines.Add('## Benchmark requirements and explicit gaps');$lines.Add('')
    $lines.Add('| Source | Reference | Assessment | Evidence limit / missing evidence |');$lines.Add('| --- | --- | --- | --- |')
    foreach($item in $catalog.Requirements) {
        $limit=if($item.Assessment -ceq 'NotAssessed'){$item.MissingEvidence}else{$item.Limitations}
        $lines.Add('| '+$item.SourceId+' | '+(ConvertTo-VbrCoverageCell $item.Reference)+' | **'+$item.Assessment+'** | '+(ConvertTo-VbrCoverageCell $limit)+' |')
    }
    $lines.Add('');$lines.Add('Restore-point count is not independent-copy count. Repository availability/free space does not prove different media, offsite placement or immutability. Health-check enablement and backup-session Success do not prove zero errors in recovery verification. Freshness thresholds are site policy, not measured business RPO; active backup duration is not recovery time or RTO.');$lines.Add('')
    $lines.Add('## Per-test alignment details');$lines.Add('')
    foreach($id in $ids) {
        $control=$controls[$id];$permission=@($permissions.Tests | Where-Object TestId -CEQ $id)[0]
        $lines.Add('### '+$id);$lines.Add('')
        $lines.Add('- Workloads: '+($permission.Workloads -join ', ')+'. Operations: '+(($permission.Operations | ForEach-Object{'`'+$_+'`'}) -join ', ')+'.')
        if($control.Alignment -ceq 'NoDirectAlignment') {
            $lines.Add('- **NoDirectAlignment:** '+$control.Rationale)
            if($control.Execution -ceq 'AlwaysSkipped') {
                $lines.Add('- **NotAssessed planned relationships only (no executed evidence or native Control):** '+(($control.PlannedMappings|ForEach-Object { $r=$requirements[$_];$r.SourceId+': '+$r.Reference }) -join '; ')+'.')
            }
        } else {
            foreach($mapping in $control.Mappings) {
                $requirement=$requirements[$mapping.RequirementId]
                $lines.Add('- **'+$mapping.Strength+'** — '+$requirement.SourceId+': '+$requirement.Reference+'.')
                $lines.Add('  - Why this matters: '+$catalog.WhyThisMatters[$id][$requirement.SourceId])
            }
            $lines.Add('- Limits: '+$control.Limitations)
        }
        $lines.Add('')
    }
    $lines.Add('The companion finding pages point to this packaged document with plain text, not links that may be broken in private HTML reports. Neither the catalog nor the documentation changes evaluator outcomes.');$lines.Add('')
    $lines.Add('Finding tags identify the framework, source version, evidence reference and alignment strength. Published section/topic references use local whitespace-free tokens, not invented official control IDs. Native Control references only identify current partial or supporting evidence; native framework results and percentages cover mapped tests only, never benchmark compliance or unmapped requirements. Planned host relationships are excluded from native Controls.');$lines.Add('')
    $lines.Add('Controls 3001, 3006 and 3007 assess at most 100 case-insensitively deduplicated protected-object IDs. Exceeding that scope is Investigate, not truncated coverage. Combined restore-point collection is capped at 100,000 records per control to bound retained memory; exceeding that budget is Error, never partial coverage.');$lines.Add('')
    return $lines -join "`n"
}

function Get-VbrExpectedTestClassification {
    param($Catalog, [string]$TestId, [string]$Root = (Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) 'pack'))
    if($null -eq $Catalog){$Catalog=Test-VbrCoverageCatalog -Root $Root}
    $control=@($Catalog.Controls|Where-Object TestId -CEQ $TestId)[0]
    $permissions=Get-Content (Join-Path $Root 'catalog/permissions.json') -Raw|ConvertFrom-Json -AsHashtable
    $permission=@($permissions.Tests|Where-Object TestId -CEQ $TestId)[0]
    $refs=[collections.generic.List[string]]::new();$tags=[collections.generic.List[string]]::new()
    foreach($tag in @('VBR',('Area:'+$permission.Category),('Evidence:'+$control.EvidenceKind),('Alignment:'+$control.Alignment))){$tags.Add($tag)}
    if($TestId -ceq 'MP.VBR.2011'){$tags.Add('Applicability:LegacyRestorePoints')}
    foreach($mapping in $control.Mappings){
        $requirement=@($Catalog.Requirements|Where-Object Id -CEQ $mapping.RequirementId)[0]
        $source=@($Catalog.Sources|Where-Object Id -CEQ $requirement.SourceId)[0]
        $token=if($source.ReferenceKind -in @('SectionTopic','TopicNotControlId')){$requirement.Id}else{$requirement.Reference}
        $reference=$Catalog.NativeFrameworkKeys[$source.Id]+':'+$token
        if($reference -cnotmatch '^[a-z0-9][a-z0-9.\-]*:[^\s,]+$'){throw 'Coverage.InvalidNativeReference'}
        # Native Control references bind current evidence to a subset of framework
        # requirements; a renderer score is not a whole-framework compliance verdict.
        $refs.Add($reference)
        if($source.Id -ceq '1339' -and -not $tags.Contains('Applicability:OT-conditional')){$tags.Add('Applicability:OT-conditional')}
    }
    foreach($planned in @($control.PlannedMappings | Where-Object { $null -ne $_ })){
        $requirement=@($Catalog.Requirements|Where-Object Id -CEQ $planned)[0]
        $source=@($Catalog.Sources|Where-Object Id -CEQ $requirement.SourceId)[0]
        $token=if($source.ReferenceKind -in @('SectionTopic','TopicNotControlId')){$requirement.Id}else{$requirement.Reference}
        $tags.Add('PlannedControl:'+$Catalog.NativeFrameworkKeys[$source.Id]+':'+$token)
    }
    [pscustomobject]@{Control=$refs.ToArray();Tag=$tags.ToArray()}
}

function Get-VbrCoverageTestArtifacts {
    param([string]$Root = (Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) 'pack'))
    $catalog=Test-VbrCoverageCatalog -Root $Root
    foreach($control in $catalog.Controls){
        $path=Join-Path $Root ('tests/Test.'+$control.TestId+'.ps1')
        $text=[IO.File]::ReadAllText($path);$tokens=$null;$errors=$null
        $ast=[Management.Automation.Language.Parser]::ParseInput($text,[ref]$tokens,[ref]$errors)
        $attributes=@($ast.FindAll({param($node)$node -is [Management.Automation.Language.AttributeAst] -and $node.TypeName.Name -eq 'MaesterTest'},$true))
        if($errors.Count -or $attributes.Count -ne 1){throw 'Coverage.InvalidTestAttribute'}
        $attribute=$attributes[0];$classification=Get-VbrExpectedTestClassification $catalog $control.TestId $Root
        $arguments=@($attribute.NamedArguments|Where-Object ArgumentName -NotIn @('Control','Tag','Contributor')|ForEach-Object{$_.Extent.Text})
        $arguments+=@("Contributor = 'TidusandYuna'")
        foreach($name in @('Control','Tag')){
            $values=@($classification.$name)
            if($values.Count){$arguments+=@($name+' = ('+(($values|ForEach-Object{"'"+$_.Replace("'","''")+"'"}) -join ', ')+')')}
        }
        $replacement='[MaesterTest('+($arguments -join ', ')+')]'
        $updated=$text.Substring(0,$attribute.Extent.StartOffset)+$replacement+$text.Substring($attribute.Extent.EndOffset)
        $descriptionPath=[IO.Path]::ChangeExtension($path,'.md')
        if(-not [IO.File]::Exists($descriptionPath)){throw 'Coverage.MissingFindingNotice'}
        $description=[IO.File]::ReadAllText($descriptionPath)
        $notice='Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack''s `docs/coverage.md`.'
        $why=[collections.generic.List[string]]::new();$why.Add('## Why this matters');$why.Add('')
        if($control.Alignment -ceq 'NoDirectAlignment'){$why.Add('- Operational relevance: '+$control.Rationale)}
        else{
            foreach($mapping in $control.Mappings){
                $requirement=@($catalog.Requirements|Where-Object Id -CEQ $mapping.RequirementId)[0]
                $source=@($catalog.Sources|Where-Object Id -CEQ $requirement.SourceId)[0]
                $why.Add('- **'+$source.Name+' — '+$requirement.Reference+' ('+$mapping.Strength+'):** '+$catalog.WhyThisMatters[$control.TestId][$source.Id]+' Source version: '+$source.Version+'.')
            }
        }
        if($control.Execution -ceq 'AlwaysSkipped'){
            $why.Add('');$why.Add('Planned framework relationships are not executed evidence and have no native Control mapping.')
        }
        $why.Add('');$why.Add($notice);$why.Add('')
        $section='(?s)## Why this matters\r?\n.*?(?=## References\r?\n)'
        if([regex]::Matches($description,$section).Count -ne 1){throw 'Coverage.MissingFindingNotice'}
        $updatedDescription=[regex]::Replace($description,$section,[Text.RegularExpressions.MatchEvaluator]{param($match) ($why -join "`n")+"`n"})
        [pscustomobject]@{Path=$path;Text=$updated;DescriptionPath=$descriptionPath;Description=$updatedDescription}
    }
}

function Write-VbrCoverageTestMetadata {
    param([string]$Root = (Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) 'pack'), [switch]$Check)
    foreach($artifact in Get-VbrCoverageTestArtifacts -Root $Root){
        foreach($pair in @(@{Path=$artifact.Path;Text=$artifact.Text},@{Path=$artifact.DescriptionPath;Text=$artifact.Description})){
            if(-not $pair.Path){continue}
            if($pair.Text -cmatch '\b[A-Z]{3}-\d{2}(?:\.\d+)?\b'){throw 'Coverage.ScfReferenceOnly'}
            if($Check){if([IO.File]::ReadAllText($pair.Path) -cne $pair.Text){throw 'Coverage.TestMetadataDrift'}}
            else{[IO.File]::WriteAllText($pair.Path,$pair.Text,[Text.UTF8Encoding]::new($false))}
        }
    }
}

function Write-VbrCoverageDocument {
    [CmdletBinding()]
    param([string]$Root = (Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) 'pack'), [switch]$Check)
    $text=Get-VbrCoverageMarkdown -Root $Root
    $path=Join-Path $Root 'docs/coverage.md'
    if($Check) {
        if(-not(Test-Path -LiteralPath $path) -or [IO.File]::ReadAllText($path) -cne $text){throw 'Coverage.DocumentDrift'}
    } else { [IO.File]::WriteAllText($path,$text,[Text.UTF8Encoding]::new($false)) }
}
