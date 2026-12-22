function InvokeVbrControlMatrixTests {
    $controls=@(Get-ChildItem "$PSScriptRoot/../../../pack/tests" -Filter 'Test.MP.VBR.*.ps1' -File|ForEach-Object{$_.BaseName.Substring('Test.MP.VBR.'.Length)}|Where-Object{$_ -notin @('5010','5011','5012','5013','5014','5015','5016')})
    $cases = foreach ($control in $controls) {
        foreach ($outcome in @('Pass','Fail','Investigate')) { @{ Control = $control; Outcome = $outcome } }
    }
    Describe 'Every shipped control dispatch path (three explicit synthetic outcomes each)' {
        BeforeAll {
            . "$PSScriptRoot/../../../pack/helpers/20.Capabilities.ps1"
            . "$PSScriptRoot/../../../pack/helpers/28.JobDesign.ps1"
            . "$PSScriptRoot/../../../pack/helpers/29.IdentityReview.ps1"
            . "$PSScriptRoot/../../../pack/helpers/00.Foundation.ps1"
            . "$PSScriptRoot/../../../pack/helpers/10.Transport.ps1"
            . "$PSScriptRoot/../../../pack/helpers/25.Inventory.ps1"
            . "$PSScriptRoot/../../../pack/helpers/26.AssessmentScope.ps1"
            . "$PSScriptRoot/../../../pack/helpers/27.SecurityAnalyzer.ps1"
            . "$PSScriptRoot/../../../pack/helpers/30.Controls.ps1"
            . "$PSScriptRoot/../../../pack/helpers/31.PqcAssessment.ps1"
            . "$PSScriptRoot/../../../pack/helpers/32.PqcPresentation.ps1"
            . "$PSScriptRoot/../../../pack/helpers/35.Reporting.ps1"
            . "$PSScriptRoot/../../../pack/helpers/36.Presentation.ps1"
            . "$PSScriptRoot/../ControlScenarios.ps1"
            function Add-MtTestResultDetail { param([switch]$Investigate, [string]$Result, [string]$SkippedBecause, [string]$SkippedCustomReason) }
            $script:scenario = $null
            $script:VbrSession=@{SupportsApiRevision3=$true;AuthenticationMethod='Password';Profile='ComprehensiveAdministrator';AccessMode='ComprehensiveAdministrator';Origin=[uri]'https://vbr.example.net:9419';ServerName='vbr.example.net';EndpointLabel='vbr.example.net:9419';ApiRevision='1.3-rev2';ConnectedAt=[DateTimeOffset]::UtcNow;ExpiresOn=[DateTimeOffset]::UtcNow.AddHours(1);TransportSecurity='Verified'}
            $script:details = @()
            Mock Get-VbrAssessmentEvidence {
                if ($script:scenario.PSObject.Properties['JobsById'] -and $OperationId -eq 'GetJob') {
                    if (-not $script:scenario.JobsById.ContainsKey($Parameters.id)) { throw 'VBR.UnexpectedFilterScope' }
                    return [pscustomobject]@{ Data = $script:scenario.JobsById[$Parameters.id]; Complete = $true
                        ApiRevision = '1.3-rev2'; AcquiredAt = $script:scenario.AcquiredAt; CompletedAt = $script:scenario.AcquiredAt }
                }
                if ($OperationId -eq 'GetJob' -and $Parameters.id -ne $script:scenario.JobId) { throw 'VBR.UnexpectedFilterScope' }
                if ($OperationId -eq 'GetAllSessions' -and $Parameters.jobIdFilter -ne $script:scenario.JobId) { throw 'VBR.UnexpectedFilterScope' }
                if ($OperationId -eq 'GetBackupObjectRestorePointsWithFiltering' -and $Parameters.id -ne $script:scenario.ObjectId) { throw 'VBR.UnexpectedFilterScope' }
                if (-not $script:scenario.Operations.ContainsKey($OperationId)) { throw 'VBR.UnregisteredOperation' }
                [pscustomobject]@{ Data = $script:scenario.Operations[$OperationId]; Complete = $true
                    ApiRevision = '1.3-rev2'; AcquiredAt = $script:scenario.AcquiredAt; CompletedAt = $script:scenario.AcquiredAt }
            }
            Mock Get-VbrPqcEndpointEvidence { if ($script:scenario.PSObject.Properties['PqcEvidence']) { $script:scenario.PqcEvidence } else { [pscustomobject]@{ ObservationSucceeded=$false; FailureCode='ObservationUnavailable' } } }
            Mock Add-MtTestResultDetail { $script:details += [pscustomobject]@{ Investigate = [bool]$Investigate; Result = $Result; SkippedBecause=$SkippedBecause; SkippedCustomReason=$SkippedCustomReason } }
        }
        It 'MP.VBR.<Control> yields <Outcome> through the real dispatcher and normalizers' -ForEach $cases {
            $script:scenario = Get-VbrControlScenario -Control $Control -Outcome $Outcome
            $script:details = @()
            $result = Invoke-VbrNativeControl $Control $script:scenario.Policy
            switch ($script:scenario.ExpectedStatus) {
                'Pass' { $result | Should -BeTrue }
                'Fail' { $result | Should -BeFalse }
                'Investigate' { $result | Should -BeNullOrEmpty }
                'Skipped' { $result | Should -BeNullOrEmpty; $script:details[0].SkippedBecause|Should -Be 'Custom' }
            }
            $script:details | Should -HaveCount 1
            $script:details[0].Investigate | Should -Be ($script:scenario.ExpectedStatus -eq 'Investigate')
            $script:details[0].Result | Should -Not -Match 'SENTINEL_|PRIVATE_FINDING_NOTE_SENTINEL|SECRET_OTHER_NOTE|\\bAccessToken\\b'
        }
        It 'never collects 1003 with nonpositive age policy and does not confuse a successful run with clean findings' {
            $script:scenario=Get-VbrControlScenario 1003 Pass
            (Invoke-VbrNativeControl 1003 @{MaximumSecurityAnalyzerAgeHours=0})|Should -BeNullOrEmpty
            Should -Invoke Get-VbrAssessmentEvidence -Exactly -Times 0
            (Test-VbrAnalyzerHealth $script:scenario.Operations.GetSecurityAnalyzerSession 48).Status|Should -Be 'Pass'
            $script:scenario.Operations.GetSecurityAnalyzerSession.result.isCanceled=$null
            (Test-VbrAnalyzerHealth $script:scenario.Operations.GetSecurityAnalyzerSession 48).Status|Should -Be 'Investigate'
            $script:scenario.Operations.GetSecurityAnalyzerSession.result.isCanceled=$false
            $script:scenario.Operations.GetSecurityAnalyzerSession.id='00000000-0000-0000-0000-000000000000'
            (Test-VbrAnalyzerHealth $script:scenario.Operations.GetSecurityAnalyzerSession 48).Status|Should -Be 'Investigate'
        }
        It 'explains the exact 1003 age failure without blaming a Warning under Investigate policy' {
            $s=Get-VbrControlScenario 1003 Pass
            $now=[DateTimeOffset]::UtcNow
            $run=$s.Operations.GetSecurityAnalyzerSession
            $run.creationTime=$now.AddHours(-72).AddMinutes(-1).ToString('o')
            $run.endTime=$now.AddHours(-72).ToString('o')
            $run.result.result='Warning'
            $v=Test-VbrAnalyzerHealth $run 48 Investigate $now
            $v.Status|Should -Be 'Fail'
            $v.Reason|Should -Be 'The last completed run is 72.00 hours old, exceeding the 48-hour maximum.'
            $text=ConvertTo-VbrAnalyzerFinding $v 1003
            $text|Should -Match '(?s)Run-health result:.*Failed.*72.00 hours old.*Current state.*Completed \(Veeam state: Stopped\).*Warning.*Required state.*48.*Warning policy:.*Investigate'
            $text|Should -Not -Match 'failed, was canceled|or warning policy requires failure'
        }
        It 'reports each applicable 1003 failure and distinguishes warning policy from cancellation and age' {
            $s=Get-VbrControlScenario 1003 Pass
            $run=$s.Operations.GetSecurityAnalyzerSession
            $run.result.result='Warning'
            (Test-VbrAnalyzerHealth $run 48 Investigate).Reason|Should -Be 'Veeam reports Warning, and the configured warning policy is Investigate.'
            (Test-VbrAnalyzerHealth $run 48 Fail).Reason|Should -Be 'Veeam reports Warning, and the configured warning policy is Fail.'
            $run.result.result='None'
            (Test-VbrAnalyzerHealth $run 48 Investigate).Reason|Should -Be 'Veeam reports None: the completed run has no conclusive result.'
            $run.result.result='Failed';$run.result.isCanceled=$true
            $v=Test-VbrAnalyzerHealth $run 48 Investigate
            $v.Reason|Should -Be 'Veeam reports that the run was canceled. Veeam reports a Failed run result.'
        }
        It 'simplifies 4020 presentation without hiding conflicting status or malformed evidence' {
            $s=Get-VbrControlScenario 4020 Fail
            $original=$s.Operations.GetBestPracticesComplianceResult.items[0]
            $s.Operations.GetBestPracticesComplianceResult.items=@($original,$original,([ordered]@{id=$original.id;bestPractice=$original.bestPractice;status='OK';note=$null}),([ordered]@{id='bad';bestPractice='Missing identity';status='None'}))
            $v=Test-VbrAnalyzerFindings $s.Operations.GetSecurityAnalyzerSession $s.Operations.GetBestPracticesComplianceResult $s.Operations.GetSecurityAnalyzerSession
            $text=ConvertTo-VbrAnalyzerFinding $v 4020
            $text|Should -Match '\| API check name / ID \| Veeam-reported status \| Result \|'
            $text|Should -Match 'Conflict: OK, Violation.*Investigate'
            $text|Should -Match 'Identical duplicates merged: 1'
            $text|Should -Match 'Conflicting identities requiring review: 1'
            $text|Should -Match 'Malformed or incomplete items requiring review: 1'
            $text|Should -Not -Match 'Duplicates / conflicts|No unresolved conflict|\*\*Current state\*\*|\*\*Required state\*\*\r?\n'
            $text|Should -Not -Match 'PRIVATE_FINDING_NOTE_SENTINEL'
        }
        It 'reads 4020 in uncached before/findings/after order and never promotes all OK to aggregate Pass' {
            $script:scenario=Get-VbrControlScenario 4020 Pass
            (Invoke-VbrNativeControl 4020 $script:scenario.Policy)|Should -BeNullOrEmpty
            Should -Invoke Get-VbrAssessmentEvidence -Exactly -Times 2 -ParameterFilter{$OperationId -eq 'GetSecurityAnalyzerSession' -and $BypassCache}
            Should -Invoke Get-VbrAssessmentEvidence -Exactly -Times 1 -ParameterFilter{$OperationId -eq 'GetBestPracticesComplianceResult' -and $BypassCache}
        }
        It 'reports an incomplete 4020 findings list as Investigate, not as zero findings' {
            $script:scenario = Get-VbrControlScenario 4020 Fail
            $script:details = @()
            Mock Get-VbrAssessmentEvidence { throw 'VBR.IncompleteSchema' } -ParameterFilter { $OperationId -eq 'GetBestPracticesComplianceResult' }
            Invoke-VbrNativeControl 4020 $script:scenario.Policy | Should -BeNullOrEmpty
            $script:details[0].Investigate | Should -BeTrue
            $script:details[0].Result | Should -Match 'number of findings is unknown'
            Should -Invoke Get-VbrAssessmentEvidence -Exactly -Times 1 -ParameterFilter { $OperationId -eq 'GetSecurityAnalyzerSession' -and $BypassCache }
        }
        It 'keeps 4020 findings visible when last-run metadata is incomplete without failing an unqualified violation' {
            $script:scenario = Get-VbrControlScenario 4020 Fail
            $script:details = @()
            Mock Get-VbrAssessmentEvidence { throw 'VBR.IncompleteSchema' } -ParameterFilter { $OperationId -eq 'GetSecurityAnalyzerSession' }
            Invoke-VbrNativeControl 4020 $script:scenario.Policy | Should -BeNullOrEmpty
            $script:details[0].Investigate | Should -BeTrue
            $script:details[0].Result | Should -Match 'last-run context is incomplete'
            $script:details[0].Result | Should -Match 'Violation \| 🔎 Investigate'
            Should -Invoke Get-VbrAssessmentEvidence -Exactly -Times 2 -ParameterFilter { $OperationId -eq 'GetSecurityAnalyzerSession' -and $BypassCache }
        }
        It 'does not suppress a 4020 HTTP error as incomplete evidence' {
            $script:scenario = Get-VbrControlScenario 4020 Fail
            Mock Get-VbrAssessmentEvidence { throw 'VBR.HttpStatus.404' } -ParameterFilter { $OperationId -eq 'GetBestPracticesComplianceResult' }
            { Invoke-VbrNativeControl 4020 $script:scenario.Policy } | Should -Throw '*VBR.AssessmentError: VBR.HttpStatus.404*'
        }
        It 'reports incomplete 1003 last-run metadata as Investigate' {
            $script:details = @()
            Mock Get-VbrAssessmentEvidence { throw 'VBR.IncompleteSchema' } -ParameterFilter { $OperationId -eq 'GetSecurityAnalyzerSession' }
            Invoke-VbrNativeControl 1003 @{MaximumSecurityAnalyzerAgeHours=48} | Should -BeNullOrEmpty
            $script:details[0].Investigate | Should -BeTrue
            $script:details[0].Result | Should -Match 'last-run metadata is incomplete'
        }
        It 'does not treat a successful 3002 result as proof of no cancellation' {
            $s = Get-VbrControlScenario 3002 Pass
            $sessions = @($s.Operations.GetAllSessions)
            $sessions[0].result.isCanceled = $null
            $v = Test-VbrSessionPolicy $sessions @($sessions[0].jobId) Outcome
            $v.Status | Should -Be 'Investigate'
            $v.Reason | Should -Match 'cancellation status'
            $v.Measured[0].Result | Should -Be 'Success'
            $v.Measured[0].ItemStatus | Should -Be 'Investigate'
        }
        It 'normalizes 4020 duplicate GUIDs, preserves different GUIDs with same name and quarantines conflicts and malformed values' {
            $s=Get-VbrControlScenario 4020 Fail
            $original=$s.Operations.GetBestPracticesComplianceResult.items[0]
            $duplicate=[ordered]@{id=$original.id.ToUpperInvariant();bestPractice='Synthetic   Windows setting';status='Violation';note=$original.note}
            $other=[ordered]@{id='cccccccc-cccc-cccc-cccc-cccccccccccc';bestPractice=$original.bestPractice;status='OK';note='secret second note'}
            $s.Operations.GetBestPracticesComplianceResult.items=@($original,$duplicate,$other)
            $v=Test-VbrAnalyzerFindings $s.Operations.GetSecurityAnalyzerSession $s.Operations.GetBestPracticesComplianceResult $s.Operations.GetSecurityAnalyzerSession
            $v.Status|Should -Be 'Fail';$v.Measured.SourceItems|Should -Be 3;$v.Measured.Unique|Should -Be 2
            $v.Measured.Duplicates|Should -Be 1
            ($v|ConvertTo-Json -Depth 10)|Should -Not -Match 'PRIVATE_FINDING_NOTE_SENTINEL|secret second note'
            $s.Operations.GetBestPracticesComplianceResult.items=@($original,([ordered]@{id=$original.id;bestPractice=$original.bestPractice;status='Suppressed';note='secret third note'}))
            $v=Test-VbrAnalyzerFindings $s.Operations.GetSecurityAnalyzerSession $s.Operations.GetBestPracticesComplianceResult $s.Operations.GetSecurityAnalyzerSession
            $v.Status|Should -Be 'Investigate';$v.Measured.Conflicts|Should -Be 1;$v.Measured.Items[0].ItemStatus|Should -Be 'Investigate'
            $s.Operations.GetBestPracticesComplianceResult.items=@($original,([ordered]@{id=$original.id;bestPractice=$original.bestPractice;status='violation';note=$null}))
            $v=Test-VbrAnalyzerFindings $s.Operations.GetSecurityAnalyzerSession $s.Operations.GetBestPracticesComplianceResult $s.Operations.GetSecurityAnalyzerSession
            $v.Status|Should -Be 'Investigate';$v.Measured.Unresolved|Should -Be 1
        }
        It 'does not fail 4020 for a violation when the last run is unstable or failed' {
            $s=Get-VbrControlScenario 4020 Fail
            $after=Get-VbrControlScenario 4020 Fail
            $after.Operations.GetSecurityAnalyzerSession.id='dddddddd-dddd-dddd-dddd-dddddddddddd'
            $v=Test-VbrAnalyzerFindings $s.Operations.GetSecurityAnalyzerSession $s.Operations.GetBestPracticesComplianceResult $after.Operations.GetSecurityAnalyzerSession
            $v.Status|Should -Be 'Investigate';$v.Measured.Items[0].ItemStatus|Should -Be 'Investigate'
            $s.Operations.GetSecurityAnalyzerSession.result.result='Failed'
            $v=Test-VbrAnalyzerFindings $s.Operations.GetSecurityAnalyzerSession $s.Operations.GetBestPracticesComplianceResult $s.Operations.GetSecurityAnalyzerSession
            $v.Status|Should -Be 'Investigate'
        }
        It 'accepts the pinned flat best-practice model and retains source order across unresolved rows' {
            $s=Get-VbrControlScenario 4020 Fail
            $s.Operations.GetBestPracticesComplianceResult.items=@(
                ([ordered]@{id='00000000-0000-0000-0000-000000000000';bestPractice='Missing identity';status='OK';note=$null}),
                ([ordered]@{id='1f8b6d34-9e02-47c5-a3d7-5b9c0e4f8a12';bestPractice='Immutable backups are used for the backup repositories';status='Violation';note='PRIVATE_FLAT_NOTE'}),
                ([ordered]@{id='bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';bestPractice=[ordered]@{id='cccccccc-cccc-cccc-cccc-cccccccccccc';name='Nested wrong model'};status='OK';note=''})
            )
            $v=Test-VbrAnalyzerFindings $s.Operations.GetSecurityAnalyzerSession $s.Operations.GetBestPracticesComplianceResult $s.Operations.GetSecurityAnalyzerSession
            $v.Status|Should -Be 'Fail'
            @($v.Measured.Items|ForEach-Object SourceIndex) | Should -Be @(0,1,2)
            $v.Measured.Items[0].ItemStatus|Should -Be 'Investigate'
            $v.Measured.Items[1].Id|Should -Be '1f8b6d34-9e02-47c5-a3d7-5b9c0e4f8a12'
            $v.Measured.Items[1].Name|Should -Be 'Immutable backups are used for the backup repositories'
            $v.Measured.Items[1].ItemStatus|Should -Be 'Fail'
            $v.Measured.Items[2].ItemStatus|Should -Be 'Investigate'
            ($v|ConvertTo-Json -Depth 10)|Should -Not -Match 'PRIVATE_FLAT_NOTE|Nested wrong model'
        }
        It 'treats absent and null optional notes alike but never merges a different empty-string note' {
            $s=Get-VbrControlScenario 4020 Pass
            $first=[ordered]@{id='bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';bestPractice='Synthetic check';status='OK'}
            $nullNote=[ordered]@{id=$first.id;bestPractice=$first.bestPractice;status='OK';note=$null}
            $emptyNote=[ordered]@{id=$first.id;bestPractice=$first.bestPractice;status='OK';note=''}
            $s.Operations.GetBestPracticesComplianceResult.items=@($first,$nullNote)
            $v=Test-VbrAnalyzerFindings $s.Operations.GetSecurityAnalyzerSession $s.Operations.GetBestPracticesComplianceResult $s.Operations.GetSecurityAnalyzerSession
            $v.Measured.Duplicates|Should -Be 1;$v.Measured.Conflicts|Should -Be 0;$v.Status|Should -Be 'Investigate'
            $s.Operations.GetBestPracticesComplianceResult.items=@($first,$emptyNote)
            $v=Test-VbrAnalyzerFindings $s.Operations.GetSecurityAnalyzerSession $s.Operations.GetBestPracticesComplianceResult $s.Operations.GetSecurityAnalyzerSession
            $v.Measured.Duplicates|Should -Be 0;$v.Measured.Conflicts|Should -Be 1
        }
        It 'does not collect on an unconfigured or malformed catch-all designation' {
            $script:scenario=Get-VbrControlScenario 2016 Pass
            foreach($policy in @(@{},@{CatchAllJobName='  '},@{CatchAllJobId='bad-id'},
                @{CatchAllJobId='{11111111-1111-1111-1111-111111111111}'},@{CatchAllJobName="bad`nname"})) {
                $script:details=@()
                (Invoke-VbrNativeControl 2016 $policy)|Should -BeNullOrEmpty
                $script:details[0].Investigate|Should -BeTrue
            }
            Should -Invoke Get-VbrAssessmentEvidence -Exactly -Times 0
        }
        It 'keeps the private catch-all resolver unconfigured without a discovery request' {
            (Get-VbrDesignatedCatchAllJob).Verdict.Status|Should -Be 'Investigate'
            Should -Invoke Get-VbrAssessmentEvidence -Exactly -Times 0
        }
        It 'resolves an explicitly designated ID independently of expected-job scope' {
            $script:scenario=Get-VbrControlScenario 2016 Pass
            $policy=@{CatchAllJobId=$script:scenario.JobId.ToUpperInvariant();ExpectedJobIds=@('99999999-9999-9999-9999-999999999999')}
            (Invoke-VbrNativeControl 2016 $policy)|Should -BeTrue
            $policy.ExpectedJobIds[0]|Should -Be '99999999-9999-9999-9999-999999999999'
            Should -Invoke Get-VbrAssessmentEvidence -Exactly -Times 1 -ParameterFilter{$OperationId -eq 'GetAllJobs'}
            Should -Invoke Get-VbrAssessmentEvidence -Exactly -Times 1 -ParameterFilter{$OperationId -eq 'GetJob' -and $Parameters.id -ceq $script:scenario.JobId}
        }
        It 'resolves one literal exact name or canonical ID with one list and one detail request' {
            $script:scenario=Get-VbrControlScenario 2016 Pass
            $script:scenario.Operations.GetJob.name='Production * [backup]'
            $script:scenario.Operations.GetAllJobs[0].name='Production * [backup]'
            $script:details=@()
            (Invoke-VbrNativeControl 2016 @{CatchAllJobName='production * [BACKUP]'})|Should -BeTrue
            Should -Invoke Get-VbrAssessmentEvidence -Exactly -Times 1 -ParameterFilter{$OperationId -eq 'GetJob' -and $Parameters.id -ceq $script:scenario.JobId}
            Should -Invoke Get-VbrAssessmentEvidence -Exactly -Times 1 -ParameterFilter{$OperationId -eq 'GetAllJobs'}
        }
        It 'rejects name collisions, absent IDs and mismatched selectors without a detail request' {
            $script:scenario=Get-VbrControlScenario 2016 Pass
            $script:scenario.Operations.GetAllJobs+=@([pscustomobject]@{id='99999999-9999-9999-9999-999999999999';name='SYNTHETIC BACKUP JOB'})
            foreach($policy in @(@{CatchAllJobName='Synthetic backup job'},
                @{CatchAllJobId='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'},
                @{CatchAllJobId=$script:scenario.JobId;CatchAllJobName='different'})) {
                $script:details=@()
                (Invoke-VbrNativeControl 2016 $policy)|Should -BeNullOrEmpty
                $script:details[0].Investigate|Should -BeTrue
            }
            Should -Invoke Get-VbrAssessmentEvidence -Exactly -Times 0 -ParameterFilter{$OperationId -eq 'GetJob'}
        }
        It 'does not treat a detail rename race as configured catch-all protection' {
            $script:scenario=Get-VbrControlScenario 2016 Pass
            $script:scenario.Operations.GetJob.name='Renamed job'
            (Invoke-VbrNativeControl 2016 @{CatchAllJobName='Synthetic backup job'})|Should -BeNullOrEmpty
            Should -Invoke Get-VbrAssessmentEvidence -Exactly -Times 1 -ParameterFilter{$OperationId -eq 'GetJob'}
        }
        It 'generic hypervisor Unconfigured overrides legacy Tags without collecting' {
            $script:scenario=Get-VbrControlScenario 2014 Pass
            $policy=@{PreferredVmwareAssignment='Tags';PreferredHypervisorAssignment='Unconfigured';ExpectedJobIds=@($script:scenario.JobId)}
            (Invoke-VbrNativeControl 2014 $policy)|Should -BeNullOrEmpty
            $script:details[-1].Result|Should -Match 'Assignment preference: \*\*Not configured\*\*'
            Should -Invoke Get-VbrAssessmentEvidence -Exactly -Times 0
        }
        It 'rejects collection permission errors without leaking private error text' -ForEach @($cases | Where-Object {$_.Outcome -eq 'Pass' -and $_.Control -notin @('4032','4033')}) {
            $script:scenario = Get-VbrControlScenario -Control $Control -Outcome Pass
            Mock Get-VbrAssessmentEvidence { throw 'VBR.PermissionDenied' }
            { Invoke-VbrNativeControl $Control $script:scenario.Policy } | Should -Throw 'VBR.AssessmentError: VBR.PermissionDenied'
        }
        It 'skips 2011 for verified day-based mode regardless of quantity, leaving the minimum-days check to 2010' {
            foreach($quantity in @(14,28,90)){
                $script:scenario=Get-VbrControlScenario -Control 2011 -Outcome Pass
                $script:scenario.Operations.GetJob.storage.retentionPolicy.type='Days'
                $script:scenario.Operations.GetJob.storage.retentionPolicy.quantity=$quantity
                $script:details=@()
                (Invoke-VbrNativeControl 2011 $script:scenario.Policy)|Should -BeNullOrEmpty
                $script:details[0].Investigate|Should -BeFalse
                $script:details[0].SkippedBecause|Should -Be 'Custom'
                $script:details[0].SkippedCustomReason|Should -Match 'All assessed jobs use day-based retention'
            }
        }
        It 'fails both retention controls for every verified legacy mode even when its quantity is large or unavailable' {
            foreach($control in @('2010','2011')) {
                foreach($quantity in @(1,14,9999,$null,'14')) {
                    $script:scenario=Get-VbrControlScenario $control Pass
                    $script:scenario.Operations.GetJob.storage.retentionPolicy.type='RestorePoints'
                    $script:scenario.Operations.GetJob.storage.retentionPolicy.quantity=$quantity
                    $script:details=@()
                    (Invoke-VbrNativeControl $control $script:scenario.Policy)|Should -BeFalse
                    $script:details[0].Result|Should -Match 'Upgrade required|must be upgraded to day-based'
                    $script:details[0].Investigate|Should -BeFalse
                    $script:details[0].SkippedBecause|Should -BeNullOrEmpty
                }
            }
        }
        It 'does not skip 2011 for unknown modes, unsupported job families, missing jobs or empty scope' {
            foreach($type in @($null,'days','Unknown')) {
                $script:scenario=Get-VbrControlScenario 2011 Pass
                $script:scenario.Operations.GetJob.storage.retentionPolicy.type=$type
                $script:details=@()
                (Invoke-VbrNativeControl 2011 $script:scenario.Policy)|Should -BeNullOrEmpty
                $script:details[0].Investigate|Should -BeTrue
                $script:details[0].SkippedBecause|Should -BeNullOrEmpty
            }
            foreach($variant in @('Family','Missing','Empty')) {
                $script:scenario=Get-VbrControlScenario 2011 Pass
                switch($variant) {
                    'Family' {$script:scenario.Operations.GetJob.type='Unsupported'}
                    'Missing' {$script:scenario.Operations.GetAllJobs=@()}
                    'Empty' {$script:scenario.Policy.ExpectedJobIds=@();$script:scenario.Policy.ScopeMode='Explicit'}
                }
                $script:details=@()
                (Invoke-VbrNativeControl 2011 $script:scenario.Policy)|Should -BeNullOrEmpty
                $script:details[0].Investigate|Should -BeTrue
                $script:details[0].SkippedBecause|Should -BeNullOrEmpty
            }
        }
        It 'uses verified mode alone for the 2011 skip while 2010 investigates a missing day quantity' {
            $script:scenario=Get-VbrControlScenario 2011 Pass
            $script:scenario.Operations.GetJob.storage.retentionPolicy.quantity=$null
            $script:details=@()
            (Invoke-VbrNativeControl 2011 $script:scenario.Policy)|Should -BeNullOrEmpty
            $script:details[0].SkippedBecause|Should -Be 'Custom'
            $script:details=@()
            (Invoke-VbrNativeControl 2010 $script:scenario.Policy)|Should -BeNullOrEmpty
            $script:details[0].Investigate|Should -BeTrue
            $script:details[0].SkippedBecause|Should -BeNullOrEmpty
        }
        It 'clearly reports an unconfigured UTC lookback without pretending API evidence is missing' {
            $script:scenario=Get-VbrControlScenario -Control 3007 -Outcome Pass
            $script:scenario.Policy.RequiredRecoveryDays=0;$script:details=@()
            (Invoke-VbrNativeControl 3007 $script:scenario.Policy)|Should -BeNullOrEmpty
            $text=$script:details[0].Result
            $text|Should -Match 'Not configured \(0 days\)'
            $text|Should -Match '\*\*Not collected\*\*'
            $text|Should -Not -Match 'Selected clean job|Not verifiable|Not available|or are invalid'
            Should -Invoke Get-VbrAssessmentEvidence -Exactly -Times 0
        }
        It 'collects and assesses a fourteen-date window when no override is supplied' {
            $script:scenario=Get-VbrControlScenario -Control 3007 -Outcome Pass
            $script:scenario.Policy.Remove('RequiredRecoveryDays')
            $script:scenario.Operations.GetBackupObjectRestorePointsWithFiltering=@($script:scenario.Operations.GetBackupObjectRestorePointsWithFiltering|Select-Object -First 4)
            $script:details=@()
            (Invoke-VbrNativeControl 3007 $script:scenario.Policy)|Should -BeFalse
            $script:scenario.Policy.ContainsKey('RequiredRecoveryDays')|Should -BeFalse
            $script:details[0].Result|Should -Match 'Covered complete UTC dates:'
            $script:details[0].Result|Should -Match '\*\*14\*\* before today'
            $script:details[0].Result|Should -Not -Match 'Not collected|Not configured'
            Should -Invoke Get-VbrAssessmentEvidence -Exactly -Times 1 -ParameterFilter{$OperationId -eq 'GetBackupObjectRestorePointsWithFiltering'}
        }
        It 'keeps actual history verdicts independent of configured retention mode and quantity' -ForEach @(
            @{Control='3006';Outcome='Pass'},@{Control='3006';Outcome='Fail'},@{Control='3006';Outcome='Investigate'},
            @{Control='3007';Outcome='Pass'},@{Control='3007';Outcome='Fail'},@{Control='3007';Outcome='Investigate'}
        ) {
            foreach($mode in @('Days','RestorePoints')){
                foreach($quantity in @(1,90)){
                    $script:scenario=Get-VbrControlScenario -Control $Control -Outcome $Outcome
                    $script:scenario.Operations.GetJob.storage.retentionPolicy.type=$mode
                    $script:scenario.Operations.GetJob.storage.retentionPolicy.quantity=$quantity
                    $script:details=@();$result=Invoke-VbrNativeControl $Control $script:scenario.Policy
                    switch($Outcome){'Pass'{$result|Should -BeTrue}'Fail'{$result|Should -BeFalse}'Investigate'{$result|Should -BeNullOrEmpty}}
                    $script:details[0].Investigate|Should -Be ($Outcome -eq 'Investigate')
                }
            }
        }
        It 'enriches protected-object names only from expected jobs and matching per-backup object IDs' {
            $script:scenario=Get-VbrControlScenario -Control 3001 -Outcome Pass
            $script:scenario.Operations.GetAllBackupObjects=@()
            $script:scenario.Operations.GetBackupObjects=@([pscustomobject]@{id=$script:scenario.ObjectId;name='Actual protected machine'})
            $names=Get-VbrProtectedObjectDisplayNames $script:scenario.Operations.GetAllBackups @($script:scenario.JobId) @($script:scenario.ObjectId)
            $names[$script:scenario.ObjectId]|Should -Be 'Actual protected machine'
            Should -Invoke Get-VbrAssessmentEvidence -Times 1 -ParameterFilter {$OperationId -eq 'GetBackupObjects' -and $Parameters.id -eq $script:scenario.Operations.GetAllBackups[0].id}
        }
        It 'bounds name fallback requests and deduplicates backup IDs' {
            $script:scenario=Get-VbrControlScenario -Control 3001 -Outcome Pass
            Mock Get-VbrAssessmentEvidence {[pscustomobject]@{Data=@();Complete=$true}}
            $backups=@(1..40|ForEach-Object{[pscustomobject]@{id=[guid]::NewGuid().ToString();jobId=$script:scenario.JobId}})
            $backups=@($backups[0])+$backups
            $names=Get-VbrProtectedObjectDisplayNames $backups @($script:scenario.JobId) @($script:scenario.ObjectId)
            $names.Count|Should -Be 0
            Should -Invoke Get-VbrAssessmentEvidence -Exactly -Times 32 -ParameterFilter {$OperationId -eq 'GetBackupObjects'}
        }
        It 'bounds combined restore-point records across objects before retaining an unbounded history' {
            $script:scenario=Get-VbrControlScenario -Control 3006 -Outcome Pass
            $script:scenario.Policy.ExpectedProtectedObjectIds+=@('99999999-9999-9999-9999-999999999999')
            Mock Get-VbrAssessmentEvidence {
                $data=if($OperationId -eq 'GetBackupObjectRestorePointsWithFiltering'){[object[]]::new(60000)}else{$script:scenario.Operations[$OperationId]}
                [pscustomobject]@{Data=$data;Complete=$true;ApiRevision='1.3-rev2';AcquiredAt=$script:scenario.AcquiredAt;CompletedAt=$script:scenario.AcquiredAt}
            }
            {Invoke-VbrNativeControl 3006 $script:scenario.Policy}|Should -Throw 'VBR.AssessmentError: VBR.CollectionLimit'
            Should -Invoke Get-VbrAssessmentEvidence -Exactly -Times 2 -ParameterFilter{$OperationId -eq 'GetBackupObjectRestorePointsWithFiltering'}
        }
        It 'keeps global names and skips unrelated backup jobs in name fallback' {
            $script:scenario=Get-VbrControlScenario -Control 3001 -Outcome Pass
            $first=$script:scenario.ObjectId;$second='99999999-9999-9999-9999-999999999999'
            Mock Get-VbrAssessmentEvidence {
                if($OperationId -eq 'GetAllBackupObjects'){return [pscustomobject]@{Data=@([pscustomobject]@{id=$script:scenario.ObjectId;name='Global name'})}}
                [pscustomobject]@{Data=@([pscustomobject]@{id=$script:scenario.ObjectId;name='Do not overwrite'},[pscustomobject]@{id='99999999-9999-9999-9999-999999999999';name='Scoped name'})}
            }
            $backups=@([pscustomobject]@{id=[guid]::NewGuid().ToString();jobId='88888888-8888-8888-8888-888888888888'},[pscustomobject]@{id=[guid]::NewGuid().ToString();jobId=$script:scenario.JobId})
            $names=Get-VbrProtectedObjectDisplayNames $backups @($script:scenario.JobId) @($first,$second)
            $names[$first]|Should -Be 'Global name';$names[$second]|Should -Be 'Scoped name'
            Should -Invoke Get-VbrAssessmentEvidence -Exactly -Times 1 -ParameterFilter {$OperationId -eq 'GetBackupObjects'}
        }
        It 'requires exact Maester metadata for every shipped test' -ForEach @($cases | Where-Object Outcome -EQ Pass) {
            $text = Get-Content -LiteralPath "$PSScriptRoot/../../../pack/tests/Test.MP.VBR.$Control.ps1" -Raw
            $text | Should -Match "Product\s*=\s*'Veeam Backup & Replication'"
            $text | Should -Match "Area\s*=\s*'[^']+'"
            $text | Should -Match "HelpUrl\s*=\s*'https://[^']*veeam\.com[^']*'"
        }
        It 'does not mistake restore-point units for retention days' {
            $script:scenario = Get-VbrControlScenario 2010 Pass
            $script:scenario.Operations.GetJob.storage.retentionPolicy.type = 'RestorePoints'
            $script:details = @()
            Invoke-VbrNativeControl 2010 $script:scenario.Policy | Should -BeFalse
            $script:details[0].Investigate | Should -BeFalse
            $script:details[0].Result | Should -Match 'Upgrade required'
        }
        It 'does not pass a job disabled despite a daily schedule' {
            $script:scenario = Get-VbrControlScenario 2012 Pass
            $script:scenario.Operations.GetJob.isDisabled = $true
            Invoke-VbrNativeControl 2012 $script:scenario.Policy | Should -BeFalse
        }
        It 'does not pass weekdays-only or unknown daily schedules' {
            $script:scenario = Get-VbrControlScenario 2012 Pass
            $script:scenario.Operations.GetJob.schedule.daily.dailyKind = 'WeekDays'
            Invoke-VbrNativeControl 2012 $script:scenario.Policy | Should -BeFalse
            $script:scenario.Operations.GetJob.schedule.daily.dailyKind = $null
            Invoke-VbrNativeControl 2012 $script:scenario.Policy | Should -BeNullOrEmpty
        }
        It 'does not pass configuration backups with a disabled schedule or unknown daily kind' {
            $script:scenario = Get-VbrControlScenario 2003 Pass
            $script:scenario.Operations.GetConfigBackupOptions.schedule.isEnabled = $false
            Invoke-VbrNativeControl 2003 $script:scenario.Policy | Should -BeFalse
            $script:scenario.Operations.GetConfigBackupOptions.schedule.isEnabled = $true
            $script:scenario.Operations.GetConfigBackupOptions.schedule.daily.dailyKind = $null
            Invoke-VbrNativeControl 2003 $script:scenario.Policy | Should -BeNullOrEmpty
        }
        It 'preserves failed-over-unknown precedence in repository evidence' {
            $script:scenario = Get-VbrControlScenario 3004 Fail
            $script:scenario.Operations.GetAllRepositoriesStates += [pscustomobject]@{ id = '88888888-8888-8888-8888-888888888888'; isOnline = $null; isOutOfDate = $null; capacityGB = $null; freeGB = $null }
            $script:scenario.Policy.ExpectedRepositoryIds += '88888888-8888-8888-8888-888888888888'
            Invoke-VbrNativeControl 3004 $script:scenario.Policy | Should -BeFalse
        }
        It 'reports encryption as a boolean desired state, not retention quantity 14' {
            $script:scenario = Get-VbrControlScenario 4010 Fail
            $script:details = @()
            Invoke-VbrNativeControl 4010 $script:scenario.Policy | Should -BeFalse
            $text = $script:details[0].Result
            $text | Should -Not -Match 'Assessment:|Desired state:|Policy target:|Measured evidence'
            $text | Should -Match '\*\*Current state\*\*'
            $text | Should -Match '(?s)Current state.*\*\*Disabled\*\*.*Required state.*\*\*Enabled\*\*'
            $text | Should -Not -Match 'Setting:'
            $text | Should -Not -Match 'https?://'
            $text | Should -Not -Match 'Threshold=14|Measured=|\{"Id"'
        }
        It 'prioritizes the verified job name and retains the Object ID suffix' {
            $script:scenario = Get-VbrControlScenario 4010 Pass
            $script:details = @()
            Invoke-VbrNativeControl 4010 $script:scenario.Policy | Should -BeTrue
            $script:details[0].Result | Should -Match '\*\*Synthetic backup job\*\* \(Object ID: `11111111-1111-1111-1111-111111111111`\)'
        }
        It 'escapes hostile job names and falls back to IDs for invalid names' {
            $id = '11111111-1111-1111-1111-111111111111'
            $text = Format-VbrObjectIdentifier $id @{$id='<script>alert(1)</script> [click](https://evil.example) | *name*'}
            $text | Should -Not -Match '<script>|(?<!\\)\[click\]|(?<!\\)\|'
            $text | Should -Match 'Object ID:'
            Format-VbrObjectIdentifier $id @{$id="bad`nname"} | Should -Be ('`'+$id+'`')
            Format-VbrObjectIdentifier $id @{} | Should -Be ('`'+$id+'`')
        }
        It 'includes the correlated job name ahead of the protected-object identifier' {
            $script:scenario = Get-VbrControlScenario 3001 Pass
            $script:details = @()
            Invoke-VbrNativeControl 3001 $script:scenario.Policy | Should -BeTrue
            $script:details[0].Result | Should -Match '(?s)\*\*Job:\*\*.*Synthetic backup job.*\*\*Protected object:\*\*.*Synthetic protected computer'
            $script:details[0].Result | Should -Match 'Synthetic backup job'
        }
        It 'preserves Unicode name entities and rejects invisible direction controls' {
            $id = '11111111-1111-1111-1111-111111111111'
            $text = Format-VbrObjectIdentifier $id @{$id="O'Brien Täglich 💾"}
            $text | Should -Not -Match '&\\#'
            $text | Should -Match '&#39;'
            Format-VbrObjectIdentifier $id @{$id=('bad'+[char]0x202e+'name')} | Should -Be ('`'+$id+'`')
        }
        It 'does not echo arbitrary values or active Markdown from API evidence' {
            Format-VbrReportValue 'SENTINEL_PRIVATE_[click](https://evil.example)' | Should -Be '_Unrecognized value_'
            Format-VbrReportValue ([double]::NaN) | Should -Be '_Unrecognized value_'
            Format-VbrReportValue $null | Should -Be '_Not available_'
            Format-VbrReportValue 1.23456 | Should -Be '1.23'
        }
        It 'rejects fractional configuration-backup retention counts' {
            (Test-VbrConfigurationBackup @{restorePointsToKeep=14.5} Retention).Status | Should -Be 'Investigate'
        }
        It 'ships readable remediation, vendor documentation and one results placeholder per control' -ForEach @($cases | Where-Object Outcome -EQ Pass) {
            $text = Get-Content -LiteralPath "$PSScriptRoot/../../../pack/tests/Test.MP.VBR.$Control.md" -Raw
            $text | Should -Match '## What this checks'
            ([regex]::Matches($text,'(?m)^- ')).Count | Should -BeGreaterThan 3
            $text.IndexOf('## References') | Should -BeLessThan $text.IndexOf('## Remediation')
            $text | Should -Match '## Remediation'
            $text | Should -Match 'https://helpcenter.veeam.com/(docs/vbr/userguide/|references/vbr/13/rest/)'
            ([regex]::Matches($text,'%TestResult%')).Count | Should -Be 1
        }
        It 'applies the official embedded icon only to the supported product renderer' {
            $script:VbrPackRoot = [IO.Path]::GetFullPath("$PSScriptRoot/../../../pack")
            $template = Join-Path (Get-Module Maester).ModuleBase 'assets/ReportTemplate.html'
            $report = Join-Path $TestDrive 'TestResults-icon.html'
            Copy-Item -LiteralPath $template -Destination $report
            Set-VbrReportProductIcon -Path $report
            $text = [IO.File]::ReadAllText($report)
            $text | Should -Match 'e==="Veeam Backup & Replication"\?B\("img"'
            $text | Should -Match 'data:image/svg\+xml;base64,'
            $text | Should -Match 'src:`\$\{ai\}/products/\$\{oi\[e\]\}`'
            (Get-ChildItem $TestDrive -Filter '*.tmp').Count | Should -Be 0
        }
        It 'leaves an unsupported renderer unchanged with a diagnostic warning' {
            $report = Join-Path $TestDrive 'TestResults-other.html'
            [IO.File]::WriteAllText($report,'<html>Other renderer</html>')
            Set-VbrReportProductIcon -Path $report -WarningVariable warning -WarningAction SilentlyContinue
            [IO.File]::ReadAllText($report) | Should -Be '<html>Other renderer</html>'
            $warning | Should -Not -BeNullOrEmpty
        }
        It 'does not patch a renderer that retained the prefix but renamed its element builder' {
            $template = Join-Path (Get-Module Maester).ModuleBase 'assets/ReportTemplate.html'
            $text = [IO.File]::ReadAllText($template).Replace('return e?oi[e]&&!n&&!ui.has(e)?B(`img`','return e?oi[e]&&!n&&!ui.has(e)?RenamedBuilder(`img`')
            $report = Join-Path $TestDrive 'TestResults-renamed.html'
            [IO.File]::WriteAllText($report,$text)
            Set-VbrReportProductIcon -Path $report -WarningAction SilentlyContinue
            [IO.File]::ReadAllText($report) | Should -BeExactly $text
        }
        It 'rejects a tampered icon without changing the report' {
            $template = Join-Path (Get-Module Maester).ModuleBase 'assets/ReportTemplate.html'
            $report = Join-Path $TestDrive 'TestResults-tampered.html'
            Copy-Item -LiteralPath $template -Destination $report
            $before = [IO.File]::ReadAllText($report)
            $script:VbrPackRoot = [IO.Path]::GetFullPath("$PSScriptRoot/../../../pack")
            Mock Get-FileHash { [pscustomobject]@{Hash='invalid'} }
            {Set-VbrReportProductIcon -Path $report} | Should -Throw 'VBR.InvalidReportIcon'
            [IO.File]::ReadAllText($report) | Should -BeExactly $before
        }
        It 'rejects symlinked and oversized report artifacts before reading or writing them' {
            Mock Get-Item { [pscustomobject]@{LinkType='SymbolicLink';Extension='.html';Length=1} }
            {Set-VbrReportProductIcon -Path synthetic.html} | Should -Throw 'VBR.InvalidReportArtifact'
            Mock Get-Item { [pscustomobject]@{LinkType=$null;Extension='.html';Length=16777217} }
            {Set-VbrReportProductIcon -Path synthetic.html} | Should -Throw 'VBR.InvalidReportArtifact'
        }
        It 'leaves reports already present alone and customizes only new native HTML' {
            $folder = Join-Path $TestDrive 'existing-reports'
            $null = New-Item -ItemType Directory -Path $folder
            [IO.File]::WriteAllText((Join-Path $folder 'TestResults-existing.html'),'Original report')
            $script:VbrSession = @{Generation='synthetic'}; $script:VbrScope = $null
            Mock Invoke-Maester {
                param($OutputFolder)
                [IO.File]::WriteAllText((Join-Path $OutputFolder 'TestResults-new.html'),'New report')
                [pscustomobject]@{Result='Passed'}
            }
            Mock Set-VbrReportProductIcon {}
            Invoke-VbrScopedAssessment -OutputFolder $folder -PassThru | Out-Null
            Should -Invoke Set-VbrReportProductIcon -Times 1 -ParameterFilter {$Path.EndsWith('TestResults-new.html')}
            [IO.File]::ReadAllText((Join-Path $folder 'TestResults-existing.html')) | Should -BeExactly 'Original report'
        }
        It 'returns a completed assessment even if optional icon customization fails' {
            $folder = Join-Path $TestDrive 'failed-icon'
            $null = New-Item -ItemType Directory -Path $folder
            $script:VbrSession = @{Generation='synthetic'}; $script:VbrScope = $null
            Mock Invoke-Maester {
                param($OutputFolder)
                [IO.File]::WriteAllText((Join-Path $OutputFolder 'TestResults-new.html'),'Native report')
                [pscustomobject]@{Result='Passed'}
            }
            Mock Set-VbrReportProductIcon {throw 'SENTINEL_PRIVATE_ERROR'}
            $result = Invoke-VbrScopedAssessment -OutputFolder $folder -PassThru -WarningVariable warning -WarningAction SilentlyContinue
            $result.Result | Should -Be 'Passed'
            ($warning -join ' ') | Should -Not -Match 'SENTINEL_PRIVATE_ERROR'
            $script:VbrScope | Should -BeNullOrEmpty
        }
        It 'shows automatic execution and disabled-job evidence for a failing daily check' {
            $script:scenario = Get-VbrControlScenario 2012 Fail
            $script:details = @()
            Invoke-VbrNativeControl 2012 $script:scenario.Policy | Should -BeFalse
            $script:details[0].Result | Should -Match '(?s)Job:.*Day-based schedule:.*Automatic execution:'
            $script:details[0].Result | Should -Match 'Automatic execution: \*\*Disabled\*\*'
        }
        It 'passes both short active sessions and visible history with no active sessions' {
            $script:scenario = Get-VbrControlScenario 3003 Pass
            Invoke-VbrNativeControl 3003 $script:scenario.Policy | Should -BeTrue
            $script:scenario.Operations.GetAllSessions[0].state = 'Stopped'
            $script:scenario.Operations.GetAllSessions[0].endTime = $script:scenario.AcquiredAt.AddHours(-1).ToString('o')
            $script:details = @()
            Invoke-VbrNativeControl 3003 $script:scenario.Policy | Should -BeTrue
            $script:details[0].Result | Should -Match 'No active backup sessions'
        }
        It 'shows one configuration-backup contrast with references in companion Markdown only' {
            $script:scenario = Get-VbrControlScenario 2001 Fail
            $script:details = @()
            Invoke-VbrNativeControl 2001 $script:scenario.Policy | Should -BeFalse
            $text = $script:details[0].Result
            $text | Should -Match '(?s)### Configuration backup.*Current state.*\*\*Disabled\*\*.*Required state.*\*\*Enabled\*\*'
            $text | Should -Not -Match 'Assessment:|Policy target:|Desired state:|Measured evidence'
            $text | Should -Not -Match 'https?://'
            [IO.File]::ReadAllText([IO.Path]::GetFullPath("$PSScriptRoot/../../../pack/tests/Test.MP.VBR.2001.md")) | Should -Match 'https://helpcenter.veeam.com/docs/vbr/userguide/export_vbr_config.html'
        }
        It 'names repositories and sessions using their own verified identifiers' {
            foreach ($control in @('1002','3004','3002')) {
                $script:scenario = Get-VbrControlScenario $control Pass
                $script:details = @()
                Invoke-VbrNativeControl $control $script:scenario.Policy | Should -BeTrue
                $text = $script:details[0].Result
                if ($control -eq '3002') { $text | Should -Match '\*\*Backup run:\*\* \*\*Synthetic backup session\*\* \(Object ID: `66666666-6666-6666-6666-666666666666`\)' }
                else { $text | Should -Match '\*\*Synthetic repository\*\* \(Object ID: `44444444-4444-4444-4444-444444444444`\)' }
            }
        }
        It 'does not adopt duplicate or unrelated name records or fail a policy on name-only lookup errors' {
            $id = '44444444-4444-4444-4444-444444444444'
            (Get-VbrRecordNames @(@{id=$id;name='one'},@{id=$id;name='two'}) @($id)).Count | Should -Be 0
            (Get-VbrRecordNames @(@{id='11111111-1111-1111-1111-111111111111';name='foreign'}) @($id)).Count | Should -Be 0
            $script:scenario = Get-VbrControlScenario 1002 Pass
            Mock Get-VbrDisplayNames { @{} }
            Invoke-VbrNativeControl 1002 $script:scenario.Policy | Should -BeTrue
        }
        It 'keeps unresolved repositories visible alongside known failing evidence' {
            $script:scenario = Get-VbrControlScenario 3004 Fail
            $unknown = '88888888-8888-8888-8888-888888888888'
            $script:scenario.Operations.GetAllRepositoriesStates += [pscustomobject]@{id=$unknown;isOnline=$null;isOutOfDate=$null}
            $script:scenario.Policy.ExpectedRepositoryIds += $unknown
            $script:details = @()
            Invoke-VbrNativeControl 3004 $script:scenario.Policy | Should -BeFalse
            $script:details[0].Result | Should -Match '(?s)88888888-8888-8888-8888-888888888888.*Not verifiable'
        }
        It 'shows known disabled scheduling even when weekday evidence is unavailable' {
            $script:scenario = Get-VbrControlScenario 2003 Pass
            $script:scenario.Operations.GetConfigBackupOptions.schedule.isEnabled = $false
            $script:scenario.Operations.GetConfigBackupOptions.schedule.daily.dailyKind = $null
            $script:details = @()
            Invoke-VbrNativeControl 2003 $script:scenario.Policy | Should -BeFalse
            $script:details[0].Result | Should -Match 'Scheduling: \*\*Disabled\*\*'
        }
        It 'shows actual days-based retention while natively skipping the legacy migration check' {
            $script:scenario = Get-VbrControlScenario 2011 Pass
            $script:scenario.Operations.GetJob.storage.retentionPolicy.type = 'Days'
            $script:details = @()
            Invoke-VbrNativeControl 2011 $script:scenario.Policy | Should -BeNullOrEmpty
            $script:details[0].Result | Should -Match '(?s)Retention mode: \*\*Days\*\*.*Configured quantity: \*\*14\*\*.*Required state.*Retention mode: \*\*Days\*\*'
            $script:details[0].Investigate | Should -BeFalse
            $script:details[0].SkippedBecause | Should -Be 'Custom'
        }
        It 'shows known application-aware state separately from missing application classification' {
            $script:scenario = Get-VbrControlScenario 4011 Pass
            $script:scenario.Policy.ClassifiedApplicationJobIds = @()
            $script:scenario.Operations.GetJob.guestProcessing.appAwareProcessing.isEnabled = $false
            $script:details = @()
            Invoke-VbrNativeControl 4011 $script:scenario.Policy | Should -BeNullOrEmpty
            $script:details[0].Result | Should -Match '(?s)Application-aware setting: \*\*Disabled\*\*.*Listed as an application job: \*\*No\*\*'
            $script:details[0].Result | Should -Match 'SQL Server or Active Directory'
            $script:details[0].Investigate | Should -BeTrue
        }
        It 'does not hide known classification when the application-aware value is missing' {
            $script:scenario = Get-VbrControlScenario 4011 Investigate
            $script:details = @()
            Invoke-VbrNativeControl 4011 $script:scenario.Policy | Should -BeNullOrEmpty
            $script:details[0].Result | Should -Match '(?s)Application-aware setting: _Not verifiable_.*Listed as an application job: \*\*Yes\*\*'
        }
        It 'labels configuration-backup encryption precisely and separates multi-value lists' {
            foreach ($control in @('4001','2012','3002')) {
                $script:scenario = Get-VbrControlScenario $control Pass
                $script:details = @()
                Invoke-VbrNativeControl $control $script:scenario.Policy | Should -BeTrue
                $text = $script:details[0].Result
                if ($control -eq '4001') { $text | Should -Match '### Configuration backup encryption' }
                else { $text | Should -Match '(?m)^- '; ($text -split '\*\*Assessment scope:\*\*')[0] | Should -Not -Match '<br>|; |\| Item \|' }
            }
        }
        It 'selects every shipped lab control while keeping the core qualifier distinct' {
            $text = [IO.File]::ReadAllText([IO.Path]::GetFullPath("$PSScriptRoot/../../lab/guest/Invoke-NativeAssessment.ps1"))
            $text | Should -Match 'Invoke-VbrAssessment -TestId \$allIds'
            $text | Should -Match 'AllControlMatrix = \$allVerdict.ControlMatrix'
            $text | Should -Match 'Get-MpvbrNativeVerdict -NativeResult \$native -RequiredIds \$required'
        }
    }
}
