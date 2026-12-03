function InvokeVbrAssessmentScopeTests {
    Describe 'Bounded native All and Explicit assessment scopes' {
        BeforeAll {
            foreach ($file in @('00.Foundation','20.Capabilities','25.Inventory','26.AssessmentScope','28.JobDesign','30.Controls','35.Reporting','36.Presentation')) {
                . "$PSScriptRoot/../../../pack/helpers/$file.ps1"
            }
            . "$PSScriptRoot/../ControlScenarios.ps1"
            function Add-MtTestResultDetail { param([switch]$Investigate,[string]$Result) $script:lastResult=[pscustomobject]@{Investigate=$Investigate;Result=$Result} }
            Mock Get-VbrAssessmentEvidence {
                $script:operations.Add($OperationId)
                if (-not $script:scenario.Operations.ContainsKey($OperationId)) { throw 'VBR.UnexpectedFilterScope' }
                # Direct assignment preserves a legitimate empty API array.
                $data = $script:scenario.Operations[$OperationId]
                [pscustomobject]@{Data=$data;Complete=$true;ApiRevision='1.3-rev2';AcquiredAt=$script:scenario.AcquiredAt;CompletedAt=$script:scenario.AcquiredAt}
            }
        }
        BeforeEach {
            $script:scenario=Get-VbrControlScenario 2010 Pass
            $script:scenario.Operations.GetBackupObjects=@([pscustomobject]@{id=$script:scenario.ObjectId;name='Synthetic Agent'})
            $script:operations=[collections.generic.List[string]]::new()
            $script:lastResult=$null
        }
        It 'evaluates a discovered job once and keeps caller policy unmodified' {
            $policy=@{ScopeMode='all'}
            $outcome=Invoke-VbrNativeControl 2010 $policy
            $outcome|Should -BeTrue -Because ($script:lastResult.Result+" operations="+($script:operations -join ','))
            $policy.ContainsKey('ExpectedJobIds')|Should -BeFalse
            @($script:operations|Where-Object{$_ -eq 'GetAllJobs'}).Count|Should -Be 1
            $script:lastResult.Result|Should -Match 'Assessment scope:'
        }
        It 'does not discover in Explicit mode with an empty job axis' {
            (Invoke-VbrNativeControl 2010 @{ScopeMode='Explicit'})|Should -BeNullOrEmpty
            $script:operations|Should -HaveCount 0
        }
        It 'assesses all returned repository state IDs, not only name-list IDs' {
            $script:scenario.Operations.GetAllRepositoriesStates+=@([pscustomobject]@{id='55555555-5555-5555-5555-555555555555';isOnline=$false;isOutOfDate=$false})
            (Invoke-VbrNativeControl 1002 @{ScopeMode='All'})|Should -BeFalse
            $script:lastResult.Result|Should -Match '55555555-5555-5555-5555-555555555555'
        }
        It 'investigates missing and unknown job type without fetching detail' {
            foreach ($type in @($null,'FutureBackup')) {
                $script:scenario.Operations.GetAllJobs[0].type=$type
                (Invoke-VbrNativeControl 2010 @{ScopeMode='All'})|Should -BeNullOrEmpty
                $script:lastResult.Investigate|Should -BeTrue
            }
            @($script:operations|Where-Object{$_ -eq 'GetJob'}).Count|Should -Be 0
        }
        It 'rejects job list/detail type mismatch' {
            $script:scenario.Operations.GetAllJobs[0].type='LinuxAgentBackup'
            (Invoke-VbrNativeControl 2010 @{ScopeMode='All'})|Should -BeNullOrEmpty
            $script:lastResult.Investigate|Should -BeTrue
        }
        It 'evaluates an automatically discovered protected object using per-backup reads' {
            $candidate=Get-VbrAutoObjectScope @($script:scenario.JobId)
            $candidate.ObjectIds|Should -HaveCount 1 -Because "matched=$($candidate.SupportedBackupCount), unassessed=$($candidate.UnassessedBackupIds -join ',')"
            $outcome=Invoke-VbrNativeControl 3001 @{ScopeMode='All'}
            $outcome|Should -BeTrue -Because ($script:lastResult.Result+" operations="+($script:operations -join ','))
            $script:operations|Should -Contain 'GetBackupObjects'
            $script:operations|Should -Not -Contain 'GetAllBackupObjects'
        }
        It 'rejects a 33rd backup before object reads' {
            $script:scenario.Operations.GetAllBackups=@(1..33|ForEach-Object{[pscustomobject]@{id=[guid]::NewGuid().ToString();jobId=$script:scenario.JobId}})
            { Invoke-VbrNativeControl 3001 @{ScopeMode='All'} }|Should -Throw 'VBR.AssessmentError: VBR.CollectionLimit'
            $script:operations|Should -Not -Contain 'GetBackupObjects'
        }
        It 'retains a known stale object failure alongside a missing-backup job investigation' {
            $missingJob='55555555-5555-5555-5555-555555555555'
            $script:scenario.Operations.GetAllJobs+=@([pscustomobject]@{id=$missingJob;type='LinuxAgentBackup';name='Backup not yet created'})
            $script:scenario.Operations.GetBackupObjectRestorePointsWithFiltering[0].creationTime=$script:scenario.AcquiredAt.AddHours(-30).ToString('o')
            $second=Get-VbrControlScenario 2010 Pass
            $second.Operations.GetJob.id=$missingJob;$second.Operations.GetJob.type='LinuxAgentBackup'
            $script:scenario|Add-Member JobsById @{ $script:scenario.JobId=$script:scenario.Operations.GetJob; $missingJob=$second.Operations.GetJob }
            Mock Get-VbrAssessmentEvidence {
                $script:operations.Add($OperationId)
                $data=if($OperationId -eq 'GetJob'){$script:scenario.JobsById[$Parameters.id]}
                    elseif($OperationId -eq 'GetBackupObjects'){$script:scenario.Operations.GetBackupObjects}
                    else{$script:scenario.Operations[$OperationId]}
                [pscustomobject]@{Data=$data;Complete=$true;ApiRevision='1.3-rev2';AcquiredAt=$script:scenario.AcquiredAt;CompletedAt=$script:scenario.AcquiredAt}
            }
            (Invoke-VbrNativeControl 3001 @{ScopeMode='All'})|Should -BeFalse -Because $script:lastResult.Result
            $script:lastResult.Result|Should -Match $missingJob
            $script:lastResult.Result|Should -Match 'Investigate'
        }
        It 'discloses known unsupported jobs without evaluating them' {
            $copy='55555555-5555-5555-5555-555555555555'
            $script:scenario.Operations.GetAllJobs+=@([pscustomobject]@{id=$copy;type='BackupCopy';name='Synthetic copy'})
            (Invoke-VbrNativeControl 2010 @{ScopeMode='All'})|Should -BeTrue
            $script:lastResult.Result|Should -Match $copy
            $script:lastResult.Result|Should -Match 'BackupCopy'
            @($script:operations|Where-Object{$_ -eq 'GetJob'}).Count|Should -Be 1
        }
        It 'excludes disabled jobs from 3002 in All and Explicit modes without fetching their history, but not from 3003' {
            $disabledId='55555555-5555-5555-5555-555555555555'
            $disabled=Get-VbrControlScenario 3002 Fail
            $disabled.Operations.GetJob.id=$disabledId;$disabled.Operations.GetJob.isDisabled=$true
            $disabled.Operations.GetJob.name='Excluded | disabled job'
            $script:scenario.Operations.GetAllJobs+=@([pscustomobject]@{id=$disabledId;type='WindowsAgentBackup';name=$disabled.Operations.GetJob.name})
            $script:scenario|Add-Member JobsById @{$script:scenario.JobId=$script:scenario.Operations.GetJob;$disabledId=$disabled.Operations.GetJob}
            Mock Get-VbrAssessmentEvidence {
                $script:operations.Add($OperationId)
                $data=if($OperationId -eq 'GetJob'){$script:scenario.JobsById[$Parameters.id]}
                    elseif($OperationId -eq 'GetAllSessions' -and $Parameters.jobIdFilter -eq '55555555-5555-5555-5555-555555555555'){@()}
                    else{$script:scenario.Operations[$OperationId]}
                [pscustomobject]@{Data=$data;Complete=$true;ApiRevision='1.3-rev2';AcquiredAt=$script:scenario.AcquiredAt;CompletedAt=$script:scenario.AcquiredAt}
            }
            foreach($policy in @(@{ScopeMode='All'},@{ScopeMode='Explicit';ExpectedJobIds=@($script:scenario.JobId,$disabledId)})){
                $script:operations.Clear()
                (Invoke-VbrNativeControl 3002 $policy)|Should -BeTrue -Because $script:lastResult.Result
                @($script:operations|Where-Object{$_ -eq 'GetAllSessions'}).Count|Should -Be 1
                $script:lastResult.Result|Should -Match 'selected: 1; excluded: 1'
                $script:lastResult.Result|Should -Match 'Excluded disabled job:.*Excluded \\?\| disabled job'
                $script:lastResult.Result|Should -Match $disabledId
            }
            (Invoke-VbrNativeControl 3003 @{ScopeMode='Explicit';ExpectedJobIds=@($script:scenario.JobId,$disabledId)})|Should -BeNullOrEmpty
            @($script:operations|Where-Object{$_ -eq 'GetAllSessions'}).Count|Should -Be 3
        }
        It 'investigates all-disabled 3002 scope without requesting backup history' {
            $script:scenario.Operations.GetJob.isDisabled=$true
            foreach($policy in @(@{ScopeMode='All'},@{ScopeMode='Explicit';ExpectedJobIds=@($script:scenario.JobId)})){
                $script:operations.Clear()
                (Invoke-VbrNativeControl 3002 $policy)|Should -BeNullOrEmpty
                $script:lastResult.Result|Should -Match 'selected: 0; excluded: 1'
                $script:lastResult.Result|Should -Match 'No verified enabled'
                $script:operations|Should -Not -Contain 'GetAllSessions'
            }
        }
        It 'does not assume missing enablement is enabled or fetch its 3002 result' {
            $script:scenario.Operations.GetJob.PSObject.Properties.Remove('isDisabled')
            (Invoke-VbrNativeControl 3002 @{ScopeMode='All'})|Should -BeNullOrEmpty
            $script:lastResult.Result|Should -Match 'Job enabled: _Not verifiable_'
            $script:lastResult.Result|Should -Match 'selected: 1; excluded: 0'
            $script:operations|Should -Not -Contain 'GetAllSessions'
        }
        It 'keeps known 3002 failure dominant over a second job with unknown enablement' {
            $secondId='55555555-5555-5555-5555-555555555555'
            $unknown=Get-VbrControlScenario 3002 Pass
            $unknown.Operations.GetJob.id=$secondId;$unknown.Operations.GetJob.PSObject.Properties.Remove('isDisabled')
            $script:scenario.Operations.GetAllJobs+=@([pscustomobject]@{id=$secondId;type='WindowsAgentBackup';name='Unknown enablement'})
            $script:scenario|Add-Member JobsById @{$script:scenario.JobId=$script:scenario.Operations.GetJob;$secondId=$unknown.Operations.GetJob}
            $script:scenario.Operations.GetAllSessions[0].result.result='Failed'
            Mock Get-VbrAssessmentEvidence {
                $script:operations.Add($OperationId)
                $data=if($OperationId -eq 'GetJob'){$script:scenario.JobsById[$Parameters.id]}else{$script:scenario.Operations[$OperationId]}
                [pscustomobject]@{Data=$data;Complete=$true;ApiRevision='1.3-rev2';AcquiredAt=$script:scenario.AcquiredAt;CompletedAt=$script:scenario.AcquiredAt}
            }
            (Invoke-VbrNativeControl 3002 @{ScopeMode='All'})|Should -BeFalse -Because $script:lastResult.Result
            $script:lastResult.Result|Should -Match '❌ Failed'
            $script:lastResult.Result|Should -Match '🔎 Investigate'
            @($script:operations|Where-Object{$_ -eq 'GetAllSessions'}).Count|Should -Be 1
        }
        It 'derives only qualifying jobs for explicit object IDs without penalizing unrelated backups' {
            $otherJob='55555555-5555-5555-5555-555555555555'
            $otherBackup='66666666-6666-6666-6666-666666666666'
            $otherObject='77777777-7777-7777-7777-777777777777'
            $script:scenario.Operations.GetAllBackups+=@([pscustomobject]@{id=$otherBackup;jobId=$otherJob})
            $script:scenario.Operations.GetAllJobs+=@([pscustomobject]@{id=$otherJob;type='LinuxAgentBackup';name='Other job'})
            $other=Get-VbrControlScenario 2010 Pass
            $other.Operations.GetJob.id=$otherJob;$other.Operations.GetJob.type='LinuxAgentBackup'
            $script:scenario|Add-Member JobsById @{$script:scenario.JobId=$script:scenario.Operations.GetJob;$otherJob=$other.Operations.GetJob}
            $script:scenario|Add-Member ObjectsByBackup @{$script:scenario.Operations.GetAllBackups[0].id=@([pscustomobject]@{id=$script:scenario.ObjectId;name='Agent'});$otherBackup=@([pscustomobject]@{id=$otherObject;name='Unrelated'})}
            Mock Get-VbrAssessmentEvidence {
                $script:operations.Add($OperationId)
                $data=if($OperationId -eq 'GetJob'){$script:scenario.JobsById[$Parameters.id]}
                    elseif($OperationId -eq 'GetBackupObjects'){$script:scenario.ObjectsByBackup[$Parameters.id]}
                    else{$script:scenario.Operations[$OperationId]}
                [pscustomobject]@{Data=$data;Complete=$true;ApiRevision='1.3-rev2';AcquiredAt=$script:scenario.AcquiredAt;CompletedAt=$script:scenario.AcquiredAt}
            }
            (Invoke-VbrNativeControl 3001 @{ScopeMode='All';ExpectedProtectedObjectIds=@($script:scenario.ObjectId)})|Should -BeTrue -Because $script:lastResult.Result
            @($script:operations|Where-Object{$_ -eq 'GetJob'}).Count|Should -Be 1
        }
        It 'merges the same Agent object across backups while suppressing conflicting display names' {
            $secondBackup='66666666-6666-6666-6666-666666666666'
            $script:scenario.Operations.GetAllBackups+=@([pscustomobject]@{id=$secondBackup;jobId=$script:scenario.JobId})
            $firstBackup=$script:scenario.Operations.GetAllBackups[0].id
            $script:scenario|Add-Member ObjectsByBackup @{$firstBackup=@([pscustomobject]@{id=$script:scenario.ObjectId;name='Name A'});$secondBackup=@([pscustomobject]@{id=$script:scenario.ObjectId;name='Name B'})}
            Mock Get-VbrAssessmentEvidence {
                $script:operations.Add($OperationId)
                $data=if($OperationId -eq 'GetBackupObjects'){$script:scenario.ObjectsByBackup[$Parameters.id]}else{$script:scenario.Operations[$OperationId]}
                [pscustomobject]@{Data=$data;Complete=$true;ApiRevision='1.3-rev2';AcquiredAt=$script:scenario.AcquiredAt;CompletedAt=$script:scenario.AcquiredAt}
            }
            $scope=Get-VbrAutoObjectScope @($script:scenario.JobId)
            $scope.ObjectIds|Should -HaveCount 1
            $scope.SupportedBackupCount|Should -Be 2
            $scope.Names.ContainsKey($script:scenario.ObjectId)|Should -BeFalse
        }
        It 'does not convert intentionally excluded visible-job backups into unknown coverage' {
            $otherJob='55555555-5555-5555-5555-555555555555'
            $otherBackup='66666666-6666-6666-6666-666666666666'
            $script:scenario.Operations.GetAllJobs+=@([pscustomobject]@{id=$otherJob;type='BackupCopy';name='Out-of-scope copy'})
            $script:scenario.Operations.GetAllBackups+=@([pscustomobject]@{id=$otherBackup;jobId=$otherJob})
            (Invoke-VbrNativeControl 3001 @{ScopeMode='All';ExpectedJobIds=@($script:scenario.JobId)})|Should -BeTrue -Because $script:lastResult.Result
            $script:lastResult.Result|Should -Match $otherBackup
            $script:lastResult.Result|Should -Match 'Out-of-scope backup:'
            $script:lastResult.Result|Should -Not -Match 'scope unknown'
            $script:operations|Should -Not -Contain 'GetAllBackupObjects'
        }
        It 'investigates genuinely orphaned backups without silently dropping them' {
            $orphan='66666666-6666-6666-6666-666666666666'
            $script:scenario.Operations.GetAllBackups+=@([pscustomobject]@{id=$orphan;jobId='55555555-5555-5555-5555-555555555555'})
            (Invoke-VbrNativeControl 3001 @{ScopeMode='All'})|Should -BeNullOrEmpty
            $script:lastResult.Result|Should -Match $orphan
            $script:lastResult.Result|Should -Match 'Unresolved backup:'
            $script:lastResult.Result|Should -Match 'scope unknown'
            $script:lastResult.Investigate|Should -BeTrue
        }
        It 'does not demand backup history from unrelated jobs for explicitly selected objects' {
            $unrelated='55555555-5555-5555-5555-555555555555'
            $script:scenario.Operations.GetAllJobs+=@([pscustomobject]@{id=$unrelated;type='LinuxAgentBackup';name='Unrelated never-run job'})
            (Invoke-VbrNativeControl 3001 @{ScopeMode='All';ExpectedProtectedObjectIds=@($script:scenario.ObjectId)})|Should -BeTrue -Because $script:lastResult.Result
            @($script:operations|Where-Object{$_ -eq 'GetJob'}).Count|Should -Be 1
        }
        It 'rejects an explicitly declared object not found in bounded membership discovery' {
            (Invoke-VbrNativeControl 3001 @{ScopeMode='All';ExpectedProtectedObjectIds=@('55555555-5555-5555-5555-555555555555')})|Should -BeNullOrEmpty
            $script:operations|Should -Not -Contain 'GetBackupObjectRestorePointsWithFiltering'
        }
        It 'rejects over-limit job and object scope rather than evaluating a truncated subset' {
            $records=@(1..1001|ForEach-Object{[pscustomobject]@{id=[guid]::NewGuid().ToString()}})
            {Get-VbrScopeIds $records}|Should -Throw 'VBR.CollectionLimit'
            $script:scenario.Operations.GetBackupObjects=@(1..101|ForEach-Object{[pscustomobject]@{id=[guid]::NewGuid().ToString();name='Object'}})
            {Invoke-VbrNativeControl 3001 @{ScopeMode='All'}}|Should -Throw 'VBR.AssessmentError: VBR.CollectionLimit'
        }
        It 'rejects combined session-record overflow before retaining the history' {
            $script:scenario.Operations.GetAllSessions=[object[]]::new(100001)
            $record=[pscustomobject]@{jobId=$script:scenario.JobId}
            for($i=0;$i -lt 100001;$i++){$script:scenario.Operations.GetAllSessions[$i]=$record}
            {Invoke-VbrNativeControl 3002 @{ScopeMode='All'}}|Should -Throw 'VBR.AssessmentError: VBR.CollectionLimit'
        }
        It 'rejects session byte-limit overflow before evaluation' {
            $script:scenario.Operations.GetAllSessions=@([pscustomobject]@{jobId=$script:scenario.JobId})
            Mock Get-VbrAssessmentEvidence {
                $script:operations.Add($OperationId)
                $data=$script:scenario.Operations[$OperationId]
                [pscustomobject]@{Data=$data;Complete=$true;ApiRevision='1.3-rev2';AcquiredAt=$script:scenario.AcquiredAt;CompletedAt=$script:scenario.AcquiredAt;ResponseBytes=33554433}
            }
            { Invoke-VbrNativeControl 3002 @{ScopeMode='All'} }|Should -Throw 'VBR.AssessmentError: VBR.CollectionLimit'
        }
        It 'reports an empty automatic repository universe as invisible rather than undeclared' {
            $script:scenario.Operations.GetAllRepositoriesStates=@()
            (Invoke-VbrNativeControl 1002 @{ScopeMode='All'})|Should -BeNullOrEmpty
            $script:lastResult.Result|Should -Match 'No repository state records are visible'
        }
        It 'does not inherit a caller object-scope variable in Explicit mode' {
            $objectScope=[pscustomobject]@{Backups=[pscustomobject]@{Data=@()};MissingBackupJobIds=@('bad')}
            $policy=@{ScopeMode='Explicit';ExpectedJobIds=@($script:scenario.JobId);ExpectedProtectedObjectIds=@($script:scenario.ObjectId)}
            (Invoke-VbrNativeControl 3001 $policy)|Should -BeTrue -Because $script:lastResult.Result
        }
        It 'does not collect for unconfigured opt-ins even in All mode' {
            foreach ($control in @('2014','2015','2016')) {
                (Invoke-VbrNativeControl $control @{ScopeMode='All'})|Should -BeNullOrEmpty
            }
            $script:operations|Should -HaveCount 0
        }
        It 'validates service-class JSON before discovering All, then assesses the declared universe' {
            (Invoke-VbrNativeControl 2015 @{ScopeMode='All';ServiceClassPolicyJson='{"Classes":[]}'})|Should -BeNullOrEmpty
            $script:operations|Should -HaveCount 0
            $script:scenario=Get-VbrControlScenario 2015 Pass
            $script:scenario|Add-Member -NotePropertyName SecondJobId -NotePropertyValue '99999999-9999-9999-9999-999999999999'
            Mock Get-VbrAssessmentEvidence {
                $script:operations.Add($OperationId)
                $data=if($OperationId -eq 'GetJob'){$script:scenario.JobsById[$Parameters.id]}else{$script:scenario.Operations[$OperationId]}
                [pscustomobject]@{Data=$data;Complete=$true;ApiRevision='1.3-rev2';AcquiredAt=$script:scenario.AcquiredAt;CompletedAt=$script:scenario.AcquiredAt}
            }
            (Invoke-VbrNativeControl 2015 @{ScopeMode='All';ServiceClassPolicyJson=$script:scenario.Policy.ServiceClassPolicyJson})|Should -BeTrue -Because $script:lastResult.Result
            @($script:operations|Where-Object{$_ -eq 'GetAllJobs'}).Count|Should -Be 1
        }
        It 'auto-selects both hypervisor families for generic Tags but only VMware for legacy Tags' {
            $script:scenario=Get-VbrControlScenario 2014 Pass
            $hyperId='55555555-5555-5555-5555-555555555555'
            $hyper=Get-VbrControlScenario 2014 Pass
            $hyper.Operations.GetJob.id=$hyperId;$hyper.Operations.GetJob.type='HyperVBackup'
            $hyper.Operations.GetJob.virtualMachines.includes[0].platform='HyperV'
            $script:scenario.Operations.GetAllJobs+=@([pscustomobject]@{id=$hyperId;type='HyperVBackup';name='Hyper-V'})
            $script:scenario|Add-Member JobsById @{$script:scenario.JobId=$script:scenario.Operations.GetJob;$hyperId=$hyper.Operations.GetJob}
            Mock Get-VbrAssessmentEvidence {
                $script:operations.Add($OperationId)
                $data=if($OperationId -eq 'GetJob'){$script:scenario.JobsById[$Parameters.id]}else{$script:scenario.Operations[$OperationId]}
                [pscustomobject]@{Data=$data;Complete=$true;ApiRevision='1.3-rev2';AcquiredAt=$script:scenario.AcquiredAt;CompletedAt=$script:scenario.AcquiredAt}
            }
            (Invoke-VbrNativeControl 2014 @{ScopeMode='All';PreferredHypervisorAssignment='Tags'})|Should -BeTrue -Because $script:lastResult.Result
            @($script:operations|Where-Object{$_ -eq 'GetJob'}).Count|Should -Be 2
            $script:operations.Clear()
            (Invoke-VbrNativeControl 2014 @{ScopeMode='All';PreferredVmwareAssignment='Tags'})|Should -BeTrue -Because $script:lastResult.Result
            @($script:operations|Where-Object{$_ -eq 'GetJob'}).Count|Should -Be 1
            $script:lastResult.Result|Should -Match $hyperId
        }
    }
    Describe 'Real evidence collection budget' {
        BeforeAll {
            . "$PSScriptRoot/../../../pack/helpers/00.Foundation.ps1"
            . "$PSScriptRoot/../../../pack/helpers/20.Capabilities.ps1"
            . "$PSScriptRoot/../../../pack/helpers/10.Transport.ps1"
            . "$PSScriptRoot/../../../pack/helpers/30.Controls.ps1"
            Mock Invoke-VbrRestRequest { [pscustomobject]@{Data=@();Complete=$true;ApiRevision='1.3-rev2';AcquiredAt=[DateTimeOffset]::UtcNow;CompletedAt=[DateTimeOffset]::UtcNow} }
        }
        It 'accepts exactly 256 operations and blocks the 257th without another read' {
            $cancel=[Threading.CancellationTokenSource]::new()
            $script:VbrControlBudget=@{Calls=255;Deadline=[DateTimeOffset]::UtcNow.AddMinutes(5);Cancellation=$cancel}
            try {
                $null=Get-VbrAssessmentEvidence GetAllJobs
                { Get-VbrAssessmentEvidence GetAllJobs }|Should -Throw 'VBR.CollectionLimit'
                Should -Invoke Invoke-VbrRestRequest -Times 1 -Exactly
            } finally { $script:VbrControlBudget=$null;$cancel.Dispose() }
        }
        It 'rejects an expired deadline before transport' {
            $script:VbrControlBudget=@{Calls=0;Deadline=[DateTimeOffset]::UtcNow.AddSeconds(-1)}
            try { { Get-VbrAssessmentEvidence GetAllJobs }|Should -Throw 'VBR.ControlDeadlineExceeded'
                Should -Invoke Invoke-VbrRestRequest -Times 0 -Exactly
            } finally { $script:VbrControlBudget=$null }
        }
    }
}
