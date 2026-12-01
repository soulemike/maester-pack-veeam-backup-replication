function InvokeVbrJobDesignTests {
    Describe 'Opt-in VMware inclusion and explicit service classes' {
        BeforeAll {
            . "$PSScriptRoot/../../../pack/helpers/00.Foundation.ps1"
            . "$PSScriptRoot/../../../pack/helpers/20.Capabilities.ps1"
            . "$PSScriptRoot/../../../pack/helpers/28.JobDesign.ps1"
            . "$PSScriptRoot/../../../pack/helpers/30.Controls.ps1"
            . "$PSScriptRoot/../../../pack/helpers/35.Reporting.ps1"
            . "$PSScriptRoot/../../../pack/helpers/36.Presentation.ps1"
            . "$PSScriptRoot/../ControlScenarios.ps1"
            $script:id = '11111111-1111-1111-1111-111111111111'
            $script:id2 = '99999999-9999-9999-9999-999999999999'
            function Get-DesignJob { param($Case) ConvertTo-VbrJobCapability $Case.Operations.GetJob $Case.AcquiredAt }
        }
        It 'recognizes only documented Tag and treats Multitag as unknown' {
            $case = Get-VbrControlScenario 2014 Pass
            (Test-VbrVmwareTagPreference @((Get-DesignJob $case)) @($id) Tags).Status | Should -Be 'Pass'
            $case.Operations.GetJob.virtualMachines.includes[0].type = 'Multitag'
            (Test-VbrVmwareTagPreference @((Get-DesignJob $case)) @($id) Tags).Status | Should -Be 'Investigate'
        }
        It 'keeps a known explicit VM failure despite an unknown selector' {
            $case = Get-VbrControlScenario 2014 Pass
            $case.Operations.GetJob.virtualMachines.includes += [pscustomobject]@{platform='VSphere';type='VirtualMachine';name='vm';hostName='vcenter';objectId='vm-42'}
            $case.Operations.GetJob.virtualMachines.includes += [pscustomobject]@{platform='VSphere';type='Multitag';name='unresolved';hostName='vcenter';objectId='tag-55'}
            $job = Get-DesignJob $case
            $job.VmwareSelection.ExplicitCount | Should -Be 1
            (Test-VbrVmwareTagPreference @($job) @($id) Tags).Status | Should -Be 'Fail'
        }
        It 'allows known containers with Tags but not as substitutes for Tags' {
            $case = Get-VbrControlScenario 2014 Pass
            $case.Operations.GetJob.virtualMachines.includes += [pscustomobject]@{platform='VSphere';type='Cluster';name='Cluster';hostName='vcenter';objectId='domain-c1'}
            (Test-VbrVmwareTagPreference @((Get-DesignJob $case)) @($id) Tags).Status | Should -Be 'Pass'
            $case.Operations.GetJob.virtualMachines.includes = @($case.Operations.GetJob.virtualMachines.includes[1])
            (Test-VbrVmwareTagPreference @((Get-DesignJob $case)) @($id) Tags).Status | Should -Be 'Fail'
        }
        It 'rejects malformed identity, scalar and oversized selector arrays without publishing raw selector text' {
            $case = Get-VbrControlScenario 2014 Pass
            $case.Operations.GetJob.virtualMachines.includes[0].objectId = ''
            (Test-VbrVmwareTagPreference @((Get-DesignJob $case)) @($id) Tags).Status | Should -Be 'Investigate'
            $case.Operations.GetJob.virtualMachines.includes = 'malformed-secret-selector'
            $malformed = Test-VbrVmwareTagPreference @((Get-DesignJob $case)) @($id) Tags
            $malformed.Status | Should -Be 'Investigate'
            $malformed.Measured[0].TagCount | Should -BeNullOrEmpty
            $malformed.Measured[0].UnknownCount | Should -BeNullOrEmpty
            $case.Operations.GetJob.virtualMachines.includes = [object[]]::new(1001)
            $v = Test-VbrVmwareTagPreference @((Get-DesignJob $case)) @($id) Tags
            $v.Status | Should -Be 'Investigate'
            $v | Add-Member Control '2014'
            (ConvertTo-VbrReadableFinding $v) | Should -Not -Match 'malformed-secret-selector|vm-42|vcenter'
        }
        It 'marks non-VMware expected jobs unresolved rather than green or silently skipped' {
            $case = Get-VbrControlScenario 2014 Pass
            $case.Operations.GetJob.type = 'WindowsAgentBackup'
            $v = Test-VbrVmwareTagPreference @((Get-DesignJob $case)) @($id) Tags
            $v.Status | Should -Be 'Investigate'
            $v.Measured[0].NotApplicableReason | Should -Be 'Not a hypervisor backup job.'
        }
        It 'ignores typed optional selector metadata without publishing it' {
            $case = Get-VbrControlScenario 2014 Pass
            $case.Operations.GetJob.virtualMachines.includes[0] | Add-Member metadata @(@{key='untrusted';value='SENTINEL_METADATA'})
            $case.Operations.GetJob.virtualMachines.includes[0] | Add-Member aclInfo @{details='SENTINEL_ACL'}
            $v = Test-VbrVmwareTagPreference @((Get-DesignJob $case)) @($id) Tags
            $v.Status | Should -Be 'Pass'
            ($v | ConvertTo-Json -Depth 8) | Should -Not -Match 'SENTINEL'
        }
        It 'treats null optional selector context as absent without weakening required identity fields' {
            $case = Get-VbrControlScenario 2014 Pass
            foreach ($field in @('metadata','aclInfo','size','urn','powerState')) {
                $case.Operations.GetJob.virtualMachines.includes[0] | Add-Member $field $null
            }
            (Test-VbrVmwareTagPreference @((Get-DesignJob $case)) @($id) Tags).Status | Should -Be 'Pass'
            $case.Operations.GetJob.virtualMachines.excludes = $null
            $withoutExclusions = Test-VbrVmwareTagPreference @((Get-DesignJob $case)) @($id) Tags
            $withoutExclusions.Status | Should -Be 'Pass'
            $withoutExclusions.Measured[0].ExcludedVmCount | Should -BeNullOrEmpty
            $case.Operations.GetJob.virtualMachines.includes[0].objectId = $null
            (Test-VbrVmwareTagPreference @((Get-DesignJob $case)) @($id) Tags).Status | Should -Be 'Investigate'
        }
        It 'renders unconfigured design policy as unassessed rather than an empty compliance table' {
            $v = Test-VbrVmwareTagPreference @() @($id) Unconfigured
            $v | Add-Member Control '2014'
            $v | Add-Member Policy @{PreferredVmwareAssignment='Unconfigured'}
            $text = ConvertTo-VbrReadableFinding $v
            $text | Should -Match '(?m)^\*\*Current state\*\*$'
            $text | Should -Match 'Not assessed'
            $text | Should -Match 'Not configured'
            $text | Should -Not -Match '\| Job \|'
        }
        It 'requires exact class assignments and distinct canonical requirements' {
            $case = Get-VbrControlScenario 2015 Pass
            $good = Get-VbrServiceClassPolicy $case.Policy.ServiceClassPolicyJson $case.Policy.ExpectedJobIds
            $good.Verdict | Should -BeNullOrEmpty
            $good.Classes | Should -HaveCount 2
            $json = $case.Policy.ServiceClassPolicyJson | ConvertFrom-Json -AsHashtable
            $json.Classes[1].MinimumRetentionDays = 14
            $json.Classes[1].RequiredJobBackupDays = @('Sunday','Monday','Tuesday','Wednesday','Thursday','Friday','Saturday')
            (Get-VbrServiceClassPolicy ($json | ConvertTo-Json -Depth 8 -Compress) $case.Policy.ExpectedJobIds).Verdict.Status | Should -Be 'Investigate'
            $json.Classes[1].MinimumRetentionDays = 7
            $json.Classes[1].JobIds = @($id)
            (Get-VbrServiceClassPolicy ($json | ConvertTo-Json -Depth 8 -Compress) $case.Policy.ExpectedJobIds).Verdict.Status | Should -Be 'Investigate'
            $json.Classes[1].JobIds = @($id2)
            $json.Classes[1].Name = 'priority'
            (Get-VbrServiceClassPolicy ($json | ConvertTo-Json -Depth 8 -Compress) $case.Policy.ExpectedJobIds).Verdict.Status | Should -Be 'Investigate'
        }
        It 'rejects malformed, extra-field, empty and duplicate-key JSON without collecting' {
            $case = Get-VbrControlScenario 2015 Pass
            foreach ($json in @('', '{}', '{"Classes":[],"Other":42}', '{"Classes":[],"Classes":[]}',
                $case.Policy.ServiceClassPolicyJson.Replace('Classes','classes'), ('x'*32769), ('['*9 + '0' + ']'*9))) {
                (Get-VbrServiceClassPolicy $json $case.Policy.ExpectedJobIds).Verdict.Status | Should -Be 'Investigate'
            }
        }
        It 'rejects trailing-newline labels and nested weekday arrays as malformed policy' {
            $case = Get-VbrControlScenario 2015 Pass
            foreach ($name in @("Priority`n", 'Priority ')) {
                $json = $case.Policy.ServiceClassPolicyJson | ConvertFrom-Json -AsHashtable
                $json.Classes[0].Name = $name
                (Get-VbrServiceClassPolicy ($json | ConvertTo-Json -Depth 8 -Compress) $case.Policy.ExpectedJobIds).Verdict.Status | Should -Be 'Investigate'
                (Format-VbrClassName $name) | Should -Be '_Not verifiable_'
            }
            $json = $case.Policy.ServiceClassPolicyJson | ConvertFrom-Json -AsHashtable
            $json.Classes[0].RequiredJobBackupDays = @(,@('Monday'))
            (Get-VbrServiceClassPolicy ($json | ConvertTo-Json -Depth 8 -Compress) $case.Policy.ExpectedJobIds).Verdict.Status | Should -Be 'Investigate'
        }
        It 'compares class-specific days and schedule with failure ahead of unknown units' {
            $case = Get-VbrControlScenario 2015 Pass
            $policy = Get-VbrServiceClassPolicy $case.Policy.ServiceClassPolicyJson $case.Policy.ExpectedJobIds
            $jobs = @($case.Policy.ExpectedJobIds | ForEach-Object { ConvertTo-VbrJobCapability $case.JobsById[$_] $case.AcquiredAt })
            (Test-VbrServiceClasses $jobs $case.Policy.ExpectedJobIds $policy).Status | Should -Be 'Pass'
            $case.JobsById[$id2].schedule.daily.dailyKind = 'SelectedDays'
            $case.JobsById[$id2].schedule.daily | Add-Member days @('Wednesday','Friday','Monday')
            $jobs = @($case.Policy.ExpectedJobIds | ForEach-Object { ConvertTo-VbrJobCapability $case.JobsById[$_] $case.AcquiredAt })
            (Test-VbrServiceClasses $jobs $case.Policy.ExpectedJobIds $policy).Status | Should -Be 'Pass'
            $case.JobsById[$id].storage.retentionPolicy.type = 'RestorePoints'
            $case.JobsById[$id2].schedule.runAutomatically = $false
            $jobs = @($case.Policy.ExpectedJobIds | ForEach-Object { ConvertTo-VbrJobCapability $case.JobsById[$_] $case.AcquiredAt })
            $v = Test-VbrServiceClasses $jobs $case.Policy.ExpectedJobIds $policy
            $v.Status | Should -Be 'Fail'
            $v.Measured[0].ItemStatus | Should -Be 'Investigate'
            $v.Measured[1].ItemStatus | Should -Be 'Fail'
        }
        It 'does not qualify an unknown job model through apparently failing common fields' {
            $case = Get-VbrControlScenario 2015 Pass
            $policy = Get-VbrServiceClassPolicy $case.Policy.ServiceClassPolicyJson $case.Policy.ExpectedJobIds
            $case.JobsById[$id].type = 'FutureUnknownJobModel'
            $case.JobsById[$id].storage.retentionPolicy.quantity = 1
            $jobs = @($case.Policy.ExpectedJobIds | ForEach-Object { ConvertTo-VbrJobCapability $case.JobsById[$_] $case.AcquiredAt })
            $v = Test-VbrServiceClasses $jobs $case.Policy.ExpectedJobIds $policy
            $v.Status | Should -Be 'Investigate'
            $v.Measured[0].ItemStatus | Should -Be 'Investigate'
        }
        It 'accepts schema-qualified Hyper-V SCVMM Tag and rejects unknown and cross-platform selectors' {
            $case = Get-VbrControlScenario 2014 Pass
            $raw = $case.Operations.GetJob
            $raw.type = 'HyperVBackup'
            $raw.virtualMachines.includes = @([pscustomobject]@{platform='HyperV';type='Tag';name='SCVMM tag';hostName='scvmm';objectId='tag-1';parentObjectId=$null})
            $job = ConvertTo-VbrJobCapability $raw $case.AcquiredAt
            (Test-VbrHypervisorTagPreference @($job) @($id) Tags).Status | Should -Be 'Pass'
            (Test-VbrVmwareTagPreference @($job) @($id) Tags).Status | Should -Be 'Investigate'
            $raw.virtualMachines.includes += [pscustomobject]@{platform='HyperV';type='Host';name='Host';hostName='scvmm';objectId='host-1'}
            (Test-VbrHypervisorTagPreference @((ConvertTo-VbrJobCapability $raw $case.AcquiredAt)) @($id) Tags).Status | Should -Be 'Pass'
            $raw.virtualMachines.includes[1].objectId = $null
            (Test-VbrHypervisorTagPreference @((ConvertTo-VbrJobCapability $raw $case.AcquiredAt)) @($id) Tags).Status | Should -Be 'Investigate'
            $raw.virtualMachines.includes[1].objectId = 'host-1'
            $raw.virtualMachines.includes[1].platform = 'VSphere'
            (Test-VbrHypervisorTagPreference @((ConvertTo-VbrJobCapability $raw $case.AcquiredAt)) @($id) Tags).Status | Should -Be 'Investigate'
            $raw.virtualMachines.includes[1].platform = 'HyperV'
            $raw.virtualMachines.includes[1].type = 'VirtualMachine'
            (Test-VbrHypervisorTagPreference @((ConvertTo-VbrJobCapability $raw $case.AcquiredAt)) @($id) Tags).Status | Should -Be 'Fail'
        }
        It 'matches the pinned Hyper-V selector contract without assuming host IDs are optional' {
            $contract=Get-Content "$PSScriptRoot/../fixtures/tag-selector-contract.json" -Raw|ConvertFrom-Json
            $contract.ApiRevision|Should -Be '1.3-rev2'
            $model=@($contract.Models|Where-Object Platform -EQ HyperV)[0]
            $model.RequiredFields|Should -Contain 'objectId'
            $model.TagType|Should -Be 'Tag'
            foreach($type in $model.SelectorTypes){
                $case=Get-VbrControlScenario 2014 Pass
                $case.Operations.GetJob.type='HyperVBackup'
                $case.Operations.GetJob.virtualMachines.includes=@(
                    @{platform='HyperV';type='Tag';name='Tag';hostName='scvmm';objectId='tag-1'},
                    @{platform='HyperV';type=$type;name='Selected object';hostName='scvmm';objectId='object-1'})
                $v=Test-VbrHypervisorTagPreference @((Get-DesignJob $case)) @($id) Tags
                $v.Status|Should -Be $(if($type -ceq 'VirtualMachine'){'Fail'}else{'Pass'})
            }
        }
        It 'checks configured catch-all state across the four qualified job families' {
            foreach($fixture in @('agent-windows','agent-linux','vmware','hyperv')){
                $raw=Get-Content "$PSScriptRoot/../fixtures/$fixture.json" -Raw|ConvertFrom-Json
                $job=ConvertTo-VbrJobCapability $raw ([DateTimeOffset]::UtcNow)
                (Test-VbrCatchAllJob $job).Status|Should -Be 'Pass'
            }
        }
        It 'distinguishes unknown state from known automatic-schedule and weekday failures' {
            $case=Get-VbrControlScenario 2016 Pass
            $case.Operations.GetJob.isDisabled=$null
            (Test-VbrCatchAllJob (Get-DesignJob $case)).Status|Should -Be 'Investigate'
            $case.Operations.GetJob.schedule.runAutomatically=$false
            (Test-VbrCatchAllJob (Get-DesignJob $case)).Status|Should -Be 'Fail'
            $case=Get-VbrControlScenario 2016 Pass
            $case.Operations.GetJob.schedule.daily.dailyKind='WeekDays'
            (Test-VbrCatchAllJob (Get-DesignJob $case)).Status|Should -Be 'Fail'
            (Test-VbrCatchAllJob (Get-DesignJob $case) -RequiredJobBackupDays @('Monday','Tuesday','Wednesday','Thursday','Friday')).Status|Should -Be 'Pass'
            (Test-VbrCatchAllJob (Get-DesignJob $case) -MinimumRetentionDays 0).Status|Should -Be 'Investigate'
        }
        It 'keeps designated catch-all policy independent of global expected scope and reports known failures first' {
            $case = Get-VbrControlScenario 2016 Pass
            $job = Get-DesignJob $case
            (Test-VbrCatchAllJob $job).Status | Should -Be 'Pass'
            $case.Operations.GetJob.storage.retentionPolicy.type = 'RestorePoints'
            (Test-VbrCatchAllJob (Get-DesignJob $case)).Status | Should -Be 'Investigate'
            $case.Operations.GetJob.isDisabled = $true
            (Test-VbrCatchAllJob (Get-DesignJob $case)).Status | Should -Be 'Fail'
            $case.Operations.GetJob.type = 'UnknownModel'
            (Test-VbrCatchAllJob (Get-DesignJob $case)).Status | Should -Be 'Investigate'
        }
    }
}
