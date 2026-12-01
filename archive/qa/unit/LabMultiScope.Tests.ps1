function InvokeVbrLabMultiScopeTests {
    Describe 'Multi-scope guest guardrails (offline)' {
        BeforeAll {
            . "$PSScriptRoot/../../lab/guest/Seed-Vbr.ps1"
            . "$PSScriptRoot/../../lab/guest/Seed-MultiScope.ps1"
            . "$PSScriptRoot/../../lab/guest/Invoke-NativeAssessment.ps1"
            $script:run='11111111-1111-1111-1111-111111111111'
            function Get-Content { [CmdletBinding()]param([Parameter(Position=0)]$LiteralPath,[switch]$Raw,[int]$TotalCount) [IO.File]::ReadAllText($LiteralPath) }
        }
        It 'rejects parent folders, wildcard paths, and mismatched machine source paths' {
            { Assert-MpvbrMultiSource -Actual 'C:\mpvbr-multi-data' -Expected 'C:\mpvbr-multi-data\Agent' } | Should -Throw 'Lab.MultiSourceScopeMismatch'
            { Assert-MpvbrMultiSource -Actual 'C:\mpvbr-multi-data\Agent\*' -Expected 'C:\mpvbr-multi-data\Agent' } | Should -Throw 'Lab.MultiSourceScopeMismatch'
            { Assert-MpvbrMultiSource -Actual 'C:\mpvbr-multi-data\Vbr' -Expected 'C:\mpvbr-multi-data\Agent' } | Should -Throw 'Lab.MultiSourceScopeMismatch'
            { Assert-MpvbrMultiSource -Actual 'C:\mpvbr-multi-data\Agent' -Expected 'C:\mpvbr-multi-data\Agent' } | Should -Not -Throw
        }
        It 'rejects unknown or noninteger validation-only overrides' {
            { Get-MpvbrNativeThresholdOverrides @{MinimumRetentionDays=21} } | Should -Not -Throw
            { Get-MpvbrNativeThresholdOverrides @{MinimumFreeSpaceGB=40} } | Should -Not -Throw
            { Get-MpvbrNativeThresholdOverrides @{MinimumRestorePoints=21} } | Should -Throw 'Lab.InvalidThresholdOverride'
            { Get-MpvbrNativeThresholdOverrides @{MinimumRetentionDays='21'} } | Should -Throw 'Lab.InvalidThresholdOverride'
            { Get-MpvbrNativeThresholdOverrides @{MinimumRetentionDays=0} } | Should -Throw 'Lab.InvalidThresholdOverride'
            { Get-MpvbrNativeThresholdOverrides @{MinimumFreeSpaceGB=100001} } | Should -Throw 'Lab.InvalidThresholdOverride'
        }
        It 'requires explicitly false driver, reboot, and upgrade settings' {
            $options=[pscustomobject]@{InstallAgent=$true;InstallDriver=$false;RebootIfRequired=$false;UpgradeAutomatically=$false}
            { Assert-MpvbrMultiDeploymentOptions $options } | Should -Not -Throw
            $options.RebootIfRequired=$true
            { Assert-MpvbrMultiDeploymentOptions $options } | Should -Throw 'Lab.MultiDeploymentOptionsUnsafe'
            $options.RebootIfRequired=$false
            $options.PSObject.Properties.Remove('InstallDriver')
            { Assert-MpvbrMultiDeploymentOptions $options } | Should -Throw
        }
        It 'accepts only finite whole-number license counts with at least one available instance' {
            (Get-MpvbrMultiLicenseCapacity ([pscustomobject]@{UsedInstancesNumber=1.0;LicensedInstancesNumber=1000.0})).Licensed | Should -Be 1000
            (Get-MpvbrMultiLicenseCapacity ([pscustomobject]@{InstancesUsed=[long]1;InstancesLicensed=[long]10})).Used | Should -Be 1
            {Get-MpvbrMultiLicenseCapacity ([pscustomobject]@{UsedInstancesNumber='1';LicensedInstancesNumber=[long]10})}|Should -Throw 'Lab.MultiLicenseCapacityUnverified'
            {Get-MpvbrMultiLicenseCapacity ([pscustomobject]@{UsedInstancesNumber=1.5;LicensedInstancesNumber=10.0})}|Should -Throw
            {Get-MpvbrMultiLicenseCapacity ([pscustomobject]@{UsedInstancesNumber=10;LicensedInstancesNumber=10})}|Should -Throw
        }
        It 'requires the discovered private host, fresh online installed agent and no reboot' {
            $now=[datetime]::UtcNow
            $computer=[pscustomobject]@{IPAddress=@('10.64.30.4');State='Online';AgentStatus='Installed';AgentVersion='13.1';LastConnected=$now;RebootRequired=$false;ObjectID=[guid]::NewGuid()}
            { Assert-MpvbrMultiReadiness -Computer $computer -Ip '10.64.30.4' -RescanStartedUtc $now } | Should -Not -Throw
            $computer.RebootRequired=$true
            { Assert-MpvbrMultiReadiness -Computer $computer -Ip '10.64.30.4' -RescanStartedUtc $now } | Should -Throw 'Lab.MultiAgentNotReady'
            $computer.RebootRequired=$false
            { Assert-MpvbrMultiReadiness -Computer $computer -Ip '10.64.30.5' -RescanStartedUtc $now } | Should -Throw 'Lab.MultiAgentNotReady'
        }
        It 'refuses foreign journals without creating or changing SDK resources' {
            Mock Test-Path { $true }
            Mock Get-Content { '{"RunId":"22222222-2222-2222-2222-222222222222","Repositories":[],"Jobs":[],"Sources":[]}' }
            { Get-MpvbrMultiJournal -RunId $run } | Should -Throw 'Lab.MultiJournalInvalid'
        }
        It 'fails when an SDK command is missing a required parameter' {
            Mock Get-Command { [pscustomobject]@{Parameters=@{InstallAgent=$true}} }
            { Assert-MpvbrMultiCommand -Name New-VBRProtectionGroupDeploymentOptions -Parameters @('InstallAgent','InstallDriver','RebootIfRequired') } |
                Should -Throw 'Lab.MultiSdkSchemaUnsupported'
        }
        It 'keeps entry integration constrained to the owned scenario inventory' {
            $entry=Get-Content "$PSScriptRoot/../../lab/guest/Start-E2E.ps1" -Raw
            $entry | Should -Match "'multiple-baseline','multiple-mixed','multiple-restored'"
            $entry | Should -Match 'ActualMachineIdentityProof'
            $entry | Should -Match 'MultiGoNoGoCutoff'
        }
        It 'requires local RID 500 before any new repo, group or backup job mutation' {
            $seed=Get-Content "$PSScriptRoot/../../lab/guest/Seed-MultiScope.ps1" -Raw
            $seed.IndexOf("EndsWith('-500')") | Should -BeLessThan $seed.IndexOf('Add-VBRBackupRepository -Name $spec.Name')
            $seed.IndexOf("EndsWith('-500')") | Should -BeLessThan $seed.IndexOf('Add-VBRProtectionGroup -Name $groupName')
            $seed | Should -Match 'RestoreDays'
            $seed | Should -Match 'Assert-MpvbrMultiSource -Actual'
        }
    }
}
