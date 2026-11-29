function Invoke-VbrLabGuestTests {
Describe 'Lab guest contracts' {
BeforeAll {
    . "$PSScriptRoot/../../lab/guest/Initialize-Windows.ps1"
    . "$PSScriptRoot/../../lab/guest/Invoke-NativeAssessment.ps1"
    $script:runId = '11111111-1111-1111-1111-111111111111'
    $script:required = @('MP.VBR.2001','MP.VBR.2010')
    function Get-Disk { param($Number) throw 'disk must be mocked' }
    function Get-CimInstance { param($ClassName) throw 'CIM must be mocked' }
    function Initialize-Disk { param($Number,$PartitionStyle) throw 'initialization must be mocked' }
    function Format-Volume { param($Partition,$FileSystem,$NewFileSystemLabel) throw 'format must be mocked' }
    function Connect-Maester { param($Service,$ServiceSetting) throw 'connection must be mocked' }
    function Get-NetFirewallRule {param($Name) throw 'firewall must be mocked'}
    function New-NetFirewallRule {param($Name) throw 'firewall must be mocked'}
    function Set-NetFirewallRule {param($Name) throw 'firewall must be mocked'}
    function Get-Content {[CmdletBinding()]param($LiteralPath,[switch]$Raw) throw 'content must be mocked'}
}
Describe 'Lab assessment fails closed on native outcomes' {
    It 'cannot pass when a required core control is missing' {
        $native = [pscustomobject]@{ Tests = @([pscustomobject]@{ Id = 'MP.VBR.2010'; Result = 'Passed' }) }
        $result = Get-MpvbrNativeVerdict $native $required
        $result.Status | Should -Be 'Failed'
        $result.FailureMarkers | Should -Contain 'MP.VBR.2001:MissingOrAmbiguous'
    }
    It 'cannot pass failed, skipped, investigate, error, not-run or duplicated controls' {
        foreach ($outcome in @('Failed','Skipped','Investigate','Error','NotRun')) {
            $native = [pscustomobject]@{ Tests = @(
                [pscustomobject]@{ Id = 'MP.VBR.2001'; Result = $outcome },
                [pscustomobject]@{ Id = 'MP.VBR.2010'; Result = 'Passed' }) }
            (Get-MpvbrNativeVerdict $native $required).Status | Should -Be 'Failed'
        }
        $duplicate = [pscustomobject]@{ Tests = @(
            [pscustomobject]@{ Id = 'MP.VBR.2001'; Result = 'Passed' },
            [pscustomobject]@{ Id = 'MP.VBR.2001'; Result = 'Passed' },
            [pscustomobject]@{ Id = 'MP.VBR.2010'; Result = 'Passed' }) }
        (Get-MpvbrNativeVerdict $duplicate $required).Status | Should -Be 'Failed'
    }
    It 'returns only selected control IDs and sanitized outcomes, not native messages' {
        $native = [pscustomobject]@{ Tests = @(
            [pscustomobject]@{ Id = 'MP.VBR.2001'; Result = 'Passed'; Message = 'SENTINEL_PRIVATE_OBJECT' },
            [pscustomobject]@{ Id = 'MP.VBR.2010'; Result = 'Passed' },
            [pscustomobject]@{ Id = 'MP.VBR.2011'; Result = 'Failed' }) }
        $result = Get-MpvbrNativeVerdict $native $required
        $result.Status | Should -Be 'Passed'
        ($result | ConvertTo-Json -Depth 4) | Should -Not -Match 'SENTINEL_PRIVATE_OBJECT|2011'
    }
    It 'rejects an invalid owner before connection or report mutation' {
        Mock Connect-Maester { throw 'must not connect' }
        $credential = [pscredential]::new('synthetic',[securestring]::new())
        $invocation = @{ PackFolder = 'C:\untrusted'; Credential = $credential; ServerUri = [uri]'https://vbr.example:9419'
            ExpectedJobIds = @('11111111-1111-1111-1111-111111111111')
            ExpectedRepositoryIds = @('22222222-2222-2222-2222-222222222222')
            ExpectedProtectedObjectIds = @('33333333-3333-3333-3333-333333333333')
            RunId = $runId; ExpectedWorkload = 'AgentWindows'; RetentionUnit = 'Days' }
        { Invoke-MpvbrLabNativeAssessment @invocation } | Should -Throw 'Lab.InvalidOwner'
        Should -Invoke Connect-Maester -Exactly 0
    }
}
Describe 'Owned data disk must be an explicitly attested LUN 0 data disk' {
    BeforeEach {
        Mock Get-Disk { [pscustomobject]@{ Number = 2; UniqueId = 'attested-disk'; IsBoot = $false
            IsSystem = $false; IsOffline = $false; IsReadOnly = $false; PartitionStyle = 'RAW' } }
        Mock Get-CimInstance { @([pscustomobject]@{ Index = 2; SCSILogicalUnit = 0 }) }
        Mock Initialize-Disk { throw 'format attempted' }
        Mock Format-Volume { throw 'format attempted' }
    }
    It 'rejects any existing partition before formatting' {
        Mock Get-Disk { [pscustomobject]@{ Number = 2; UniqueId = 'attested-disk'; IsBoot = $false
            IsSystem = $false; IsOffline = $false; IsReadOnly = $false; PartitionStyle = 'GPT' } }
        Mock Test-Path { $false }
        { Assert-MpvbrLabDisk 2 'attested-disk' $runId } | Should -Throw 'Lab.UnownedExistingDisk'
        Should -Invoke Initialize-Disk -Exactly 0
        Should -Invoke Format-Volume -Exactly 0
    }
    It 'rejects a system disk and a mismatched LUN before any format' {
        Mock Get-Disk { [pscustomobject]@{ Number = 2; UniqueId = 'attested-disk'; IsBoot = $false
            IsSystem = $true; IsOffline = $false; IsReadOnly = $false; PartitionStyle = 'RAW' } }
        { Assert-MpvbrLabDisk 2 'attested-disk' $runId } | Should -Throw 'Lab.InvalidDataDisk'
        Mock Get-Disk { [pscustomobject]@{ Number = 2; UniqueId = 'attested-disk'; IsBoot = $false
            IsSystem = $false; IsOffline = $false; IsReadOnly = $false; PartitionStyle = 'RAW' } }
        Mock Get-CimInstance { @([pscustomobject]@{ Index = 2; SCSILogicalUnit = 1 }) }
        { Assert-MpvbrLabDisk 2 'attested-disk' $runId } | Should -Throw 'Lab.InvalidDataDisk'
        Should -Invoke Initialize-Disk -Exactly 0
        Should -Invoke Format-Volume -Exactly 0
    }
}
Describe 'Guest purpose guard' {
    It 'does not write firewall rules when hostname or owner mismatches' {
        Mock Get-MpvbrWindowsBuild {20348}
        Mock Get-NetFirewallRule {}
        Mock New-NetFirewallRule {}
        Mock Set-NetFirewallRule {}
        Mock Test-Path {$true}
        Mock Get-Content { '{"RunId":"foreign","Purpose":"Vbr"}' }
        $old=$env:COMPUTERNAME
        try {
            $initParams=@{RunId=$script:runId;Purpose='Vbr';ExpectedHostname='mpvbr-s11111111';DataDiskNumber=1;ExpectedDataDiskUniqueId='disk';AgentPublicKey='ssh-ed25519 AAAABBBB lab';PrivateSourceCidr='10.64.30.5/32';PowerShellExePath='C:\pwsh.exe'}
            $env:COMPUTERNAME='foreign'
            {Initialize-OwnedWindowsServer @initParams}|Should -Throw 'Lab.NotOwnedWindowsServer2022'
            $env:COMPUTERNAME='mpvbr-s11111111'
            {Initialize-OwnedWindowsServer @initParams}|Should -Throw 'Lab.InvalidOwner'
            Should -Invoke New-NetFirewallRule -Times 0
            Should -Invoke Set-NetFirewallRule -Times 0
            Should -Invoke Get-NetFirewallRule -Times 0
        } finally { $env:COMPUTERNAME=$old }
    }
    It 'accepts Windows normalized host scope but rejects widened firewall scope' {
        { Assert-MpvbrSingleHostFirewall -Actual @('10.64.30.5') -Expected '10.64.30.5/32' } | Should -Not -Throw
        { Assert-MpvbrSingleHostFirewall -Actual @('10.64.30.5/32') -Expected '10.64.30.5/32' } | Should -Not -Throw
        { Assert-MpvbrSingleHostFirewall -Actual @('10.64.30.0/24') -Expected '10.64.30.5/32' } | Should -Throw 'Lab.FirewallScopeMismatch'
        { Assert-MpvbrSingleHostFirewall -Actual @('Any') -Expected '10.64.30.5/32' } | Should -Throw 'Lab.FirewallScopeMismatch'
    }
    It 'rejects any Agent repository disk argument before disk discovery or formatting' {
        Mock Get-Disk { throw 'disk discovery forbidden' }
        Mock Initialize-Disk { throw 'format forbidden' }
        Mock Format-Volume { throw 'format forbidden' }
        { Assert-MpvbrLabPurpose -Purpose Agent -DataDiskNumber 2 -ExpectedDataDiskUniqueId 'attested-disk' -VbrPrivateIp '10.64.30.4' } |
            Should -Throw 'Lab.AgentCannotOwnRepoDisk'
        Should -Invoke Get-Disk -Exactly 0
        Should -Invoke Initialize-Disk -Exactly 0
        Should -Invoke Format-Volume -Exactly 0
    }
    It 'requires a disk for VBR and a specific private VBR IP for Agent' {
        { Assert-MpvbrLabPurpose -Purpose Vbr } | Should -Throw 'Lab.VbrRequiresRepoDisk'
        { Assert-MpvbrLabPurpose -Purpose Agent -VbrPrivateIp '0.0.0.0' } | Should -Throw 'Lab.InvalidVbrPrivateIp'
        { Assert-MpvbrLabPurpose -Purpose Agent -VbrPrivateIp '10.64.30.4' } | Should -Not -Throw
        { Assert-MpvbrLabPurpose -Purpose Vbr -DataDiskNumber 2 -ExpectedDataDiskUniqueId 'attested-disk' } | Should -Not -Throw
    }
}
}
}
