# No test or SDK operation occurs when this file is dot-sourced.
function InvokeVbrCredentialRepairTests {
    Describe 'Owned VBR agent credential repair' {
        BeforeAll {
            . (Join-Path $PSScriptRoot '../../lab/guest/Seed-Vbr.ps1')
            $script:run = '01234567-89ab-cdef-0123-456789abcdef'
            $script:hostName = 'mpvbr-a01234567'
            $script:user = $script:hostName + '\opagent'
            $script:pgName = 'mpvbr-01234567-pg'
            $script:cid = [guid]'11111111-2222-3333-4444-555555555555'
            $script:gid = [guid]'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
            $script:record = [pscustomobject]@{ Id=$script:cid; Username=$script:user; Description=('mpvbr run ' + $script:run) }
            function Get-VBRCredentials { param($ErrorAction) return $script:records }
            function Add-VBRCredentials {
                param($Credential,$Type,$Description,$ErrorAction)
                $script:addCount++
                $script:records = @([pscustomobject]@{ Id=$script:cid; Username=$Credential.UserName; Description=$Description })
                return $script:records[0]
            }
            function Set-VBRCredentials {
                param($Credential,[string]$Password,$ErrorAction)
                $script:setCount++
                $script:passwordType = $Password.GetType()
                $script:setId = $Credential.Id
            }
            function New-TestGroup {
                param($Id=$script:gid,$Credential=$script:record,$HostName='10.64.30.5',$Name=$script:pgName)
                $result = [pscustomobject]@{ Id=$Id; Name=$Name; Container=[pscustomobject]@{
                    CustomCredentials=@([pscustomobject]@{ HostName=$HostName; Credentials=$Credential })
                } }
                return $result
            }
            function New-TestJournal {
                param($Id=$script:cid,$GroupId=$null,$RunId=$script:run)
                return [pscustomobject]@{ RunId=$RunId; CredentialId=[string]$Id; Username=$script:user
                    AgentIp='10.64.30.5'; ProtectionGroupId=$GroupId; AdoptionProof='Created' }
            }
            function Invoke-TestRepair {
                param($Group=$null,$HostName=$script:hostName)
                Get-MpvbrLabAgentCredential -RunId $script:run -AgentHostName $HostName -AgentIp '10.64.30.5' `
                    -Password 'synthetic-new-password' -GroupName $script:pgName -Group $Group
            }
        }
        BeforeEach {
            $script:records = @($script:record)
            $script:journal = New-TestJournal -GroupId ([string]$script:gid)
            $script:setCount = 0
            $script:addCount = 0
            $script:passwordType = $null
            $script:setId = $null
            Mock Assert-MpvbrSeedOwner {}
            Mock Get-MpvbrLabAgentJournal { return $script:journal }
            Mock Save-MpvbrLabAgentJournal { $script:journal = $Journal }
        }
        It 'rotates only the plain string password and preserves the credential GUID' {
            $result = Invoke-TestRepair -Group (New-TestGroup)
            $script:setCount | Should -Be 1
            $script:passwordType | Should -Be ([string])
            $script:setId | Should -Be $script:cid
            $result.Id | Should -Be $script:cid
            $script:addCount | Should -Be 0
        }
        It 'adopts an old linked record without relying on its username alone' {
            $script:journal = $null
            $script:record.Description = 'pre-journal record'
            try {
                Invoke-TestRepair -Group (New-TestGroup) | Out-Null
                $script:journal.AdoptionProof | Should -Be 'GroupBinding'
                $script:journal.ProtectionGroupId | Should -Be ([string]$script:gid)
                $script:setCount | Should -Be 1
            } finally { $script:record.Description = 'mpvbr run ' + $script:run }
        }
        It 'recovers a pending journal when the exact group already exists' {
            $script:journal = New-TestJournal
            Invoke-TestRepair -Group (New-TestGroup) | Out-Null
            $script:journal.ProtectionGroupId | Should -Be ([string]$script:gid)
            $script:setCount | Should -Be 1
        }
        It 'recovers a full-run-marked orphan with no group' {
            $script:journal = $null
            Invoke-TestRepair | Out-Null
            $script:journal.AdoptionProof | Should -Be 'MarkedOrphan'
            $script:journal.ProtectionGroupId | Should -BeNullOrEmpty
            $script:addCount | Should -Be 0
        }
        It 'creates and journals a new credential before any group creation' {
            $script:journal = $null
            $script:records = @()
            Invoke-TestRepair | Out-Null
            $script:addCount | Should -Be 1
            $script:journal.CredentialId | Should -Be ([string]$script:cid)
            $script:journal.AdoptionProof | Should -Be 'Created'
        }
        It 'rejects an incorrect target before mutation' {
            { Invoke-TestRepair -HostName 'mpvbr-awrong' } | Should -Throw
            $script:setCount | Should -Be 0
        }
        It 'rejects a group attached to another credential' {
            $other = [pscustomobject]@{ Id=[guid]::NewGuid(); Username=$script:user }
            { Invoke-TestRepair -Group (New-TestGroup -Credential $other) } | Should -Throw
            $script:setCount | Should -Be 0
        }
        It 'rejects another run journal' {
            $script:journal = New-TestJournal -RunId ([string][guid]::NewGuid())
            Mock Get-MpvbrLabAgentJournal { throw 'Lab.AgentCredentialJournalInvalid' }
            { Invoke-TestRepair -Group (New-TestGroup) } | Should -Throw
            $script:setCount | Should -Be 0
        }
        It 'rejects a username-only record lacking both proofs' {
            $script:journal = $null
            $script:record.Description = 'someone else'
            try {
                { Invoke-TestRepair } | Should -Throw
                $script:setCount | Should -Be 0
            } finally { $script:record.Description = 'mpvbr run ' + $script:run }
        }
        It 'rejects a missing credential GUID' {
            $script:record.Id = $null
            try {
                { Invoke-TestRepair -Group (New-TestGroup) } | Should -Throw
                $script:setCount | Should -Be 0
            } finally { $script:record.Id = $script:cid }
        }
        It 'stops on a malformed journal before Set' {
            Mock Get-MpvbrLabAgentJournal { throw 'Lab.AgentCredentialJournalInvalid' }
            { Invoke-TestRepair -Group (New-TestGroup) } | Should -Throw
            $script:setCount | Should -Be 0
        }
        It 'rejects a setter whose Password parameter is not string' {
            Mock Get-Command -ParameterFilter { $Name -eq 'Set-VBRCredentials' } {
                return [pscustomobject]@{ Parameters=@{ Credential=[pscustomobject]@{ ParameterType=[object] }
                    Password=[pscustomobject]@{ ParameterType=[securestring] } } }
            }
            { Invoke-TestRepair -Group (New-TestGroup) } | Should -Throw
            $script:setCount | Should -Be 0
        }
        It 'rejects a journaled group that disappeared or changed ID' {
            { Invoke-TestRepair } | Should -Throw
            { Invoke-TestRepair -Group (New-TestGroup -Id ([guid]::NewGuid())) } | Should -Throw
            $script:setCount | Should -Be 0
        }
    }
}
