function InvokeVbrLabInstallTests {
    Describe 'Owned VBR lab install and seed functions' {
        BeforeAll {
            . (Join-Path $PSScriptRoot '../../lab/guest/Install-Vbr.ps1')
            . (Join-Path $PSScriptRoot '../../lab/guest/Seed-Vbr.ps1')
            . (Join-Path $PSScriptRoot '../../lab/guest/Start-E2E.ps1')
            $script:runId = '0123456789abcdef0123456789abcdef'
        }

        It 'refreshes extracted source when bundle changes or folder is absent' {
            Test-MpvbrBundleRefresh -Previous old -Expected new -FolderPresent $true | Should -BeTrue
            Test-MpvbrBundleRefresh -Previous same -Expected same -FolderPresent $false | Should -BeTrue
            Test-MpvbrBundleRefresh -Previous same -Expected same -FolderPresent $true | Should -BeFalse
        }

        It 'rejects answer-file schema versions not supported by the pinned media' {
            { New-MpvbrInstallAnswerXml -LicensePath 'C:\mpvbrstage\license.lic' -EulaAccepted $true -SchemaVersion '1.0' } | Should -Throw
        }

        It 'builds the Vbr bundle answer as XML with explicit acceptance and bundled PostgreSQL' {
            $xml = New-MpvbrInstallAnswerXml -LicensePath 'C:\mpvbrstage\license.lic' -EulaAccepted $true
            $xml | Should -BeOfType ([System.Xml.XmlDocument])
            $xml.SelectNodes('/unattendedInstallationConfiguration').Count | Should -Be 1
            $vbr = $xml.SelectSingleNode('/unattendedInstallationConfiguration')
            $vbr.GetAttribute('bundle') | Should -Be 'Vbr'
            $vbr.GetAttribute('mode') | Should -Be 'install'
            $vbr.GetAttribute('version') | Should -Be '1.1'
            $values = @{}
            foreach ($node in $vbr.SelectNodes('properties/property')) { $values[$node.GetAttribute('name')] = $node.GetAttribute('value') }
            foreach ($name in @('ACCEPT_EULA', 'ACCEPT_LICENSING_POLICY',
                    'ACCEPT_THIRDPARTY_LICENSES', 'ACCEPT_REQUIRED_SOFTWARE',
                    'VBR_SQLSERVER_INSTALL', 'VBR_SQLSERVER_ENGINE')) {
                $values[$name] | Should -Be '1'
            }
            $values['VBR_LICENSE_FILE'] | Should -Be 'C:\mpvbrstage\license.lic'
            $values['REBOOT_IF_REQUIRED'] | Should -Be '0'
            $values.Keys | Should -Not -Contain 'FULL'
            $values.Keys | Should -Not -Contain 'SQLExpress'
            $values.Keys | Should -Not -Contain 'NoCertCheck'
            $values.Count | Should -Be 8
            { New-MpvbrInstallAnswerXml -LicensePath 'C:\mpvbrstage\license.lic' -EulaAccepted $false } |
                Should -Throw
        }

        Context 'Unknown privileged scope' {
            BeforeAll {
                $script:oldComputerName = $env:COMPUTERNAME
                $env:COMPUTERNAME = 'mpvbr-s-unit'
            }
            AfterAll { $env:COMPUTERNAME = $script:oldComputerName }

            It 'rejects install ownership before mounting or starting the installer' {
                Mock Test-Path { return $true }
                Mock Get-Content { return '{"RunId":"ffffffffffffffffffffffffffffffff","Purpose":"Vbr"}' }
                Mock Start-Process { throw 'installer must not be reached' }
                { Install-MpvbrLabVbr -RunId $script:runId -DeadlineUtc ([datetime]::UtcNow.AddHours(1)) `
                    -EulaAccepted $true } | Should -Throw '*owner validation failed*'
                Should -Invoke Start-Process -Times 0 -Exactly
            }

            It 'rejects seed ownership before importing VBR or creating accounts' {
                Mock Get-Content { return '{"RunId":"ffffffffffffffffffffffffffffffff","Purpose":"Vbr"}' }
                Mock Import-Module { throw 'VBR must not be reached' }
                { Seed-MpvbrLabVbr -RunId $script:runId -AgentHostName 'mpvbr-a-unit' `
                    -DeadlineUtc ([datetime]::UtcNow.AddHours(1)) } | Should -Throw '*owner validation failed*'
                Should -Invoke Import-Module -Times 0 -Exactly
            }
        }
    }
}
