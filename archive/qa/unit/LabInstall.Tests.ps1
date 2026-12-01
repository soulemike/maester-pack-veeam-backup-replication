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
        It 'supplies mandatory storage defaults and uses the configuration enable switch correctly' {
            $source=Get-Content (Join-Path $PSScriptRoot '../../lab/guest/Seed-Vbr.ps1') -Raw
            $source|Should -Match 'New-VBRStorageOptions\s+-CompressionLevel Optimal\s+-StorageOptimizationType LocalTarget\s+-EnableEncryption'
            $source|Should -Match 'Set-VBRConfigurationBackupJob\s+-Enable\s+-Repository'
            $source|Should -Not -Match 'Set-VBRConfigurationBackupJob\s+-Enable\s+\$true'
            $source|Should -Match 'Get-VBRInstanceLicenseSummary\s+-License\s+\$license'
        }
        It 'requires the exact newly completed successful backup session, not a returned command' {
            $id=[guid]'11111111-1111-1111-1111-111111111111';$start=[datetime]::UtcNow
            $session=[pscustomobject]@{JobId=$id;CreationTime=$start;State='Stopped';Result='Success'}
            {Assert-MpvbrBackupSession -Session $session -ExpectedJobId $id -StartedUtc $start}|Should -Not -Throw
            foreach($result in @('Failed','Warning','None')){
                $session.Result=$result
                {Assert-MpvbrBackupSession -Session $session -ExpectedJobId $id -StartedUtc $start}|Should -Throw 'Lab.AgentBackupSessionFailed'
            }
            $session.Result='Success';$session.CreationTime=$start.AddMinutes(-1)
            {Assert-MpvbrBackupSession -Session $session -ExpectedJobId $id -StartedUtc $start}|Should -Throw 'Lab.AgentBackupSessionUnverified'
        }
        It 'rejects offline, uninstalled or stale rescan state before backup' {
            $scan=[datetime]::UtcNow
            $computer=[pscustomobject]@{ObjectID=[guid]::NewGuid();IPAddress=@('10.64.30.5');State='Online';AgentStatus='Installed';LastConnected=$scan}
            {Assert-MpvbrDiscoveredAgent -Computer $computer -RescanStartedUtc $scan}|Should -Not -Throw
            $computer.State='Offline'
            {Assert-MpvbrDiscoveredAgent -Computer $computer -RescanStartedUtc $scan}|Should -Throw 'Lab.AgentRescanNotVerified'
            $computer.State='Online';$computer.AgentStatus='Failed'
            {Assert-MpvbrDiscoveredAgent -Computer $computer -RescanStartedUtc $scan}|Should -Throw 'Lab.AgentRescanNotVerified'
            $computer.AgentStatus='Installed';$computer.LastConnected=$scan.AddMinutes(-1)
            {Assert-MpvbrDiscoveredAgent -Computer $computer -RescanStartedUtc $scan}|Should -Throw 'Lab.AgentRescanNotVerified'
        }

        Context 'SDK service readiness' {
            It 'starts only required stopped services and closes every controller' {
                Mock Assert-MpvbrSeedOwner {}
                $script:started=[Collections.Generic.List[string]]::new();$script:disposed=[Collections.Generic.List[string]]::new()
                Mock Get-MpvbrSdkService {
                    param($Name)
                    $service=[pscustomobject]@{Name=$Name;Status='Stopped';StartType='Automatic'}
                    $service|Add-Member ScriptMethod Start {$script:started.Add($this.Name)}
                    $service|Add-Member ScriptMethod WaitForStatus {param($status,$timeout) if($timeout.TotalSeconds -gt 600){throw 'unbounded'};$this.Status='Running'}
                    $service|Add-Member ScriptMethod Dispose {$script:disposed.Add($this.Name)}
                    $service
                }
                Wait-MpvbrSdkServices -RunId $script:runId -DeadlineUtc ([datetime]::UtcNow.AddHours(1))
                $script:started.Count|Should -Be 4
                $script:started|Should -Contain 'VeeamUpdaterSvc'
                $script:disposed.Count|Should -Be 4
            }
            It 'rejects an expired deadline before service discovery' {
                Mock Assert-MpvbrSeedOwner {}
                Mock Get-MpvbrSdkService {throw 'must not discover'}
                {Wait-MpvbrSdkServices -RunId $script:runId -DeadlineUtc ([datetime]::UtcNow.AddMinutes(-1))}|Should -Throw 'Seed deadline exceeded.'
                Should -Invoke Get-MpvbrSdkService -Times 0
            }
        }

        Context 'Owned local account password synchronization' {
            BeforeAll {
                function Get-Content {[CmdletBinding()]param($LiteralPath,[switch]$Raw) throw 'must be mocked'}
                function Get-LocalUser {[CmdletBinding()]param($Name) throw 'must be mocked'}
                function Set-LocalUser {[CmdletBinding()]param($Name,$Password) throw 'must be mocked'}
                function Get-LocalGroupMember {[CmdletBinding()]param($Group) throw 'must be mocked'}
                function Add-LocalGroupMember {[CmdletBinding()]param($Group,$Member) throw 'must be mocked'}
            }
            BeforeEach {
                $script:local=[pscustomobject]@{Name='vbrsvc';SID='S-1-5-21-1-2-3-1001'}
                $script:localJournal=@{RunId=$script:runId;Accounts=@(@{Name='vbrsvc';SID='S-1-5-21-1-2-3-1001'})}
                Mock Assert-MpvbrSeedOwner {}
                Mock Test-Path {$true}
                Mock Get-Content {$script:localJournal|ConvertTo-Json -Depth 4}
                Mock Get-LocalUser {$script:local}
                Mock Get-LocalGroupMember {param($Group) if($Group -eq 'Users'){$script:local}}
                Mock Set-LocalUser {}
                Mock Add-LocalGroupMember {}
            }
            It 'updates only the password of the exact journaled non-admin SID' {
                Ensure-MpvbrLabLocalAccount -Name vbrsvc -Password synthetic -RunId $script:runId|Out-Null
                Should -Invoke Set-LocalUser -Times 1 -ParameterFilter {$Name -eq 'vbrsvc' -and $Password -is [securestring]}
            }
            It 'rejects a foreign SID without changing its password' {
                $script:local.SID='S-1-5-21-1-2-3-9999'
                {Ensure-MpvbrLabLocalAccount -Name vbrsvc -Password synthetic -RunId $script:runId}|Should -Throw 'Existing local account is not owned by this run.'
                Should -Invoke Set-LocalUser -Times 0
            }
            It 'rejects an unexpectedly privileged owned account' {
                Mock Get-LocalGroupMember {$script:local}
                {Ensure-MpvbrLabLocalAccount -Name vbrsvc -Password synthetic -RunId $script:runId}|Should -Throw 'Lab-only VBR account must not be a local administrator.'
                Should -Invoke Set-LocalUser -Times 0
            }
            It 'rejects case-variant or undeclared account names before mutation' {
                {Ensure-MpvbrLabLocalAccount -Name VBRSVC -Password synthetic -RunId $script:runId}|Should -Throw
                {Ensure-MpvbrLabLocalAccount -Name other -Password synthetic -RunId $script:runId}|Should -Throw
                Should -Invoke Set-LocalUser -Times 0
            }
        }

        Context 'Pinned SDK certificate identity' {
            BeforeAll {
                $script:sdkKey = [Security.Cryptography.RSA]::Create(2048)
                $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=mpvbr-s01234567',$script:sdkKey,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)
                $san = [Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
                $san.AddDnsName('mpvbr-s01234567'); $request.CertificateExtensions.Add($san.Build())
                $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false,$false,0,$true))
                $eku = [Security.Cryptography.OidCollection]::new(); $null=$eku.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.1'))
                $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($eku,$false))
                $script:sdkCert = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1),[DateTimeOffset]::UtcNow.AddDays(1))
                $script:sdkPin = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($script:sdkCert.RawData)).ToLowerInvariant()
            }
            AfterAll { $script:sdkCert.Dispose(); $script:sdkKey.Dispose() }
            It 'accepts only a valid self-signed server certificate with exact pin and SAN' {
                { Assert-MpvbrSdkCertificate -Certificate $script:sdkCert -ExpectedSha256 $script:sdkPin -ExpectedHostname 'mpvbr-s01234567' } | Should -Not -Throw
                { Assert-MpvbrSdkCertificate -Certificate $script:sdkCert -ExpectedSha256 ('0'*64) -ExpectedHostname 'mpvbr-s01234567' } | Should -Throw 'Lab.SdkCertificateIdentityMismatch'
                { Assert-MpvbrSdkCertificate -Certificate $script:sdkCert -ExpectedSha256 $script:sdkPin -ExpectedHostname 'localhost' } | Should -Throw 'Lab.SdkCertificateHostnameMismatch'
            }
            It 'allows only the exact guest hostname or localhost on declared lab ports' {
                $old=$env:COMPUTERNAME
                try {
                    $env:COMPUTERNAME='mpvbr-s01234567'
                    { Assert-MpvbrLabOrigin 'https://mpvbr-s01234567:443' } | Should -Not -Throw
                    { Assert-MpvbrLabOrigin 'https://localhost:9419' } | Should -Not -Throw
                    { Assert-MpvbrLabOrigin 'https://mpvbr-s01234567:9419' } | Should -Not -Throw
                    foreach($origin in @('https://other:443','https://mpvbr-s01234567:9418','https://user@mpvbr-s01234567:443','https://mpvbr-s01234567:443/path')) {
                        { Assert-MpvbrLabOrigin $origin } | Should -Throw 'Lab.RestOriginOutsideOwnedGuest'
                    }
                } finally { $env:COMPUTERNAME=$old }
            }
            It 'rejects a missing out-of-band pin before SDK import or seed mutation' {
                Mock Assert-MpvbrSeedOwner {}
                Mock Import-Module {}
                { Seed-MpvbrLabVbr -RunId $script:runId -AgentHostName 'mpvbr-a01234567' -DeadlineUtc ([datetime]::UtcNow.AddHours(1)) } | Should -Throw 'Lab.SdkBootstrapPinMissing'
                { Seed-MpvbrLabVbr -RunId $script:runId -AgentHostName 'mpvbr-a01234567' -DeadlineUtc ([datetime]::UtcNow.AddHours(1)) -SdkCertificateSha256 '' } | Should -Throw 'Lab.SdkBootstrapPinMissing'
                Should -Invoke Import-Module -Times 0
            }
            It 'normalizes only equivalent IPv4-mapped SDK peer addresses' {
                { Assert-MpvbrSdkPeer -Address '127.0.0.1' } | Should -Not -Throw
                { Assert-MpvbrSdkPeer -Address '::ffff:127.0.0.1' } | Should -Not -Throw
                { Assert-MpvbrSdkPeer -Address '::ffff:10.64.30.4' } | Should -Not -Throw
                { Assert-MpvbrSdkPeer -Address '::ffff:203.0.113.1' } | Should -Throw 'Lab.SdkTlsEndpointMismatch'
            }
            It 'rejects a CA certificate even when its pin and SAN match' {
                $request=[Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=mpvbr-s01234567',$script:sdkKey,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)
                $san=[Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new();$san.AddDnsName('mpvbr-s01234567');$request.CertificateExtensions.Add($san.Build())
                $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true,$false,0,$true))
                $cert=$request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1),[DateTimeOffset]::UtcNow.AddDays(1))
                try {
                    $pin=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($cert.RawData)).ToLowerInvariant()
                    { Assert-MpvbrSdkCertificate -Certificate $cert -ExpectedSha256 $pin -ExpectedHostname 'mpvbr-s01234567' } | Should -Throw 'Lab.SdkCertificateNotServerLeaf'
                } finally { $cert.Dispose() }
            }
            It 'rejects a tampered self-signature even when the raw-data pin matches' {
                $bytes=$script:sdkCert.RawData;$bytes[$bytes.Length-1]=$bytes[$bytes.Length-1] -bxor 1
                $public=[Security.Cryptography.X509Certificates.X509Certificate2]::new($bytes)
                $cert=[Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($public,$script:sdkKey)
                try {
                    $pin=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($cert.RawData)).ToLowerInvariant()
                    { Assert-MpvbrSdkCertificate -Certificate $cert -ExpectedSha256 $pin -ExpectedHostname 'mpvbr-s01234567' } | Should -Throw 'Lab.SdkCertificateSignatureInvalid'
                } finally { $cert.Dispose();$public.Dispose() }
            }
            It 'allows only the pinned marked path-length-zero Veeam server authority with explicit opt-in' {
                $request=[Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=mpvbr-s01234567',$script:sdkKey,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)
                $san=[Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new();$san.AddDnsName('mpvbr-s01234567');$request.CertificateExtensions.Add($san.Build())
                $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true,$true,0,$true))
                $eku=[Security.Cryptography.OidCollection]::new();$null=$eku.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.1'))
                $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($eku,$false))
                $marker=[System.Formats.Asn1.AsnWriter]::new([System.Formats.Asn1.AsnEncodingRules]::DER)
                $marker.WriteCharacterString([System.Formats.Asn1.UniversalTagNumber]::UTF8String,'Veeam Backup Server Certificate')
                $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509Extension]::new('1.3.6.1.4.1.31023.1.1.9000.2',$marker.Encode(),$false))
                $cert=$request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1),[DateTimeOffset]::UtcNow.AddDays(1))
                try {
                    $pin=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($cert.RawData)).ToLowerInvariant()
                    { Assert-MpvbrSdkCertificate -Certificate $cert -ExpectedSha256 $pin -ExpectedHostname 'mpvbr-s01234567' } | Should -Throw 'Lab.SdkCertificateNotServerLeaf'
                    { Assert-MpvbrSdkCertificate -Certificate $cert -ExpectedSha256 $pin -ExpectedHostname 'mpvbr-s01234567' -AllowPinnedVeeamAuthority } | Should -Not -Throw
                    { Assert-MpvbrSdkCertificate -Certificate $cert -ExpectedSha256 ('0'*64) -ExpectedHostname 'mpvbr-s01234567' -AllowPinnedVeeamAuthority } | Should -Throw 'Lab.SdkCertificateIdentityMismatch'
                } finally { $cert.Dispose() }
            }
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
