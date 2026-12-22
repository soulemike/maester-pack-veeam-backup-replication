function Invoke-VbrPqcPresentationTests {
    Describe 'PQC finding failure explanations' {
        BeforeAll {
            $root=[IO.Path]::GetFullPath("$PSScriptRoot/../../../pack")
            $script:pqcPresentationModule=New-Module -Name VbrPqcPresentationTests -ScriptBlock {
                param($root)
                foreach($file in Get-ChildItem (Join-Path $root 'helpers') -Filter '*.ps1' -File|Sort-Object Name){. $file.FullName}
                Export-ModuleMember -Function @() -Variable @() -Alias @()
            } -ArgumentList $root
        }
        AfterAll {Remove-Module $pqcPresentationModule -ErrorAction SilentlyContinue}
        It 'renders all failure reasons without hiding safe semicolons' {
            & $pqcPresentationModule {
                $reasons=@(
                    'Client key exchange capabilities are unverifiable; no server capability is inferred.',
                    'AssessorNoPQGroupsOffered: this client did not offer PQ groups; server PQ support is unassessed.',
                    'ObservedClassicalOrUnapprovedGroup: the selected key exchange is not approved PQ; other endpoint capabilities are unassessed.',
                    'Selected PQ group was not offered by this client; transcript evidence is inconsistent.',
                    'Observed approved PQ group for this connection only; classical fallback is unassessed.',
                    'Revocation was not independently verified; platform trust anchors are not independently rechecked.',
                    'Trust-anchor self-signature mathematics are not independently verified; direct certificate verify scheme ID is not claimed.'
                )
                foreach($reason in $reasons){
                    $v=New-VbrVerdict Fail 'Synthetic failure' @() ([pscustomobject]@{
                        EndpointLabel='https://example.invalid:9419';TlsProtocol='Tls13';CipherSuiteName='TLS_AES_256_GCM_SHA384'
                        KeyExchangeGroupName='Unknown';KeyExchangeGroupId=29;LeafFingerprintSha256=('a'*64)
                        ValidatedPath=@();Dimensions=@([pscustomobject]@{Name='DataKeyExchange';Current='Unknown';Required='Approved PQ group';Result='Fail';Reason=$reason})
                    })
                    $text=ConvertTo-VbrPqcEndpointFinding $v
                    $text.Contains($reason)|Should -BeTrue
                    $text|Should -Match 'Negotiated key-exchange group ID: 29'
                }
            }
        }
        It 'does not render unsafe text as active Markdown or HTML' {
            & $pqcPresentationModule {
                Format-VbrPqcFindingValue '<script>alert(1)</script>'|Should -Be '_Not verifiable_'
                Format-VbrPqcFindingValue '| injected row |'|Should -Be '_Not verifiable_'
                Format-VbrPqcFindingValue "unsafe`nheading"|Should -Be '_Not verifiable_'
            }
        }
        It 'names the observed lab group without weakening the PQ requirement' {
            & $pqcPresentationModule {
                $e = [pscustomobject]@{
                    EndpointLabel='https://example.invalid:9419'; ObservationSucceeded=$true; FailureCode='None'
                    TransportSecurity='Verified'; AuthenticatedPeer=$true; FreshHandshake=$true; TlsProtocol='Tls13'
                    CipherSuiteId=4866; CipherSuiteName='TLS_AES_256_GCM_SHA384'; ClientCapabilitiesVerified=$true
                    ClientOfferedGroups=@(24); KeyExchangeGroupId=24; LeafFingerprintSha256=('a'*64)
                    RevocationProvenance='EnvironmentPolicyNotIndependentlyVerified'
                    ValidatedPath=@([pscustomobject]@{ PublicKeyOid='1.2.840.113549.1.1.1'; SignatureOid='1.2.840.113549.1.1.11'; FingerprintSha256=('a'*64); StructureValid=$true })
                }
                $v = Test-VbrPqcEndpointReadiness $e
                $v.Status | Should -Be 'Fail'
                $text = ConvertTo-VbrPqcEndpointFinding $v
                $text | Should -Match 'Negotiated key exchange: secp384r1'
                $text | Should -Match 'server PQ support is unassessed'
                $text | Should -Match 'validated path contains a classical public key'
                (Get-VbrPqcGroupName 0) | Should -BeNullOrEmpty
                (Get-VbrPqcGroupName 9999) | Should -Be 'Unrecognized TLS group 9999'
            }
        }
    }
}
