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
    }
}
