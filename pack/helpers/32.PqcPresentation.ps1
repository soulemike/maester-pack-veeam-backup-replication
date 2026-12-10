# Presentation is deliberately independent of the probe: report only whitelisted
# metadata, never a certificate object, URI userinfo, transcript or raw bytes.
function Format-VbrPqcFindingValue {
    param($Value, [string]$Kind = 'Text')
    $text = if ($null -eq $Value) { '' } else { [string]$Value }
    $valid = switch ($Kind) {
        'Endpoint' { $text -cmatch '\Ahttps://[a-zA-Z0-9.\[\]:-]{1,253}\z' }
        'Fingerprint' { $text -cmatch '\A[0-9a-fA-F]{64}\z' }
        'Oid' { $text -cmatch '\A[0-9]+(?:\.[0-9]+){2,12}\z' }
        'Number' { $text -cmatch '\A[0-9]{1,6}\z' }
        default { $text -cmatch '\A[A-Za-z0-9 _.,;:/()+-]{1,256}\z' }
    }
    if (-not $valid) { return '_Not verifiable_' }
    return [Net.WebUtility]::HtmlEncode($text)
}

function ConvertTo-VbrPqcEndpointFinding {
    param([Parameter(Mandatory)]$Verdict)
    $e = Get-VbrField $Verdict @('Measured')
    $lines = [collections.generic.List[string]]::new()
    $lines.Add('### Observed endpoint post-quantum readiness')
    $lines.Add('')
    $lines.Add('**Observed HTTPS listener TLS only** — point-in-time evidence, not all client or fallback capability.')
    $lines.Add('')
    $lines.Add('- Endpoint: ' + (Format-VbrPqcFindingValue (Get-VbrField $e @('EndpointLabel')) 'Endpoint'))
    $lines.Add('- TLS: ' + (Format-VbrPqcFindingValue (Get-VbrField $e @('TlsProtocol'))))
    $lines.Add('- Cipher: ' + (Format-VbrPqcFindingValue (Get-VbrField $e @('CipherSuiteName'))))
    $lines.Add('- Negotiated key exchange: ' + (Format-VbrPqcFindingValue (Get-VbrField $e @('KeyExchangeGroupName'))))
    $lines.Add('- Negotiated key-exchange group ID: ' + (Format-VbrPqcFindingValue (Get-VbrField $e @('KeyExchangeGroupId')) 'Number'))
    $lines.Add('- Leaf SHA-256 fingerprint: ' + (Format-VbrPqcFindingValue (Get-VbrField $e @('LeafFingerprintSha256')) 'Fingerprint'))
    $lines.Add('- Revocation: environment TLS policy; **not independently verified**.')
    $lines.Add('')
    $lines.Add('**Current state / Required state**')
    $lines.Add('')
    $lines.Add('| Dimension | Current | Required | Result | Reason |')
    $lines.Add('| --- | --- | --- | --- | --- |')
    $lines.Add('| **Required state** | — | Valid PQC data-key exchange and certificate signatures on this verified connection | — | No missing or unverified evidence |')
    $allowed = @('Observation','Trust','Protocol','RecordProtection','DataKeyExchange','CertificateSignatures')
    foreach ($row in @(Get-VbrField $e @('Dimensions'))) {
        $name = Get-VbrField $row @('Name')
        if ($name -cnotin $allowed) { continue }
        $result = if ((Get-VbrField $row @('Result')) -ceq 'Pass') { '✅ Passed' } else { '❌ Failed' }
        $lines.Add('| ' + $name + ' | ' + (Format-VbrPqcFindingValue (Get-VbrField $row @('Current'))) + ' | ' +
            (Format-VbrPqcFindingValue (Get-VbrField $row @('Required'))) + ' | ' + $result + ' | ' +
            (Format-VbrPqcFindingValue (Get-VbrField $row @('Reason'))) + ' |')
    }
    $path = @(Get-VbrField $e @('ValidatedPath') | Where-Object { $null -ne $_ })
    if ($path.Count) {
        $lines.Add('')
        $lines.Add('**Validated path algorithm metadata** (certificates are not included):')
        foreach ($cert in $path | Select-Object -First 16) {
            $lines.Add('- Key OID ' + (Format-VbrPqcFindingValue (Get-VbrField $cert @('PublicKeyOid')) 'Oid') +
                '; signature OID ' + (Format-VbrPqcFindingValue (Get-VbrField $cert @('SignatureOid')) 'Oid') +
                '; key bytes ' + (Format-VbrPqcFindingValue (Get-VbrField $cert @('PublicKeyBytes')) 'Number') +
                '; signature bytes ' + (Format-VbrPqcFindingValue (Get-VbrField $cert @('SignatureBytes')) 'Number') + '.')
        }
    }
    if ($Verdict.Status -cne 'Pass') {
        $lines.Add('')
        $lines.Add('**Explanation:** Endpoint PQ readiness was not demonstrated; missing, unverified and non-PQ evidence fails closed.')
    }
    return $lines -join "`n"
}
