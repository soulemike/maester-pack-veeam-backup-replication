function Invoke-VbrPqcEndpointTests {
Describe 'PQ endpoint readiness (offline, synthetic evidence only)' {
    BeforeAll {
        $root=[IO.Path]::GetFullPath("$PSScriptRoot/../../../pack")
        $script:pack=New-Module -Name VbrOfflinePqc -ScriptBlock {
            param($root)
            . "$root/helpers/30.Controls.ps1"
            . "$root/helpers/31.PqcAssessment.ps1"
            Export-ModuleMember -Function @() -Variable @()
        } -ArgumentList $root
        $script:probe=& $pack { Get-VbrPqcProbeType }
        function New-PqcTestEvidence {
            param([int]$Group=513,[string]$Oid='2.16.840.1.101.3.4.3.18',[int]$Key=1952,[int]$Signature=3309)
            [pscustomobject]@{
                AcquiredAt='2026-12-10T00:00:00Z'; EndpointLabel='https://example.invalid'
                TransportSecurity='Verified'; ObservationSucceeded=$true; FailureCode='None'
                TlsProtocol='Tls13'; CipherSuiteId=4865; CipherSuiteName='TLS_AES_128_GCM_SHA256'
                ClientOfferedGroups=@($Group); ClientCapabilitiesVerified=$true
                KeyExchangeGroupId=$Group; KeyExchangeGroupName='Synthetic group'
                FreshHandshake=$true; AuthenticatedPeer=$true
                LeafFingerprintSha256=('a'*64); RevocationProvenance='EnvironmentPolicyNotIndependentlyVerified'
                ValidatedPath=@([pscustomobject]@{
                    PublicKeyOid=$Oid; PublicKeyParametersAbsent=$true; PublicKeyBytes=$Key
                    PublicKeyUnusedBits=0; SignatureOid=$Oid; TbsSignatureOid=$Oid
                    SignatureParametersAbsent=$true; SignatureBytes=$Signature
                    SignatureUnusedBits=0; StructureValid=$true; FingerprintSha256=('a'*64)
                })
            }
        }
        function Verdict($e) { & $pack {param($e) Test-VbrPqcEndpointReadiness -Evidence $e} $e }
        function Bytes16([int]$n) { return ,([byte[]]@([byte](($n -shr 8) -band 255),[byte]($n -band 255))) }
        function Wrap16([byte[]]$v) { return ,([byte[]]@((Bytes16 $v.Length) + $v)) }
        function Ext([int]$id,[byte[]]$v) { return ,([byte[]]@((Bytes16 $id) + (Bytes16 $v.Length) + $v)) }
        function TlsRecord([byte[]]$body,[int]$type=22) {
            return ,([byte[]]@([byte]$type,3,3) + (Bytes16 $body.Length) + $body)
        }
        function Hello([byte[]]$body,[int]$type) {
            return ,([byte[]]@([byte]$type,0,[byte](($body.Length -shr 8) -band 255),[byte]($body.Length -band 255)) + $body)
        }
        function ClientHello([int]$group=513,[int]$shareLength=1184,[int]$offerAdditional=0,[int]$shareGroup=0,[switch]$Psk,[switch]$Duplicate,[switch]$Session,
            [byte[]]$VersionBytes=[byte[]]@(2,3,4),[int[]]$Ciphers=@(4865),[byte[]]$SessionId=$null) {
            $offered=[byte[]](Bytes16 $group)
            if ($offerAdditional) { $offered=[byte[]]@($offered + (Bytes16 $offerAdditional)) }
            $groups=Ext 10 (Wrap16 $offered)
            if (-not $shareGroup) { $shareGroup=$group }
            $share=Ext 51 (Wrap16 ([byte[]]@((Bytes16 $shareGroup) + (Wrap16 ([byte[]]::new($shareLength))))))
            $versions=Ext 43 $VersionBytes
            $extensions=[byte[]]@($groups + $share + $versions)
            if ($Psk) { $extensions=[byte[]]@($extensions + (Ext 41 ([byte[]]@(0)))) }
            if ($Duplicate) { $extensions=[byte[]]@($extensions + $groups) }
            $sidBytes=[byte[]]@(); if ($Session) { $sidBytes=[byte[]]::new(33) }
            elseif ($null -ne $SessionId) { $sidBytes=$SessionId }
            $cipherBytes=[byte[]]@(); foreach($id in $Ciphers) { $cipherBytes=[byte[]]@($cipherBytes+(Bytes16 $id)) }
            $body=[byte[]]@((Bytes16 771) + ([byte[]]::new(32)) + [byte]$sidBytes.Length + $sidBytes +
                (Wrap16 $cipherBytes) + 1 + 0 + (Wrap16 $extensions))
            return ,(TlsRecord (Hello $body 1))
        }
        function ServerHello([int]$group=513,[int]$shareLength=1088,[int]$cipher=4865,[switch]$Hrr,[switch]$Psk,[switch]$Duplicate,[switch]$Cookie,
            [switch]$Session,[switch]$UnknownExtension,[switch]$BadCookie,[byte[]]$SessionId=$null) {
            $random=if ($Hrr) { [Convert]::FromHexString('CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C') } else { [byte[]]::new(32) }
            $share=if ($Hrr) { Bytes16 $group } else { [byte[]]@((Bytes16 $group) + (Wrap16 ([byte[]]::new($shareLength)))) }
            $s=Ext 51 $share; $versions=Ext 43 ([byte[]]@(3,4))
            $extensions=[byte[]]@($s + $versions)
            if ($Psk) { $extensions=[byte[]]@($extensions + (Ext 41 ([byte[]]@(0,0)))) }
            if ($Duplicate) { $extensions=[byte[]]@($extensions + $s) }
            if ($Cookie) { $extensions=[byte[]]@($extensions + (Ext 44 ([byte[]]@(0,1,42)))) }
            if ($BadCookie) { $extensions=[byte[]]@($extensions + (Ext 44 ([byte[]]@(0,0)))) }
            if ($UnknownExtension) { $extensions=[byte[]]@($extensions + (Ext 123 ([byte[]]@(1)))) }
            $sidBytes=[byte[]]@(); if ($Session) { $sidBytes=[byte[]]@(42) }
            elseif ($null -ne $SessionId) { $sidBytes=$SessionId }
            $body=[byte[]]@((Bytes16 771) + $random + [byte]$sidBytes.Length + $sidBytes + (Bytes16 $cipher) + 0 + (Wrap16 $extensions))
            return ,(TlsRecord (Hello $body 2))
        }
        function SyntheticDer([string]$oid,[int]$key,[int]$signature,[string]$outerOid=$oid,[switch]$Parameters) {
            # ASN.1 structural fixture only. No private keys, platform chain or authentic signature.
            $w=[System.Formats.Asn1.AsnWriter]::new([System.Formats.Asn1.AsnEncodingRules]::DER)
            try {
                $outer=$w.PushSequence(); $tbs=$w.PushSequence()
                $w.WriteInteger([long]1)
                $a=$w.PushSequence(); $w.WriteObjectIdentifier($oid)
                if ($Parameters) { $w.WriteNull() }; $a.Dispose()
                $name=$w.PushSequence(); $name.Dispose()
                $validity=$w.PushSequence()
                $w.WriteUtcTime([DateTimeOffset]'2026-01-01T00:00:00Z')
                $w.WriteUtcTime([DateTimeOffset]'2027-01-01T00:00:00Z'); $validity.Dispose()
                $name=$w.PushSequence(); $name.Dispose()
                $spki=$w.PushSequence(); $a=$w.PushSequence(); $w.WriteObjectIdentifier($oid)
                if ($Parameters) { $w.WriteNull() }; $a.Dispose()
                $w.WriteBitString([byte[]]::new($key)); $spki.Dispose(); $tbs.Dispose()
                $a=$w.PushSequence(); $w.WriteObjectIdentifier($outerOid)
                if ($Parameters) { $w.WriteNull() }; $a.Dispose()
                $w.WriteBitString([byte[]]::new($signature)); $outer.Dispose()
                return ,$w.Encode()
            } finally { $w.Reset() }
        }
    }
    AfterAll { Remove-Module $pack -ErrorAction SilentlyContinue }

    It 'has no public evidence injection and performs no network activity without verified HTTPS session' {
        $none=& $pack { $script:VbrSession=$null; Get-VbrPqcEndpointEvidence }
        $none.FailureCode | Should -Be 'NoSession'
        (Verdict $none).Status | Should -Be 'Fail'
        $http=& $pack { $script:VbrSession=[pscustomobject]@{Origin=[uri]'http://example.invalid/'; TransportSecurity='Verified'}; Get-VbrPqcEndpointEvidence }
        $http.FailureCode | Should -Be 'UnsafeOrigin'
        $bypass=& $pack { $script:VbrSession=[pscustomobject]@{Origin=[uri]'https://example.invalid/'; TransportSecurity='CertificateUnverified'}; Get-VbrPqcEndpointEvidence }
        $bypass.FailureCode | Should -Be 'OriginalTransportUnverified'
        $bypass.RevocationProvenance | Should -Be 'EnvironmentPolicyNotIndependentlyVerified'
        (& $pack { (Get-Command Get-VbrPqcEndpointEvidence).Parameters.Keys }) | Should -Not -Contain 'Evidence'
    }

    It 'accepts only exact registered ML-KEM and hybrid groups, never inferring fallback' {
        foreach ($group in @(512,513,514,4587,4588,4589)) {
            (Verdict (New-PqcTestEvidence -Group $group)).Status | Should -Be 'Pass'
        }
        foreach ($group in @(23,29,25497,25498,0)) {
            $e=New-PqcTestEvidence -Group $group
            (Verdict $e).Status | Should -Be 'Fail'
        }
        $e=New-PqcTestEvidence; $e.ClientOfferedGroups=@(29)
        (Verdict $e).Status | Should -Be 'Fail'
        $e=New-PqcTestEvidence; $e.ClientCapabilitiesVerified=$false
        (Verdict $e).Status | Should -Be 'Fail'
        $e=New-PqcTestEvidence; $e.ClientOfferedGroups=@(512)
        (Verdict $e).Status | Should -Be 'Fail'
    }

    It 'accepts ML-DSA and both SLH-DSA PKIX OID families with exact key and signature lengths' {
        foreach ($n in @(17,18,19)) {
            $i=$n-17; $oid="2.16.840.1.101.3.4.3.$n"
            (Verdict (New-PqcTestEvidence -Oid $oid -Key @(1312,1952,2592)[$i] -Signature @(2420,3309,4627)[$i])).Status | Should -Be 'Pass'
        }
        foreach ($n in @(20..31)+@(35..46)) {
            $i=if ($n -le 31) { ($n-20)%6 } else { ($n-35)%6 }
            $oid="2.16.840.1.101.3.4.3.$n"
            (Verdict (New-PqcTestEvidence -Oid $oid -Key @(32,32,48,48,64,64)[$i] -Signature @(7856,17088,16224,35664,29792,49856)[$i])).Status | Should -Be 'Pass'
        }
        foreach ($n in @(32,33,34,47)) {
            (Verdict (New-PqcTestEvidence -Oid "2.16.840.1.101.3.4.3.$n" -Key 32 -Signature 7856)).Status | Should -Be 'Fail'
        }
    }

    It 'rejects malformed metadata, path mismatch, and incomplete observations without erasing concurrent failures' {
        $e=New-PqcTestEvidence; $e.ValidatedPath[0].SignatureParametersAbsent=$false
        (Verdict $e).Status | Should -Be 'Fail'
        $e=New-PqcTestEvidence; $e.ValidatedPath[0].TbsSignatureOid='1.2.840.113549.1.1.11'
        (Verdict $e).Status | Should -Be 'Fail'
        $e=New-PqcTestEvidence; $e.ValidatedPath[0].PublicKeyBytes=1
        (Verdict $e).Status | Should -Be 'Fail'
        $e=New-PqcTestEvidence; $e.LeafFingerprintSha256=('b'*64)
        (Verdict $e).Status | Should -Be 'Fail'
        $e=New-PqcTestEvidence; $e.ValidatedPath += [pscustomobject]@{PublicKeyOid='1.2.840.113549.1.1.1';StructureValid=$true}
        (Verdict $e).Status | Should -Be 'Fail'
        $e=New-PqcTestEvidence; $e.ValidatedPath += @($e.ValidatedPath[0]) * 8
        (Verdict $e).Status | Should -Be 'Fail'
        $e=New-PqcTestEvidence; $e.ValidatedPath[0].StructureValid='true'
        (Verdict $e).Status | Should -Be 'Fail'
        $e=New-PqcTestEvidence; $e.ValidatedPath[0].PublicKeyParametersAbsent=1
        (Verdict $e).Status | Should -Be 'Fail'
        $e=New-PqcTestEvidence; $e.ValidatedPath[0].PublicKeyUnusedBits='0'
        (Verdict $e).Status | Should -Be 'Fail'
        $e=New-PqcTestEvidence; $e.KeyExchangeGroupId='513'
        (Verdict $e).Status | Should -Be 'Fail'
        $e=New-PqcTestEvidence; $e.CipherSuiteId='4865'
        (Verdict $e).Status | Should -Be 'Fail'
        $e=New-PqcTestEvidence; $e.AuthenticatedPeer='true'
        (Verdict $e).Status | Should -Be 'Fail'
        $e=New-PqcTestEvidence; $e.FreshHandshake=1
        (Verdict $e).Status | Should -Be 'Fail'
        $e=New-PqcTestEvidence; $e.ClientCapabilitiesVerified='true'
        (Verdict $e).Status | Should -Be 'Fail'
        $e=New-PqcTestEvidence; $e.ClientOfferedGroups=@('513')
        (Verdict $e).Status | Should -Be 'Fail'
        $e=New-PqcTestEvidence; $e.FailureCode='TranscriptUnverifiable'; $e.ObservationSucceeded=$false
        $e.KeyExchangeGroupId=29
        $v=Verdict $e
        $v.Status | Should -Be 'Fail'
        $v.Measured.Dimensions[0].Current | Should -Be 'TranscriptUnverifiable'
        @($v.Measured.Dimensions | Where-Object { $_.Result -eq 'Fail' }).Count | Should -BeGreaterThan 1
        $v.Measured.PSObject.Properties.Name | Should -Not -Contain 'CertificateRawData'
    }

    It 'parses a native RSA self-signed certificate as structurally classical, not PQ' {
        $rsa=[Security.Cryptography.RSA]::Create(2048)
        try {
            $request=[Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=offline.invalid',$rsa,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $cert=$request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-2),[DateTimeOffset]::UtcNow.AddMinutes(2))
            try {
                $metadata=$probe::ParseCertificate($cert.RawData)
                $metadata.StructureValid | Should -BeTrue
                $metadata.PublicKeyOid | Should -Be '1.2.840.113549.1.1.1'
                $e=New-PqcTestEvidence; $e.ValidatedPath=@($metadata)
                (Verdict $e).Status | Should -Be 'Fail'
            } finally { $cert.Dispose() }
        } finally { $rsa.Dispose() }
        $probe::ParseCertificate([byte[]](1,2,3)).StructureValid | Should -BeFalse
        $probe::ParseCertificate([byte[]]::new(262145)).StructureValid | Should -BeFalse
    }
    It 'parses synthetic DER OIDs and lengths without mistaking unvalidated fixtures for authenticated peers' {
        foreach ($n in @(17,18,19)+@(20..31)+@(35..46)) {
            $key=0; $signature=0
            if ($n -le 19) { $i=$n-17; $key=@(1312,1952,2592)[$i]; $signature=@(2420,3309,4627)[$i] }
            else { $i=if($n -le 31){($n-20)%6}else{($n-35)%6}
                $key=@(32,32,48,48,64,64)[$i]; $signature=@(7856,17088,16224,35664,29792,49856)[$i] }
            $oid="2.16.840.1.101.3.4.3.$n"
            $meta=$probe::ParseCertificate((SyntheticDer $oid $key $signature))
            $meta.StructureValid | Should -BeTrue
            $meta.PublicKeyOid | Should -Be $oid
            $meta.PublicKeyBytes | Should -Be $key
            $meta.SignatureBytes | Should -Be $signature
            $e=New-PqcTestEvidence -Oid $oid -Key $key -Signature $signature
            $e.ValidatedPath=@($meta)
            $e.LeafFingerprintSha256=$meta.FingerprintSha256
            (Verdict $e).Status | Should -Be 'Pass'
            $e.AuthenticatedPeer=$false
            (Verdict $e).Status | Should -Be 'Fail'
        }
        $oid='2.16.840.1.101.3.4.3.18'
        $m=$probe::ParseCertificate((SyntheticDer $oid 1952 3309 -outerOid '2.16.840.1.101.3.4.3.17'))
        $m.StructureValid | Should -BeFalse
        $m=$probe::ParseCertificate((SyntheticDer $oid 1952 3309 -Parameters))
        $m.PublicKeyParametersAbsent | Should -BeFalse
        $m.SignatureParametersAbsent | Should -BeFalse
        $e=New-PqcTestEvidence; $e.ValidatedPath=@($m)
        (Verdict $e).Status | Should -Be 'Fail'
        $leaf=New-PqcTestEvidence -Oid '2.16.840.1.101.3.4.3.20' -Key 32 -Signature 7856
        $leaf.ValidatedPath[0].SignatureOid='2.16.840.1.101.3.4.3.20'
        $issuer=New-PqcTestEvidence -Oid '2.16.840.1.101.3.4.3.35' -Key 32 -Signature 7856
        $leaf.ValidatedPath=@($leaf.ValidatedPath[0],$issuer.ValidatedPath[0])
        (Verdict $leaf).Status | Should -Be 'Fail'
        $leaf.ValidatedPath[0].SignatureOid='2.16.840.1.101.3.4.3.35'
        $leaf.ValidatedPath[0].TbsSignatureOid='2.16.840.1.101.3.4.3.35'
        (Verdict $leaf).Status | Should -Be 'Pass'
        $leaf.ValidatedPath[1].SignatureOid='2.16.840.1.101.3.4.3.20'
        $leaf.ValidatedPath[1].TbsSignatureOid='2.16.840.1.101.3.4.3.20'
        (Verdict $leaf).Status | Should -Be 'Fail'
    }

    It 'fails closed for truncated, oversized and malformed transcript inputs' {
        $probe::ParseHandshake([byte[]](22,3,3,0,4,1,0,0),[byte[]]@()).Valid | Should -BeFalse
        $probe::ParseHandshake([byte[]]::new(65537),[byte[]]@()).Valid | Should -BeFalse
        $probe::ParseHandshake([byte[]]@(),[byte[]]@()).Valid | Should -BeFalse
    }
    It 'captures only bytes actually read, passes writes through and disposes owned streams' {
        $inner=[IO.MemoryStream]::new()
        $inner.Write([byte[]]@(1,2,3),0,3); $inner.Position=0
        $captureType=$probe.Assembly.GetType("$($probe.Namespace).CaptureStream")
        $capture=[Activator]::CreateInstance($captureType,@($inner))
        try {
            $buffer=[byte[]]::new(5)
            $n=$capture.ReadAsync($buffer,0,5,[Threading.CancellationToken]::None).GetAwaiter().GetResult()
            $n | Should -Be 3
            ($capture.ServerBytes -join ',') | Should -Be '1,2,3'
            $null=$capture.WriteAsync([byte[]]@(4,5),0,2,[Threading.CancellationToken]::None).GetAwaiter().GetResult()
            ($capture.ClientBytes -join ',') | Should -Be '4,5'
            ($inner.ToArray() -join ',') | Should -Be '1,2,3,4,5'
        } finally { $capture.Dispose() }
        $inner.CanRead | Should -BeFalse
    }
    It 'retains only plaintext records across split boundaries and forwards >100 KiB encrypted flights without overflow' {
        $client=ClientHello; $server=ServerHello
        $encrypted=[collections.generic.List[byte]]::new()
        for ($i=0; $i -lt 7; $i++) { $encrypted.AddRange([byte[]](TlsRecord ([byte[]]::new(16384)) 23)) }
        $encryptedTail=$encrypted.ToArray()
        $encryptedTail.Length | Should -BeGreaterThan 102400
        $captureType=$probe.Assembly.GetType("$($probe.Namespace).CaptureStream")
        $incoming=[byte[]]@($server + $encryptedTail)
        $inner=[IO.MemoryStream]::new($incoming)
        $capture=[Activator]::CreateInstance($captureType,@($inner))
        try {
            $buffer=[byte[]]::new($incoming.Length)
            $n=$capture.ReadAsync($buffer,0,$buffer.Length,[Threading.CancellationToken]::None).GetAwaiter().GetResult()
            $n | Should -Be $incoming.Length
            [Convert]::ToHexString($buffer) | Should -Be ([Convert]::ToHexString($incoming))
            $capture.Overflow | Should -BeFalse
            [Convert]::ToHexString($capture.ServerBytes) | Should -Be ([Convert]::ToHexString($server))
            $capture.ServerBytes.Length | Should -Be $server.Length
            $probe::ParseHandshake($client,$capture.ServerBytes).Valid | Should -BeTrue
        } finally { $capture.Dispose() }

        $inner=[IO.MemoryStream]::new($incoming)
        $capture=[Activator]::CreateInstance($captureType,@($inner))
        try {
            $buffer=[byte[]]::new($incoming.Length)
            foreach ($length in @(1,2,16,($server.Length-19),1)) {
                $n=$capture.Read($buffer,0,$length)
                $n | Should -Be $length
            }
            while ($capture.Read($buffer,0,$buffer.Length) -gt 0) { }
            $capture.Overflow | Should -BeFalse
            [Convert]::ToHexString($capture.ServerBytes) | Should -Be ([Convert]::ToHexString($server))
        } finally { $capture.Dispose() }

        $inner=[IO.MemoryStream]::new()
        $capture=[Activator]::CreateInstance($captureType,@($inner))
        try {
            # Split the header and payload before the next application-data header.
            foreach ($chunk in @([byte[]]$client[0..0],[byte[]]$client[1..2],
                [byte[]]$client[3..20],[byte[]]$client[21..($client.Length-1)],
                [byte[]]@($encryptedTail[0]))) {
                $capture.Write($chunk,0,$chunk.Length)
            }
            $capture.Write($encryptedTail,1,$encryptedTail.Length-1)
            $capture.Overflow | Should -BeFalse
            [Convert]::ToHexString($capture.ClientBytes) | Should -Be ([Convert]::ToHexString($client))
            [Convert]::ToHexString($inner.ToArray()) | Should -Be ([Convert]::ToHexString([byte[]]@($client+$encryptedTail)))
        } finally { $capture.Dispose() }

        $oversize=TlsRecord ([byte[]]::new(65535))
        $capture=[Activator]::CreateInstance($captureType,@([IO.MemoryStream]::new()))
        try {
            $capture.Write($oversize,0,$oversize.Length)
            $capture.Overflow | Should -BeTrue
            $capture.ClientBytes.Length | Should -Be 65536
        } finally { $capture.Dispose() }
    }
    It 'keeps bounded capture, strict platform callback, no resumption and environment-only revocation provenance' {
        $source=[IO.File]::ReadAllText([IO.Path]::GetFullPath("$PSScriptRoot/../../../pack/helpers/31.PqcAssessment.ps1"))
        $source | Should -Match 'const int Max = 65536'
        $source | Should -Match 'readonly byte\[\] buffer = new byte\[Max\]'
        $source | Should -Match 'chain\.ChainElements\.Count>8'
        $source | Should -Match 'der\.Length>262144'
        $source | Should -Match 'errors!=SslPolicyErrors\.None'
        $source | Should -Match 'return errors==SslPolicyErrors\.None'
        $source | Should -Match 'Volatile\.Read\(ref callbackCount\)==1&&validated&&!captureFailed'
        $source | Should -Match 'AllowTlsResume=false'
        $source | Should -Match 'parsed\.CipherSuiteId==result\.CipherSuiteId'
        $source | Should -Match 'CertificateRevocationCheckMode=X509RevocationMode\.NoCheck'
        $source | Should -Match 'EnvironmentPolicyNotIndependentlyVerified'
        $source | Should -Not -Match 'ServicePointManager|DangerousAcceptAnyServerCertificateValidator'
    }
    It 'parses fragmented TLS 1.3 ML-KEM/hybrid server selections and rejects transcript ambiguity' {
        foreach ($entry in @(@(512,800,768),@(513,1184,1088),@(514,1568,1568),
            @(4587,1249,1153),@(4588,1216,1120),@(4589,1665,1665))) {
            $client=ClientHello $entry[0] $entry[1]; $server=ServerHello $entry[0] $entry[2]
            $result=$probe::ParseHandshake($client,$server)
            $result.Valid | Should -BeTrue
            $result.KeyExchangeGroupId | Should -Be $entry[0]
            $message=$client[5..($client.Length-1)]
            $split=[byte[]]@((TlsRecord ([byte[]]$message[0..2])) + (TlsRecord ([byte[]]$message[3..($message.Length-1)])))
            $probe::ParseHandshake($split,$server).Valid | Should -BeTrue
            $probe::ParseHandshake($client,[byte[]]@($server + (TlsRecord ([byte[]]@(1,0,0,0))))).Valid | Should -BeFalse
            $probe::ParseHandshake($client,(ServerHello $entry[0] ($entry[2]-1))).Valid | Should -BeFalse
        }
        $c=ClientHello
        $s=ServerHello
        $probe::ParseHandshake($c,([byte[]]@($s + [byte]23))).Valid | Should -BeTrue
        $probe::ParseHandshake(([byte[]]@($c + [byte]23)),$s).Valid | Should -BeTrue
        $probe::ParseHandshake($c,([byte[]]@($s + [byte[]]@(23,3,3,255,255,42)))).Valid | Should -BeTrue
        $probe::ParseHandshake($c,([byte[]]@($s + [byte[]]@(22,3)))).Valid | Should -BeFalse
        $probe::ParseHandshake($c,([byte[]]@($s + (TlsRecord ([byte[]]@(1,0,0,0)))))).Valid | Should -BeFalse
        $probe::ParseHandshake($c,(ServerHello -cipher 4866)).Valid | Should -BeFalse
        $probe::ParseHandshake((ClientHello -Ciphers @(4865,4866)),(ServerHello -cipher 4866)).Valid | Should -BeTrue
        $probe::ParseHandshake((ClientHello -VersionBytes ([byte[]]@(4,3,4,3,3))),(ServerHello)).Valid | Should -BeTrue
        $probe::ParseHandshake((ClientHello -VersionBytes ([byte[]]@(2,3,3))),(ServerHello)).Valid | Should -BeFalse
        $probe::ParseHandshake((ClientHello -VersionBytes ([byte[]]@(4,3,4,3,4))),(ServerHello)).Valid | Should -BeFalse
        $probe::ParseHandshake((ClientHello -Psk),(ServerHello)).Valid | Should -BeFalse
        $probe::ParseHandshake($c,(ServerHello -Psk)).Valid | Should -BeFalse
        $probe::ParseHandshake((ClientHello -Duplicate),(ServerHello)).Valid | Should -BeFalse
        $probe::ParseHandshake($c,(ServerHello -Duplicate)).Valid | Should -BeFalse
        $probe::ParseHandshake((ClientHello -Session),(ServerHello)).Valid | Should -BeFalse
        $probe::ParseHandshake($c,(ServerHello -Cookie)).Valid | Should -BeFalse
        $probe::ParseHandshake($c,(ServerHello -Session)).Valid | Should -BeFalse
        $probe::ParseHandshake((ClientHello -SessionId ([byte[]]@(42))),(ServerHello -SessionId ([byte[]]@(42)))).Valid | Should -BeTrue
        $probe::ParseHandshake((ClientHello -SessionId ([byte[]]@(42))),(ServerHello -SessionId ([byte[]]@(43)))).Valid | Should -BeFalse
        $probe::ParseHandshake($c,(ServerHello -UnknownExtension)).Valid | Should -BeFalse
        $probe::ParseHandshake($c,(ServerHello -BadCookie -Hrr)).Valid | Should -BeFalse
        $probe::ParseHandshake($c,(ServerHello -group 512 -shareLength 768)).Valid | Should -BeFalse
        $probe::ParseHandshake($c,(ServerHello -Hrr)).Valid | Should -BeFalse
        $first=ClientHello -group 513 -shareLength 800 -offerAdditional 512 -shareGroup 512
        $second=ClientHello -group 513 -shareLength 1184 -offerAdditional 512
        $hrr=ServerHello -group 513 -Hrr -Cookie
        $final=ServerHello -group 513 -shareLength 1088
        $probe::ParseHandshake(([byte[]]@($first+$second)),([byte[]]@($hrr+$final))).Valid | Should -BeTrue
        $probe::ParseHandshake(([byte[]]@($first+$second)),([byte[]]@($hrr+(ServerHello -group 512 -shareLength 768)))).Valid | Should -BeFalse
        $probe::ParseHandshake(([byte[]]@($first+(ClientHello -group 513 -shareLength 1184 -offerAdditional 512 -Ciphers @(4866)))),([byte[]]@($hrr+$final))).Valid | Should -BeFalse
        $probe::ParseHandshake(([byte[]]@($first+(ClientHello -group 513 -shareLength 1184 -offerAdditional 512 -SessionId ([byte[]]@(42))))),([byte[]]@($hrr+$final))).Valid | Should -BeFalse
    }
}
}
