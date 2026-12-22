# Private native helper. The embedded source is fixed pack code, not a runtime extension point.
function Get-VbrPqcProbeType {
    $source = @'
using System;
using System.IO;
using System.Net.Sockets;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Formats.Asn1;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
namespace VbrPqc_NAMESPACE {
public sealed class CertInfo {
 public string PublicKeyOid {get;set;} public bool PublicKeyParametersAbsent {get;set;}
 public int PublicKeyBytes {get;set;} public int PublicKeyUnusedBits {get;set;}
 public string SignatureOid {get;set;} public string TbsSignatureOid {get;set;}
 public bool SignatureParametersAbsent {get;set;} public int SignatureBytes {get;set;}
 public int SignatureUnusedBits {get;set;} public bool StructureValid {get;set;}
 public string FingerprintSha256 {get;set;}
}
public sealed class HandshakeInfo {
 public bool Valid {get;set;} public string FailureCode {get;set;} = "TranscriptUnverifiable";
 public int[] ClientOfferedGroups {get;set;} = Array.Empty<int>();
 public bool ClientCapabilitiesVerified {get;set;} public int KeyExchangeGroupId {get;set;}
 public int CipherSuiteId {get;set;}
}
public sealed class ProbeResult {
 public bool ObservationSucceeded {get;set;} public string FailureCode {get;set;} = "ObservationUnavailable";
 public string TlsProtocol {get;set;} public int CipherSuiteId {get;set;}
 public int[] ClientOfferedGroups {get;set;} = Array.Empty<int>();
 public bool ClientCapabilitiesVerified {get;set;} public int KeyExchangeGroupId {get;set;}
 public bool FreshHandshake {get;set;} public bool AuthenticatedPeer {get;set;}
 public CertInfo[] ValidatedPath {get;set;} = Array.Empty<CertInfo>();
}
// Only plaintext TLS record headers and payloads are retained. TLS 1.3 encrypted
// handshake flights use application_data records and must not consume this budget.
internal sealed class PlaintextRecordCaptureSink {
 const int Max = 65536;
 readonly byte[] buffer = new byte[Max];
 int count, headerBytes, payloadRemaining;
 bool stopped;
 public bool Overflow {get;private set;}
 public byte[] Snapshot() => buffer.AsSpan(0,count).ToArray();
 public void Append(ReadOnlySpan<byte> bytes) {
   int p=0;
   while(p<bytes.Length && !stopped && !Overflow) {
     if(payloadRemaining==0) {
       // Stop at the first byte of the encrypted record header, even if the
       // remainder of this read contains a large encrypted certificate flight.
       if(headerBytes==0 && bytes[p]==23) { stopped=true; break; }
       int n=Math.Min(5-headerBytes,Math.Min(bytes.Length-p,Max-count));
       if(n==0) { Overflow=true; break; }
       bytes.Slice(p,n).CopyTo(buffer.AsSpan(count,n)); p+=n; count+=n; headerBytes+=n;
       if(headerBytes==5) {
         payloadRemaining=(buffer[count-2]<<8)|buffer[count-1]; headerBytes=0;
       }
     } else {
       int n=Math.Min(payloadRemaining,Math.Min(bytes.Length-p,Max-count));
       if(n==0) { Overflow=true; break; }
       bytes.Slice(p,n).CopyTo(buffer.AsSpan(count,n)); p+=n; count+=n; payloadRemaining-=n;
     }
   }
 }
 public void Clear() { Array.Clear(buffer,0,buffer.Length); count=0; headerBytes=0; payloadRemaining=0; stopped=true; }
}
public sealed class CaptureStream : Stream {
 readonly Stream inner;
 readonly PlaintextRecordCaptureSink reads = new PlaintextRecordCaptureSink(), writes = new PlaintextRecordCaptureSink();
 public bool Overflow => reads.Overflow || writes.Overflow;
 public CaptureStream(Stream stream) { inner = stream; }
 public byte[] ClientBytes => writes.Snapshot(); public byte[] ServerBytes => reads.Snapshot();
 public override bool CanRead => inner.CanRead; public override bool CanWrite => inner.CanWrite;
 public override bool CanSeek => false; public override long Length => throw new NotSupportedException();
 public override long Position {get => throw new NotSupportedException(); set => throw new NotSupportedException();}
 public override int Read(byte[] b,int o,int c) { int n=inner.Read(b,o,c); reads.Append(b.AsSpan(o,n)); return n; }
 public override int Read(Span<byte> b) { int n=inner.Read(b); reads.Append(b.Slice(0,n)); return n; }
 public override async Task<int> ReadAsync(byte[] b,int o,int c,CancellationToken t) {
   int n=await inner.ReadAsync(b,o,c,t).ConfigureAwait(false); reads.Append(b.AsSpan(o,n)); return n;
 }
 public override async ValueTask<int> ReadAsync(Memory<byte> b,CancellationToken t=default) {
   int n=await inner.ReadAsync(b,t).ConfigureAwait(false); reads.Append(b.Span.Slice(0,n)); return n;
 }
 public override void Write(byte[] b,int o,int c) { writes.Append(b.AsSpan(o,c)); inner.Write(b,o,c); }
 public override void Write(ReadOnlySpan<byte> b) { writes.Append(b); inner.Write(b); }
 public override async Task WriteAsync(byte[] b,int o,int c,CancellationToken t) {
   writes.Append(b.AsSpan(o,c)); await inner.WriteAsync(b,o,c,t).ConfigureAwait(false);
 }
 public override async ValueTask WriteAsync(ReadOnlyMemory<byte> b,CancellationToken t=default) {
   writes.Append(b.Span); await inner.WriteAsync(b,t).ConfigureAwait(false);
 }
 public override void Flush() => inner.Flush();
 public override Task FlushAsync(CancellationToken t) => inner.FlushAsync(t);
 public override long Seek(long o,SeekOrigin s) => throw new NotSupportedException();
 public override void SetLength(long n) => throw new NotSupportedException();
   protected override void Dispose(bool disposing) {
     if(disposing) { try { reads.Clear(); } finally { try { writes.Clear(); } finally { inner.Dispose(); } } }
    base.Dispose(disposing);
  }
}
public static class Probe {
 static int U16(byte[] b,int p) => (b[p]<<8)|b[p+1];
  static byte[] Part(byte[] b,int p,int n,List<byte[]> owned=null) {
    if(p<0||n<0||p>b.Length-n) throw new FormatException(); var copy=b.AsSpan(p,n).ToArray(); owned?.Add(copy); return copy;
  }
 static int Take(byte[] b,ref int p,int end,int width) { if(width<0||p>end-width) throw new FormatException(); int v=width==1?b[p]:U16(b,p); p+=width; return v; }
 static int Block(byte[] b,ref int p,int end,int width) { int n=Take(b,ref p,end,width); if(n> end-p) throw new FormatException(); int e=p+n; return e; }
  static Dictionary<int,byte[]> Extensions(byte[] b,ref int p,int end,List<byte[]> owned) {
   int stop=Block(b,ref p,end,2); if(stop!=end) throw new FormatException();
   var d=new Dictionary<int,byte[]>();
    while(p<stop) { int id=Take(b,ref p,stop,2), n=Take(b,ref p,stop,2); if(n>stop-p || !d.TryAdd(id,Part(b,p,n,owned))) throw new FormatException(); p+=n; }
   return d;
 }
 static readonly byte[] Hrr=Convert.FromHexString("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C");
  static (int[] groups,Dictionary<int,int> shares,byte[] session,int[] ciphers) Client(byte[] b,List<byte[]> owned) {
   int p=0,end=b.Length;
    if(Take(b,ref p,end,2)!=0x0303) throw new FormatException("legacy"); p+=32;
    int sid=Block(b,ref p,end,1); if(sid-p>32) throw new FormatException("sid"); byte[] session=Part(b,p,sid-p,owned); p=sid;
    int cipher=Block(b,ref p,end,2); if(cipher-p<2 || (cipher-p)%2!=0) throw new FormatException("cipher length");
    var ciphers=new List<int>(); while(p<cipher) { int id=Take(b,ref p,cipher,2); if(ciphers.Contains(id)) throw new FormatException("cipher duplicate"); ciphers.Add(id); }
    int compress=Block(b,ref p,end,1); if(compress-p!=1 || b[p]!=0) throw new FormatException("compress"); p=compress;
    var ext=Extensions(b,ref p,end,owned);
    if(ext.ContainsKey(34)||ext.ContainsKey(41)||!ext.ContainsKey(43)||!ext.ContainsKey(10)||!ext.ContainsKey(51)) throw new FormatException("ext presence");
    byte[] versions=ext[43]; p=0; int vend=Block(versions,ref p,versions.Length,1);
    if(vend!=versions.Length || vend-p<2 || (vend-p)%2!=0) throw new FormatException("versions length");
    var supported=new HashSet<int>(); while(p<vend) { if(!supported.Add(Take(versions,ref p,vend,2))) throw new FormatException("versions duplicate"); }
    if(!supported.Contains(0x0304)) throw new FormatException("versions missing");
   byte[] g=ext[10]; p=0; int stop=Block(g,ref p,g.Length,2);
    if(stop!=g.Length || (stop-p)%2!=0 || stop==p) throw new FormatException("groups length");
    var groups=new List<int>(); while(p<stop) { int x=Take(g,ref p,stop,2); if(groups.Contains(x)) throw new FormatException("groups duplicate"); groups.Add(x); }
    byte[] s=ext[51]; p=0; stop=Block(s,ref p,s.Length,2); if(stop!=s.Length || stop==p) throw new FormatException("shares length");
    var shares=new Dictionary<int,int>(); while(p<stop) { int id=Take(s,ref p,stop,2); int next=Block(s,ref p,stop,2); if(next==p || !shares.TryAdd(id,next-p) || !groups.Contains(id)) throw new FormatException("shares invalid"); p=next; }
    return (groups.ToArray(),shares,session,ciphers.ToArray());
  }
  static (int group,int cipher,bool hrr) Server(byte[] b,int[] offered,byte[] expectedSession,int[] offeredCiphers,List<byte[]> owned) {
   int p=0,end=b.Length;
   if(Take(b,ref p,end,2)!=0x0303) throw new FormatException();
    byte[] random=Part(b,p,32,owned); p+=32; bool hrr=random.SequenceEqual(Hrr);
    int sid=Block(b,ref p,end,1); if(sid-p>32 || !b.AsSpan(p,sid-p).SequenceEqual(expectedSession)) throw new FormatException(); p=sid;
    int cipherId=Take(b,ref p,end,2); if(!offeredCiphers.Contains(cipherId) || Take(b,ref p,end,1)!=0) throw new FormatException();
    var ext=Extensions(b,ref p,end,owned);
   if(!ext.TryGetValue(43,out var version)||!version.SequenceEqual(new byte[]{3,4})||
       !ext.TryGetValue(51,out var share)||ext.Keys.Any(x=>x!=43 && x!=51 && !(hrr&&x==44))) throw new FormatException();
    if(hrr && ext.TryGetValue(44,out var cookie)) {
      int c=0, stop=Block(cookie,ref c,cookie.Length,2);
      if(stop!=cookie.Length || stop==c) throw new FormatException();
    }
   p=0; int group=Take(share,ref p,share.Length,2);
   if(!offered.Contains(group)) throw new FormatException();
   if(hrr) { if(p!=share.Length) throw new FormatException(); }
   else { int next=Block(share,ref p,share.Length,2); if(next!=share.Length || next==p) throw new FormatException(); }
   return (group,cipherId,hrr);
 }
  static List<(int,byte[])> Messages(byte[] bytes,bool client,List<byte[]> owned) {
     using var handshake=new MemoryStream(bytes.Length); int p=0;
     try {
    while(p<bytes.Length) {
    if(bytes[p]==23) break; // Encrypted TLS 1.3 record: native SslStream authenticates the rest.
    if(bytes.Length-p<5 || bytes[p+1]!=3 || (bytes[p+2]!=3 && !(client && bytes[p+2]==1))) throw new FormatException();
   int type=bytes[p], length=U16(bytes,p+3); p+=5;
     if(length>bytes.Length-p || length>18432) throw new FormatException();
      if(type==22) { handshake.Write(bytes,p,length); }
     else if(type!=20 || length!=1 || bytes[p]!=1) throw new FormatException();
     p+=length;
   }
    byte[] h=handshake.ToArray(); owned.Add(h); var result=new List<(int,byte[])>(); p=0;
    while(p<h.Length) { if(h.Length-p<4) throw new FormatException(); int type=h[p], n=(h[p+1]<<16)|(h[p+2]<<8)|h[p+3]; p+=4;
      result.Add((type,Part(h,p,n,owned))); p+=n; }
    return result;
    } finally { if(handshake.TryGetBuffer(out var buffer) && buffer.Array!=null) Array.Clear(buffer.Array,0,buffer.Array.Length); }
 }
 static int Expected(int group,bool server) => group switch {
   512 => server?768:800, 513 => server?1088:1184, 514 => 1568,
   4587 => server?1153:1249, 4588 => server?1120:1216, 4589 => 1665, _ => -1 };
  public static HandshakeInfo ParseHandshake(byte[] client,byte[] server) {
    var result=new HandshakeInfo(); var owned=new List<byte[]>();
   try {
     if(client==null||server==null||client.Length>65536||server.Length>65536) return result;
      var cm=Messages(client,true,owned); var sm=Messages(server,false,owned);
     if(cm.Count<1||cm.Count>2||sm.Count<1||sm.Count>2||cm.Any(x=>x.Item1!=1)||sm.Any(x=>x.Item1!=2)) return result;
      var first=Client(cm[0].Item2,owned); result.ClientOfferedGroups=first.groups;
      var initial=Server(sm[0].Item2,first.groups,first.session,first.ciphers,owned); var final=initial;
     if(initial.hrr) {
       if(cm.Count!=2||sm.Count!=2||first.shares.ContainsKey(initial.group)) return result;
        var second=Client(cm[1].Item2,owned);
        if(!second.groups.SequenceEqual(first.groups)||!second.ciphers.SequenceEqual(first.ciphers)||
           !second.session.SequenceEqual(first.session)||second.shares.Count!=1||!second.shares.ContainsKey(initial.group)) return result;
        final=Server(sm[1].Item2,first.groups,first.session,first.ciphers,owned);
       if(final.hrr||final.group!=initial.group||final.cipher!=initial.cipher) return result;
       first=second;
     } else if(cm.Count!=1||sm.Count!=1) return result;
     if(!first.shares.TryGetValue(final.group,out int sent) || sent!=Expected(final.group,false) ||
        final.group==0 || Expected(final.group,true)<0) {
       // Non-approved groups remain parseable as observations, but cannot establish PQ capability.
       if(!first.shares.ContainsKey(final.group)) return result;
     }
     // Validate selected key exchange payload length in the final server hello.
     byte[] body=sm[sm.Count-1].Item2; int p=34, end=body.Length;
      p=Block(body,ref p,end,1); p+=3; var ex=Extensions(body,ref p,end,owned);
     byte[] share=ex[51]; int pos=2, stop=Block(share,ref pos,share.Length,2);
     if(stop!=share.Length || (Expected(final.group,true)>0 && stop-pos!=Expected(final.group,true))) return result;
     if(Expected(final.group,false)>0 && sent!=Expected(final.group,false)) return result;
     result.KeyExchangeGroupId=final.group; result.CipherSuiteId=final.cipher;
     result.ClientCapabilitiesVerified=true; result.Valid=true; result.FailureCode="None";
    } catch { result.Valid=false; result.FailureCode="TranscriptUnverifiable"; }
    finally { foreach(var bytes in owned) Array.Clear(bytes,0,bytes.Length); }
   return result;
 }
 static (string oid,bool absent) Algorithm(AsnReader reader) {
   var a=reader.ReadSequence(); string oid=a.ReadObjectIdentifier(); bool absent=!a.HasData;
   if(!absent) a.ReadEncodedValue(); a.ThrowIfNotEmpty(); return (oid,absent);
 }
  public static CertInfo ParseCertificate(byte[] cert) {
    var c=new CertInfo();
    if(cert==null||cert.Length==0||cert.Length>262144) return c;
    byte[] digest=null, keyBits=null, signatureBits=null;
    try {
      digest=SHA256.HashData(cert); c.FingerprintSha256=Convert.ToHexString(digest).ToLowerInvariant();
     var r=new AsnReader(cert,AsnEncodingRules.DER); var outer=r.ReadSequence(); var tbs=outer.ReadSequence();
     if(tbs.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific,0))) tbs.ReadEncodedValue();
     tbs.ReadIntegerBytes(); var tbsSig=Algorithm(tbs); c.TbsSignatureOid=tbsSig.oid;
     tbs.ReadEncodedValue(); tbs.ReadEncodedValue(); tbs.ReadEncodedValue();
     var spki=tbs.ReadSequence(); var pkAlg=Algorithm(spki); c.PublicKeyOid=pkAlg.oid; c.PublicKeyParametersAbsent=pkAlg.absent;
      keyBits=spki.ReadBitString(out int pkUnused); c.PublicKeyBytes=keyBits.Length; c.PublicKeyUnusedBits=pkUnused; spki.ThrowIfNotEmpty();
     while(tbs.HasData) tbs.ReadEncodedValue();
     var sigAlg=Algorithm(outer); c.SignatureOid=sigAlg.oid; c.SignatureParametersAbsent=sigAlg.absent;
      signatureBits=outer.ReadBitString(out int sigUnused); c.SignatureBytes=signatureBits.Length; c.SignatureUnusedBits=sigUnused;
     outer.ThrowIfNotEmpty(); r.ThrowIfNotEmpty();
     c.StructureValid=c.TbsSignatureOid==c.SignatureOid && tbsSig.absent==sigAlg.absent;
    } catch { c.StructureValid=false; }
    finally { if(digest!=null) Array.Clear(digest,0,digest.Length); if(keyBits!=null) Array.Clear(keyBits,0,keyBits.Length);
      if(signatureBits!=null) Array.Clear(signatureBits,0,signatureBits.Length); }
   return c;
 }
 public static ProbeResult Observe(string host,int port,CancellationToken cancellationToken) {
   var result=new ProbeResult();
   if(string.IsNullOrWhiteSpace(host)||port<1||port>65535) return result;
   using var deadline=CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
   deadline.CancelAfter(TimeSpan.FromSeconds(30));
   using var tcp=new TcpClient(); CaptureStream capture=null; SslStream tls=null;
    var path=new List<byte[]>(); bool validated=false, captureFailed=false; int callbackCount=0;
   try {
     tcp.ConnectAsync(host,port,deadline.Token).GetAwaiter().GetResult();
      capture=new CaptureStream(tcp.GetStream());
      tls=new SslStream(capture,false,(sender,certificate,chain,errors)=>{
          int invocation=Interlocked.Increment(ref callbackCount);
        byte[] peer=null;
        try {
            if(invocation!=1 || errors!=SslPolicyErrors.None || certificate==null || chain==null ||
             chain.ChainElements.Count<1 || chain.ChainElements.Count>8 || chain.ChainStatus.Length!=0) { captureFailed=true; return errors==SslPolicyErrors.None; }
          peer=certificate.Export(X509ContentType.Cert);
          if(peer.Length==0||peer.Length>262144) { captureFailed=true; return errors==SslPolicyErrors.None; }
          foreach(X509ChainElement element in chain.ChainElements) {
            if(element.Certificate==null||element.ChainElementStatus.Length!=0) { captureFailed=true; return errors==SslPolicyErrors.None; }
            var der=element.Certificate.Export(X509ContentType.Cert);
            if(der.Length==0||der.Length>262144) { Array.Clear(der,0,der.Length); captureFailed=true; return errors==SslPolicyErrors.None; }
            path.Add(der);
          }
          validated=path.Count==chain.ChainElements.Count&&peer.AsSpan().SequenceEqual(path[0]);
          if(!validated) captureFailed=true;
        } catch { validated=false; captureFailed=true; }
        finally { if(peer!=null) Array.Clear(peer,0,peer.Length); }
        return errors==SslPolicyErrors.None;
     });
     var options=new SslClientAuthenticationOptions { TargetHost=host, EnabledSslProtocols=SslProtocols.None,
       AllowTlsResume=false, CertificateRevocationCheckMode=X509RevocationMode.NoCheck };
     tls.AuthenticateAsClientAsync(options,deadline.Token).GetAwaiter().GetResult();
      result.AuthenticatedPeer=Volatile.Read(ref callbackCount)==1&&validated&&!captureFailed&&tls.IsAuthenticated&&tls.IsEncrypted;
      result.TlsProtocol=tls.SslProtocol.ToString(); result.CipherSuiteId=(int)tls.NegotiatedCipherSuite;
      byte[] sent=null, received=null; HandshakeInfo parsed;
      try { sent=capture.ClientBytes; received=capture.ServerBytes; parsed=ParseHandshake(sent,received); }
      finally { if(sent!=null) Array.Clear(sent,0,sent.Length); if(received!=null) Array.Clear(received,0,received.Length); }
     result.ClientOfferedGroups=parsed.ClientOfferedGroups; result.ClientCapabilitiesVerified=parsed.ClientCapabilitiesVerified;
     result.KeyExchangeGroupId=parsed.KeyExchangeGroupId;
     result.FreshHandshake=parsed.Valid&&!capture.Overflow;
     result.ValidatedPath=path.Select(ParseCertificate).ToArray();
     result.ObservationSucceeded=result.AuthenticatedPeer&&result.FreshHandshake&&parsed.CipherSuiteId==result.CipherSuiteId;
     result.FailureCode=result.ObservationSucceeded?"None":(parsed.Valid?"PeerAuthenticationUnavailable":parsed.FailureCode);
   } catch { result.FailureCode="ObservationUnavailable"; }
    finally {
      try { tls?.Dispose(); } catch { /* Never skip owned-buffer cleanup. */ }
      try { capture?.Dispose(); } catch { /* The TcpClient is independently disposed. */ }
      foreach(var der in path) Array.Clear(der,0,der.Length);
    }
   return result;
 }
}
}
'@
    $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($source))).Substring(0, 24)
    $name = "VbrPqc_$hash"
    $type = "${name}.Probe" -as [type]
    if (-not $type) {
        try { Add-Type -TypeDefinition ($source.Replace('VbrPqc_NAMESPACE', $name)) -ErrorAction Stop | Out-Null }
        catch { return $null }
        $type = "${name}.Probe" -as [type]
    }
    return $type
}

function Get-VbrPqcGroupName {
    param($Id)
    if ($Id -isnot [int] -or $Id -lt 1 -or $Id -gt 65535) { return $null }
    # Display names only; the evaluator's PQ allowlist remains separate.
    switch ($Id) {
        23 { 'secp256r1' } 24 { 'secp384r1' } 25 { 'secp521r1' } 29 { 'X25519' } 30 { 'X448' }
        256 { 'ffdhe2048' } 257 { 'ffdhe3072' } 258 { 'ffdhe4096' } 259 { 'ffdhe6144' } 260 { 'ffdhe8192' }
        512 { 'MLKEM512' } 513 { 'MLKEM768' } 514 { 'MLKEM1024' }
        4587 { 'SecP256r1MLKEM768' } 4588 { 'X25519MLKEM768' } 4589 { 'SecP384r1MLKEM1024' }
        default { "Unrecognized TLS group $Id" }
    }
}

function Get-VbrPqcEndpointEvidence {
    [CmdletBinding()] param()
    $e = [ordered]@{ AcquiredAt = [DateTimeOffset]::UtcNow.ToString('o'); EndpointLabel = $null
        TransportSecurity = 'Unavailable'; ObservationSucceeded = $false; FailureCode = 'NoSession'
         TlsProtocol = $null; CipherSuiteId = 0; CipherSuiteName = $null
        ClientOfferedGroups = @(); ClientCapabilitiesVerified = $false; KeyExchangeGroupId = 0
         KeyExchangeGroupName = $null; FreshHandshake = $false; AuthenticatedPeer = $false
        ValidatedPath = @(); LeafFingerprintSha256 = $null
        RevocationProvenance = 'EnvironmentPolicyNotIndependentlyVerified' }
    $s = $script:VbrSession
    if (-not $s) { return [pscustomobject]$e }
    $e.TransportSecurity = [string]$s.TransportSecurity
    if ($s.Origin -isnot [uri] -or -not $s.Origin.IsAbsoluteUri -or $s.Origin.Scheme -cne 'https' -or
        $s.Origin.UserInfo -or $s.Origin.AbsolutePath -cne '/' -or $s.Origin.Query -or $s.Origin.Fragment -or
        $s.Origin.Port -lt 1) { $e.FailureCode = 'UnsafeOrigin'; return [pscustomobject]$e }
    $e.EndpointLabel = $s.Origin.GetLeftPart([System.UriPartial]::Authority)
    if ($s.TransportSecurity -cne 'Verified') { $e.FailureCode = 'OriginalTransportUnverified'; return [pscustomobject]$e }
    $type = Get-VbrPqcProbeType
    if (-not $type) { $e.FailureCode = 'ObservationUnavailable'; return [pscustomobject]$e }
    try {
        $token = if ($script:VbrControlBudget -and $script:VbrControlBudget.Cancellation) {
            $script:VbrControlBudget.Cancellation.Token
        } else { [Threading.CancellationToken]::None }
        $result = $type::Observe($s.Origin.IdnHost.Trim([char[]]@('[', ']')), $s.Origin.Port, $token)
        foreach ($key in @('ObservationSucceeded','FailureCode','TlsProtocol','CipherSuiteId','ClientOfferedGroups',
                'ClientCapabilitiesVerified','KeyExchangeGroupId','FreshHandshake','AuthenticatedPeer','ValidatedPath')) { $e[$key] = $result.$key }
        $e.CipherSuiteName = switch ($e.CipherSuiteId) { 4865 { 'TLS_AES_128_GCM_SHA256' } 4866 { 'TLS_AES_256_GCM_SHA384' } 4867 { 'TLS_CHACHA20_POLY1305_SHA256' } default { if ($e.CipherSuiteId -gt 0) { "Unrecognized TLS cipher suite $($e.CipherSuiteId)" } } }
        $e.KeyExchangeGroupName = Get-VbrPqcGroupName $e.KeyExchangeGroupId
        if ($e.ValidatedPath.Count) { $e.LeafFingerprintSha256 = $e.ValidatedPath[0].FingerprintSha256 }
    } catch { $e.FailureCode = 'ObservationUnavailable'; $e.ObservationSucceeded = $false }
    return [pscustomobject]$e
}

function Test-VbrPqcEndpointReadiness {
    [CmdletBinding()] param([Parameter(Mandatory)]$Evidence)
    $e = $Evidence; $rows = [collections.generic.List[object]]::new()
    function SafePqcScalar($value) {
        if ($value -is [bool] -or $value -is [int] -or
            ($value -is [string] -and $value.Length -le 256)) { return $value }
        return $null
    }
    function AddPqcRow($name,$current,$required,$ok,$reason) {
        $rows.Add([pscustomobject]@{ Name=$name; Current=(SafePqcScalar $current); Required=$required
            Result=$(if ($ok) { 'Pass' } else { 'Fail' }); Reason=$reason })
    }
    $observed = $e.ObservationSucceeded -is [bool] -and $e.ObservationSucceeded -eq $true -and $e.FailureCode -ceq 'None'
    AddPqcRow 'Observation' $(if ($observed) { 'Observed' } else { $e.FailureCode }) 'Successful fresh validated TLS observation' $observed $(if ($observed) { 'The fresh handshake and transcript were verified.' } else { 'Unknown or unavailable observations fail closed.' })
    $path = @($e.ValidatedPath | Where-Object { $null -ne $_ } | Select-Object -First 9)
    $trust = $e.TransportSecurity -ceq 'Verified' -and $e.AuthenticatedPeer -is [bool] -and $e.AuthenticatedPeer -eq $true -and
        $path.Count -gt 0 -and $path.Count -le 8 -and
        $e.LeafFingerprintSha256 -ceq $path[0].FingerprintSha256 -and
        $e.RevocationProvenance -ceq 'EnvironmentPolicyNotIndependentlyVerified'
    AddPqcRow 'Trust' $e.AuthenticatedPeer 'Validated current-environment certificate path' $trust 'Revocation was not independently verified; platform trust anchors are not independently rechecked.'
    $protocol = $e.TlsProtocol -ceq 'Tls13' -and $e.FreshHandshake -is [bool] -and $e.FreshHandshake -eq $true
    AddPqcRow 'Protocol' $e.TlsProtocol 'Fresh TLS 1.3 handshake' $protocol 'Observed point in time; classical fallback is not assessed.'
    $record = $e.CipherSuiteId -is [int] -and $e.CipherSuiteId -in @(4865,4866,4867)
    AddPqcRow 'RecordProtection' $e.CipherSuiteName 'TLS 1.3 approved AEAD record suite' $record 'AES or ChaCha20 alone does not establish post-quantum key exchange.'
    $groups = @(512,513,514,4587,4588,4589)
    $offeredGroups = @($e.ClientOfferedGroups)
    $offered = @($offeredGroups | Where-Object { $_ -is [int] -and $_ -in $groups }).Count -gt 0
    $selectedOffered = $e.KeyExchangeGroupId -is [int] -and @($offeredGroups | Where-Object {
        $_ -is [int] -and $_ -eq $e.KeyExchangeGroupId
    }).Count -gt 0
    $data = $e.ClientCapabilitiesVerified -is [bool] -and $e.ClientCapabilitiesVerified -eq $true -and
        $e.KeyExchangeGroupId -is [int] -and $e.KeyExchangeGroupId -in $groups -and $selectedOffered
    $groupReason = if (-not $e.ClientCapabilitiesVerified) { 'Client key exchange capabilities are unverifiable; no server capability is inferred.' }
        elseif (-not $offered) { 'AssessorNoPQGroupsOffered: this client did not offer PQ groups; server PQ support is unassessed.' }
        elseif ($e.KeyExchangeGroupId -notin $groups) { 'ObservedClassicalOrUnapprovedGroup: the selected key exchange is not approved PQ; other endpoint capabilities are unassessed.' }
        elseif (-not $selectedOffered) { 'Selected PQ group was not offered by this client; transcript evidence is inconsistent.' }
        else { 'Observed approved PQ group for this connection only; classical fallback is unassessed.' }
    $groupName = Get-VbrPqcGroupName $e.KeyExchangeGroupId
    AddPqcRow 'DataKeyExchange' $groupName 'Observed approved ML-KEM or hybrid selected group offered by this client' $data $groupReason
    $signature = $trust
    foreach ($cert in $path) {
        $oid = [string]$cert.PublicKeyOid; $sig = [string]$cert.SignatureOid
        $keySize=0; $signatureSize=0
        if ($oid -match '^2\.16\.840\.1\.101\.3\.4\.3\.(17|18|19)$') {
            $keySize = @{ '17'=1312; '18'=1952; '19'=2592 }[$Matches[1]]
        } elseif ($oid -match '^2\.16\.840\.1\.101\.3\.4\.3\.(2[0-9]|3[015-9]|4[0-6])$') {
            $n=[int]$Matches[1]; if (($n -ge 20 -and $n -le 31) -or ($n -ge 35 -and $n -le 46)) {
                $offset= if ($n -le 31) { ($n-20)%6 } else { ($n-35)%6 }
                $keySize=@(32,32,48,48,64,64)[$offset]
            }
        }
        if ($sig -match '^2\.16\.840\.1\.101\.3\.4\.3\.(17|18|19)$') {
            $signatureSize = @{ '17'=2420; '18'=3309; '19'=4627 }[$Matches[1]]
        } elseif ($sig -match '^2\.16\.840\.1\.101\.3\.4\.3\.(2[0-9]|3[015-9]|4[0-6])$') {
            $n=[int]$Matches[1]; if (($n -ge 20 -and $n -le 31) -or ($n -ge 35 -and $n -le 46)) {
                $offset= if ($n -le 31) { ($n-20)%6 } else { ($n-35)%6 }
                $signatureSize=@(7856,17088,16224,35664,29792,49856)[$offset]
            }
        }
        $signature = $signature -and $cert.StructureValid -is [bool] -and $cert.StructureValid -eq $true -and
            $cert.PublicKeyParametersAbsent -is [bool] -and $cert.PublicKeyParametersAbsent -eq $true -and
            $cert.SignatureParametersAbsent -is [bool] -and $cert.SignatureParametersAbsent -eq $true -and
            $cert.PublicKeyOid -is [string] -and $cert.SignatureOid -is [string] -and
            $cert.TbsSignatureOid -is [string] -and $cert.PublicKeyUnusedBits -is [int] -and
            $cert.SignatureUnusedBits -is [int] -and $cert.PublicKeyUnusedBits -eq 0 -and
            $cert.SignatureUnusedBits -eq 0 -and $keySize -gt 0 -and $signatureSize -gt 0 -and
            $cert.PublicKeyBytes -is [int] -and $cert.SignatureBytes -is [int] -and
            $cert.PublicKeyBytes -eq $keySize -and $cert.SignatureBytes -eq $signatureSize -and
            $cert.TbsSignatureOid -ceq $sig -and $cert.FingerprintSha256 -is [string] -and
            $cert.FingerprintSha256 -cmatch '^[0-9a-f]{64}$'
    }
    for ($i=0; $i -lt $path.Count; $i++) {
        $issuerKey = if ($i + 1 -lt $path.Count) { $path[$i+1].PublicKeyOid } else { $path[$i].PublicKeyOid }
        $signature = $signature -and $path[$i].SignatureOid -is [string] -and
            $issuerKey -is [string] -and $path[$i].SignatureOid -ceq $issuerKey
    }
    $signatureReason = if (-not $trust) { 'No trusted certificate path was available for PQ signature evaluation.' }
        elseif ($signature) { 'Validated path uses approved PQ algorithms. Trust-anchor self-signature was not independently verified.' }
        elseif (@($path | Where-Object { $_.PublicKeyOid -cin @('1.2.840.113549.1.1.1','1.2.840.10045.2.1','1.3.101.112','1.3.101.113') }).Count) { 'The validated path contains a classical public key; it does not meet the PQ certificate requirement.' }
        else { 'One or more certificate algorithms, structures, or issuer relationships did not meet the PQ policy.' }
    AddPqcRow 'CertificateSignatures' $(if ($trust) { "Validated path: $($path.Count) certificates" } else { $null }) 'All validated-path keys and signature algorithms PQ with valid DER structure' $signature $signatureReason
    $pass = $observed -and $trust -and $protocol -and $record -and $data -and $signature
    $safePath = @($path | Select-Object -First 8 | ForEach-Object {
        [pscustomobject]@{ PublicKeyOid=(SafePqcScalar $_.PublicKeyOid)
            PublicKeyParametersAbsent=(SafePqcScalar $_.PublicKeyParametersAbsent)
            PublicKeyBytes=(SafePqcScalar $_.PublicKeyBytes); PublicKeyUnusedBits=(SafePqcScalar $_.PublicKeyUnusedBits)
            SignatureOid=(SafePqcScalar $_.SignatureOid); TbsSignatureOid=(SafePqcScalar $_.TbsSignatureOid)
            SignatureParametersAbsent=(SafePqcScalar $_.SignatureParametersAbsent)
            SignatureBytes=(SafePqcScalar $_.SignatureBytes); SignatureUnusedBits=(SafePqcScalar $_.SignatureUnusedBits)
            StructureValid=(SafePqcScalar $_.StructureValid); FingerprintSha256=(SafePqcScalar $_.FingerprintSha256) }
    })
    $measured = [pscustomobject]@{ EndpointLabel=(SafePqcScalar $e.EndpointLabel); AcquiredAt=(SafePqcScalar $e.AcquiredAt)
        FailureCode=(SafePqcScalar $e.FailureCode); TlsProtocol=(SafePqcScalar $e.TlsProtocol)
        CipherSuiteId=(SafePqcScalar $e.CipherSuiteId); CipherSuiteName=(SafePqcScalar $e.CipherSuiteName)
        ClientOfferedGroups=@($offeredGroups | Where-Object { $_ -is [int] })
        ClientCapabilitiesVerified=(SafePqcScalar $e.ClientCapabilitiesVerified)
        KeyExchangeGroupId=$(if ($groupName) { $e.KeyExchangeGroupId })
        KeyExchangeGroupName=$groupName
        FreshHandshake=(SafePqcScalar $e.FreshHandshake); AuthenticatedPeer=(SafePqcScalar $e.AuthenticatedPeer)
        LeafFingerprintSha256=(SafePqcScalar $e.LeafFingerprintSha256)
        RevocationProvenance=(SafePqcScalar $e.RevocationProvenance)
        ValidatedPath=$safePath; Dimensions=@($rows.ToArray()) }
    $reason = if ($pass) { 'Observed endpoint TLS 1.3 PQ key exchange and validated-path PQ authentication at this point in time; classical fallback and independent revocation are unassessed.' }
        else { 'Endpoint PQ readiness not demonstrated by a fresh validated TLS observation; unavailable and non-PQ evidence fails. Classical fallback and independent revocation are unassessed.' }
    New-VbrVerdict $(if ($pass) { 'Pass' } else { 'Fail' }) $reason @() $measured $null (SafePqcScalar $e.AcquiredAt)
}
