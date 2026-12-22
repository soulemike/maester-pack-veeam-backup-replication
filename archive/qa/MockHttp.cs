using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using System.Text;

// Synthetic responses only. This handler is not referenced by production pack code.
public sealed class VbrMockHttpHandler : HttpMessageHandler {
    public readonly Queue<(int Status, string Body, int Retry)> Replies = new();
    public readonly List<string> Requests = new();
    public bool Disposed { get; private set; }
    public void Enqueue(int status, string body, int retry = 0) => Replies.Enqueue((status, body, retry));
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) {
        token.ThrowIfCancellationRequested();
        Requests.Add(request.Method.Method + " " + request.RequestUri.PathAndQuery);
        if (Replies.Count == 0) throw new InvalidOperationException("Mock response queue exhausted");
        var reply = Replies.Dequeue();
        var response = new HttpResponseMessage((HttpStatusCode)reply.Status) {
            Content = new StringContent(reply.Body, Encoding.UTF8, "application/json")
        };
        if (reply.Retry > 0) response.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromSeconds(reply.Retry));
        return Task.FromResult(response);
    }
    protected override void Dispose(bool disposing) { Disposed = true; base.Dispose(disposing); }
}

public sealed class VbrUntrustedTlsServer : IDisposable {
    readonly System.Net.Sockets.TcpListener listener;
    readonly System.Security.Cryptography.X509Certificates.X509Certificate2 certificate;
    readonly CancellationTokenSource cancellation = new(TimeSpan.FromSeconds(5));
    readonly Task task;
    public int Port { get; }
    public VbrUntrustedTlsServer() {
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        var request = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=localhost", rsa,
            System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1);
        certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(10));
        listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        listener.Start(); Port = ((IPEndPoint)listener.LocalEndpoint).Port;
        task = Task.Run(async () => {
            try {
                using var client = await listener.AcceptTcpClientAsync(cancellation.Token);
                using var stream = new System.Net.Security.SslStream(client.GetStream());
                await stream.AuthenticateAsServerAsync(new System.Net.Security.SslServerAuthenticationOptions { ServerCertificate = certificate }, cancellation.Token);
            } catch { /* A rejected self-signed certificate is the expected synthetic scenario. */ }
        });
    }
    public void Dispose() {
        cancellation.Cancel(); listener.Stop();
        try { task.GetAwaiter().GetResult(); } catch { }
        certificate.Dispose(); cancellation.Dispose();
    }
}

// Bounded loopback-only OAuth lifecycle fixture; no real credentials or VBR access.
public sealed class VbrConnectionTestServer : IDisposable {
    readonly System.Net.Sockets.TcpListener listener;
    readonly System.Security.Cryptography.X509Certificates.X509Certificate2 certificate;
    readonly CancellationTokenSource cancellation = new(TimeSpan.FromSeconds(15));
    readonly Task task;
    public readonly List<string> Requests = new();
    public readonly List<string> AuthorizationSchemes = new();
    public readonly List<string> ApiRevisions = new();
    public readonly List<string> TokenBodies = new();
    public int Port { get; }
    public VbrConnectionTestServer(bool tls, bool redirect = false, bool application = false) {
        if (tls) {
            using var rsa = System.Security.Cryptography.RSA.Create(2048);
            var request = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=localhost", rsa,
                System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1);
            certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(10));
        }
        listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        listener.Start(); Port = ((IPEndPoint)listener.LocalEndpoint).Port;
        task = Task.Run(async () => {
            try {
                for (int count = 0; count < 8; count++) {
                    using var client = await listener.AcceptTcpClientAsync(cancellation.Token);
                    using var network = client.GetStream();
                    using var ssl = tls ? new System.Net.Security.SslStream(network, true) : null;
                    if (ssl != null) await ssl.AuthenticateAsServerAsync(new System.Net.Security.SslServerAuthenticationOptions { ServerCertificate = certificate }, cancellation.Token);
                    System.IO.Stream stream = ssl ?? (System.IO.Stream)network;
                    var header = new StringBuilder();
                    var one = new byte[1];
                    while (!header.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal)) {
                        if (header.Length >= 16384) throw new InvalidOperationException("Fixture header limit");
                        if (await stream.ReadAsync(one, cancellation.Token) == 0) return;
                        header.Append((char)one[0]);
                    }
                    string first = header.ToString().Split("\r\n")[0];
                    int length = 0;
                    string scheme = "", revision = "";
                    foreach (string line in header.ToString().Split("\r\n")) {
                        if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase)) length = int.Parse(line.Substring(15).Trim());
                        if (line.StartsWith("Authorization:", StringComparison.OrdinalIgnoreCase)) scheme = line.Substring(14).Trim().Split(' ')[0];
                        if (line.StartsWith("x-api-version:", StringComparison.OrdinalIgnoreCase)) revision = line.Substring(14).Trim();
                    }
                    if (length < 0 || length > 16384) throw new InvalidOperationException("Fixture body limit");
                    byte[] body = new byte[length];
                    int offset = 0;
                    while (offset < length) {
                        int read = await stream.ReadAsync(body.AsMemory(offset), cancellation.Token);
                        if (read == 0) throw new InvalidOperationException("Fixture incomplete body");
                        offset += read;
                    }
                    Requests.Add(first);
                    AuthorizationSchemes.Add(scheme); ApiRevisions.Add(revision);
                    if (first.Contains("/api/oauth2/token")) TokenBodies.Add(Encoding.UTF8.GetString(body));
                    string response = first.Contains("/api/oauth2/token")
                        ? (application ? "{\"access_token\":\"SYNTHETIC_ACCESS\",\"token_type\":\"bearer\",\"expires_in\":900}" : "{\"access_token\":\"SYNTHETIC_ACCESS\",\"refresh_token\":\"SYNTHETIC_REFRESH\",\"token_type\":\"bearer\",\"expires_in\":900}")
                        : first.Contains("/api/v1/jobs") ? "{\"data\":[],\"pagination\":{\"total\":0,\"count\":0}}" : "{}";
                    byte[] bytes = Encoding.UTF8.GetBytes(response);
                    string headers = (redirect ? "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/\r\n" : application && first.Contains("/api/v1/security/applications") ? "HTTP/1.1 403 Forbidden\r\n" : "HTTP/1.1 200 OK\r\n")
                        + "Connection: close\r\nContent-Type: application/json\r\nContent-Length: " + bytes.Length + "\r\n\r\n";
                    await stream.WriteAsync(Encoding.ASCII.GetBytes(headers), cancellation.Token);
                    await stream.WriteAsync(bytes, cancellation.Token);
                    await stream.FlushAsync(cancellation.Token);
                }
            } catch (OperationCanceledException) { }
              catch (System.Security.Authentication.AuthenticationException) { }
              catch (System.IO.IOException) { }
              catch (System.Net.Sockets.SocketException) when (cancellation.IsCancellationRequested) { }
        });
    }
    public void Dispose() {
        // Cancel the pending accept before closing the listener. Closing first
        // can race with the next AcceptTcpClientAsync and throw "Not listening".
        cancellation.Cancel();
        try { task.GetAwaiter().GetResult(); }
        finally { listener.Stop(); certificate?.Dispose(); cancellation.Dispose(); }
    }
}
