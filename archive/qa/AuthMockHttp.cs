using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

// Offline, synthetic credentials and responses only; never installed in the pack.
public sealed class VbrAuthRequest {
    public string Method { get; init; }
    public string Path { get; init; }
    public string AuthorizationScheme { get; init; }
    public string AuthorizationParameter { get; init; }
    public string ApiVersion { get; init; }
    public string Body { get; init; }
}

public sealed class VbrAuthMockHttpHandler : HttpMessageHandler {
    private readonly Queue<(int Status, string Body)> replies = new();
    public readonly List<VbrAuthRequest> Requests = new();
    public bool Disposed { get; private set; }

    public void Enqueue(int status, string body) {
        if (replies.Count >= 8) throw new InvalidOperationException("Synthetic response queue limit");
        if (body == null || body.Length > 16384) throw new ArgumentOutOfRangeException(nameof(body));
        replies.Enqueue((status, body));
    }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) {
        token.ThrowIfCancellationRequested();
        if (replies.Count == 0) throw new InvalidOperationException("Synthetic response queue exhausted");
        string body = request.Content == null ? null : request.Content.ReadAsStringAsync(token).GetAwaiter().GetResult();
        if (body != null && body.Length > 16384) throw new InvalidOperationException("Synthetic request body limit");
        Requests.Add(new VbrAuthRequest {
            Method = request.Method.Method,
            Path = request.RequestUri.PathAndQuery,
            AuthorizationScheme = request.Headers.Authorization?.Scheme,
            AuthorizationParameter = request.Headers.Authorization?.Parameter,
            ApiVersion = request.Headers.TryGetValues("x-api-version", out var values) ? string.Join(",", values) : null,
            Body = body
        });
        var reply = replies.Dequeue();
        return Task.FromResult(new HttpResponseMessage((HttpStatusCode)reply.Status) {
            Content = new StringContent(reply.Body, Encoding.UTF8, "application/json")
        });
    }

    protected override void Dispose(bool disposing) { Disposed = true; base.Dispose(disposing); }
}
