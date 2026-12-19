# REST client and extension contract

[`pack/catalog/endpoints.json`](../../pack/catalog/endpoints.json) defines approved operations outside `Invoke-VbrRestRequest`. Native helpers are private to the pack module. Controls collect evidence by operation ID and validated parameters, not arbitrary URLs.

Transport enforces one configured origin, verified HTTPS by default, GET-only evidence reads, and no redirects, proxies, or default credentials. The separate authentication lifecycle uses its own POSTs. Each evidence GET uses its cataloged revision (`1.3-rev2` or `1.3-rev3`); the authentication revision does not replace it, and rev3 operations require rev3 support on the connection. Requests have bounded retries, cancellation, and response limits. Tokens stay in private module memory; `Describe` excludes the client, tokens, and cache.

“Private module” is not a security isolation boundary: trusted PowerShell code in the same process can inspect module state. The callback's source/serialization contains no credentials, but a pack is not a sandbox. The connector lifecycle is tested against bounded loopback HTTP and self-signed TLS fixtures with explicit opt-ins. See [Setup](../../pack/docs/setup.md#rest-endpoint-and-tls) for custom origins and certificate policy, and [Compatibility](../../pack/docs/compatibility.md) for live qualification limits.

## Add a test or endpoint without editing the handler

1. Reuse a registered operation, or add a reviewed catalog definition: ID/version/revision, relative route, parameter constraints, read method, representation, request/response adapters, completeness/identity fields, permission/sensitivity metadata, and TTL. Reuse `Singleton` or `SkipLimit` when the schema matches.
2. For a new response shape or paging convention, add reviewed `ConvertFrom-Vbr<Name>` or `Get-Vbr<Name>Parameters` helpers in pack source. Command references are captured and checked at load. Response adapters return `Data`, `Total`, `Done`, and `NextState`; request adapters translate bounded paging state into validated route parameters. Runtime config and API responses do not register operations or code.
3. Call `Get-VbrAssessmentEvidence` from the control, for example `Get-VbrAssessmentEvidence 'GetJob' @{ id = $jobId }`. It preserves the control's request budget and checks completeness, revision, and acquisition timestamps. Normalize typed evidence before evaluation; keep site policy and verdicts out of the cache.
4. Update permission mapping and add synthetic fixtures and contract tests. The suite demonstrates both a new endpoint and a new cursor paging strategy without changing handler source.

Unknown registrations/revisions, route escapes, invalid parameters, duplicate identities, changing totals, nonprogressing pages or incomplete evidence fail explicitly. A pagination adapter cannot supply an arbitrary next URL or bypass the same origin/route checks. Changing authentication, allowed verbs, origins or wire protocol needs architectural approval, not a catalog-local override.

JSON, text and bounded binary representations are supported by the adapter interface; only complete validated JSON evidence is cacheable. Current staging caps are 4 MiB per response and 32 MiB per collection, 100,000 items and 1,024 pages. Exceeding a limit is Error, never partial success. Default logical deadline is 60 seconds (maximum 300), with at most two transient GET retries and one 401 refresh budget across all pages. Retry-After does not extend the deadline.

## Cache lifecycle

Direct `Invoke-Maester` / `Invoke-MtTest` calls remain uncached. To enable assessment-scoped caching, dot-source `public/Invoke-VbrAssessment.ps1` from the approved installed pack folder, then call `Invoke-VbrAssessment`. The connector's bound entry point enters the same native private module; this is verified against the pinned engine, not an assumed lifecycle hook.

The wrapper runs only VBR with built-in tests disabled and clears its scope in `finally`. Nested/concurrent scopes are rejected. Cache identity includes connection and access generation, principal/access mode, server identity, canonical request URI, operation and contract version, revision, method, representation, and adapter identifiers/version. Query parameter order is normalized; different IDs or filters must still produce different keys. Cache hits reparse JSON so caller mutation cannot alter later evidence. Renewal clears entries and revalidates access; a `401` during pagination cannot mix pages from both authorization generations. Collection errors clear the cache; there is no stale-on-error or disk fallback.

Limits: 128 entries and 32 MiB of serialized payloads, not a heap bound. Catalog TTLs range from 0 to 300 seconds and are measured from acquisition, not from the last hit. Acquisition/completion timestamps describe a collection interval, not an atomic snapshot.

## Choose a freshness policy

| Need | Use |
| --- | --- |
| Several controls can share stable inventory during one run | Use a positive catalog `TtlSeconds` only for complete JSON. Choose the shortest interval consistent with the rule; existing values include 300 seconds for relatively stable inventory and 30 seconds for more volatile evidence. |
| A particular control needs a fresh observation | Pass `-BypassCache` to `Get-VbrAssessmentEvidence`. It skips and removes the existing entry for that request; a successful eligible read can repopulate it. Analyzer before/after reads use this pattern. |
| An operation must never be served from or stored in the cache | Set `TtlSeconds` to `0`, as for user and application inventory. Text, binary, and incomplete collections are not cacheable. |

## Verify a cache extension

Use [`Transport.Tests.ps1`](../qa/unit/Transport.Tests.ps1) for synthetic
transport regressions and [`Native.ps1`](../qa/Native.ps1) for installed-pack
behavior. Count underlying fixture requests; matching verdicts alone do not prove
a cache hit. For a new cacheable operation or a change to cache behavior, cover
the applicable cases:

- Same canonical request from two controls in one wrapper run shares one read;
  changing an ID or filter does not. Mutating a returned object cannot affect a
  later hit.
- A new wrapper run collects independently; direct native calls remain uncached.
  Check expiration, bypass and repopulation, or zero-TTL repeated reads, as
  applicable.
- Failed or incomplete paging leaves nothing reusable. Renewing or changing
  authorization cannot reuse earlier payloads or combine pages collected under
  different authorization generations.

If the goal is fewer requests, demonstrate the request-count reduction with the
wrapper and compare results with uncached execution. Cross-run caching, caching
plain `Invoke-Maester`, concurrent requests through one connection, or persisting
evidence would change the architecture; review those separately rather than
adding a second cache in a control or adapter.
