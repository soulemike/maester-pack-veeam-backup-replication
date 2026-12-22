# Post-quantum TLS readiness (4033)

MP.VBR.4033 is a High-severity, fail-closed observation of one fresh TLS
connection to the currently configured VBR HTTPS listener. It evaluates the
endpoint and certificate path actually observed by the assessor; it is not a
general cryptographic-policy audit.

## What the assessment observes

The collector opens a fresh, unauthenticated TLS connection to the configured
listener, using its configured host, port and SNI. It sends no VBR credentials,
token or application data, and does not change the shared connector's trust
settings. The original VBR run must use HTTPS and normal certificate validation:
an HTTP run or a run using `SkipCertificateCheck` fails 4033.

The connection must complete a new TLS 1.3 handshake. Resumption is disabled,
PSK handshakes are rejected, and certificate validation is required. The
collector uses the platform's existing chain, hostname, validity and signature
policy, and records the actual validated certificate path only when native
validation succeeds with no errors. It does not bypass validation or install a
separate chain policy or trust store. Trust-anchor provisioning is outside this
check. Revocation is not checked independently: the report identifies the
environment's revocation policy as **not independently verified**, and does
not claim that certificates are unrevoked.

The handshake parser captures the ClientHello and ServerHello, each bounded to
64 KiB, without changing handshake bytes or collecting credentials. Capture stops
at the first encrypted application-data record, so certificate-chain and handshake
signature sizes do not consume the hello-evidence budget. Captured
data counts as evidence only after TLS authentication succeeds. The assessor
checks its own offer against the observed client capabilities and cross-checks
the negotiated values with the native TLS result. A TLS 1.3 cipher by itself is
not evidence of post-quantum negotiation.

## Evidence required for a pass

All of the following must be known and valid for this connection:

| Evidence | Pass requirement |
| --- | --- |
| Transport | Authenticated TLS 1.3 handshake with a recognized TLS 1.3 AEAD cipher: AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305. |
| Key establishment | The ServerHello selects an explicitly observed post-quantum group: pure ML-KEM at IANA group 512, 513 or 514, or one of the approved hybrids below. The client offer must also be observed and checked. |
| Certificate path | Every certificate in the actual validated path, including the leaf, has an accepted PQC signing public key and issuer-signature algorithm, with valid parameters and structures. Native platform validation must succeed for the configured endpoint name. |
| Recorded evidence | Required handshake, cipher, group, client-capability and certificate-path fields are complete, parseable and internally consistent. |

Accepted negotiated groups:

| Group | Name |
| ---: | --- |
| 512 / 513 / 514 | ML-KEM-512 / ML-KEM-768 / ML-KEM-1024 |
| 4587 | SecP256r1MLKEM768 |
| 4588 | X25519MLKEM768 |
| 4589 | SecP384r1MLKEM1024 |

The ML-KEM groups refer to FIPS 203 and their registered TLS identifiers; the
hybrid groups are those defined by RFC 10024. Pre-standard Kyber groups (such
as 25497 or 25498), other unrecognized groups and unknown parameters do not
qualify.

Accepted certificate signatures are pure ML-DSA-44, ML-DSA-65 or ML-DSA-87,
and the PKIX SLH-DSA parameter sets standardized by FIPS 205, including
Hash-SLH-DSA. Validation checks the algorithm identifier, parameters, key and
signature structure and lengths for each path certificate. RSA, ECDSA, EdDSA,
composite and pre-standard algorithms do not qualify. Hash-ML-DSA is not
accepted for PKIX certificates by this policy. An ML-KEM certificate public
key is not a substitute: ML-KEM is key establishment, not proof of a
post-quantum certificate signature.

The report records certificate signature OIDs, fingerprints and key/signature
sizes, plus the negotiated group, cipher and observed client capability. It
does not persist raw certificates, private keys, tokens or other credentials.
Known classical groups are named in the report (for example, `secp384r1`,
group 24); this is distinct from missing group evidence. If the client did
not offer PQ groups, the endpoint's ability to negotiate PQ remains unassessed.

## Failures, prerequisites and limits

4033 fails whenever required cryptographic, transport, certificate or parsing
evidence is missing, unknown, invalid or inconsistent. This includes an
ordinary/classical negotiated group, a classical signature anywhere in the
validated path, untrusted or name-invalid certificates, an unsupported or
unparseable handshake, and incomplete client-capability evidence. The finding
distinguishes an observed non-PQ negotiation from an assessor that cannot offer
or parse the required PQC, unsupported platform cryptography, and invalid
certificate trust. None is a pass. This fail-closed rule is specific to 4033;
it does not change the pack's existing Investigate behavior for missing
evidence in other controls.

Positive PQC cases are supported by offline fixtures; no live PQC-success
qualification is claimed here. The retained Windows VBR 13.2 lab uses a
classical certificate and is expected to fail this policy.

PowerShell 7.4 and .NET 8 may run the pack, but do not guarantee that the
underlying operating-system TLS provider supports ML-KEM or PQ certificate
signatures. Confirm that the host's TLS and certificate providers can negotiate
and validate the required algorithms. Do not force a provider or accept an
otherwise invalid certificate to obtain a pass. Existing quickstart skip flags
remain optional, but 4033 fails if the original run used HTTP or skipped
certificate validation. The seven Windows-host placeholders remain unchanged
and Skipped.

A pass applies only to the one observed connection, certificate path and
assessor TLS stack. It does not prove that classical fallback is disabled for
other clients, that every DNS address or backend node is PQ-ready, or that
cryptography is approved for the organization's use. It does not assess
encryption at rest, backup-copy protection, key management, FIPS 140
validation, or full NIST SP 800-53 SC-13 compliance. Revocation remains subject
to the environment policy and is not independently verified.

## References

- [NIST FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204: Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST FIPS 205: Stateless Hash-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/205/final)
- [RFC 9881: ML-DSA in the Internet X.509 Public Key Infrastructure](https://www.rfc-editor.org/rfc/rfc9881)
- [RFC 9909: SLH-DSA in the Internet X.509 Public Key Infrastructure](https://www.rfc-editor.org/rfc/rfc9909)
- [RFC 10024: Hybrid Post-Quantum Key Encapsulation Methods for TLS 1.3](https://www.rfc-editor.org/rfc/rfc10024)
- [IANA TLS Parameters registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml)
