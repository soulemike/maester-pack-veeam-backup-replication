## What this checks

- Scope: One fresh, unauthenticated TLS observation of the configured VBR HTTPS listener. No VBR credential, token or application data is sent.
- Required data protection: authenticated TLS 1.3, a verified client offer, an approved ML-KEM or ML-KEM hybrid key exchange and a recognized TLS 1.3 AEAD record cipher. AES or a TLS 1.3 label alone does not establish PQC readiness.
- Required signatures: approved ML-DSA or PKIX SLH-DSA/HashSLH-DSA public keys and issuer signatures throughout the platform-validated certificate path, with valid algorithm parameters and structures.
- **Pass:** all required evidence positively establishes PQC for this observed connection.
- **Fail:** any classical, invalid, malformed, missing or unverifiable required evidence. A limited assessor/TLS provider can fail to demonstrate readiness even for a capable server; the finding must not call that proof of a classical server.
- Revocation follows the environment's TLS policy and is **not independently verified**. The result does not cover other clients, DNS backends, classical fallback refusal, host OS settings, stored-backup encryption or FIPS certification.

## Why this matters

- Operational relevance: Observed endpoint algorithm readiness does not prove all clients, fallback routes or complete cryptographic policy and SC-13 certification; revocation is not independently verified.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [PQC readiness policy and evidence limits](../docs/pqc-readiness.md)
- [TLS 1.3 protocol](https://www.rfc-editor.org/rfc/rfc8446)
- [VBR REST API authorization and transport](https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev3/tag/SectionOverview/index.html)
- [NIST FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204: ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST FIPS 205: SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)

## Remediation

1. Review each failed data-protection and signature dimension; distinguish observed non-PQC algorithms from missing assessor evidence.
2. Verify that both the VBR listener and the assessor's TLS/certificate providers support the required algorithms. Use an approved deployment or upgrade plan; the pack does not replace certificates or change TLS settings.
3. Rerun using trusted HTTPS without certificate-validation bypass. A successful result remains a point-in-time observation, not a guarantee that classical fallback is disabled.

<!--- Results --->
%TestResult%
