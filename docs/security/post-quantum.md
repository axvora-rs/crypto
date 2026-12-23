# Post-quantum transition

## Standards status checked 2026-12-06

- NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA) are final.
  NIST currently lists potential-update errata for FIPS 203 and FIPS 204;
  implementations must check their current errata before claiming conformance.
- NIST IR 8547 and CSWP 39-upd1 are final. They guide migration and crypto
  agility; they are not algorithm specifications.
- RFC 10024 (hybrid TLS 1.3 groups), RFC 9964 (ML-DSA for JOSE/COSE), and RFC
  9881 (ML-DSA in X.509) are published IETF Proposed Standards. RFC 9958 is
  Informational engineering guidance, not a protocol standard. Publication as
  an RFC does not prove that a particular provider or peer interoperates.
- BSI TR-02102-1's published English copy is version 2025-01. Recheck the
  applicable German-language part and later revision for a deployment's
  jurisdiction.
- The EU coordinated roadmap was adopted in June 2025. It is migration
  guidance, not a replacement for the standards or a claim that every EU
  system already supports PQC.

## Rustls provider support

The lockfile resolves Rustls 0.23.48. Its AWS-LC-RS provider exposes
`X25519MLKEM768` and `SECP256R1MLKEM768`; it does not expose RFC 10024's
`SECP384R1MLKEM1024`. AXVORA rejects that unsupported group rather than
silently choosing another one. The adapter can prefer hybrid groups or restrict
the provider to the groups allowed by a mandatory policy. In-memory handshakes
for both supported groups, certificate-path and hostname validation, and mTLS
are covered by tests. A loopback TCP handshake transfers application data and
verifies both endpoint records. External endpoint and proxy/gateway path
verification are still required before claiming deployment-wide PQ protection.

Hybrid key exchange protects confidentiality only if the other endpoint and
every intervening hop negotiate it. It does not upgrade classical certificate
signatures, JWT signatures, OIDC providers, or stored-data key protection.

## ML-DSA signatures

`axvora-crypto` provides an optional ML-DSA-44/65/87 signature provider
(`ml-dsa` feature) backed by the maintained RustCrypto `ml-dsa` crate. The
provider keeps private key material internal, exposes only the encoded public
verifying key, accepts only the standardized identifiers `ML-DSA-44`,
`ML-DSA-65`, and `ML-DSA-87`, and rejects malformed, tampered, wrong-key, and
cross-parameter-set signatures. Encoded key and signature sizes are tested
against the FIPS 204 table (1312/2420, 1952/3309, 2592/4627 bytes).

This is an algorithm implementation, not protocol interoperability. AXVORA
does not yet emit RFC 9964 JOSE/COSE keys or signatures, does not emit RFC 9881
X.509 certificates, and has not demonstrated ML-DSA support in Keycloak or any
OIDC provider. Existing classical JWT verification remains unchanged. Composite
signature formats are not implemented because no single composite format is
finalized for these interfaces.

## SLH-DSA

`axvora-crypto` provides an optional SLH-DSA-SHAKE-128f provider (`slh-dsa`
feature) backed by the maintained RustCrypto `slh-dsa` crate (0.2.0, FIPS 205).
SLH-DSA is a stateless hash-based signature scheme, so its security rests only on
hash-function assumptions, at the cost of large signatures (17 088 bytes for
128f) and slower signing than ML-DSA. The provider keeps private keys internal,
exposes only the 32-byte public verifying key, accepts only the exact identifier
`SLH-DSA-SHAKE-128f`, and rejects tampered, wrong-key, malformed, and
unrelated-algorithm inputs. Encoded sizes are tested against FIPS 205.

Interoperability with OpenSSL 4.1.1 is verified in both directions by the ignored
test `tests/slh_dsa_openssl_interop.rs`. Decision: SLH-DSA is evaluated and
adopted as an optional secondary provider, not a default or an ML-DSA
replacement. Only one of the twelve FIPS 205 parameter sets is exposed, and
JOSE/COSE, X.509, and identity-provider interoperability are not implemented.

## Sources

- [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)
- [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), [NIST CSWP 39-upd1](https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-crypto-agility/final)
- [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024), [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964), [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881), [RFC 9958](https://www.rfc-editor.org/rfc/rfc9958)
- [BSI TR-02102](https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr02102/tr02102_node.html)
- [EU coordinated PQC roadmap](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography)
- [OWASP Post-Quantum Cryptography Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Post_Quantum_Cryptography_Cheat_Sheet.html)
- [Rustls AWS-LC-RS key-exchange groups](https://github.com/rustls/rustls/blob/main/rustls/src/crypto/aws_lc_rs/mod.rs)
