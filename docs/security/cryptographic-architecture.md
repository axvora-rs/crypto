# Cryptographic architecture

## Status

The optional `axvora-crypto` crate now provides versioned policy and inventory
contracts. Its opt-in `rustls-aws-lc` feature builds Rustls client and server
configurations with AWS-LC-RS. Application users enable it through the facade
feature `crypto-rustls-aws-lc`. No cryptographic primitive is implemented in
AXVORA.

The repository does not currently have a generic typed provider registry.
`axvora-core::ServiceDescriptor` declares capability names, while
`axvora-db::ProviderRegistry` is database-specific. The host can validate,
register, and inject the versioned crypto policy for services that declare
`crypto.policy`; provider implementations are still selected explicitly by
application configuration/features.

## Boundaries

- Business logic selects a named policy requirement, never an algorithm.
- Provider adapters own transport, key, signature, encryption, and identity
  operations and report capabilities explicitly.
- Missing or incompatible providers fail during configuration; they never
  trigger plaintext or weaker-policy fallback.
- Confidentiality, peer authentication, digital signatures, and stored-data
  protection are separate policy dimensions.
- A hybrid key exchange does not make certificate signatures or JWTs
  post-quantum authenticated.
- Inventory contains algorithms, component versions, key types or opaque key
  identifiers, and path dependencies. It has no secret-material field.

## Current implementation

| Area | State |
| --- | --- |
| Policy, migration deadlines, and time-bounded exceptions | Implemented contracts, config loading, and unit tests |
| Custom JSON inventory | Implemented schema and lockfile consistency gate |
| Rustls AWS-LC-RS configuration | In-memory hybrid handshakes for two groups, TLS 1.3 loopback traffic, hybrid session resumption, mTLS, peer verification, and downgrade rejection tested; configured workload trust domains fail closed as unsupported; external deployment paths remain unverified |
| KMS provider contracts and retention guard | Contracts plus optional OpenBao Transit data-key/admin adapters; live OpenBao 2.7.3 integration exercised; typed provider registry with explicit software/HSM/TPM/cloud-KMS kinds and policy-based selection; no HSM, TPM, or cloud KMS adapter implemented |
| Envelope encryption | Optional age v1 streaming envelope adapter with per-object data keys, authenticated tenant/resource context, bounded ciphertext parsing, and failure-safe decryption; unit and isolated OpenBao-backed integration tests pass; no independent review or performance measurements |
| Workload identity | Not implemented; unsupported trust-domain requirements fail closed |
| PQ signatures | Optional ML-DSA-44/65/87 provider; FIPS 204 algorithm operations and negative cases tested; interoperability with OpenSSL 4.1.1 verified in both directions for all three parameter sets by the ignored test `tests/ml_dsa_openssl_interop.rs`; RFC 9964 JOSE/COSE and RFC 9881 X.509 serialization and external identity-provider interoperability are not implemented |
| PQ hash-based signatures | Optional SLH-DSA-SHAKE-128f provider behind `slh-dsa`; FIPS 205 sizes and negative cases tested; interoperability with OpenSSL 4.1.1 verified in both directions by the ignored test `tests/slh_dsa_openssl_interop.rs`; one of twelve parameter sets, no JOSE/COSE or X.509 serialization |
| CycloneDX CBOM export | `tools/axvora-crypto-tools export-cbom` maps every inventory entry to a CycloneDX 1.6 cryptographic-asset component; `check-cbom` validates against the vendored official schema with a negative self-test. Static mapping only, no runtime discovery |

See [the threat model](threat-model.md), [policy](crypto-policy.md), and
[compatibility matrix](compatibility-matrix.md).

## ML-DSA external interoperability

`crates/axvora-crypto/tests/ml_dsa_openssl_interop.rs` is an ignored test that
interoperates with an OpenSSL build advertising ML-DSA (`openssl list
-signature-algorithms`). It skips with an explicit message when none is found;
`AXVORA_OPENSSL` overrides discovery. Key material stays in memory or in a
temporary directory and is never printed.

Both directions run for ML-DSA-44/65/87:

- Rust -> OpenSSL: the Rust provider signs, its raw verifying key is wrapped in
  a SubjectPublicKeyInfo, and OpenSSL verifies with
  `openssl pkeyutl -verify -pubin -keyform DER -inkey <spki.der> -rawin -in <msg> -sigfile <sig>`.
- OpenSSL -> Rust: `openssl genpkey -algorithm ML-DSA-44 -out key.pem`,
  `openssl pkey -in key.pem -pubout -outform DER -out pub.der`, and
  `openssl pkeyutl -sign -inkey key.pem -rawin -in <msg> -out <sig>`; the Rust
  provider verifies the extracted raw public key and signature.

Observed with OpenSSL 4.1.1 on 2026-12-22: all six direction/parameter-set
combinations pass, and modified messages are rejected in both directions.

## SLH-DSA evaluation

`axvora-crypto` provides an optional SLH-DSA-SHAKE-128f provider behind the
`slh-dsa` feature, backed by RustCrypto `slh-dsa` 0.2.0 (FIPS 205). The provider
keeps the signing key internal, exposes only the 32-byte public verifying key,
accepts only the identifier `SLH-DSA-SHAKE-128f`, and rejects tampered, wrong-key,
malformed, and unrelated-algorithm inputs. Key generation expands 48 random bytes
(`SK.seed || SK.prf || PK.seed`); signatures are 17 088 bytes and are tested
against the FIPS 205 table.

`crates/axvora-crypto/tests/slh_dsa_openssl_interop.rs` is an ignored test that
runs only against an OpenSSL build advertising SLH-DSA-SHAKE-128f; it skips with
an explicit message otherwise, and `AXVORA_OPENSSL` overrides discovery. Both
directions pass with OpenSSL 4.1.1 (id-slh-dsa-shake-128f OID
2.16.840.1.101.3.4.3.27): Rust signs and OpenSSL verifies via a constructed
SubjectPublicKeyInfo, and OpenSSL signs while Rust verifies the extracted raw
public key. Modified messages are rejected in both directions.

Decision (2026-12-22): SLH-DSA is evaluated and adopted as an optional,
secondary hash-based signature provider. It does not replace ML-DSA or become a
default: signatures are roughly 17 KB and signing is much slower, but its
security argument depends only on hash functions. Only the SHAKE-128f parameter
set is exposed; the other eleven FIPS 205 sets, JOSE/COSE or X.509
serialization, and identity-provider interoperability are not implemented.

## OpenBao Transit adapter

See the [OpenBao provider guide](openbao-transit.md) for role policies, live
test scope, and operational limits.

Enable `axvora-crypto/openbao-transit` (or the facade feature
`crypto-openbao-transit`) to use the typed OpenBao SDK. Provision Transit
AES-256-GCM keys with derivation enabled and both export and plaintext backup
disabled. The adapter supplies a bounded request semaphore and binds tenant,
resource, and sorted attributes as the Transit derivation context. OpenBao
client tokens should be passed through separate SDK clients for the data and
administrative adapters; do not share an admin token with request-serving
services.

Same-key rewrap uses Transit rewrap and does not return the DEK. Cross-key
rewrap uses Transit decrypt followed immediately by Transit encrypt inside the
adapter because OpenBao's native rewrap endpoint only changes versions of one
key. The DEK therefore exists transiently in the authorized process during a
cross-key migration; it is not returned to business logic. OpenBao key
revocation, audit export, backup, restore, and key provisioning are not
implemented by this adapter. Revocation fails as unsupported. Destructive key
deletion requires OpenBao's deletion configuration and a persistent
deletion-pending fence from an application reference store. The optional
SQLite/PostgreSQL reference store is transaction-bound to ciphertext changes;
SQLite behavior is locally tested, while PostgreSQL multi-replica behavior
remains unverified.

The provider requires operator-provisioned `derived=true` Transit keys. The
live test uses an ephemeral, loopback-only HTTPS dev server and an explicitly
pinned test CA. The adapter uses the SDK's normal certificate and hostname
verification. This does not verify a production deployment's TLS topology.
The adapter constructs the SDK client itself and sets TLS 1.3 as the minimum.
It rejects policies requiring hybrid TLS or post-quantum-preferred negotiation,
and rejects disabled session resumption, explicit trust-domain allowlists, and
key-exchange allowlists that exclude any group enabled by the resolved SDK
feature set. No hybrid KMS transport is claimed.

Cross-key rewrap additionally requires `transit/encrypt` on the destination
key. The live test uses distinct scoped data/admin tokens: the data token has
the required data-key permissions and its direct key-rotation attempt is
rejected; the admin token can read metadata and rotate. This confirms those
specific ACL paths only, not a complete production policy or credential
issuance workflow.
