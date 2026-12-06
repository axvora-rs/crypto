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
| KMS provider contracts and retention guard | Contracts plus optional OpenBao Transit data-key/admin adapters; live OpenBao 2.7.3 integration exercised; no host-wide typed provider registry or cloud KMS adapters |
| Envelope encryption | Optional age v1 streaming envelope adapter with per-object data keys, authenticated tenant/resource context, bounded ciphertext parsing, and failure-safe decryption; unit and isolated OpenBao-backed integration tests pass; no independent review or performance measurements |
| Workload identity | Not implemented; unsupported trust-domain requirements fail closed |
| PQ signatures | Optional ML-DSA-44/65/87 provider; FIPS 204 algorithm operations and negative cases tested; RFC 9964 JOSE/COSE and RFC 9881 X.509 serialization and external identity-provider interoperability are not implemented |
| CycloneDX CBOM export | Not implemented; the current JSON schema is AXVORA-specific |

See [the threat model](threat-model.md), [policy](crypto-policy.md), and
[compatibility matrix](compatibility-matrix.md).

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
