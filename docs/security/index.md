# Security documentation

## Purpose and scope

This section covers the cryptographic boundary of AXVORA: policy, the crypto
inventory and CBOM, key management, provider adapters, envelope encryption,
migration, post-quantum work, workload identity, and the threat model. It is
authoritative for this capability's security architecture, controls, and
stated limitations (DA-O1).

Ecosystem-wide security policy is owned by the coordinator documentation layer
and is referenced, not copied, here. This section does not claim certification,
production readiness, or independent cryptographic review; see
[the threat model](threat-model.md) for limits.

## Documents by reader need

### Architecture and design

- [Cryptographic architecture](cryptographic-architecture.md) - boundaries,
  current implementation by area, PQ signature interoperability, SLH-DSA
  evaluation, and the OpenBao Transit adapter.

### Policy and compatibility

- [Cryptographic policy](crypto-policy.md) - versioned `CryptoPolicy`,
  dimensions, migration deadlines, time-bounded exceptions, and provider
  selection.
- [Compatibility matrix](compatibility-matrix.md) - resolved component versions,
  observed capability, and state; a snapshot, not an upstream support promise.

### Inventory and CBOM

- [Cryptographic inventory](crypto-inventory.md) - the maintained inventory
  schema, the lockfile consistency gate, and the CycloneDX CBOM export.
- Machine-readable artifacts (below): `crypto-inventory.json`, `cbom.cdx.json`.

### Providers, keys, and encryption

- [Key management](key-management.md) - data-key/admin/audit/recovery contracts,
  the key lifecycle manager, reference stores, and the provider registry.
- [OpenBao Transit provider](openbao-transit.md) - key setup, ACLs, context and
  rewrap behavior, and the live integration-test scope.
- [Envelope encryption](envelope-encryption.md) - age v1 streaming envelope
  format, API, guarantees, non-guarantees, and verified behavior.

### Migration

- [Cryptographic migration](migration.md) - the resumable ciphertext migration
  engine, its guarantees, the envelope adapter, and what is not yet
  implemented.

### Post-quantum transition

- [Post-quantum transition](post-quantum.md) - standards status, Rustls provider
  support, ML-DSA, and SLH-DSA.

### Threat model

- [Cryptographic threat model](threat-model.md) - assets, trust boundaries,
  threats and controls, limits, long-term confidentiality, and confidential
  computing evaluation.

### Workload identity

- [Workload identity](workload-identity.md) - the SPIFFE/SPIRE integration state
  and the requirements a future provider must meet.

## Machine-readable artifacts

- [`crypto-inventory.json`](crypto-inventory.json) - the maintained inventory,
  schema `axvora.crypto-inventory/v1`; contains no secret material.
- [`cbom.cdx.json`](cbom.cdx.json) - CycloneDX 1.6 CBOM generated from the
  inventory; a static mapping, not runtime discovery.

The AXVORA inventory JSON is never labeled as CycloneDX; the CBOM is a separate
generated document. See [crypto-inventory.md](crypto-inventory.md) for the
generation and validation gates.

## Implementation sources

- `crates/axvora-crypto/src/` - policy, inventory, encryption, key management,
  provider registry, migration, `spiffe`, and the feature-gated adapters.
- `crates/axvora-crypto/tests/` and `crates/axvora-crypto/src/*_tests.rs` -
  integration, unit, and property tests.
- `scripts/check_crypto_inventory.py`, `scripts/export_cbom.py`,
  `scripts/check_cbom.py` - inventory and CBOM tooling.

## Verification sources

The [implementation status](../implementation-status.md) records each
capability's verification state with exact test paths and names. Cargo test
results are not re-run in the documentation snapshot, so capabilities backed by
tests are reported as partially verified, not verified.

## Known limitations and open items

- Several capabilities are opt-in and experimental; production TLS topology,
  PostgreSQL multi-replica behavior, key rewrapping, and independent review
  remain unverified (see each document).
- SPIFFE identity contracts are implemented (`src/spiffe.rs`) with a passing
  workload test; SPIRE/Workload API integration and `spiffe-rustls` mTLS
  integration are not implemented (see [workload-identity.md](workload-identity.md)
  and the [implementation status](../implementation-status.md)).
- The ecosystem validator checks Markdown heading anchors; HTML `id`/`name`
  anchors are not validated.
