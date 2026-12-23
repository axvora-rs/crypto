# AXVORA Crypto documentation

Discovery entry point for the `crypto/` capability repository. `README.md` at
the repository root remains the project entry point; this index routes the
documentation under `docs/`.

## Profile and why

| Field | Value |
|---|---|
| Profile | **Advanced** (documentation-migration-plan section 4.7) |
| Why | This repository owns cryptographic policy, the crypto inventory and CBOM, key-management contracts, provider adapters, and a security boundary. Advanced is required by the security-boundary capability trigger and by the provider/configuration surface. |
| Implementation status | [implementation-status.md](implementation-status.md) |
| Deviations recorded | None. No section is renamed or moved. |

The profile is derived from demonstrated capabilities, not repository size. If
a capability is added or removed, the profile is reviewed again (DA-P5).

## Authority

- This repository's `docs/` is authoritative for the crypto capability's
  architecture, contracts, configuration, providers, implementation behavior,
  security considerations, and verification evidence (DA-O1).
- The coordinator documentation layer owns ecosystem-wide governance,
  cross-repository security policy, and the documentation architecture. It is
  referenced by name and path, not duplicated here (DA-O2).
- The [axvora](https://github.com/axvora-rs/axvora) framework repository owns
  framework-wide contracts and its own implementation status (`master`,
  unreleased).
- `README.md`, `SECURITY.md`, `Cargo.toml`, source, and tests are the
  authoritative product sources; documentation summarizes them and does not
  replace them (DA-K3).

## Documentation map

Documents are grouped by the reader need they answer. The security section is
the only multi-document section today, so its own index carries the detailed
routing.

### Status and discovery

- [Implementation status](implementation-status.md) - capability by
  capability: implementation state, verification state, evidence, source.

### Security and cryptography

- [Security documentation index](security/index.md) - routes all security
  documents: architecture, policy, inventory, providers, migration, threat
  model, post-quantum, workload identity, and the machine-readable artifacts.

Recommended reading order for a new reader: this index, then
[security/index.md](security/index.md), then
[cryptographic-architecture.md](security/cryptographic-architecture.md), then
[implementation-status.md](implementation-status.md).

## Security boundary summary

`axvora-crypto` does not implement cryptographic primitives. It provides
versioned policy and inventory contracts, plus opt-in provider adapters
(Rustls/AWS-LC-RS TLS, OpenBao Transit data keys, age envelope encryption,
ML-DSA and SLH-DSA signatures) that must satisfy the policy an application
selects. Missing or incompatible providers fail closed; there is no plaintext or
weaker-policy fallback.

The boundary does **not** claim production readiness, regulatory compliance,
independent cryptographic review, or end-to-end post-quantum authentication.
Stored-data encryption and external key providers are opt-in, not defaults. See
[threat-model.md](security/threat-model.md) for assets, trust boundaries,
threats, controls, and limits.

## Related repositories

All AXVORA checkouts share the `master` default branch; these links are
**unreleased**.

- [axvora](https://github.com/axvora-rs/axvora) - framework facade and CLI; the
  crypto adapters are enabled through facade features.
- [identity](https://github.com/axvora-rs/identity) - identity and authentication
  capability that consumes JWT and workload-identity surfaces.
- [data](https://github.com/axvora-rs/data) - provides the `axvora-db` handles
  used by the key-reference stores.
- [runtime](https://github.com/axvora-rs/runtime) - service runtime and
  operations.
- [foundation](https://github.com/axvora-rs/foundation) - shared primitives and
  contracts.

Framework-level status is also published in the
[axvora implementation status](https://github.com/axvora-rs/axvora/blob/master/docs/implementation-status.md)
(`master`, unreleased).

## Implementation and verification sources

- Crate source: `crates/axvora-crypto/src/` (policy, inventory, encryption,
  key management, provider registry, migration, `spiffe`, and feature-gated
  adapters).
- Integration and property tests: `crates/axvora-crypto/tests/`.
- Inline unit and property tests: `crates/axvora-crypto/src/*_tests.rs` and
  `crates/axvora-crypto/src/tests.rs`.
- Manifests and features: `Cargo.toml`,
  `crates/axvora-crypto/Cargo.toml`.
- Security artifacts: `docs/security/crypto-inventory.json` and
  `docs/security/cbom.cdx.json`.
- Inventory and CBOM tooling: `scripts/check_crypto_inventory.py`,
  `scripts/export_cbom.py`, `scripts/check_cbom.py`.

The repository `README.md` documents the verification commands
(`cargo fmt`, `cargo check`, `cargo clippy`, `cargo test`, `cargo doc`). This
documentation snapshot did not execute them; the
[implementation status](implementation-status.md) records verification only at
the level actually evidenced.

## Release

- [Version policy](version-policy.md) - declared release line and pinning guidance; ecosystem version sources are under reconciliation.
