# Cryptographic policy

`axvora-crypto::CryptoPolicy` is versioned and keeps transport, peer
authentication, signature, and storage requirements separate. Signature and
storage allowlists can carry migration deadlines; an allowed algorithm fails
validation once its deadline passes. Time-bounded exceptions are validated
when configuration loads and when the host registers the policy. A profile
name is a label, not a security guarantee; applications must provide explicit
policy values.

For `require_hybrid_key_exchange`, validation requires TLS 1.3 and hybrid
groups only. The Rustls adapter rejects early data and disables client and
server resumption when policy does not allow it. A regression test verifies
that a resumed TLS 1.3 handshake reports its fresh hybrid DHE group; if a
provider does not report a group, AXVORA does not infer a hybrid guarantee.
Resumption is not currently bound to an explicit policy identifier, so
deployments must not share session stores or ticket keys across policies.

`validate_at` takes caller-supplied UTC Unix seconds for deterministic checks;
`validate_now` uses the system UTC clock and fails closed if it cannot be read.
Provider construction must use the active policy; policy changes must be
authorized, versioned, and auditable by the application.

`PostQuantumRequired` cannot be used unless hybrid key exchange is mandatory.
The current TLS adapter fails closed when policy requests workload trust-domain
validation because SPIFFE identity verification is not implemented in the TLS
adapter (the standalone SPIFFE contracts in `src/spiffe.rs` are not wired into
it; see [workload-identity.md](workload-identity.md)).

The five requested profile labels are represented. Prescriptive constructors
and compliance mappings are not implemented yet. Do not treat
`HighAssurance` or `ComplianceOriented` as proof of certification.

`ProviderPolicy` names a provider per capability (`data_key`,
`administration`, `audit`, `recovery`). `CryptoPolicy::select_providers`
resolves those names against a `ProviderRegistry`; an absent entry stays
`None` and never falls back to another registered provider. Providers are
registered under an explicit `ProviderKind` (`software`, `hsm`, `tpm`,
`cloud_kms`) that classifies the infrastructure without changing the capability
contracts. A kind is declared metadata, not an attestation, and
`is_hardware_backed` reports only that declaration.
