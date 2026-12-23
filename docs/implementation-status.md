# Implementation status

| Field | Value |
|---|---|
| Scope | `crypto/` - the AXVORA Crypto capability repository (`axvora-crypto`) |
| Snapshot date | 2026-12-23 |
| Profile | Advanced |
| Authority | This file reports actual state at the snapshot date. Runtime behavior is authoritative from source and tests (DA-K3); this table summarizes and cites them. Planned work belongs in a plan, not here (DA-I4). |

This file describes what exists, not a roadmap. Status uses only the DA-K2
dimensions: implementation (`planned`, `partial`, `implemented`, `deprecated`,
`removed`) and verification (`unverified`, `partially verified`, `verified`).

- The maintained inventory uses its own assurance labels (`implemented`,
  `experimental`). `experimental` maps to **partial** here; `implemented` is
  kept as-is.
- **No test was executed for this snapshot.** `verified` is therefore used
  nowhere. A capability with test files is reported as **partially verified**
  with the exact test path and name; a capability with no runnable evidence is
  **unverified**. Test names below are citations, not recorded results.

## Capabilities

| Capability | Implementation | Verification | Evidence | Source |
|---|---|---|---|---|
| Application JWT signature verification (HS256, RS256) | implemented | unverified | Inventory entry `auth.jwt.verify` (existing surface in `axvora-auth`); no crypto-repository test executed | [crypto-inventory.json](security/crypto-inventory.json), [compatibility-matrix.md](security/compatibility-matrix.md) |
| Versioned `CryptoPolicy` (separate dimensions, migration deadlines, time-bounded exceptions, provider selection) | implemented | partially verified | `crates/axvora-crypto/src/tests.rs::mandatory_hybrid_policy_requires_tls13_and_only_hybrid_groups`, `::expired_exception_is_rejected`, `::deprecated_algorithms_stop_being_allowed_at_their_deadline`, `::authentication_policy_cannot_be_ignored_by_provider_configuration`; `crates/axvora-crypto/tests/properties.rs::prop_policy_json_parse_is_total_and_round_trips` | [crypto-policy.md](security/crypto-policy.md) |
| Rustls / AWS-LC-RS TLS adapter (TLS 1.3, hybrid X25519MLKEM768 and SecP256r1MLKEM768, mTLS) | partial | partially verified | `crates/axvora-crypto/src/rustls_aws_lc_tests.rs::tls13_handshake_negotiates_the_required_hybrid_group`, `::real_loopback_tls_connection_negotiates_and_transfers_data`, `::mutual_tls_validates_the_client_certificate`, `::tls13_session_resumption_reports_its_fresh_hybrid_key_exchange`, `::mandatory_hybrid_policy_rejects_classical_fallback`; external deployment path unverified | [crypto-inventory.json](security/crypto-inventory.json) (`transport.optional.rustls-aws-lc`), [cryptographic-architecture.md](security/cryptographic-architecture.md) |
| Database TLS for PostgreSQL/MySQL connections | partial | unverified | Inventory entry `transport.database.sqlx`; negotiated algorithms not exposed in telemetry; full TLS path unverified | [crypto-inventory.json](security/crypto-inventory.json), [compatibility-matrix.md](security/compatibility-matrix.md) |
| OpenBao Transit data-key/admin adapter | partial | partially verified | `crates/axvora-crypto/tests/openbao_live.rs::transit_data_key_context_rewrap_and_rotation` (ignored live test); `crates/axvora-crypto/src/openbao_transit_tests.rs::context_is_bounded_and_transport_policy_fails_closed`; production TLS, revocation, backup unverified | [crypto-inventory.json](security/crypto-inventory.json) (`key-management.optional.openbao-transit`), [openbao-transit.md](security/openbao-transit.md) |
| Envelope encryption (age v1 streaming, hybrid recipient) | partial | partially verified | `crates/axvora-crypto/src/envelope_tests.rs::round_trip_binds_context`, `::cross_resource_envelope_swap_is_rejected`, `::tampered_context_hash_and_payload_fail_closed`, `::large_objects_stream_through_the_standard_age_format`; `crates/axvora-crypto/tests/openbao_live.rs::envelope_round_trip_through_openbao_transit`; no independent review, benchmark, or rewrap | [crypto-inventory.json](security/crypto-inventory.json) (`storage.application.envelope-age`), [envelope-encryption.md](security/envelope-encryption.md) |
| Key lifecycle manager (deletion fence, rotation, revocation, restore) | implemented | partially verified | `crates/axvora-crypto/src/tests.rs::key_deletion_is_blocked_while_ciphertext_references_remain`, `::uncertain_delete_retains_fence_and_reports_unknown_outcome`, `::rotation_and_revocation_require_provider_confirmation`, `::revocation_requires_a_matching_audit_event`, `::backup_and_restore_preserve_the_key_identity` | [key-management.md](security/key-management.md) |
| Key-reference store - SQLite | implemented | partially verified | `crates/axvora-crypto/tests/key_reference_store.rs::persistent_references_and_deletion_fence_survive_pool_restart`, `::ciphertext_and_reference_share_the_callers_data_transaction`, `::reconciliation_requires_provider_proof_and_absence_is_terminal`, `::migration_is_idempotent_and_never_drops_existing_tables` | [key-management.md](security/key-management.md), [compatibility-matrix.md](security/compatibility-matrix.md) |
| Key-reference store - PostgreSQL | partial | unverified | Compiles only; no live PostgreSQL or multi-replica conformance test has run | [key-management.md](security/key-management.md), [compatibility-matrix.md](security/compatibility-matrix.md) |
| Ciphertext migration engine (resumable, checkpointed) | implemented | partially verified | `crates/axvora-crypto/src/migration_tests.rs::interrupted_run_resumes_from_the_durable_checkpoint`, `::checkpoint_from_another_policy_is_rejected`, `::failed_integrity_verification_never_swaps_the_record`, `::concurrent_swap_conflicts_are_counted_and_retried_later`; `crates/axvora-crypto/tests/migration_resume.rs::interrupted_migration_resumes_without_losing_or_downgrading_records`; live KMS migration unverified | [migration.md](security/migration.md) |
| ML-DSA signatures (ML-DSA-44/65/87) | partial | partially verified | `crates/axvora-crypto/tests/ml_dsa_signatures.rs::signatures_do_not_verify_under_a_different_algorithm`, `::independently_constructed_providers_interoperate`; `crates/axvora-crypto/tests/ml_dsa_openssl_interop.rs::openssl_interoperability_both_directions` (ignored); no JOSE/COSE/X.509 | [crypto-inventory.json](security/crypto-inventory.json) (`signature.application.ml-dsa`), [post-quantum.md](security/post-quantum.md) |
| SLH-DSA-SHAKE-128f signatures | partial | partially verified | `crates/axvora-crypto/tests/slh_dsa_openssl_interop.rs::openssl_interoperability_both_directions` (ignored); one of twelve FIPS 205 parameter sets | [post-quantum.md](security/post-quantum.md), [cryptographic-architecture.md](security/cryptographic-architecture.md) |
| SPIFFE workload-identity contracts (ID parsing, trust-domain enforcement, SVID authorization, rotation) | partial | partially verified | `crates/axvora-crypto/tests/spiffe_workload.rs::spiffe_workload_identity_rotation_and_authorization_lifecycle`; SPIRE/Workload API integration not implemented | [workload-identity.md](security/workload-identity.md), `crates/axvora-crypto/src/spiffe.rs` |
| Crypto inventory and CycloneDX CBOM export | implemented | partially verified | `scripts/check_crypto_inventory.py`, `scripts/export_cbom.py`, `scripts/check_cbom.py`; `--self-test` documented in the inventory doc but not executed for this snapshot | [crypto-inventory.md](security/crypto-inventory.md), [crypto-inventory.json](security/crypto-inventory.json), [cbom.cdx.json](security/cbom.cdx.json) |

## Not claimed

No security certification, production readiness, regulatory compliance, or
independent cryptographic review is claimed. Provider adapters are opt-in and
experimental; missing or incompatible providers fail closed. See
[threat-model.md](security/threat-model.md).

## Recorded discrepancies

- Resolved 2026-12-23: [workload-identity.md](security/workload-identity.md)
  previously described workload identity as not implemented while
  `crates/axvora-crypto/src/spiffe.rs` already provided SPIFFE identity
  contracts. The security documents now distinguish the implemented contracts
  (ID parsing, trust-domain enforcement, SVID authorization, rotation;
  workload test passing) from the unimplemented SPIRE/Workload API and
  `spiffe-rustls` mTLS integration. The TLS adapter still fails closed when
  workload trust-domain validation is requested.
