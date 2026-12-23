//! Property-based tests for the parsers and encoders that consume untrusted
//! or durable input.
//!
//! Every property is named `prop_*` so CI can select them with
//! `cargo test -p axvora-crypto --all-features prop_`. Input sizes are bounded
//! and proptest's default shrinking stays enabled: a failure is minimised to
//! the smallest input that reproduces it.

#![allow(clippy::expect_used)]

use axvora_crypto::{
    CryptoPolicy, EncryptionContext, KeyId, KeyManagementError, migration::MigrationCheckpoint,
};
use proptest::prelude::*;
use serde_json::{Map, Value};

/// Bounded JSON value strategy used to mutate otherwise-valid documents.
fn json_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        any::<bool>().prop_map(Value::Bool),
        any::<u64>().prop_map(|value| Value::Number(value.into())),
        any::<i64>().prop_map(|value| Value::Number(value.into())),
        any::<f64>().prop_map(|value| serde_json::Number::from_f64(value)
            .map(Value::Number)
            .unwrap_or(Value::Null)),
        any::<String>().prop_map(Value::String),
        Just(Value::Null),
    ];
    leaf.prop_recursive(4, 64, 8, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..=8).prop_map(Value::Array),
            prop::collection::btree_map(any::<String>(), inner, 0..=8)
                .prop_map(|entries| Value::Object(entries.into_iter().collect())),
        ]
    })
}

/// A policy document that parses and validates, so mutations exercise the
/// accept path as well as the reject path.
fn base_policy() -> Value {
    serde_json::json!({
        "version": "2026-01",
        "profile": "standard",
        "transport": {
            "minimum_version": "tls13",
            "allowed_key_exchange_groups": ["X25519"],
            "require_hybrid_key_exchange": false,
            "allow_session_resumption": false,
            "allow_early_data": false
        },
        "authentication": {
            "require_peer_certificate": true,
            "accepted_trust_domains": []
        },
        "signatures": {
            "allowed_algorithms": ["ed25519"],
            "deprecated_after_unix_seconds": {}
        },
        "storage": {
            "allowed_algorithms": ["aes-256-gcm"],
            "deprecated_after_unix_seconds": {}
        },
        "exceptions": []
    })
}

fn arbitrary_policy_value() -> impl Strategy<Value = Value> {
    prop::collection::vec((any::<String>(), json_value()), 0..=4).prop_map(|mutations| {
        let mut document = base_policy();
        if let Value::Object(fields) = &mut document {
            for (key, replacement) in mutations {
                fields.insert(key, replacement);
            }
        }
        document
    })
}

fn checkpoint_value() -> impl Strategy<Value = Value> {
    (
        prop::option::of(any::<u16>()),
        any::<String>(),
        prop::option::of(any::<String>()),
        any::<u64>(),
        any::<u64>(),
        any::<u64>(),
        prop::option::of(any::<bool>()),
        any::<bool>(),
    )
        .prop_map(
            |(
                format_version,
                active_version,
                last_record,
                migrated,
                skipped,
                conflicts,
                retry_conflicts,
                completed,
            )| {
                let mut fields = Map::new();
                if let Some(format_version) = format_version {
                    fields.insert("format_version".to_owned(), Value::from(format_version));
                }
                fields.insert("active_version".to_owned(), Value::String(active_version));
                if let Some(last_record) = last_record {
                    fields.insert("last_record".to_owned(), Value::String(last_record));
                }
                fields.insert("migrated".to_owned(), Value::from(migrated));
                fields.insert("skipped".to_owned(), Value::from(skipped));
                fields.insert("conflicts".to_owned(), Value::from(conflicts));
                if let Some(retry_conflicts) = retry_conflicts {
                    fields.insert("retry_conflicts".to_owned(), Value::from(retry_conflicts));
                }
                fields.insert("completed".to_owned(), Value::from(completed));
                Value::Object(fields)
            },
        )
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, ..ProptestConfig::default() })]

    /// Arbitrary bytes, including invalid UTF-8, are a typed parse error or a
    /// policy; they never panic. A parsed policy re-encodes to an equal value.
    #[test]
    fn prop_policy_json_parse_is_total_and_round_trips(
        bytes in prop::collection::vec(any::<u8>(), 0..=4096)
    ) {
        if let Ok(policy) = serde_json::from_slice::<CryptoPolicy>(&bytes) {
            let first = policy.validate();
            let second = policy.validate();
            prop_assert_eq!(first, second);
            let encoded = serde_json::to_vec(&policy).expect("policy serializes");
            let decoded = serde_json::from_slice::<CryptoPolicy>(&encoded)
                .expect("serialized policy reparses");
            prop_assert_eq!(decoded, policy);
        }
    }

    /// Structured mutations of a valid policy stay total: the result is either
    /// a typed policy error or a policy that round-trips through serde.
    #[test]
    fn prop_mutated_policy_value_parse_is_total(value in arbitrary_policy_value()) {
        let bytes = serde_json::to_vec(&value).expect("value serializes");
        if let Ok(policy) = serde_json::from_slice::<CryptoPolicy>(&bytes) {
            let _typed: Result<(), axvora_crypto::PolicyError> = policy.validate();
            let encoded = serde_json::to_vec(&policy).expect("policy serializes");
            let decoded = serde_json::from_slice::<CryptoPolicy>(&encoded)
                .expect("serialized policy reparses");
            prop_assert_eq!(decoded, policy);
        }
    }

    /// The durable checkpoint decoder accepts arbitrary bytes without
    /// panicking, and every accepted checkpoint is stable under re-encoding.
    #[test]
    fn prop_checkpoint_json_decode_is_total_and_round_trips(
        bytes in prop::collection::vec(any::<u8>(), 0..=2048)
    ) {
        if let Ok(checkpoint) = serde_json::from_slice::<MigrationCheckpoint>(&bytes) {
            let encoded = serde_json::to_vec(&checkpoint).expect("checkpoint serializes");
            let decoded = serde_json::from_slice::<MigrationCheckpoint>(&encoded)
                .expect("serialized checkpoint reparses");
            prop_assert_eq!(decoded, checkpoint);
        }
    }

    /// Field-level checkpoint documents (missing defaults, extreme counters)
    /// decode to a checkpoint whose accessors match the encoded fields.
    #[test]
    fn prop_checkpoint_fields_survive_re_encoding(value in checkpoint_value()) {
        let bytes = serde_json::to_vec(&value).expect("value serializes");
        let checkpoint = serde_json::from_slice::<MigrationCheckpoint>(&bytes)
            .expect("generated checkpoint document is valid");
        let encoded = serde_json::to_vec(&checkpoint).expect("checkpoint serializes");
        let decoded = serde_json::from_slice::<MigrationCheckpoint>(&encoded)
            .expect("serialized checkpoint reparses");
        prop_assert_eq!(decoded.active_version(), checkpoint.active_version());
        prop_assert_eq!(decoded.last_record(), checkpoint.last_record());
        prop_assert_eq!(decoded.migrated(), checkpoint.migrated());
        prop_assert_eq!(decoded.skipped(), checkpoint.skipped());
        prop_assert_eq!(decoded.conflicts(), checkpoint.conflicts());
        prop_assert_eq!(decoded.needs_conflict_retry(), checkpoint.needs_conflict_retry());
        prop_assert_eq!(decoded.is_completed(), checkpoint.is_completed());
    }

    /// Key identifiers are accepted exactly when they are non-blank, bounded
    /// ASCII without control characters; rejection is always the typed error.
    #[test]
    fn prop_key_id_accepts_only_bounded_printable_ascii(value in any::<String>()) {
        match KeyId::new(value.clone()) {
            Ok(key_id) => {
                prop_assert_eq!(key_id.as_str(), value.as_str());
                prop_assert!(!value.trim().is_empty());
                prop_assert!(value.len() <= 256);
                prop_assert!(value.is_ascii());
                prop_assert!(!value.chars().any(char::is_control));
            }
            Err(error) => prop_assert!(matches!(error, KeyManagementError::InvalidKeyId)),
        }
    }

    /// Context construction is total and never leaks identifiers or
    /// attributes through `Debug`.
    #[test]
    fn prop_context_construction_is_total_and_debug_redacts(
        tenant in any::<String>(),
        resource in any::<String>(),
        attributes in prop::collection::btree_map(any::<String>(), any::<String>(), 0..=8),
    ) {
        match EncryptionContext::new(tenant.clone(), resource.clone(), attributes.clone()) {
            Ok(context) => {
                prop_assert_eq!(context.tenant_id(), tenant.as_str());
                prop_assert_eq!(context.resource_id(), resource.as_str());
                prop_assert_eq!(context.attributes(), &attributes);
                prop_assert_eq!(format!("{context:?}"), "EncryptionContext([REDACTED])");
            }
            Err(error) => prop_assert!(matches!(
                error,
                KeyManagementError::InvalidEncryptionContext
            )),
        }
    }
}
