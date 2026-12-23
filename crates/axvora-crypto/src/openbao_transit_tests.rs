use super::*;
use std::collections::BTreeMap;

#[test]
fn rejects_key_name_path_segments() {
    for value in ["team/key", "../key", "bad name"] {
        let key_id = KeyId::new(value).unwrap_or_else(|error| panic!("key id: {error}"));
        assert!(matches!(
            validate_key_name(&key_id),
            Err(KeyManagementError::InvalidKeyId)
        ));
    }
    assert!(matches!(
        KeyId::new(""),
        Err(KeyManagementError::InvalidKeyId)
    ));
}

#[test]
fn wrapped_key_version_must_match_ciphertext_header() {
    assert_eq!(
        wrapped_version("vault:v12:AAAA").unwrap_or_else(|error| panic!("{error}")),
        "12".to_owned()
    );
    let key_id = KeyId::new("dek").unwrap_or_else(|error| panic!("key id: {error}"));
    let key = EncryptedDataKey::new(key_id, "11", b"vault:v12:AAAA".to_vec())
        .unwrap_or_else(|error| panic!("wrapped key: {error}"));
    assert!(matches!(
        ciphertext_string(&key),
        Err(KeyManagementError::InvalidWrappedKey)
    ));
}

#[test]
fn context_is_bounded_and_transport_policy_fails_closed() {
    let attributes = (0..64)
        .map(|index| (format!("key-{index}"), "v".repeat(1024)))
        .collect::<BTreeMap<_, _>>();
    let context = EncryptionContext::new("tenant", "resource", attributes)
        .unwrap_or_else(|error| panic!("bounded context: {error}"));
    assert!(matches!(
        context.canonical_bytes(),
        Err(KeyManagementError::InvalidEncryptionContext)
    ));
    let too_many = (0..65)
        .map(|index| (format!("key-{index}"), "value".to_owned()))
        .collect::<BTreeMap<_, _>>();
    assert!(matches!(
        EncryptionContext::new("tenant", "resource", too_many),
        Err(KeyManagementError::InvalidEncryptionContext)
    ));

    #[cfg(not(feature = "rustls-aws-lc"))]
    let sdk_groups = [
        KeyExchangeGroup::X25519,
        KeyExchangeGroup::SecP256r1,
        KeyExchangeGroup::SecP384r1,
    ]
    .into_iter()
    .collect::<BTreeSet<_>>();
    #[cfg(feature = "rustls-aws-lc")]
    let sdk_groups = [
        KeyExchangeGroup::X25519,
        KeyExchangeGroup::SecP256r1,
        KeyExchangeGroup::SecP384r1,
        KeyExchangeGroup::X25519MlKem768,
        KeyExchangeGroup::SecP256r1MlKem768,
    ]
    .into_iter()
    .collect::<BTreeSet<_>>();
    let policy = CryptoPolicy {
        version: crate::PolicyVersion::new("test-v1")
            .unwrap_or_else(|error| panic!("policy version: {error}")),
        profile: SecurityProfile::Standard,
        transport: crate::TransportPolicy {
            minimum_version: crate::TlsVersion::Tls13,
            allowed_key_exchange_groups: sdk_groups,
            require_hybrid_key_exchange: false,
            allow_session_resumption: true,
            allow_early_data: false,
        },
        authentication: Default::default(),
        signatures: Default::default(),
        storage: Default::default(),
        providers: Default::default(),
        exceptions: Vec::new(),
    };
    validate_transport_policy(&policy).unwrap_or_else(|error| panic!("{error}"));

    let mut no_resumption = policy.clone();
    no_resumption.transport.allow_session_resumption = false;
    assert!(matches!(
        validate_transport_policy(&no_resumption),
        Err(KeyManagementError::UnsupportedOperation)
    ));

    let mut constrained_trust_domain = policy.clone();
    constrained_trust_domain
        .authentication
        .accepted_trust_domains
        .insert("kms.example.test".to_owned());
    assert!(matches!(
        validate_transport_policy(&constrained_trust_domain),
        Err(KeyManagementError::UnsupportedOperation)
    ));

    let mut restricted = policy.clone();
    restricted.transport.allowed_key_exchange_groups =
        [KeyExchangeGroup::X25519].into_iter().collect();
    assert!(matches!(
        validate_transport_policy(&restricted),
        Err(KeyManagementError::UnsupportedOperation)
    ));
    restricted.transport.require_hybrid_key_exchange = true;
    restricted.profile = SecurityProfile::PostQuantumRequired;
    restricted.transport.allowed_key_exchange_groups =
        [KeyExchangeGroup::X25519MlKem768].into_iter().collect();
    assert!(matches!(
        validate_transport_policy(&restricted),
        Err(KeyManagementError::UnsupportedOperation)
    ));
}

/// Property-based test for the OpenBao wrapped-key version parser.
mod properties {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

        /// Arbitrary text is either a `vault:v<digits>:` version or the typed
        /// invalid-wrapped-key error; parsing never panics.
        #[test]
        fn prop_wrapped_version_is_total(text in any::<String>()) {
            match wrapped_version(&text) {
                Ok(version) => {
                    prop_assert!(text.starts_with("vault:v"));
                    prop_assert!(!version.is_empty());
                    prop_assert!(version.bytes().all(|byte| byte.is_ascii_digit()));
                }
                Err(error) => prop_assert!(matches!(
                    error,
                    KeyManagementError::InvalidWrappedKey
                )),
            }
        }
    }
}
