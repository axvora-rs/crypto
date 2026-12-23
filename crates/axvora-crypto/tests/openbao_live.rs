#![cfg(feature = "openbao-transit")]

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroUsize,
    sync::Arc,
};

use axvora_crypto::{
    CryptoPolicy, DataKeyProvider, EncryptionContext, KeyAdministrationProvider, KeyExchangeGroup,
    KeyId, KeyManagementError, PolicyVersion, SecurityProfile, TlsVersion, TransportPolicy,
    openbao_transit::{OpenBaoTransitDataKeyProvider, OpenBaoTransitKeyAdmin},
};
use openbao_sdk::{
    Authenticated, Client, ClientBuilder, OpenBaoConfig, SecretString,
    secrets::transit::{TransitCreateKeyRequest, TransitKeyType},
};

/// Requires a disposable, loopback-only OpenBao dev server. The test creates
/// unique Transit keys and never prints credentials or key material.
#[tokio::test]
#[ignore = "requires isolated OpenBao plus root, data-plane, and admin test tokens"]
#[allow(clippy::expect_used)] // Test-only fail-fast diagnostics for live integration preconditions.
async fn transit_data_key_context_rewrap_and_rotation() {
    let address = std::env::var("OPENBAO_ADDR").expect("OPENBAO_ADDR is required");
    let root_token = std::env::var("OPENBAO_TOKEN").expect("OPENBAO_TOKEN is required");
    let data_token = std::env::var("OPENBAO_DATA_TOKEN").expect("OPENBAO_DATA_TOKEN is required");
    let admin_token =
        std::env::var("OPENBAO_ADMIN_TOKEN").expect("OPENBAO_ADMIN_TOKEN is required");
    let client = isolated_client(&address, root_token).expect("valid isolated OpenBao client");
    let transit = client.transit("transit").expect("transit mount path");
    let suffix = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_nanos()
    );
    let source_name = format!("axvora-source-{suffix}");
    let destination_name = format!("axvora-destination-{suffix}");
    let key_request = TransitCreateKeyRequest {
        key_type: Some(TransitKeyType::Aes256Gcm96),
        derived: Some(true),
        exportable: Some(false),
        allow_plaintext_backup: Some(false),
        ..TransitCreateKeyRequest::default()
    };
    transit
        .create_key(&source_name, &key_request)
        .await
        .expect("create source key");
    transit
        .create_key(&destination_name, &key_request)
        .await
        .expect("create destination key");

    let max_in_flight = NonZeroUsize::new(4).expect("nonzero concurrency");
    let policy = test_policy();
    let config = isolated_config(&address).expect("valid isolated OpenBao config");
    let data = OpenBaoTransitDataKeyProvider::new(
        config.clone(),
        SecretString::from(data_token.clone()),
        "transit",
        max_in_flight,
        &policy,
    )
    .expect("data adapter");
    let admin = OpenBaoTransitKeyAdmin::new(
        config,
        SecretString::from(admin_token),
        "transit",
        max_in_flight,
        &policy,
    )
    .expect("admin adapter");
    let source = KeyId::new(source_name).expect("source id");
    let destination = KeyId::new(destination_name).expect("destination id");
    let context =
        EncryptionContext::new("tenant-a", "document-42", BTreeMap::new()).expect("valid context");
    let generated = data
        .create_data_key(&source, &context)
        .await
        .expect("create data key");
    let unwrapped = data
        .unwrap_data_key(&generated.encrypted, &context)
        .await
        .expect("unwrap generated key");
    let same_key = generated
        .plaintext
        .with_bytes(|expected| unwrapped.with_bytes(|actual| expected == actual));
    assert!(same_key);
    let data_identity = isolated_client(&address, data_token).expect("data-plane identity");
    assert!(
        data_identity
            .transit("transit")
            .expect("transit mount")
            .rotate_key(source.as_str())
            .await
            .is_err()
    );

    let other_tenant =
        EncryptionContext::new("tenant-b", "document-42", BTreeMap::new()).expect("valid context");
    assert!(
        matches!(
            data.unwrap_data_key(&generated.encrypted, &other_tenant)
                .await
                .err(),
            Some(KeyManagementError::ProviderFailure { .. })
        ),
        "OpenBao derived-key context must reject cross-tenant unwrap"
    );
    let other_resource =
        EncryptionContext::new("tenant-a", "document-43", BTreeMap::new()).expect("valid context");
    assert!(
        data.unwrap_data_key(&generated.encrypted, &other_resource)
            .await
            .is_err()
    );

    let mut modified_ciphertext = generated.encrypted.ciphertext().to_vec();
    let final_byte = modified_ciphertext
        .last_mut()
        .expect("OpenBao returns non-empty ciphertext");
    *final_byte ^= 1;
    let modified = axvora_crypto::EncryptedDataKey::new(
        source.clone(),
        generated.encrypted.key_version().to_owned(),
        modified_ciphertext,
    )
    .expect("well-formed envelope metadata");
    assert!(data.unwrap_data_key(&modified, &context).await.is_err());

    let rewrapped = data
        .rewrap_data_key(&generated.encrypted, &destination, &context)
        .await
        .expect("rewrap without exposing plaintext");
    let after_rewrap = data
        .unwrap_data_key(&rewrapped, &context)
        .await
        .expect("unwrap rewrapped data key");
    assert!(
        generated
            .plaintext
            .with_bytes(|expected| { after_rewrap.with_bytes(|actual| expected == actual) })
    );

    let same_key_rewrapped = data
        .rewrap_data_key(&generated.encrypted, &source, &context)
        .await
        .expect("native same-key rewrap");
    let rotated_source = admin.rotate_key(&source).await.expect("rotate source key");
    assert!(
        rotated_source
            .version
            .parse::<u64>()
            .expect("numeric version")
            >= 2
    );
    assert!(
        data.unwrap_data_key(&same_key_rewrapped, &context)
            .await
            .is_ok()
    );

    let rotated = admin
        .rotate_key(&destination)
        .await
        .expect("rotate destination key");
    assert!(rotated.version.parse::<u64>().expect("numeric version") >= 2);
    assert!(data.unwrap_data_key(&rewrapped, &context).await.is_ok());
    assert!(
        matches!(
            admin.revoke_key(&destination).await.err(),
            Some(KeyManagementError::UnsupportedOperation)
        ),
        "the adapter must not misrepresent deletion or minimum-version changes as revocation"
    );
}

#[cfg(feature = "envelope-age")]
#[tokio::test]
#[ignore = "requires isolated OpenBao plus root and data-plane test tokens"]
#[allow(clippy::expect_used)] // Test-only fail-fast diagnostics for live integration preconditions.
async fn envelope_round_trip_through_openbao_transit() {
    use axvora_crypto::{AuthenticatedEncryptionProvider, envelope::EnvelopeEncryption};

    let address = std::env::var("OPENBAO_ADDR").expect("OPENBAO_ADDR is required");
    let root_token = std::env::var("OPENBAO_TOKEN").expect("OPENBAO_TOKEN is required");
    let data_token = std::env::var("OPENBAO_DATA_TOKEN").expect("OPENBAO_DATA_TOKEN is required");
    let client = isolated_client(&address, root_token).expect("valid isolated OpenBao client");
    let transit = client.transit("transit").expect("transit mount path");
    let suffix = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_nanos()
    );
    let key_name = format!("axvora-envelope-{suffix}");
    let key_request = TransitCreateKeyRequest {
        key_type: Some(TransitKeyType::Aes256Gcm96),
        derived: Some(true),
        exportable: Some(false),
        allow_plaintext_backup: Some(false),
        ..TransitCreateKeyRequest::default()
    };
    transit
        .create_key(&key_name, &key_request)
        .await
        .expect("create envelope key");
    let policy = test_policy();
    let data = OpenBaoTransitDataKeyProvider::new(
        isolated_config(&address).expect("valid isolated OpenBao config"),
        SecretString::from(data_token),
        "transit",
        NonZeroUsize::new(4).expect("nonzero concurrency"),
        &policy,
    )
    .expect("data adapter");
    let key_id = KeyId::new(key_name).expect("key id");
    let envelope = EnvelopeEncryption::new(data, key_id);
    let context =
        EncryptionContext::new("tenant-a", "document-42", BTreeMap::new()).expect("valid context");
    let plaintext: Vec<u8> = (0..262_144).map(|index| (index % 251) as u8).collect();
    let ciphertext = envelope
        .encrypt(&context, &plaintext)
        .await
        .expect("envelope encrypts");
    assert!(ciphertext.starts_with(b"AXVE"));
    let cleartext = envelope
        .decrypt(&context, &ciphertext)
        .await
        .expect("envelope decrypts");
    assert!(cleartext.with_bytes(|bytes| bytes == plaintext.as_slice()));
    let other_tenant =
        EncryptionContext::new("tenant-b", "document-42", BTreeMap::new()).expect("valid context");
    assert!(
        matches!(
            envelope.decrypt(&other_tenant, &ciphertext).await.err(),
            Some(axvora_crypto::EnvelopeError::ContextMismatch)
        ),
        "cross-tenant envelope decrypt must fail before the provider"
    );
    let mut tampered = ciphertext.clone();
    *tampered.last_mut().expect("non-empty ciphertext") ^= 1;
    assert!(
        matches!(
            envelope.decrypt(&context, &tampered).await.err(),
            Some(axvora_crypto::EnvelopeError::DecryptionFailed)
        ),
        "tampered envelope payload must fail authentication"
    );
}

fn isolated_client(
    address: &str,
    token: String,
) -> Result<Arc<Client<Authenticated>>, openbao_sdk::Error> {
    ClientBuilder::new(isolated_config(address)?)
        .build()?
        .try_with_token(SecretString::from(token))
        .map(Arc::new)
}

fn isolated_config(address: &str) -> Result<OpenBaoConfig, openbao_sdk::Error> {
    let config = OpenBaoConfig::from_env()?;
    if config.base_url().as_str().trim_end_matches('/') != address.trim_end_matches('/') {
        return Err(openbao_sdk::Error::InvalidBaseUrl(
            "OPENBAO_ADDR does not match the test endpoint".to_owned(),
        ));
    }
    Ok(config)
}

fn test_policy() -> CryptoPolicy {
    #[cfg(not(feature = "rustls-aws-lc"))]
    let allowed_key_exchange_groups = [
        KeyExchangeGroup::X25519,
        KeyExchangeGroup::SecP256r1,
        KeyExchangeGroup::SecP384r1,
    ]
    .into_iter()
    .collect::<BTreeSet<_>>();
    #[cfg(feature = "rustls-aws-lc")]
    let allowed_key_exchange_groups = [
        KeyExchangeGroup::X25519,
        KeyExchangeGroup::SecP256r1,
        KeyExchangeGroup::SecP384r1,
        KeyExchangeGroup::X25519MlKem768,
        KeyExchangeGroup::SecP256r1MlKem768,
    ]
    .into_iter()
    .collect::<BTreeSet<_>>();
    CryptoPolicy {
        version: PolicyVersion::new("test-v1").unwrap_or_else(|error| panic!("version: {error}")),
        profile: SecurityProfile::Standard,
        transport: TransportPolicy {
            minimum_version: TlsVersion::Tls13,
            allowed_key_exchange_groups,
            require_hybrid_key_exchange: false,
            allow_session_resumption: true,
            allow_early_data: false,
        },
        authentication: Default::default(),
        signatures: Default::default(),
        storage: Default::default(),
        providers: Default::default(),
        exceptions: Vec::new(),
    }
}
