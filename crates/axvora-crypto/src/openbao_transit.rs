//! OpenBao Transit adapter for enveloped data keys.
//!
//! The data and administrative adapters accept separate authenticated SDK
//! clients so deployments can assign different OpenBao policies and tokens.
//! Key provisioning remains an operator-owned bootstrap operation.

use std::{collections::BTreeSet, num::NonZeroUsize, sync::Arc};

use openbao_sdk::{
    Authenticated, Client, ClientBuilder, ExposeSecret, OpenBaoConfig, SecretString,
    secrets::transit::{
        TransitDataKeyRequest, TransitDataKeyType, TransitDecryptRequest, TransitEncryptRequest,
        TransitRewrapRequest,
    },
};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use crate::{
    CryptoPolicy, DataKey, DataKeyProvider, DeletionGuard, EncryptedDataKey, EncryptionContext,
    GeneratedDataKey, KeyAdministrationProvider, KeyExchangeGroup, KeyId, KeyManagementError,
    KeyMetadata, ProviderFuture, SecurityProfile,
};

/// Data-plane access to an OpenBao Transit mount.
pub struct OpenBaoTransitDataKeyProvider {
    client: Arc<Client<Authenticated>>,
    mount: String,
    in_flight: Semaphore,
}

impl OpenBaoTransitDataKeyProvider {
    /// Builds a bounded data-plane adapter. Supply a client authenticated with
    /// only the Transit `datakey`, `decrypt`, `rewrap`, and destination
    /// `encrypt` permissions needed by the application.
    pub fn new(
        config: OpenBaoConfig,
        token: SecretString,
        mount: impl Into<String>,
        max_in_flight: NonZeroUsize,
        policy: &CryptoPolicy,
    ) -> Result<Self, KeyManagementError> {
        validate_transport_policy(policy)?;
        let mount = mount.into();
        let client = build_client(config, token)?;
        client
            .transit(mount.clone())
            .map_err(|_| KeyManagementError::InvalidProviderConfiguration)?;
        Ok(Self {
            client,
            mount,
            in_flight: Semaphore::new(max_in_flight.get()),
        })
    }
}

impl DataKeyProvider for OpenBaoTransitDataKeyProvider {
    fn create_data_key<'a>(
        &'a self,
        key_id: &'a KeyId,
        context: &'a EncryptionContext,
    ) -> ProviderFuture<'a, GeneratedDataKey> {
        Box::pin(async move {
            validate_key_name(key_id)?;
            let _permit = self
                .in_flight
                .acquire()
                .await
                .map_err(|_| KeyManagementError::ProviderFailure)?;
            let canonical_context = context.canonical_bytes()?;
            let transit = self
                .client
                .transit(self.mount.clone())
                .map_err(|_| KeyManagementError::ProviderFailure)?;
            let request = TransitDataKeyRequest::default()
                .with_context_bytes(&canonical_context)
                .map_err(|_| KeyManagementError::InvalidEncryptionContext)?;
            let response = transit
                .data_key(key_id.as_str(), TransitDataKeyType::Plaintext, &request)
                .await
                .map_err(|_| KeyManagementError::ProviderFailure)?;
            let plaintext = response
                .plaintext_bytes()
                .map_err(|_| KeyManagementError::ProviderFailure)?
                .ok_or(KeyManagementError::ProviderFailure)?;
            let key = plaintext.with_secret(|plaintext| {
                if plaintext.len() != 32 {
                    return Err(KeyManagementError::ProviderFailure);
                }
                let mut key_bytes = Zeroizing::new([0_u8; 32]);
                key_bytes.copy_from_slice(plaintext);
                Ok(DataKey::from_bytes(*key_bytes))
            })?;
            let ciphertext = response.ciphertext.expose_secret().as_bytes().to_vec();
            let wrapped = wrapped_key(key_id, ciphertext)?;
            Ok(GeneratedDataKey {
                plaintext: key,
                encrypted: wrapped,
            })
        })
    }

    fn unwrap_data_key<'a>(
        &'a self,
        key: &'a EncryptedDataKey,
        context: &'a EncryptionContext,
    ) -> ProviderFuture<'a, DataKey> {
        Box::pin(async move {
            validate_key_name(key.key_id())?;
            let _permit = self
                .in_flight
                .acquire()
                .await
                .map_err(|_| KeyManagementError::ProviderFailure)?;
            let ciphertext = ciphertext_string(key)?;
            let canonical_context = context.canonical_bytes()?;
            let transit = self
                .client
                .transit(self.mount.clone())
                .map_err(|_| KeyManagementError::ProviderFailure)?;
            let request = TransitDecryptRequest::new(SecretString::from(ciphertext))
                .with_context_bytes(&canonical_context)
                .map_err(|_| KeyManagementError::InvalidEncryptionContext)?;
            let response = transit
                .decrypt(key.key_id().as_str(), &request)
                .await
                .map_err(|_| KeyManagementError::ProviderFailure)?;
            let plaintext = response
                .plaintext_bytes()
                .map_err(|_| KeyManagementError::ProviderFailure)?;
            plaintext.with_secret(|plaintext| {
                if plaintext.len() != 32 {
                    return Err(KeyManagementError::ProviderFailure);
                }
                let mut key_bytes = Zeroizing::new([0_u8; 32]);
                key_bytes.copy_from_slice(plaintext);
                Ok(DataKey::from_bytes(*key_bytes))
            })
        })
    }

    fn rewrap_data_key<'a>(
        &'a self,
        key: &'a EncryptedDataKey,
        destination: &'a KeyId,
        context: &'a EncryptionContext,
    ) -> ProviderFuture<'a, EncryptedDataKey> {
        Box::pin(async move {
            validate_key_name(key.key_id())?;
            validate_key_name(destination)?;
            let _permit = self
                .in_flight
                .acquire()
                .await
                .map_err(|_| KeyManagementError::ProviderFailure)?;
            let ciphertext = ciphertext_string(key)?;
            let canonical_context = context.canonical_bytes()?;
            let context_request = TransitDataKeyRequest::default()
                .with_context_bytes(&canonical_context)
                .map_err(|_| KeyManagementError::InvalidEncryptionContext)?;
            let transit = self
                .client
                .transit(self.mount.clone())
                .map_err(|_| KeyManagementError::ProviderFailure)?;
            if key.key_id() == destination {
                let request = TransitRewrapRequest {
                    ciphertext: SecretString::from(ciphertext),
                    context: context_request.context,
                    key_version: None,
                    nonce: None,
                };
                let response = transit
                    .rewrap(key.key_id().as_str(), &request)
                    .await
                    .map_err(|_| KeyManagementError::ProviderFailure)?;
                wrapped_key(
                    destination,
                    response.ciphertext.expose_secret().as_bytes().to_vec(),
                )
            } else {
                // OpenBao's native rewrap endpoint only changes versions of
                // one Transit key. Cross-key rewrap therefore decrypts into a
                // zeroizing SDK SecretVec and immediately encrypts under the
                // destination key without returning key bytes to the caller.
                let decrypt = TransitDecryptRequest::new(SecretString::from(ciphertext))
                    .with_context_bytes(&canonical_context)
                    .map_err(|_| KeyManagementError::InvalidEncryptionContext)?;
                let clear = transit
                    .decrypt(key.key_id().as_str(), &decrypt)
                    .await
                    .map_err(|_| KeyManagementError::ProviderFailure)?
                    .plaintext_bytes()
                    .map_err(|_| KeyManagementError::ProviderFailure)?;
                let is_data_key = clear.with_secret(|plaintext| plaintext.len() == 32);
                if !is_data_key {
                    return Err(KeyManagementError::InvalidWrappedKey);
                }
                let encrypt = clear
                    .with_secret(TransitEncryptRequest::from_plaintext_bytes)
                    .map_err(|_| KeyManagementError::ProviderFailure)?
                    .with_context_bytes(&canonical_context)
                    .map_err(|_| KeyManagementError::InvalidEncryptionContext)?;
                let response = transit
                    .encrypt(destination.as_str(), &encrypt)
                    .await
                    .map_err(|_| KeyManagementError::ProviderFailure)?;
                wrapped_key(
                    destination,
                    response.ciphertext.expose_secret().as_bytes().to_vec(),
                )
            }
        })
    }
}

/// Administrative access to an OpenBao Transit mount. Construct this with a
/// distinct client and a narrowly scoped admin token.
pub struct OpenBaoTransitKeyAdmin {
    client: Arc<Client<Authenticated>>,
    mount: String,
    in_flight: Semaphore,
}

impl OpenBaoTransitKeyAdmin {
    pub fn new(
        config: OpenBaoConfig,
        token: SecretString,
        mount: impl Into<String>,
        max_in_flight: NonZeroUsize,
        policy: &CryptoPolicy,
    ) -> Result<Self, KeyManagementError> {
        validate_transport_policy(policy)?;
        let mount = mount.into();
        let client = build_client(config, token)?;
        client
            .transit(mount.clone())
            .map_err(|_| KeyManagementError::InvalidProviderConfiguration)?;
        Ok(Self {
            client,
            mount,
            in_flight: Semaphore::new(max_in_flight.get()),
        })
    }
}

impl KeyAdministrationProvider for OpenBaoTransitKeyAdmin {
    fn rotate_key<'a>(&'a self, key_id: &'a KeyId) -> ProviderFuture<'a, KeyMetadata> {
        Box::pin(async move {
            validate_key_name(key_id)?;
            let _permit = self
                .in_flight
                .acquire()
                .await
                .map_err(|_| KeyManagementError::ProviderFailure)?;
            let transit = self
                .client
                .transit(self.mount.clone())
                .map_err(|_| KeyManagementError::ProviderFailure)?;
            transit
                .rotate_key(key_id.as_str())
                .await
                .map_err(|_| KeyManagementError::ProviderOutcomeUnknown)?;
            read_metadata(&transit, key_id)
                .await
                .map_err(|_| KeyManagementError::ProviderOutcomeUnknown)
        })
    }

    fn revoke_key<'a>(&'a self, _key_id: &'a KeyId) -> ProviderFuture<'a, KeyMetadata> {
        Box::pin(async { Err(KeyManagementError::UnsupportedOperation) })
    }

    fn delete_key<'a>(
        &'a self,
        key_id: &'a KeyId,
        _guard: &'a DeletionGuard,
    ) -> ProviderFuture<'a, ()> {
        Box::pin(async move {
            validate_key_name(key_id)?;
            let _permit = self
                .in_flight
                .acquire()
                .await
                .map_err(|_| KeyManagementError::ProviderFailure)?;
            self.client
                .transit(self.mount.clone())
                .map_err(|_| KeyManagementError::ProviderFailure)?
                .delete_key(key_id.as_str())
                .await
                .map(|_| ())
                .map_err(|_| KeyManagementError::ProviderOutcomeUnknown)
        })
    }

    fn key_exists<'a>(&'a self, key_id: &'a KeyId) -> ProviderFuture<'a, bool> {
        Box::pin(async move {
            validate_key_name(key_id)?;
            let _permit = self
                .in_flight
                .acquire()
                .await
                .map_err(|_| KeyManagementError::ProviderFailure)?;
            let transit = self
                .client
                .transit(self.mount.clone())
                .map_err(|_| KeyManagementError::ProviderFailure)?;
            match transit.read_key(key_id.as_str()).await {
                Ok(_) => Ok(true),
                Err(error) if error.is_not_found() => Ok(false),
                Err(_) => Err(KeyManagementError::ProviderFailure),
            }
        })
    }
}

async fn read_metadata(
    transit: &openbao_sdk::secrets::transit::Transit<'_>,
    key_id: &KeyId,
) -> Result<KeyMetadata, KeyManagementError> {
    let key = transit
        .read_key(key_id.as_str())
        .await
        .map_err(|_| KeyManagementError::ProviderFailure)?;
    let version = key
        .keys
        .keys()
        .filter_map(|version| version.parse::<u64>().ok())
        .max()
        .ok_or(KeyManagementError::ProviderFailure)?;
    Ok(KeyMetadata {
        id: key_id.clone(),
        version: version.to_string(),
        algorithm: key.key_type,
        revoked: false,
    })
}

fn validate_key_name(key_id: &KeyId) -> Result<(), KeyManagementError> {
    let name = key_id.as_str();
    if name.is_empty()
        || name.len() > 128
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        || name == "."
        || name == ".."
    {
        return Err(KeyManagementError::InvalidKeyId);
    }
    Ok(())
}

fn validate_transport_policy(policy: &CryptoPolicy) -> Result<(), KeyManagementError> {
    policy
        .validate_now()
        .map_err(|_| KeyManagementError::InvalidProviderConfiguration)?;
    #[cfg(not(feature = "rustls-aws-lc"))]
    let default_sdk_groups = [
        KeyExchangeGroup::X25519,
        KeyExchangeGroup::SecP256r1,
        KeyExchangeGroup::SecP384r1,
    ]
    .into_iter()
    .collect::<BTreeSet<_>>();
    #[cfg(feature = "rustls-aws-lc")]
    let default_sdk_groups = [
        KeyExchangeGroup::X25519,
        KeyExchangeGroup::SecP256r1,
        KeyExchangeGroup::SecP384r1,
        KeyExchangeGroup::X25519MlKem768,
        KeyExchangeGroup::SecP256r1MlKem768,
    ]
    .into_iter()
    .collect::<BTreeSet<_>>();
    if !policy.transport.allow_session_resumption
        || !policy.authentication.accepted_trust_domains.is_empty()
        || policy.transport.require_hybrid_key_exchange
        || policy.profile == SecurityProfile::PostQuantumPreferred
        || default_sdk_groups
            .iter()
            .any(|group| !policy.transport.allowed_key_exchange_groups.contains(group))
    {
        return Err(KeyManagementError::UnsupportedOperation);
    }
    Ok(())
}

fn build_client(
    config: OpenBaoConfig,
    token: SecretString,
) -> Result<Arc<Client<Authenticated>>, KeyManagementError> {
    // The adapter owns client creation so callers cannot lower the TLS floor
    // after policy validation. The SDK still verifies certificate chains and
    // hostnames and requires HTTPS for credential-bearing requests.
    let config = config.min_tls_version(openbao_sdk::tls::Version::TLS_1_3);
    let client = ClientBuilder::new(config)
        .build()
        .map_err(|_| KeyManagementError::InvalidProviderConfiguration)?
        .try_with_token(token)
        .map_err(|_| KeyManagementError::InvalidProviderConfiguration)?;
    Ok(Arc::new(client))
}

fn ciphertext_string(key: &EncryptedDataKey) -> Result<String, KeyManagementError> {
    let ciphertext =
        std::str::from_utf8(key.ciphertext()).map_err(|_| KeyManagementError::InvalidWrappedKey)?;
    if ciphertext.len() > 16 * 1024 || wrapped_version(ciphertext)? != key.key_version() {
        return Err(KeyManagementError::InvalidWrappedKey);
    }
    Ok(ciphertext.to_owned())
}

fn wrapped_key(
    key_id: &KeyId,
    ciphertext: Vec<u8>,
) -> Result<EncryptedDataKey, KeyManagementError> {
    let ciphertext =
        std::str::from_utf8(&ciphertext).map_err(|_| KeyManagementError::ProviderFailure)?;
    if ciphertext.len() > 16 * 1024 {
        return Err(KeyManagementError::ProviderFailure);
    }
    let version = wrapped_version(ciphertext)?;
    EncryptedDataKey::new(key_id.clone(), version, ciphertext.as_bytes().to_vec())
}

fn wrapped_version(ciphertext: &str) -> Result<String, KeyManagementError> {
    let version = ciphertext
        .strip_prefix("vault:v")
        .and_then(|value| value.split_once(':').map(|(version, _)| version))
        .filter(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
        .ok_or(KeyManagementError::InvalidWrappedKey)?;
    Ok(version.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn rejects_key_name_path_segments() {
        for value in ["team/key", "../key", "bad name"] {
            let key_id = KeyId::new(value).unwrap_or_else(|error| panic!("key id: {error}"));
            assert_eq!(
                validate_key_name(&key_id),
                Err(KeyManagementError::InvalidKeyId)
            );
        }
        assert_eq!(KeyId::new(""), Err(KeyManagementError::InvalidKeyId),);
    }

    #[test]
    fn wrapped_key_version_must_match_ciphertext_header() {
        assert_eq!(wrapped_version("vault:v12:AAAA"), Ok("12".to_owned()));
        let key_id = KeyId::new("dek").unwrap_or_else(|error| panic!("key id: {error}"));
        let key = EncryptedDataKey::new(key_id, "11", b"vault:v12:AAAA".to_vec())
            .unwrap_or_else(|error| panic!("wrapped key: {error}"));
        assert_eq!(
            ciphertext_string(&key),
            Err(KeyManagementError::InvalidWrappedKey)
        );
    }

    #[test]
    fn context_is_bounded_and_transport_policy_fails_closed() {
        let attributes = (0..64)
            .map(|index| (format!("key-{index}"), "v".repeat(1024)))
            .collect::<BTreeMap<_, _>>();
        let context = EncryptionContext::new("tenant", "resource", attributes)
            .unwrap_or_else(|error| panic!("bounded context: {error}"));
        assert_eq!(
            context.canonical_bytes(),
            Err(KeyManagementError::InvalidEncryptionContext)
        );
        let too_many = (0..65)
            .map(|index| (format!("key-{index}"), "value".to_owned()))
            .collect::<BTreeMap<_, _>>();
        assert_eq!(
            EncryptionContext::new("tenant", "resource", too_many),
            Err(KeyManagementError::InvalidEncryptionContext)
        );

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
            exceptions: Vec::new(),
        };
        assert_eq!(validate_transport_policy(&policy), Ok(()));

        let mut no_resumption = policy.clone();
        no_resumption.transport.allow_session_resumption = false;
        assert_eq!(
            validate_transport_policy(&no_resumption),
            Err(KeyManagementError::UnsupportedOperation)
        );

        let mut constrained_trust_domain = policy.clone();
        constrained_trust_domain
            .authentication
            .accepted_trust_domains
            .insert("kms.example.test".to_owned());
        assert_eq!(
            validate_transport_policy(&constrained_trust_domain),
            Err(KeyManagementError::UnsupportedOperation)
        );

        let mut restricted = policy.clone();
        restricted.transport.allowed_key_exchange_groups =
            [KeyExchangeGroup::X25519].into_iter().collect();
        assert_eq!(
            validate_transport_policy(&restricted),
            Err(KeyManagementError::UnsupportedOperation)
        );
        restricted.transport.require_hybrid_key_exchange = true;
        restricted.profile = SecurityProfile::PostQuantumRequired;
        restricted.transport.allowed_key_exchange_groups =
            [KeyExchangeGroup::X25519MlKem768].into_iter().collect();
        assert_eq!(
            validate_transport_policy(&restricted),
            Err(KeyManagementError::UnsupportedOperation)
        );
    }
}
