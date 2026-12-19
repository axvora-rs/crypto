use std::{num::NonZeroUsize, sync::Arc};

use openbao_sdk::{
    Authenticated, Client, ExposeSecret, OpenBaoConfig, SecretString,
    secrets::transit::{
        TransitDataKeyRequest, TransitDataKeyType, TransitDecryptRequest, TransitEncryptRequest,
        TransitRewrapRequest,
    },
};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use crate::{
    CryptoPolicy, DataKey, DataKeyProvider, EncryptedDataKey, EncryptionContext, GeneratedDataKey,
    KeyId, KeyManagementError, ProviderFuture,
};

use super::client::{
    build_client, ciphertext_string, validate_key_name, validate_transport_policy, wrapped_key,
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
            let _permit = self.in_flight.acquire().await.map_err(|source| {
                KeyManagementError::provider_failure(source, "acquire OpenBao in-flight permit")
            })?;
            let canonical_context = context.canonical_bytes()?;
            let transit = self.client.transit(self.mount.clone()).map_err(|source| {
                KeyManagementError::provider_failure(source, "build OpenBao transit client")
            })?;
            let request = TransitDataKeyRequest::default()
                .with_context_bytes(&canonical_context)
                .map_err(|_| KeyManagementError::InvalidEncryptionContext)?;
            let response = transit
                .data_key(key_id.as_str(), TransitDataKeyType::Plaintext, &request)
                .await
                .map_err(|source| {
                    KeyManagementError::provider_failure(source, "create OpenBao transit data key")
                })?;
            let plaintext = response
                .plaintext_bytes()
                .map_err(|source| {
                    KeyManagementError::provider_failure(source, "create OpenBao transit data key")
                })?
                .ok_or_else(|| {
                    KeyManagementError::provider_failure_message(
                        "create OpenBao transit data key",
                        "OpenBao response is missing expected data",
                    )
                })?;
            let key = plaintext.with_secret(|plaintext| {
                if plaintext.len() != 32 {
                    return Err(KeyManagementError::provider_failure_message(
                        "create OpenBao transit data key",
                        "OpenBao response has unexpected shape",
                    ));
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
            let _permit = self.in_flight.acquire().await.map_err(|source| {
                KeyManagementError::provider_failure(source, "acquire OpenBao in-flight permit")
            })?;
            let ciphertext = ciphertext_string(key)?;
            let canonical_context = context.canonical_bytes()?;
            let transit = self.client.transit(self.mount.clone()).map_err(|source| {
                KeyManagementError::provider_failure(source, "build OpenBao transit client")
            })?;
            let request = TransitDecryptRequest::new(SecretString::from(ciphertext))
                .with_context_bytes(&canonical_context)
                .map_err(|_| KeyManagementError::InvalidEncryptionContext)?;
            let response = transit
                .decrypt(key.key_id().as_str(), &request)
                .await
                .map_err(|source| {
                    KeyManagementError::provider_failure(source, "unwrap OpenBao transit data key")
                })?;
            let plaintext = response.plaintext_bytes().map_err(|source| {
                KeyManagementError::provider_failure(source, "unwrap OpenBao transit data key")
            })?;
            plaintext.with_secret(|plaintext| {
                if plaintext.len() != 32 {
                    return Err(KeyManagementError::provider_failure_message(
                        "unwrap OpenBao transit data key",
                        "OpenBao response has unexpected shape",
                    ));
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
            let _permit = self.in_flight.acquire().await.map_err(|source| {
                KeyManagementError::provider_failure(source, "acquire OpenBao in-flight permit")
            })?;
            let ciphertext = ciphertext_string(key)?;
            let canonical_context = context.canonical_bytes()?;
            let context_request = TransitDataKeyRequest::default()
                .with_context_bytes(&canonical_context)
                .map_err(|_| KeyManagementError::InvalidEncryptionContext)?;
            let transit = self.client.transit(self.mount.clone()).map_err(|source| {
                KeyManagementError::provider_failure(source, "build OpenBao transit client")
            })?;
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
                    .map_err(|source| {
                        KeyManagementError::provider_failure(
                            source,
                            "rewrap OpenBao transit data key",
                        )
                    })?;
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
                    .map_err(|source| {
                        KeyManagementError::provider_failure(
                            source,
                            "rewrap OpenBao transit data key",
                        )
                    })?
                    .plaintext_bytes()
                    .map_err(|source| {
                        KeyManagementError::provider_failure(
                            source,
                            "rewrap OpenBao transit data key",
                        )
                    })?;
                let is_data_key = clear.with_secret(|plaintext| plaintext.len() == 32);
                if !is_data_key {
                    return Err(KeyManagementError::InvalidWrappedKey);
                }
                let encrypt = clear
                    .with_secret(TransitEncryptRequest::from_plaintext_bytes)
                    .map_err(|source| {
                        KeyManagementError::provider_failure(
                            source,
                            "rewrap OpenBao transit data key",
                        )
                    })?
                    .with_context_bytes(&canonical_context)
                    .map_err(|_| KeyManagementError::InvalidEncryptionContext)?;
                let response = transit
                    .encrypt(destination.as_str(), &encrypt)
                    .await
                    .map_err(|source| {
                        KeyManagementError::provider_failure(
                            source,
                            "rewrap OpenBao transit data key",
                        )
                    })?;
                wrapped_key(
                    destination,
                    response.ciphertext.expose_secret().as_bytes().to_vec(),
                )
            }
        })
    }
}
