use std::{num::NonZeroUsize, sync::Arc};

use openbao_sdk::{Authenticated, Client, OpenBaoConfig, SecretString};
use tokio::sync::Semaphore;

use crate::{
    CryptoPolicy, DeletionGuard, KeyAdministrationProvider, KeyId, KeyManagementError, KeyMetadata,
    ProviderFuture,
};

use super::client::{build_client, validate_key_name, validate_transport_policy};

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
            let _permit = self.in_flight.acquire().await.map_err(|source| {
                KeyManagementError::provider_failure(source, "acquire OpenBao in-flight permit")
            })?;
            let transit = self.client.transit(self.mount.clone()).map_err(|source| {
                KeyManagementError::provider_failure(source, "build OpenBao transit client")
            })?;
            transit
                .rotate_key(key_id.as_str())
                .await
                .map_err(|source| {
                    KeyManagementError::provider_outcome_unknown(
                        source,
                        "rotate OpenBao transit key",
                    )
                })?;
            read_metadata(&transit, key_id).await.map_err(|source| {
                KeyManagementError::provider_outcome_unknown(source, "rotate OpenBao transit key")
            })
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
            let _permit = self.in_flight.acquire().await.map_err(|source| {
                KeyManagementError::provider_failure(source, "acquire OpenBao in-flight permit")
            })?;
            self.client
                .transit(self.mount.clone())
                .map_err(|source| {
                    KeyManagementError::provider_failure(source, "build OpenBao transit client")
                })?
                .delete_key(key_id.as_str())
                .await
                .map(|_| ())
                .map_err(|source| {
                    KeyManagementError::provider_outcome_unknown(
                        source,
                        "delete OpenBao transit key",
                    )
                })
        })
    }

    fn key_exists<'a>(&'a self, key_id: &'a KeyId) -> ProviderFuture<'a, bool> {
        Box::pin(async move {
            validate_key_name(key_id)?;
            let _permit = self.in_flight.acquire().await.map_err(|source| {
                KeyManagementError::provider_failure(source, "acquire OpenBao in-flight permit")
            })?;
            let transit = self.client.transit(self.mount.clone()).map_err(|source| {
                KeyManagementError::provider_failure(source, "build OpenBao transit client")
            })?;
            match transit.read_key(key_id.as_str()).await {
                Ok(_) => Ok(true),
                Err(error) if error.is_not_found() => Ok(false),
                Err(error) => Err(KeyManagementError::provider_failure(
                    error,
                    "check OpenBao transit key existence",
                )),
            }
        })
    }
}

async fn read_metadata(
    transit: &openbao_sdk::secrets::transit::Transit<'_>,
    key_id: &KeyId,
) -> Result<KeyMetadata, KeyManagementError> {
    let key = transit.read_key(key_id.as_str()).await.map_err(|source| {
        KeyManagementError::provider_failure(source, "read OpenBao transit key metadata")
    })?;
    let version = key
        .keys
        .keys()
        .try_fold(None, |latest, value| {
            let version = value.parse::<u64>().map_err(|_| {
                KeyManagementError::provider_failure_message(
                    "read OpenBao transit key metadata",
                    "OpenBao response has an invalid key version",
                )
            })?;
            Ok::<_, KeyManagementError>(Some(
                latest.map_or(version, |current: u64| current.max(version)),
            ))
        })?
        .ok_or_else(|| {
            KeyManagementError::provider_failure_message(
                "read OpenBao transit key metadata",
                "OpenBao response is missing expected data",
            )
        })?;
    Ok(KeyMetadata {
        id: key_id.clone(),
        version: version.to_string(),
        algorithm: key.key_type,
        revoked: false,
    })
}
