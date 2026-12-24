//! Key deletion, rotation, revocation, and recovery orchestration.

use super::{
    DeletionLeaseResult, KeyAdministrationProvider, KeyAuditProvider, KeyBackup, KeyDeletionLease,
    KeyExistenceConfirmation, KeyId, KeyManagementError, KeyMetadata, KeyRecoveryProvider,
    KeyReferenceStore, REVOKE_AUDIT_OPERATION,
};
use thiserror::Error;

/// Coordinates destructive key removal with ciphertext retention state.
pub struct KeyLifecycleManager<P, R> {
    provider: P,
    references: R,
}

impl<P: KeyAdministrationProvider, R: KeyReferenceStore> KeyLifecycleManager<P, R> {
    pub fn new(provider: P, references: R) -> Self {
        Self {
            provider,
            references,
        }
    }

    pub async fn delete_key(&self, key_id: &KeyId) -> Result<(), KeyLifecycleError> {
        let lease = self
            .references
            .acquire_deletion_lease(key_id)
            .await
            .map_err(KeyLifecycleError::Provider)?;
        let lease = match lease {
            DeletionLeaseResult::Acquired(lease) => lease,
            DeletionLeaseResult::KeyReferenced => {
                return Err(KeyLifecycleError::KeyStillReferenced);
            }
            DeletionLeaseResult::DeletionPending => {
                return Err(KeyLifecycleError::DeletionPending);
            }
        };
        let guard = DeletionGuard { _lease: lease };
        match self.provider.delete_key(key_id, &guard).await {
            Ok(()) => guard.mark_deleted().await.map_err(|error| {
                KeyLifecycleError::Provider(KeyManagementError::provider_outcome_unknown(
                    error,
                    "mark key deleted",
                ))
            }),
            Err(error @ KeyManagementError::ProviderOutcomeUnknown { .. }) => {
                Err(KeyLifecycleError::Provider(error))
            }
            Err(error) => {
                guard.release_without_deletion().await.map_err(|error| {
                    KeyLifecycleError::Provider(KeyManagementError::provider_outcome_unknown(
                        error,
                        "release deletion lease",
                    ))
                })?;
                Err(KeyLifecycleError::Provider(error))
            }
        }
    }

    /// Resolves an interrupted deletion only after the configured provider
    /// confirms whether the key still exists. Unavailable or inconclusive
    /// provider checks leave the deletion fence untouched.
    pub async fn reconcile_deletion(&self, key_id: &KeyId) -> Result<(), KeyLifecycleError> {
        let exists = self
            .provider
            .key_exists(key_id)
            .await
            .map_err(KeyLifecycleError::Provider)?;
        self.references
            .reconcile_key_state(KeyExistenceConfirmation::new(key_id.clone(), exists))
            .await
            .map_err(KeyLifecycleError::Provider)
    }

    /// Rotates one provider key and returns the provider-reported metadata.
    pub async fn rotate_key(&self, key_id: &KeyId) -> Result<KeyMetadata, KeyGuardError> {
        let metadata = self
            .provider
            .rotate_key(key_id)
            .await
            .map_err(KeyGuardError::Provider)?;
        if metadata.id != *key_id {
            return Err(KeyGuardError::ProviderMetadataMismatch);
        }
        Ok(metadata)
    }

    /// Revokes one provider key and requires the provider to confirm the
    /// revoked state. A provider that cannot revoke fails closed with
    /// [`KeyManagementError::UnsupportedOperation`].
    pub async fn revoke_key(&self, key_id: &KeyId) -> Result<KeyMetadata, KeyGuardError> {
        let metadata = self
            .provider
            .revoke_key(key_id)
            .await
            .map_err(KeyGuardError::Provider)?;
        if metadata.id != *key_id || !metadata.revoked {
            return Err(KeyGuardError::RevocationNotConfirmed);
        }
        Ok(metadata)
    }
}

impl<P: KeyAdministrationProvider + KeyAuditProvider, R: KeyReferenceStore>
    KeyLifecycleManager<P, R>
{
    /// Revokes a key and requires a successful provider audit event with
    /// [`REVOKE_AUDIT_OPERATION`] for the same key before reporting success.
    pub async fn audited_revoke_key(&self, key_id: &KeyId) -> Result<KeyMetadata, KeyGuardError> {
        let metadata = self.revoke_key(key_id).await?;
        let events = self
            .provider
            .audit_events(key_id)
            .await
            .map_err(KeyGuardError::Provider)?;
        if !events.iter().any(|event| {
            event.key_id == *key_id && event.succeeded && event.operation == REVOKE_AUDIT_OPERATION
        }) {
            return Err(KeyGuardError::RevocationAuditMissing);
        }
        Ok(metadata)
    }
}

impl<P: KeyAdministrationProvider + KeyRecoveryProvider, R: KeyReferenceStore>
    KeyLifecycleManager<P, R>
{
    /// Produces a provider-wrapped backup artifact. The provider must not place
    /// plaintext key material in it.
    pub async fn backup_key(&self, key_id: &KeyId) -> Result<KeyBackup, KeyGuardError> {
        self.provider
            .backup_key(key_id)
            .await
            .map_err(KeyGuardError::Provider)
    }

    /// Restores a backed-up key and verifies that the provider reports the
    /// requested key identity.
    pub async fn restore_key(
        &self,
        key_id: &KeyId,
        backup: &KeyBackup,
    ) -> Result<KeyMetadata, KeyGuardError> {
        let metadata = self
            .provider
            .restore_key(key_id, backup)
            .await
            .map_err(KeyGuardError::Provider)?;
        if metadata.id != *key_id {
            return Err(KeyGuardError::ProviderMetadataMismatch);
        }
        Ok(metadata)
    }
}

/// Unforgeable outside this crate; provider implementations can only receive
/// it from the lifecycle manager's reference check.
pub struct DeletionGuard {
    _lease: Box<dyn KeyDeletionLease>,
}

impl DeletionGuard {
    async fn mark_deleted(self) -> Result<(), KeyManagementError> {
        self._lease.mark_deleted().await.map_err(|error| {
            KeyManagementError::provider_outcome_unknown(error, "mark key deleted")
        })
    }

    async fn release_without_deletion(self) -> Result<(), KeyManagementError> {
        self._lease.release_without_deletion().await
    }
}

#[derive(Clone, Debug, Error)]
pub enum KeyLifecycleError {
    #[error("key still protects retained ciphertext")]
    KeyStillReferenced,
    #[error("a previous key deletion has an unresolved outcome")]
    DeletionPending,
    #[error(transparent)]
    Provider(KeyManagementError),
}

/// Failures from guarded rotate/revoke/backup/restore that require provider
/// confirmation beyond ordinary key-management errors.
#[derive(Clone, Debug, Error)]
pub enum KeyGuardError {
    #[error("the key provider returned metadata for a different key")]
    ProviderMetadataMismatch,
    #[error("the key provider did not confirm the revoked state")]
    RevocationNotConfirmed,
    #[error("the key provider has no successful revocation audit event")]
    RevocationAuditMissing,
    #[error(transparent)]
    Provider(KeyManagementError),
}

impl KeyManagementError {
    /// Wraps a provider failure, preserving its cause.
    #[cfg(any(feature = "openbao-transit", test))]
    pub(crate) fn provider_failure<E>(source: E, operation: &'static str) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        Self::ProviderFailure {
            operation,
            source: std::sync::Arc::new(source),
        }
    }

    /// Wraps an ambiguous provider failure whose remote effect is unknown.
    pub(crate) fn provider_outcome_unknown<E>(source: E, operation: &'static str) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        Self::ProviderOutcomeUnknown {
            operation,
            source: std::sync::Arc::new(source),
        }
    }

    /// Provider failure without a cause error (for example a locally
    /// malformed provider response with no underlying error).
    #[cfg(any(feature = "openbao-transit", test))]
    pub(crate) fn provider_failure_message(operation: &'static str, message: &'static str) -> Self {
        Self::provider_failure(
            std::io::Error::new(std::io::ErrorKind::InvalidData, message),
            operation,
        )
    }
}
