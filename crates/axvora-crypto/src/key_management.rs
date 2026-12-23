use std::{collections::BTreeMap, fmt, future::Future, pin::Pin};

use serde::Serialize;
use thiserror::Error;
use zeroize::Zeroizing;

/// A provider key identifier. It is metadata, never key material.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct KeyId(String);

impl KeyId {
    pub fn new(value: impl Into<String>) -> Result<Self, KeyManagementError> {
        let value = value.into();
        if value.trim().is_empty()
            || value.len() > 256
            || !value.is_ascii()
            || value.chars().any(char::is_control)
        {
            return Err(KeyManagementError::InvalidKeyId);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Caller supplied, authenticated object context. Values must be stable for
/// decryption and must not contain credentials or other secrets.
/// Debug output hides identifiers and attributes. Serialization preserves them.
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptionContext {
    tenant_id: String,
    resource_id: String,
    attributes: BTreeMap<String, String>,
}

impl fmt::Debug for EncryptionContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("EncryptionContext([REDACTED])")
    }
}

impl EncryptionContext {
    pub fn new(
        tenant_id: impl Into<String>,
        resource_id: impl Into<String>,
        attributes: BTreeMap<String, String>,
    ) -> Result<Self, KeyManagementError> {
        let tenant_id = tenant_id.into();
        let resource_id = resource_id.into();
        if tenant_id.trim().is_empty()
            || tenant_id.len() > 256
            || resource_id.trim().is_empty()
            || resource_id.len() > 512
            || attributes.len() > 64
            || attributes
                .iter()
                .any(|(key, value)| key.trim().is_empty() || key.len() > 128 || value.len() > 1024)
        {
            return Err(KeyManagementError::InvalidEncryptionContext);
        }
        Ok(Self {
            tenant_id,
            resource_id,
            attributes,
        })
    }

    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    pub fn resource_id(&self) -> &str {
        &self.resource_id
    }

    pub fn attributes(&self) -> &BTreeMap<String, String> {
        &self.attributes
    }

    #[cfg(any(feature = "openbao-transit", feature = "envelope-age"))]
    pub(crate) fn canonical_bytes(&self) -> Result<Vec<u8>, KeyManagementError> {
        const MAX_CONTEXT_BYTES: usize = 16 * 1024;
        let context =
            serde_json::to_vec(self).map_err(|_| KeyManagementError::InvalidEncryptionContext)?;
        if context.len() > MAX_CONTEXT_BYTES {
            return Err(KeyManagementError::InvalidEncryptionContext);
        }
        Ok(context)
    }
}

/// A data-encryption key held in zeroizing memory. Its key bytes are never
/// formatted or serialized; provider adapters access them only in a closure.
pub struct DataKey(Zeroizing<[u8; 32]>);

impl DataKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn with_bytes<T>(&self, operation: impl FnOnce(&[u8; 32]) -> T) -> T {
        operation(&self.0)
    }
}

impl fmt::Debug for DataKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DataKey([REDACTED])")
    }
}

/// Opaque provider-wrapped data key. These bytes are encrypted key material,
/// not a plaintext DEK.
#[derive(Clone, Eq, PartialEq)]
pub struct EncryptedDataKey {
    key_id: KeyId,
    key_version: String,
    ciphertext: Vec<u8>,
}

impl EncryptedDataKey {
    pub fn new(
        key_id: KeyId,
        key_version: impl Into<String>,
        ciphertext: Vec<u8>,
    ) -> Result<Self, KeyManagementError> {
        let key_version = key_version.into();
        if key_version.trim().is_empty()
            || key_version.len() > 128
            || key_version.chars().any(char::is_control)
            || ciphertext.is_empty()
        {
            return Err(KeyManagementError::InvalidWrappedKey);
        }
        Ok(Self {
            key_id,
            key_version,
            ciphertext,
        })
    }

    pub fn key_id(&self) -> &KeyId {
        &self.key_id
    }

    pub fn key_version(&self) -> &str {
        &self.key_version
    }

    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }
}

pub struct GeneratedDataKey {
    pub plaintext: DataKey,
    pub encrypted: EncryptedDataKey,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyMetadata {
    pub id: KeyId,
    pub version: String,
    pub algorithm: String,
    pub revoked: bool,
}

pub type ProviderFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, KeyManagementError>> + Send + 'a>>;

/// Data key operations for principals authorized to encrypt or decrypt.
pub trait DataKeyProvider: Send + Sync {
    fn create_data_key<'a>(
        &'a self,
        key_id: &'a KeyId,
        context: &'a EncryptionContext,
    ) -> ProviderFuture<'a, GeneratedDataKey>;

    fn unwrap_data_key<'a>(
        &'a self,
        key: &'a EncryptedDataKey,
        context: &'a EncryptionContext,
    ) -> ProviderFuture<'a, DataKey>;

    fn rewrap_data_key<'a>(
        &'a self,
        key: &'a EncryptedDataKey,
        destination: &'a KeyId,
        context: &'a EncryptionContext,
    ) -> ProviderFuture<'a, EncryptedDataKey>;
}

/// Administrative key operations. Keep implementations behind a separate
/// credential and permission boundary from [`DataKeyProvider`]. For
/// side-effecting calls, implementations must return
/// [`KeyManagementError::ProviderOutcomeUnknown`] whenever a request may have
/// been applied but its result was not received. Other errors promise that the
/// remote side effect was not applied, allowing the lifecycle manager to
/// release its deletion fence safely.
pub trait KeyAdministrationProvider: Send + Sync {
    fn rotate_key<'a>(&'a self, key_id: &'a KeyId) -> ProviderFuture<'a, KeyMetadata>;

    fn revoke_key<'a>(&'a self, key_id: &'a KeyId) -> ProviderFuture<'a, KeyMetadata>;

    fn delete_key<'a>(
        &'a self,
        key_id: &'a KeyId,
        _guard: &'a DeletionGuard,
    ) -> ProviderFuture<'a, ()>;

    /// Checks provider state without mutating it. `false` is authoritative
    /// proof that the key is absent; errors never clear a deletion fence.
    fn key_exists<'a>(&'a self, _key_id: &'a KeyId) -> ProviderFuture<'a, bool> {
        Box::pin(async { Err(KeyManagementError::UnsupportedOperation) })
    }
}

/// A provider's wrapped backup artifact. Implementations must not place
/// plaintext key material in this value.
pub struct KeyBackup(Vec<u8>);

impl KeyBackup {
    pub fn from_wrapped_bytes(bytes: Vec<u8>) -> Result<Self, KeyManagementError> {
        if bytes.is_empty() {
            return Err(KeyManagementError::InvalidWrappedKey);
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyAuditEvent {
    pub key_id: KeyId,
    pub operation: String,
    pub actor: String,
    pub occurred_at_unix_seconds: u64,
    pub succeeded: bool,
}

/// Optional audit interface. A provider may expose its own immutable audit
/// stream without coupling data-key access to administrative permissions.
pub trait KeyAuditProvider: Send + Sync {
    fn audit_events<'a>(&'a self, key_id: &'a KeyId) -> ProviderFuture<'a, Vec<KeyAuditEvent>>;
}

/// Audit operation label a provider records after a successful revocation.
pub const REVOKE_AUDIT_OPERATION: &str = "revoke";

/// Optional sealed backup and recovery operations for supported providers.
pub trait KeyRecoveryProvider: Send + Sync {
    fn backup_key<'a>(&'a self, key_id: &'a KeyId) -> ProviderFuture<'a, KeyBackup>;

    fn restore_key<'a>(
        &'a self,
        key_id: &'a KeyId,
        backup: &'a KeyBackup,
    ) -> ProviderFuture<'a, KeyMetadata>;
}

/// Complete KMS integration surface for providers that intentionally support
/// both data and administrative operations.
pub trait KeyManagementProvider: DataKeyProvider + KeyAdministrationProvider {}

impl<T: DataKeyProvider + KeyAdministrationProvider> KeyManagementProvider for T {}

/// Tracks whether retained ciphertext still depends on a provider key.
pub trait KeyReferenceStore: Send + Sync {
    /// Atomically checks the reference set and persists a deletion-pending
    /// fence before returning a lease. A false result means retained data still
    /// depends on this key. Dropping the lease must not clear the fence: a
    /// remote delete can succeed while its response is lost, or the caller can
    /// be cancelled while the outcome is unknown. Reconciliation may clear a
    /// fence only after independently establishing that the key still exists.
    fn acquire_deletion_lease<'a>(
        &'a self,
        key_id: &'a KeyId,
    ) -> ProviderFuture<'a, DeletionLeaseResult>;

    /// Reconciles a durable fence using evidence obtained by the lifecycle
    /// manager from the key provider. Applications cannot construct this proof.
    fn reconcile_key_state<'a>(
        &'a self,
        _confirmation: KeyExistenceConfirmation,
    ) -> ProviderFuture<'a, ()> {
        Box::pin(async { Err(KeyManagementError::UnsupportedOperation) })
    }
}

/// Provider-checked key presence passed only from [`KeyLifecycleManager`]
/// into a durable reference store during explicit recovery.
pub struct KeyExistenceConfirmation {
    key_id: KeyId,
    exists: bool,
}

impl KeyExistenceConfirmation {
    pub fn key_id(&self) -> &KeyId {
        &self.key_id
    }

    pub fn exists(&self) -> bool {
        self.exists
    }
}

/// Distinguishes retained ciphertext from a deletion already being
/// reconciled; both states prevent another delete attempt.
pub enum DeletionLeaseResult {
    Acquired(Box<dyn KeyDeletionLease>),
    KeyReferenced,
    DeletionPending,
}

/// Durable deletion-pending fence held across the provider's delete call.
/// Implementations must leave the fence persisted after drop until explicit
/// reconciliation confirms that deletion did not occur.
pub trait KeyDeletionLease: Send + Sync {
    /// Release a fence only when the caller knows the provider did not perform
    /// the deletion. Dropping a lease without this method keeps it fenced.
    fn release_without_deletion(self: Box<Self>) -> ProviderFuture<'static, ()>;

    /// Persist that the provider deletion succeeded. If this write fails, the
    /// implementation must retain its deletion-pending fence.
    fn mark_deleted(self: Box<Self>) -> ProviderFuture<'static, ()>;
}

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
            .reconcile_key_state(KeyExistenceConfirmation {
                key_id: key_id.clone(),
                exists,
            })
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
pub enum KeyManagementError {
    #[error("key identifier is invalid")]
    InvalidKeyId,
    #[error("encryption context is invalid")]
    InvalidEncryptionContext,
    #[error("encrypted data key metadata or ciphertext is invalid")]
    InvalidWrappedKey,
    #[error("key provider configuration is invalid")]
    InvalidProviderConfiguration,
    #[error("key provider does not support this operation")]
    UnsupportedOperation,
    #[error("key provider concurrency limit is invalid")]
    InvalidConcurrencyLimit,
    #[error("key reference identifier is invalid")]
    InvalidKeyReference,
    #[error("key reference is already bound to another key")]
    KeyReferenceConflict,
    #[error("key reference does not exist")]
    KeyReferenceNotFound,
    /// Key-reference store failure. `operation` is a bounded label, never a
    /// query or reference value; the original driver error stays reachable
    /// via `Error::source` for classification, retry decisions, and tracing.
    #[error("key reference store operation `{operation}` failed")]
    KeyReferenceStoreFailure {
        /// Stable bounded operation label for diagnostics and metrics.
        operation: &'static str,
        /// Original failure, preserved without rewriting its message.
        #[source]
        source: std::sync::Arc<dyn std::error::Error + Send + Sync>,
    },
    #[error("key reference schema version or shape is incompatible")]
    KeyReferenceSchemaMismatch,
    #[error("key reference cannot be changed while deletion is fenced")]
    KeyDeletionPending,
    /// The operation may have succeeded remotely but could not be confirmed.
    /// `operation` is a bounded label; the original error stays reachable via
    /// `Error::source` and must not be logged verbatim (it can embed
    /// provider or connection details).
    #[error("key provider operation `{operation}` may have succeeded but could not be confirmed")]
    ProviderOutcomeUnknown {
        /// Stable bounded operation label for diagnostics and metrics.
        operation: &'static str,
        /// Original failure, preserved without rewriting its message.
        #[source]
        source: std::sync::Arc<dyn std::error::Error + Send + Sync>,
    },
    /// The operation is known not to have been applied. Never use this for a
    /// timed-out or otherwise ambiguous remote side-effecting request.
    /// `operation` is a bounded label; the original error stays reachable via
    /// `Error::source` and must not be logged verbatim.
    #[error("key provider operation `{operation}` failed before it was applied")]
    ProviderFailure {
        /// Stable bounded operation label for diagnostics and metrics.
        operation: &'static str,
        /// Original failure, preserved without rewriting its message.
        #[source]
        source: std::sync::Arc<dyn std::error::Error + Send + Sync>,
    },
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
