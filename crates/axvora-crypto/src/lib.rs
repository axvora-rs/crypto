//! Crypto-agility contracts and inventory for AXVORA applications.
//!
//! This crate does not implement cryptographic primitives. Provider adapters
//! are opt-in and must satisfy the policy selected by the application.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    future::Future,
    pin::Pin,
};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

/// Version identifier for a crypto policy document.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PolicyVersion(String);

impl PolicyVersion {
    pub fn new(value: impl Into<String>) -> Result<Self, PolicyError> {
        let value = value.into();
        if value.trim().is_empty()
            || value.len() > 64
            || !value.is_ascii()
            || value.chars().any(char::is_control)
        {
            return Err(PolicyError::InvalidVersion);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn is_valid(&self) -> bool {
        !self.0.trim().is_empty()
            && self.0.len() <= 64
            && self.0.is_ascii()
            && !self.0.chars().any(char::is_control)
    }
}

impl TryFrom<String> for PolicyVersion {
    type Error = PolicyError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<PolicyVersion> for String {
    fn from(value: PolicyVersion) -> Self {
        value.0
    }
}

/// Named policy profile. A profile is a label; explicit requirements remain
/// authoritative and must be validated before providers are configured.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityProfile {
    Standard,
    PostQuantumPreferred,
    PostQuantumRequired,
    HighAssurance,
    ComplianceOriented,
}

/// TLS protocol floor. TLS 1.3 is required for standardized hybrid groups.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsVersion {
    Tls12,
    Tls13,
}

/// Key exchange groups defined by RFC 10024.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum KeyExchangeGroup {
    X25519MlKem768,
    SecP256r1MlKem768,
    SecP384r1MlKem1024,
    X25519,
    SecP256r1,
    SecP384r1,
}

impl KeyExchangeGroup {
    pub const fn is_hybrid(self) -> bool {
        matches!(
            self,
            Self::X25519MlKem768 | Self::SecP256r1MlKem768 | Self::SecP384r1MlKem1024
        )
    }
}

#[cfg(feature = "rustls-aws-lc")]
pub mod rustls_aws_lc;

#[cfg(feature = "openbao-transit")]
pub mod openbao_transit;

#[cfg(feature = "envelope-age")]
pub mod envelope;

#[cfg(feature = "ml-dsa")]
pub mod ml_dsa;

pub mod migration;

pub mod spiffe;

#[cfg(any(feature = "key-reference-sqlite", feature = "key-reference-postgres"))]
pub mod key_reference_store;

/// Transport requirements are kept separate from authentication policy.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportPolicy {
    pub minimum_version: TlsVersion,
    pub allowed_key_exchange_groups: BTreeSet<KeyExchangeGroup>,
    pub require_hybrid_key_exchange: bool,
    pub allow_session_resumption: bool,
    pub allow_early_data: bool,
}

/// Peer identity requirements. The transport provider still performs the
/// certificate path and identity checks; this policy only declares intent.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthenticationPolicy {
    pub require_peer_certificate: bool,
    pub accepted_trust_domains: BTreeSet<String>,
}

/// Approved signature identifiers, kept separate from transport negotiation.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignaturePolicy {
    pub allowed_algorithms: BTreeSet<String>,
    pub deprecated_after_unix_seconds: BTreeMap<String, u64>,
}

/// Approved stored-data algorithms, independent of transport protection.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoragePolicy {
    pub allowed_algorithms: BTreeSet<String>,
    pub deprecated_after_unix_seconds: BTreeMap<String, u64>,
}

/// A provider key identifier. It is metadata, never key material.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct KeyId(String);

impl KeyId {
    pub fn new(value: impl Into<String>) -> Result<Self, KeyManagementError> {
        let value = value.into();
        if value.is_empty()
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
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptionContext {
    tenant_id: String,
    resource_id: String,
    attributes: BTreeMap<String, String>,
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
        if key_version.trim().is_empty() || key_version.len() > 128 || ciphertext.is_empty() {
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
            Ok(()) => guard.mark_deleted().await.map_err(|_| {
                KeyLifecycleError::Provider(KeyManagementError::ProviderOutcomeUnknown)
            }),
            Err(KeyManagementError::ProviderOutcomeUnknown) => Err(KeyLifecycleError::Provider(
                KeyManagementError::ProviderOutcomeUnknown,
            )),
            Err(error) => {
                guard.release_without_deletion().await.map_err(|_| {
                    KeyLifecycleError::Provider(KeyManagementError::ProviderOutcomeUnknown)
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
}

/// Unforgeable outside this crate; provider implementations can only receive
/// it from the lifecycle manager's reference check.
pub struct DeletionGuard {
    _lease: Box<dyn KeyDeletionLease>,
}

impl DeletionGuard {
    async fn mark_deleted(self) -> Result<(), KeyManagementError> {
        self._lease
            .mark_deleted()
            .await
            .map_err(|_| KeyManagementError::ProviderOutcomeUnknown)
    }

    async fn release_without_deletion(self) -> Result<(), KeyManagementError> {
        self._lease.release_without_deletion().await
    }
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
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
    #[error("key reference store is unavailable or rejected the operation")]
    KeyReferenceStoreFailure,
    #[error("key reference schema version or shape is incompatible")]
    KeyReferenceSchemaMismatch,
    #[error("key reference cannot be changed while deletion is fenced")]
    KeyDeletionPending,
    #[error("key provider operation may have succeeded but could not be confirmed")]
    ProviderOutcomeUnknown,
    /// The operation is known not to have been applied. Never use this for a
    /// timed-out or otherwise ambiguous remote side-effecting request.
    #[error("key provider operation failed before it was applied")]
    ProviderFailure,
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum KeyLifecycleError {
    #[error("key still protects retained ciphertext")]
    KeyStillReferenced,
    #[error("a previous key deletion has an unresolved outcome")]
    DeletionPending,
    #[error(transparent)]
    Provider(KeyManagementError),
}

/// Decrypted application data held in zeroizing memory. Access is
/// closure-scoped so the bytes cannot be formatted or serialized accidentally.
pub struct Cleartext(Zeroizing<Vec<u8>>);

impl Cleartext {
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn with_bytes<T>(&self, operation: impl FnOnce(&[u8]) -> T) -> T {
        operation(&self.0)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Cleartext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Cleartext([REDACTED])")
    }
}

/// Safe envelope-encryption failure categories. Implementations must not
/// include key material, plaintext, or provider payloads in these values.
#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum EnvelopeError {
    #[error("envelope header is invalid or truncated")]
    InvalidHeader,
    #[error("envelope format version is not supported")]
    UnsupportedVersion,
    #[error("envelope encryption context does not match")]
    ContextMismatch,
    #[error("key provider operation failed")]
    KeyProvider(KeyManagementError),
    #[error("authenticated decryption failed")]
    DecryptionFailed,
    #[error("envelope encryption failed")]
    EncryptionFailed,
    #[error("envelope input or output failed")]
    IoFailed,
    #[error("envelope worker task failed")]
    TaskFailed,
}

pub type EncryptionFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, EnvelopeError>> + Send + 'a>>;

/// Bounded authenticated encryption over application data. Streaming and
/// provider-specific extensions live on the concrete implementations.
pub trait AuthenticatedEncryptionProvider: Send + Sync {
    fn encrypt<'a>(
        &'a self,
        context: &'a EncryptionContext,
        plaintext: &'a [u8],
    ) -> EncryptionFuture<'a, Vec<u8>>;

    fn decrypt<'a>(
        &'a self,
        context: &'a EncryptionContext,
        ciphertext: &'a [u8],
    ) -> EncryptionFuture<'a, Cleartext>;
}

/// Standardized signature algorithm identifiers. Only algorithms with a
/// maintained implementation in this crate are represented.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SignatureAlgorithm {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl SignatureAlgorithm {
    /// FIPS 204 / RFC 9964 algorithm name.
    pub const fn identifier(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    /// Accepts only exact standardized identifiers. Arbitrary JWT `alg`
    /// strings, legacy Dilithium names, and `none` are rejected.
    pub fn from_identifier(identifier: &str) -> Result<Self, SignatureError> {
        match identifier {
            "ML-DSA-44" => Ok(Self::MlDsa44),
            "ML-DSA-65" => Ok(Self::MlDsa65),
            "ML-DSA-87" => Ok(Self::MlDsa87),
            _ => Err(SignatureError::UnsupportedAlgorithm),
        }
    }
}

/// Safe signature failure categories without key or payload material.
#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum SignatureError {
    #[error("signature algorithm is not supported")]
    UnsupportedAlgorithm,
    #[error("signing key is invalid")]
    InvalidKey,
    #[error("signature is invalid or does not match the message and key")]
    InvalidSignature,
    #[error("signature generation failed")]
    SigningFailed,
}

/// Digital signatures over application data. Implementations keep private
/// key material internal and expose only the public verifying key.
pub trait SignatureProvider: Send + Sync {
    fn algorithm(&self) -> SignatureAlgorithm;

    /// Encoded public verifying key. This is public information.
    fn verifying_key(&self) -> Vec<u8>;

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignatureError>;

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), SignatureError>;
}

/// Algorithm allowlists and profile requirements for one application.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CryptoPolicy {
    pub version: PolicyVersion,
    pub profile: SecurityProfile,
    pub transport: TransportPolicy,
    pub authentication: AuthenticationPolicy,
    pub signatures: SignaturePolicy,
    pub storage: StoragePolicy,
    pub exceptions: Vec<PolicyException>,
}

impl CryptoPolicy {
    pub fn validate(&self) -> Result<(), PolicyError> {
        if !self.version.is_valid() {
            return Err(PolicyError::InvalidVersion);
        }
        if self.transport.allowed_key_exchange_groups.is_empty() {
            return Err(PolicyError::NoKeyExchangeGroups);
        }
        if self.transport.require_hybrid_key_exchange
            && (self.transport.minimum_version != TlsVersion::Tls13
                || !self
                    .transport
                    .allowed_key_exchange_groups
                    .iter()
                    .all(|group| group.is_hybrid()))
        {
            return Err(PolicyError::HybridRequirementConflict);
        }
        if self.profile == SecurityProfile::PostQuantumRequired
            && !self.transport.require_hybrid_key_exchange
        {
            return Err(PolicyError::PostQuantumProfileRequiresHybrid);
        }
        if self
            .authentication
            .accepted_trust_domains
            .iter()
            .any(|domain| domain.trim().is_empty())
        {
            return Err(PolicyError::InvalidTrustDomain);
        }
        for deadlines in [
            &self.signatures.deprecated_after_unix_seconds,
            &self.storage.deprecated_after_unix_seconds,
        ] {
            if deadlines
                .iter()
                .any(|(algorithm, deadline)| algorithm.trim().is_empty() || *deadline == 0)
            {
                return Err(PolicyError::InvalidDeprecationDeadline);
            }
        }
        for exception in &self.exceptions {
            exception.validate()?;
        }
        Ok(())
    }

    /// Rejects expired exceptions using caller-supplied UTC Unix seconds.
    /// Passing time explicitly keeps validation deterministic and testable.
    pub fn validate_at(&self, now_unix_seconds: u64) -> Result<(), PolicyError> {
        self.validate()?;
        if self
            .exceptions
            .iter()
            .any(|exception| exception.expires_at_unix_seconds <= now_unix_seconds)
        {
            return Err(PolicyError::ExpiredException);
        }
        for (allowed, deadlines) in [
            (
                &self.signatures.allowed_algorithms,
                &self.signatures.deprecated_after_unix_seconds,
            ),
            (
                &self.storage.allowed_algorithms,
                &self.storage.deprecated_after_unix_seconds,
            ),
        ] {
            if allowed.iter().any(|algorithm| {
                deadlines
                    .get(algorithm)
                    .is_some_and(|deadline| *deadline <= now_unix_seconds)
            }) {
                return Err(PolicyError::DeprecatedAlgorithmExpired);
            }
        }
        Ok(())
    }

    /// Validates time-bounded exceptions against the system UTC clock.
    pub fn validate_now(&self) -> Result<(), PolicyError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| PolicyError::ClockUnavailable)?
            .as_secs();
        self.validate_at(now)
    }
}

/// Time-bounded policy exception with a named owner and reviewable rationale.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyException {
    pub id: String,
    pub owner: String,
    pub rationale: String,
    pub expires_at_unix_seconds: u64,
}

impl PolicyException {
    fn validate(&self) -> Result<(), PolicyError> {
        if self.id.trim().is_empty()
            || self.owner.trim().is_empty()
            || self.rationale.trim().is_empty()
            || self.expires_at_unix_seconds == 0
        {
            return Err(PolicyError::IncompleteException);
        }
        Ok(())
    }
}

/// Machine-readable inventory format identifier.
pub const INVENTORY_SCHEMA: &str = "axvora.crypto-inventory/v1";

/// Assurance status distinguishes standards from support claims.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssuranceStatus {
    Standardized,
    Proposed,
    Experimental,
    Implemented,
    ProductionVerified,
}

/// Cryptographic use and every relevant hop in its deployment path.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InventoryEntry {
    pub id: String,
    pub purpose: String,
    pub algorithms: Vec<String>,
    pub protocols: Vec<String>,
    pub implementation: String,
    pub implementation_version: String,
    pub status: AssuranceStatus,
    pub components: Vec<String>,
    /// Opaque provider key identifier only. Secret or private key bytes have
    /// no field in this schema.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub migration_notes: Vec<String>,
}

/// A versioned inventory that never carries key material.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CryptoInventory {
    pub schema: String,
    pub generated_at: String,
    pub entries: Vec<InventoryEntry>,
}

impl CryptoInventory {
    pub fn new(generated_at: impl Into<String>, entries: Vec<InventoryEntry>) -> Self {
        Self {
            schema: INVENTORY_SCHEMA.to_owned(),
            generated_at: generated_at.into(),
            entries,
        }
    }

    pub fn validate(&self) -> Result<(), InventoryError> {
        if self.schema != INVENTORY_SCHEMA {
            return Err(InventoryError::UnsupportedSchema);
        }
        if self.generated_at.trim().is_empty() {
            return Err(InventoryError::MissingTimestamp);
        }
        let mut ids = BTreeSet::new();
        for entry in &self.entries {
            if entry.id.trim().is_empty()
                || entry.purpose.trim().is_empty()
                || entry.implementation.trim().is_empty()
                || entry.implementation_version.trim().is_empty()
            {
                return Err(InventoryError::IncompleteEntry);
            }
            if !ids.insert(&entry.id) {
                return Err(InventoryError::DuplicateEntry);
            }
        }
        Ok(())
    }

    pub fn to_json(&self) -> Result<String, InventoryError> {
        self.validate()?;
        serde_json::to_string_pretty(self).map_err(|_| InventoryError::Serialization)
    }
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum PolicyError {
    #[error("crypto policy version must be non-empty ASCII and at most 64 bytes")]
    InvalidVersion,
    #[error("crypto policy must allow at least one key exchange group")]
    NoKeyExchangeGroups,
    #[error("mandatory hybrid key exchange requires TLS 1.3 and hybrid groups only")]
    HybridRequirementConflict,
    #[error("post_quantum_required profile requires mandatory hybrid key exchange")]
    PostQuantumProfileRequiresHybrid,
    #[error("crypto policy trust domains must not be empty")]
    InvalidTrustDomain,
    #[error("deprecated algorithm deadlines require a name and a non-zero timestamp")]
    InvalidDeprecationDeadline,
    #[error("policy exceptions require an id, owner, rationale, and expiry")]
    IncompleteException,
    #[error("a policy exception has expired")]
    ExpiredException,
    #[error("a deprecated algorithm remains allowed after its migration deadline")]
    DeprecatedAlgorithmExpired,
    #[error("system clock is earlier than the Unix epoch; crypto policy cannot be validated")]
    ClockUnavailable,
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum InventoryError {
    #[error("unsupported crypto inventory schema")]
    UnsupportedSchema,
    #[error("crypto inventory timestamp is required")]
    MissingTimestamp,
    #[error("crypto inventory entry is incomplete")]
    IncompleteEntry,
    #[error("crypto inventory entry identifiers must be unique")]
    DuplicateEntry,
    #[error("crypto inventory could not be serialized")]
    Serialization,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone)]
    struct TestAdminProvider(
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
        Option<KeyManagementError>,
    );

    impl KeyAdministrationProvider for TestAdminProvider {
        fn rotate_key<'a>(&'a self, key_id: &'a KeyId) -> ProviderFuture<'a, KeyMetadata> {
            Box::pin(async move {
                Ok(KeyMetadata {
                    id: key_id.clone(),
                    version: "2".into(),
                    algorithm: "KMS-managed".into(),
                    revoked: false,
                })
            })
        }

        fn revoke_key<'a>(&'a self, key_id: &'a KeyId) -> ProviderFuture<'a, KeyMetadata> {
            Box::pin(async move {
                Ok(KeyMetadata {
                    id: key_id.clone(),
                    version: "2".into(),
                    algorithm: "KMS-managed".into(),
                    revoked: true,
                })
            })
        }

        fn delete_key<'a>(
            &'a self,
            _key_id: &'a KeyId,
            _guard: &'a DeletionGuard,
        ) -> ProviderFuture<'a, ()> {
            Box::pin(async move {
                if let Some(error) = self.1 {
                    return Err(error);
                }
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            })
        }
    }

    #[derive(Clone)]
    struct TestKeyReferences {
        retained_references: bool,
        deletion_pending: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }

    impl TestKeyReferences {
        fn new(retained_references: bool) -> Self {
            Self {
                retained_references,
                deletion_pending: Default::default(),
            }
        }

        fn is_deletion_pending(&self) -> bool {
            self.deletion_pending
                .load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    struct TestDeletionLease {
        _fence: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }

    impl KeyDeletionLease for TestDeletionLease {
        fn release_without_deletion(self: Box<Self>) -> ProviderFuture<'static, ()> {
            Box::pin(async move {
                self._fence
                    .store(false, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            })
        }

        fn mark_deleted(self: Box<Self>) -> ProviderFuture<'static, ()> {
            Box::pin(async move { Ok(()) })
        }
    }

    impl KeyReferenceStore for TestKeyReferences {
        fn acquire_deletion_lease<'a>(
            &'a self,
            _key_id: &'a KeyId,
        ) -> ProviderFuture<'a, DeletionLeaseResult> {
            Box::pin(async move {
                if self.retained_references {
                    return Ok(DeletionLeaseResult::KeyReferenced);
                }
                if self
                    .deletion_pending
                    .load(std::sync::atomic::Ordering::SeqCst)
                {
                    return Ok(DeletionLeaseResult::DeletionPending);
                }
                if self
                    .deletion_pending
                    .compare_exchange(
                        false,
                        true,
                        std::sync::atomic::Ordering::SeqCst,
                        std::sync::atomic::Ordering::SeqCst,
                    )
                    .is_err()
                {
                    Ok(DeletionLeaseResult::DeletionPending)
                } else {
                    Ok(DeletionLeaseResult::Acquired(Box::new(TestDeletionLease {
                        _fence: self.deletion_pending.clone(),
                    })))
                }
            })
        }
    }

    struct PendingDeleteProvider;

    impl KeyAdministrationProvider for PendingDeleteProvider {
        fn rotate_key<'a>(&'a self, _key_id: &'a KeyId) -> ProviderFuture<'a, KeyMetadata> {
            Box::pin(std::future::pending())
        }

        fn revoke_key<'a>(&'a self, _key_id: &'a KeyId) -> ProviderFuture<'a, KeyMetadata> {
            Box::pin(std::future::pending())
        }

        fn delete_key<'a>(
            &'a self,
            _key_id: &'a KeyId,
            _guard: &'a DeletionGuard,
        ) -> ProviderFuture<'a, ()> {
            Box::pin(std::future::pending())
        }
    }

    fn policy(require_hybrid: bool) -> Result<CryptoPolicy, PolicyError> {
        Ok(CryptoPolicy {
            version: PolicyVersion::new("2026-01")?,
            profile: SecurityProfile::PostQuantumPreferred,
            transport: TransportPolicy {
                minimum_version: TlsVersion::Tls13,
                allowed_key_exchange_groups: BTreeSet::from([KeyExchangeGroup::X25519MlKem768]),
                require_hybrid_key_exchange: require_hybrid,
                allow_session_resumption: false,
                allow_early_data: false,
            },
            authentication: AuthenticationPolicy::default(),
            signatures: SignaturePolicy::default(),
            storage: StoragePolicy::default(),
            exceptions: Vec::new(),
        })
    }

    #[test]
    fn mandatory_hybrid_policy_requires_tls13_and_only_hybrid_groups() -> Result<(), PolicyError> {
        let mut valid = policy(true)?;
        valid.validate()?;

        valid.transport.minimum_version = TlsVersion::Tls12;
        assert_eq!(
            valid.validate(),
            Err(PolicyError::HybridRequirementConflict)
        );

        let mut profile_without_requirement = policy(false)?;
        profile_without_requirement.profile = SecurityProfile::PostQuantumRequired;
        assert_eq!(
            profile_without_requirement.validate(),
            Err(PolicyError::PostQuantumProfileRequiresHybrid)
        );
        Ok(())
    }

    #[test]
    fn expired_exception_is_rejected() -> Result<(), PolicyError> {
        let mut policy = policy(false)?;
        policy.exceptions.push(PolicyException {
            id: "legacy-peer".to_owned(),
            owner: "security".to_owned(),
            rationale: "peer migration window".to_owned(),
            expires_at_unix_seconds: 10,
        });
        assert_eq!(policy.validate_at(10), Err(PolicyError::ExpiredException));
        Ok(())
    }

    #[test]
    fn deprecated_algorithms_stop_being_allowed_at_their_deadline() -> Result<(), PolicyError> {
        let mut policy = policy(false)?;
        policy
            .signatures
            .allowed_algorithms
            .insert("legacy-signature".into());
        policy
            .signatures
            .deprecated_after_unix_seconds
            .insert("legacy-signature".into(), 100);

        assert!(policy.validate_at(99).is_ok());
        assert_eq!(
            policy.validate_at(100),
            Err(PolicyError::DeprecatedAlgorithmExpired)
        );
        Ok(())
    }

    #[test]
    fn inventory_exports_only_declared_metadata() -> Result<(), InventoryError> {
        let inventory = CryptoInventory::new(
            "2026-12-05T00:00:00Z",
            vec![InventoryEntry {
                id: "tls.primary".to_owned(),
                purpose: "service transport".to_owned(),
                algorithms: vec!["X25519MLKEM768".to_owned()],
                protocols: vec!["TLS 1.3".to_owned()],
                implementation: "rustls".to_owned(),
                implementation_version: "0.23.48".to_owned(),
                status: AssuranceStatus::Implemented,
                components: vec!["service".to_owned(), "gateway".to_owned()],
                key_identifier: None,
                migration_notes: Vec::new(),
            }],
        );
        let json = inventory.to_json()?;
        assert!(json.contains("axvora.crypto-inventory/v1"));
        assert!(!json.contains("private_key"));
        assert!(!json.contains("secret_key"));
        Ok(())
    }

    #[test]
    fn data_keys_are_redacted_and_key_ids_are_validated() {
        let key = DataKey::from_bytes([0xA5; 32]);
        assert_eq!(format!("{key:?}"), "DataKey([REDACTED])");
        assert!(KeyId::new("kms/team/key-1").is_ok());
        assert_eq!(
            KeyId::new("bad\nkey").err(),
            Some(KeyManagementError::InvalidKeyId)
        );
        assert!(serde_json::from_str::<PolicyVersion>("\"\"").is_err());
    }

    #[tokio::test]
    async fn key_deletion_is_blocked_while_ciphertext_references_remain() {
        use std::sync::{Arc, atomic::AtomicUsize};

        let deletions = Arc::new(AtomicUsize::new(0));
        let manager = KeyLifecycleManager::new(
            TestAdminProvider(deletions.clone(), None),
            TestKeyReferences::new(true),
        );
        let key_id = KeyId::new("kms/team/key-1").unwrap_or_else(|error| panic!("key id: {error}"));

        assert_eq!(
            manager.delete_key(&key_id).await,
            Err(KeyLifecycleError::KeyStillReferenced)
        );
        assert_eq!(deletions.load(std::sync::atomic::Ordering::SeqCst), 0);

        let references = TestKeyReferences::new(false);
        let manager = KeyLifecycleManager::new(
            TestAdminProvider(deletions.clone(), None),
            references.clone(),
        );
        assert!(manager.delete_key(&key_id).await.is_ok());
        assert_eq!(deletions.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(references.is_deletion_pending());
        let retry =
            KeyLifecycleManager::new(TestAdminProvider(deletions.clone(), None), references);
        assert_eq!(
            retry.delete_key(&key_id).await,
            Err(KeyLifecycleError::DeletionPending)
        );
        assert_eq!(deletions.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn uncertain_delete_retains_fence_and_reports_unknown_outcome() {
        use std::sync::{Arc, atomic::AtomicUsize};

        let deletions = Arc::new(AtomicUsize::new(0));
        let references = TestKeyReferences::new(false);
        let manager = KeyLifecycleManager::new(
            TestAdminProvider(
                deletions.clone(),
                Some(KeyManagementError::ProviderOutcomeUnknown),
            ),
            references.clone(),
        );
        let key_id = KeyId::new("kms/team/key-1").unwrap_or_else(|error| panic!("key id: {error}"));

        assert_eq!(
            manager.delete_key(&key_id).await,
            Err(KeyLifecycleError::Provider(
                KeyManagementError::ProviderOutcomeUnknown
            ))
        );
        assert!(references.is_deletion_pending());

        let retry = KeyLifecycleManager::new(TestAdminProvider(deletions, None), references);
        assert_eq!(
            retry.delete_key(&key_id).await,
            Err(KeyLifecycleError::DeletionPending)
        );
    }

    #[tokio::test]
    async fn cancelled_delete_retains_persistent_fence() {
        use std::sync::{Arc, atomic::AtomicUsize};

        let references = TestKeyReferences::new(false);
        let manager = Arc::new(KeyLifecycleManager::new(
            PendingDeleteProvider,
            references.clone(),
        ));
        let key_id = KeyId::new("kms/team/key-1").unwrap_or_else(|error| panic!("key id: {error}"));
        let task = tokio::spawn(async move { manager.delete_key(&key_id).await });
        tokio::task::yield_now().await;
        task.abort();
        assert!(task.await.is_err());
        assert!(references.is_deletion_pending());

        let retry = KeyLifecycleManager::new(
            TestAdminProvider(Arc::new(AtomicUsize::new(0)), None),
            references,
        );
        let key_id = KeyId::new("kms/team/key-1").unwrap_or_else(|error| panic!("key id: {error}"));
        assert_eq!(
            retry.delete_key(&key_id).await,
            Err(KeyLifecycleError::DeletionPending)
        );
    }

    #[tokio::test]
    async fn definitive_delete_failure_releases_the_fence() {
        use std::sync::{Arc, atomic::AtomicUsize};

        let references = TestKeyReferences::new(false);
        let manager = KeyLifecycleManager::new(
            TestAdminProvider(
                Arc::new(AtomicUsize::new(0)),
                Some(KeyManagementError::ProviderFailure),
            ),
            references.clone(),
        );
        let key_id = KeyId::new("kms/team/key-1").unwrap_or_else(|error| panic!("key id: {error}"));

        assert_eq!(
            manager.delete_key(&key_id).await,
            Err(KeyLifecycleError::Provider(
                KeyManagementError::ProviderFailure
            ))
        );
        assert!(!references.is_deletion_pending());
    }
}
