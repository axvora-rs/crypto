//! Explicit, typed registry for cryptographic provider capabilities.
//!
//! A provider is registered under a validated identifier and one capability
//! at a time. Lookups name the capability type, so a data-key handle can never
//! be retrieved through an administrative capability by mistake. There is no
//! default provider: applications select one explicitly.

use std::{any::Any, collections::BTreeMap, fmt, sync::Arc};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{DataKeyProvider, KeyAdministrationProvider, KeyAuditProvider, KeyRecoveryProvider};

/// A validated, non-secret provider name.
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ProviderId(String);

impl ProviderId {
    pub fn new(value: impl Into<String>) -> Result<Self, ProviderRegistryError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > 128
            || !value.is_ascii()
            || value.chars().any(char::is_control)
            || value.chars().any(char::is_whitespace)
        {
            return Err(ProviderRegistryError::InvalidProviderId);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProviderId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl fmt::Debug for ProviderId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("ProviderId").field(&self.0).finish()
    }
}

impl TryFrom<String> for ProviderId {
    type Error = ProviderRegistryError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<ProviderId> for String {
    fn from(value: ProviderId) -> Self {
        value.0
    }
}

/// Infrastructure class of a registered provider.
///
/// The kind is selection metadata, not a separate contract: software, HSM,
/// TPM, and cloud KMS providers all implement the same typed capability
/// traits, so an application can move between them without changing business
/// logic. Hardware-backed kinds are the only ones for which key material is
/// expected to remain inside dedicated hardware.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    Software,
    Hsm,
    Tpm,
    CloudKms,
}

impl ProviderKind {
    /// Whether the provider is expected to keep key material in dedicated
    /// hardware. This is a declared class, not an attestation.
    pub const fn is_hardware_backed(self) -> bool {
        matches!(self, Self::Hsm | Self::Tpm)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Software => "software",
            Self::Hsm => "hsm",
            Self::Tpm => "tpm",
            Self::CloudKms => "cloud-kms",
        }
    }
}

impl fmt::Display for ProviderKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// One provider capability, used as the type parameter of registry lookups.
pub trait ProviderCapability {
    /// Trait object exposed for this capability.
    type Provider: ?Sized + Send + Sync + 'static;
    /// Stable capability label used in diagnostics.
    const NAME: &'static str;
}

/// Data-key creation, unwrapping, and rewrapping.
pub enum DataKeys {}

impl ProviderCapability for DataKeys {
    type Provider = dyn DataKeyProvider;
    const NAME: &'static str = "data-key";
}

/// Key rotation, revocation, and guarded deletion.
pub enum KeyAdministration {}

impl ProviderCapability for KeyAdministration {
    type Provider = dyn KeyAdministrationProvider;
    const NAME: &'static str = "key-administration";
}

/// Provider-owned audit events.
pub enum KeyAudit {}

impl ProviderCapability for KeyAudit {
    type Provider = dyn KeyAuditProvider;
    const NAME: &'static str = "key-audit";
}

/// Sealed backup and restore.
pub enum KeyRecovery {}

impl ProviderCapability for KeyRecovery {
    type Provider = dyn KeyRecoveryProvider;
    const NAME: &'static str = "key-recovery";
}

/// Provider registry failures. Messages contain only the validated provider
/// identifier and the static capability label.
#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum ProviderRegistryError {
    #[error("provider identifier is invalid")]
    InvalidProviderId,
    #[error("provider `{provider}` already registers capability `{capability}`")]
    DuplicateCapability {
        provider: String,
        capability: &'static str,
    },
    #[error("provider `{provider}` does not register capability `{capability}`")]
    MissingCapability {
        provider: String,
        capability: &'static str,
    },
    #[error("provider `{provider}` is already registered with a different kind")]
    ProviderKindMismatch { provider: String },
}

struct RegisteredProvider {
    kind: ProviderKind,
    capabilities: BTreeMap<&'static str, Box<dyn Any + Send + Sync>>,
}

/// Explicit capability registry. Iteration order is the provider identifier order.
#[derive(Default)]
pub struct ProviderRegistry {
    providers: BTreeMap<ProviderId, RegisteredProvider>,
}

impl ProviderRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers one capability for a provider under an explicit kind.
    /// Re-registering the same capability, or the same provider under a
    /// different kind, is rejected instead of silently replacing it.
    pub fn register<C: ProviderCapability>(
        &mut self,
        id: ProviderId,
        kind: ProviderKind,
        provider: Arc<C::Provider>,
    ) -> Result<(), ProviderRegistryError> {
        if self
            .providers
            .get(&id)
            .is_some_and(|registered| registered.kind != kind)
        {
            return Err(ProviderRegistryError::ProviderKindMismatch {
                provider: id.as_str().to_owned(),
            });
        }
        let registered = self
            .providers
            .entry(id.clone())
            .or_insert_with(|| RegisteredProvider {
                kind,
                capabilities: BTreeMap::new(),
            });
        if registered.capabilities.contains_key(C::NAME) {
            return Err(ProviderRegistryError::DuplicateCapability {
                provider: id.as_str().to_owned(),
                capability: C::NAME,
            });
        }
        registered.capabilities.insert(C::NAME, Box::new(provider));
        Ok(())
    }

    /// Returns the typed handle registered for a capability.
    pub fn get<C: ProviderCapability>(
        &self,
        id: &ProviderId,
    ) -> Result<Arc<C::Provider>, ProviderRegistryError> {
        self.providers
            .get(id)
            .and_then(|registered| registered.capabilities.get(C::NAME))
            .and_then(|provider| provider.downcast_ref::<Arc<C::Provider>>())
            .cloned()
            .ok_or_else(|| ProviderRegistryError::MissingCapability {
                provider: id.as_str().to_owned(),
                capability: C::NAME,
            })
    }

    pub fn contains<C: ProviderCapability>(&self, id: &ProviderId) -> bool {
        self.providers
            .get(id)
            .is_some_and(|registered| registered.capabilities.contains_key(C::NAME))
    }

    /// Declared infrastructure class of a registered provider.
    pub fn kind(&self, id: &ProviderId) -> Option<ProviderKind> {
        self.providers.get(id).map(|registered| registered.kind)
    }

    /// Capability labels registered for one provider, in stable label order.
    pub fn capabilities(&self, id: &ProviderId) -> Option<impl Iterator<Item = &'static str> + '_> {
        self.providers
            .get(id)
            .map(|registered| registered.capabilities.keys().copied())
    }

    /// Registered provider identifiers in stable order.
    pub fn providers(&self) -> impl Iterator<Item = &ProviderId> {
        self.providers.keys()
    }

    pub fn is_empty(&self) -> bool {
        self.providers.is_empty()
    }
}

impl fmt::Debug for ProviderRegistry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProviderRegistry")
            .field("providers", &self.providers.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::{
        DataKeys, KeyAdministration, KeyAudit, KeyRecovery, ProviderId, ProviderKind,
        ProviderRegistry, ProviderRegistryError,
    };
    use crate::{
        DataKey, DataKeyProvider, DeletionGuard, EncryptedDataKey, EncryptionContext,
        GeneratedDataKey, KeyAdministrationProvider, KeyAuditEvent, KeyAuditProvider, KeyBackup,
        KeyId, KeyManagementError, KeyMetadata, KeyRecoveryProvider, ProviderFuture,
    };

    struct MockProvider;

    impl DataKeyProvider for MockProvider {
        fn create_data_key<'a>(
            &'a self,
            _: &'a KeyId,
            _: &'a EncryptionContext,
        ) -> ProviderFuture<'a, GeneratedDataKey> {
            Box::pin(async { Err(KeyManagementError::UnsupportedOperation) })
        }

        fn unwrap_data_key<'a>(
            &'a self,
            _: &'a EncryptedDataKey,
            _: &'a EncryptionContext,
        ) -> ProviderFuture<'a, DataKey> {
            Box::pin(async { Err(KeyManagementError::UnsupportedOperation) })
        }

        fn rewrap_data_key<'a>(
            &'a self,
            _: &'a EncryptedDataKey,
            _: &'a KeyId,
            _: &'a EncryptionContext,
        ) -> ProviderFuture<'a, EncryptedDataKey> {
            Box::pin(async { Err(KeyManagementError::UnsupportedOperation) })
        }
    }

    impl KeyAdministrationProvider for MockProvider {
        fn rotate_key<'a>(&'a self, _: &'a KeyId) -> ProviderFuture<'a, KeyMetadata> {
            Box::pin(async { Err(KeyManagementError::UnsupportedOperation) })
        }

        fn revoke_key<'a>(&'a self, _: &'a KeyId) -> ProviderFuture<'a, KeyMetadata> {
            Box::pin(async { Err(KeyManagementError::UnsupportedOperation) })
        }

        fn delete_key<'a>(&'a self, _: &'a KeyId, _: &'a DeletionGuard) -> ProviderFuture<'a, ()> {
            Box::pin(async { Err(KeyManagementError::UnsupportedOperation) })
        }
    }

    impl KeyAuditProvider for MockProvider {
        fn audit_events<'a>(&'a self, _: &'a KeyId) -> ProviderFuture<'a, Vec<KeyAuditEvent>> {
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    impl KeyRecoveryProvider for MockProvider {
        fn backup_key<'a>(&'a self, _: &'a KeyId) -> ProviderFuture<'a, KeyBackup> {
            Box::pin(async { Err(KeyManagementError::UnsupportedOperation) })
        }

        fn restore_key<'a>(
            &'a self,
            _: &'a KeyId,
            _: &'a KeyBackup,
        ) -> ProviderFuture<'a, KeyMetadata> {
            Box::pin(async { Err(KeyManagementError::UnsupportedOperation) })
        }
    }

    fn id() -> ProviderId {
        ProviderId::new("kms-a").unwrap_or_else(|error| panic!("{error}"))
    }

    #[test]
    fn registers_and_retrieves_typed_capabilities() {
        let provider: Arc<MockProvider> = Arc::new(MockProvider);
        let mut registry = ProviderRegistry::new();
        registry
            .register::<DataKeys>(id(), ProviderKind::CloudKms, provider.clone())
            .unwrap_or_else(|error| panic!("{error}"));
        registry
            .register::<KeyAdministration>(id(), ProviderKind::CloudKms, provider.clone())
            .unwrap_or_else(|error| panic!("{error}"));

        let data = registry
            .get::<DataKeys>(&id())
            .unwrap_or_else(|error| panic!("{error}"));
        assert!(Arc::ptr_eq(
            &data,
            &(provider.clone() as Arc<dyn DataKeyProvider>)
        ));
        assert!(registry.contains::<KeyAdministration>(&id()));
        assert!(!registry.contains::<KeyAudit>(&id()));
        assert_eq!(
            registry
                .capabilities(&id())
                .map(|all| all.collect::<Vec<_>>()),
            Some(vec!["data-key", "key-administration"])
        );
    }

    #[test]
    fn missing_capability_is_an_explicit_error() {
        let mut registry = ProviderRegistry::new();
        registry
            .register::<KeyAudit>(id(), ProviderKind::Hsm, Arc::new(MockProvider))
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            registry.get::<KeyRecovery>(&id()).err(),
            Some(ProviderRegistryError::MissingCapability {
                provider: "kms-a".to_owned(),
                capability: "key-recovery",
            })
        );
    }

    #[test]
    fn duplicate_capability_is_rejected() {
        let mut registry = ProviderRegistry::new();
        registry
            .register::<KeyRecovery>(id(), ProviderKind::Tpm, Arc::new(MockProvider))
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            registry
                .register::<KeyRecovery>(id(), ProviderKind::Tpm, Arc::new(MockProvider))
                .err(),
            Some(ProviderRegistryError::DuplicateCapability {
                provider: "kms-a".to_owned(),
                capability: "key-recovery",
            })
        );
    }

    #[test]
    fn provider_ids_are_bounded_and_non_secret_metadata() {
        for invalid in ["", " ", "kms a", "kms\na"] {
            assert!(ProviderId::new(invalid).is_err(), "{invalid:?}");
        }
        assert!(ProviderId::new("kms-a.1").is_ok());
        assert_eq!(id().to_string(), "kms-a");
        assert!(!format!("{:?}", id()).contains("secret"));
    }

    #[test]
    fn provider_kinds_are_explicit_and_hardware_classification_is_declared() {
        let hsm = ProviderId::new("hsm-a").unwrap_or_else(|error| panic!("{error}"));
        let tpm = ProviderId::new("tpm-a").unwrap_or_else(|error| panic!("{error}"));
        let mut registry = ProviderRegistry::new();
        registry
            .register::<DataKeys>(hsm.clone(), ProviderKind::Hsm, Arc::new(MockProvider))
            .unwrap_or_else(|error| panic!("{error}"));
        registry
            .register::<KeyAdministration>(tpm.clone(), ProviderKind::Tpm, Arc::new(MockProvider))
            .unwrap_or_else(|error| panic!("{error}"));

        assert_eq!(registry.kind(&hsm), Some(ProviderKind::Hsm));
        assert_eq!(registry.kind(&tpm), Some(ProviderKind::Tpm));
        assert_eq!(registry.kind(&id()), None);
        assert!(ProviderKind::Hsm.is_hardware_backed());
        assert!(ProviderKind::Tpm.is_hardware_backed());
        assert!(!ProviderKind::CloudKms.is_hardware_backed());
        assert!(!ProviderKind::Software.is_hardware_backed());
        assert_eq!(
            serde_json::to_string(&ProviderKind::CloudKms)
                .unwrap_or_else(|error| panic!("{error}")),
            "\"cloud_kms\""
        );
    }

    #[test]
    fn provider_kind_cannot_change_after_registration() {
        let mut registry = ProviderRegistry::new();
        registry
            .register::<DataKeys>(id(), ProviderKind::Software, Arc::new(MockProvider))
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            registry
                .register::<KeyAudit>(id(), ProviderKind::Hsm, Arc::new(MockProvider))
                .err(),
            Some(ProviderRegistryError::ProviderKindMismatch {
                provider: "kms-a".to_owned(),
            })
        );
        assert!(registry.contains::<DataKeys>(&id()));
    }

    fn policy() -> crate::CryptoPolicy {
        use crate::{
            AuthenticationPolicy, CryptoPolicy, KeyExchangeGroup, PolicyVersion, SecurityProfile,
            SignaturePolicy, StoragePolicy, TlsVersion, TransportPolicy,
        };

        CryptoPolicy {
            version: PolicyVersion::new("test-v1")
                .unwrap_or_else(|error| panic!("policy version: {error}")),
            profile: SecurityProfile::Standard,
            transport: TransportPolicy {
                minimum_version: TlsVersion::Tls13,
                allowed_key_exchange_groups: [KeyExchangeGroup::X25519].into(),
                require_hybrid_key_exchange: false,
                allow_session_resumption: false,
                allow_early_data: false,
            },
            authentication: AuthenticationPolicy::default(),
            signatures: SignaturePolicy::default(),
            storage: StoragePolicy::default(),
            exceptions: Vec::new(),
        }
    }

    fn providers(data_key: Option<ProviderId>) -> crate::ProviderPolicy {
        crate::ProviderPolicy {
            data_key,
            ..crate::ProviderPolicy::default()
        }
    }

    #[test]
    fn policy_selects_only_explicitly_named_providers() {
        let provider: Arc<MockProvider> = Arc::new(MockProvider);
        let mut registry = ProviderRegistry::new();
        registry
            .register::<DataKeys>(id(), ProviderKind::CloudKms, provider.clone())
            .unwrap_or_else(|error| panic!("{error}"));

        let crypto_policy = policy();
        let selected = crate::CryptoProviderSelection {
            policy: &crypto_policy,
            providers: &providers(Some(id())),
        }
        .select_providers(&registry)
        .unwrap_or_else(|error| panic!("{error}"));
        assert!(Arc::ptr_eq(
            &selected
                .data_key
                .clone()
                .unwrap_or_else(|| panic!("data key")),
            &(provider as Arc<dyn DataKeyProvider>)
        ));
        assert!(selected.administration.is_none());
        assert!(selected.audit.is_none());
        assert!(selected.recovery.is_none());

        let none = crate::CryptoProviderSelection {
            policy: &crypto_policy,
            providers: &providers(None),
        }
        .select_providers(&registry)
        .unwrap_or_else(|error| panic!("{error}"));
        assert!(none.data_key.is_none());
    }

    #[test]
    fn policy_selection_fails_when_the_capability_is_missing() {
        let mut registry = ProviderRegistry::new();
        registry
            .register::<DataKeys>(id(), ProviderKind::Software, Arc::new(MockProvider))
            .unwrap_or_else(|error| panic!("{error}"));

        let crypto_policy = policy();
        let providers = crate::ProviderPolicy {
            audit: Some(id()),
            ..crate::ProviderPolicy::default()
        };
        assert_eq!(
            crate::CryptoProviderSelection {
                policy: &crypto_policy,
                providers: &providers,
            }
            .select_providers(&registry)
            .err(),
            Some(ProviderRegistryError::MissingCapability {
                provider: "kms-a".to_owned(),
                capability: "key-audit",
            })
        );
    }

    #[test]
    fn provider_policy_round_trips_through_json_and_rejects_invalid_ids() {
        use crate::ProviderPolicy;

        let policy = ProviderPolicy {
            data_key: Some(id()),
            audit: Some(ProviderId::new("kms-b").unwrap_or_else(|error| panic!("{error}"))),
            ..ProviderPolicy::default()
        };
        let json = serde_json::to_string(&policy).unwrap_or_else(|error| panic!("{error}"));
        let decoded: ProviderPolicy =
            serde_json::from_str(&json).unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(decoded, policy);
        assert!(serde_json::from_str::<ProviderPolicy>(r#"{"data_key":"bad id"}"#).is_err());
    }
}
