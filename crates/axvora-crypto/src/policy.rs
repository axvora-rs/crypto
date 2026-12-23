use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    DataKeyProvider, DataKeys, KeyAdministration, KeyAdministrationProvider, KeyAudit,
    KeyAuditProvider, KeyRecovery, KeyRecoveryProvider, ProviderCapability, ProviderId,
    ProviderRegistry, ProviderRegistryError,
};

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

/// Explicit provider selection for each capability. An absent entry means the
/// application has not selected a provider for that capability; there is no
/// implicit default.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_key: Option<ProviderId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub administration: Option<ProviderId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit: Option<ProviderId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery: Option<ProviderId>,
}

/// Typed provider handles selected by a [`CryptoPolicy`].
#[derive(Clone)]
pub struct SelectedProviders {
    pub data_key: Option<Arc<dyn DataKeyProvider>>,
    pub administration: Option<Arc<dyn KeyAdministrationProvider>>,
    pub audit: Option<Arc<dyn KeyAuditProvider>>,
    pub recovery: Option<Arc<dyn KeyRecoveryProvider>>,
}

impl fmt::Debug for SelectedProviders {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SelectedProviders")
            .field("data_key", &self.data_key.is_some())
            .field("administration", &self.administration.is_some())
            .field("audit", &self.audit.is_some())
            .field("recovery", &self.recovery.is_some())
            .finish()
    }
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

/// Policy plus explicit provider selection for capability resolution.
#[derive(Clone, Copy, Debug)]
pub struct CryptoProviderSelection<'a> {
    pub policy: &'a CryptoPolicy,
    pub providers: &'a ProviderPolicy,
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

impl CryptoProviderSelection<'_> {
    /// Resolves the explicit provider names against a typed registry. Every
    /// configured name must exist with the matching capability; an unconfigured
    /// capability stays `None` rather than falling back to any registered provider.
    pub fn select_providers(
        &self,
        registry: &ProviderRegistry,
    ) -> Result<SelectedProviders, ProviderRegistryError> {
        Ok(SelectedProviders {
            data_key: select::<DataKeys>(registry, self.providers.data_key.as_ref())?,
            administration: select::<KeyAdministration>(
                registry,
                self.providers.administration.as_ref(),
            )?,
            audit: select::<KeyAudit>(registry, self.providers.audit.as_ref())?,
            recovery: select::<KeyRecovery>(registry, self.providers.recovery.as_ref())?,
        })
    }
}

fn select<C: ProviderCapability>(
    registry: &ProviderRegistry,
    id: Option<&ProviderId>,
) -> Result<Option<Arc<C::Provider>>, ProviderRegistryError> {
    id.map(|id| registry.get::<C>(id)).transpose()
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
