//! SPIFFE workload identity contracts, SVID validation, and trust domain enforcement.
//!
//! SPIFFE (Secure Production Identity Framework for Everyone) establishes
//! cryptographic identity for workloads in distributed environments without
//! relying on long-lived static API tokens or credentials.
//!
//! An X.509-SVID encodes the workload's SPIFFE ID (`spiffe://<trust-domain>/<path>`)
//! in the Subject Alternative Name (SAN) URI extension.

use std::{
    fmt,
    sync::{Arc, RwLock},
    time::SystemTime,
};

use serde::{Deserialize, Serialize};

/// Error verifying or parsing SPIFFE identity.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SpiffeError {
    #[error("SPIFFE ID must start with 'spiffe://': {0}")]
    InvalidScheme(String),
    #[error("SPIFFE ID has empty or invalid trust domain: {0}")]
    InvalidTrustDomain(String),
    #[error("SPIFFE ID has invalid path: {0}")]
    InvalidPath(String),
    #[error("Trust domain mismatch: expected `{expected}`, found `{actual}`")]
    TrustDomainMismatch { expected: String, actual: String },
    #[error("Unauthorized SPIFFE workload path: `{0}`")]
    UnauthorizedWorkload(String),
    #[error("SVID expired at {expired_at:?}, current time is {now:?}")]
    SvidExpired {
        expired_at: SystemTime,
        now: SystemTime,
    },
    #[error("SVID source unavailable; failing closed")]
    SourceUnavailable,
    #[error("SVID certificate error: {0}")]
    CertificateError(String),
}

/// SPIFFE Trust Domain (e.g. `example.org` or `prod.axvora.internal`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TrustDomain(String);

impl TrustDomain {
    pub fn new(domain: impl Into<String>) -> Result<Self, SpiffeError> {
        let domain = domain.into().to_ascii_lowercase();
        if domain.is_empty()
            || domain.contains('/')
            || domain.contains(':')
            || domain.contains('?')
            || domain.contains('#')
            || domain.starts_with('.')
            || domain.ends_with('.')
        {
            return Err(SpiffeError::InvalidTrustDomain(domain));
        }
        Ok(Self(domain))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TrustDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A parsed, normalized SPIFFE ID: `spiffe://<trust-domain>/<workload-path>`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SpiffeId {
    trust_domain: TrustDomain,
    path: String,
}

impl SpiffeId {
    pub fn parse(uri: &str) -> Result<Self, SpiffeError> {
        let rest = uri
            .strip_prefix("spiffe://")
            .ok_or_else(|| SpiffeError::InvalidScheme(uri.to_owned()))?;

        let (domain_part, path_part) = rest
            .split_once('/')
            .ok_or_else(|| SpiffeError::InvalidPath(uri.to_owned()))?;

        let trust_domain = TrustDomain::new(domain_part)?;
        let path = format!("/{path_part}");
        if path.is_empty() || path.contains("//") || path.ends_with('/') && path.len() > 1 {
            return Err(SpiffeError::InvalidPath(path));
        }

        Ok(Self { trust_domain, path })
    }

    pub fn new(trust_domain: TrustDomain, path: impl Into<String>) -> Result<Self, SpiffeError> {
        let path = path.into();
        if !path.starts_with('/') || path.contains("//") {
            return Err(SpiffeError::InvalidPath(path));
        }
        Ok(Self { trust_domain, path })
    }

    pub fn trust_domain(&self) -> &TrustDomain {
        &self.trust_domain
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn uri(&self) -> String {
        format!(
            "spiffe://{}/{}",
            self.trust_domain.as_str(),
            self.path.trim_start_matches('/')
        )
    }
}

impl fmt::Display for SpiffeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.uri())
    }
}

/// A short-lived X.509 SVID representation with expiration and authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct X509Svid {
    pub spiffe_id: SpiffeId,
    pub not_before: SystemTime,
    pub not_after: SystemTime,
    pub cert_der: Vec<u8>,
}

impl X509Svid {
    pub fn is_valid_at(&self, now: SystemTime) -> Result<(), SpiffeError> {
        if now > self.not_after {
            return Err(SpiffeError::SvidExpired {
                expired_at: self.not_after,
                now,
            });
        }
        Ok(())
    }
}

/// SVID authorizer enforcing trust domain matching and allowed workload path rules.
#[derive(Clone, Debug)]
pub struct SvidAuthorizer {
    expected_trust_domain: TrustDomain,
    allowed_paths: Vec<String>,
}

impl SvidAuthorizer {
    pub fn new(expected_trust_domain: TrustDomain) -> Self {
        Self {
            expected_trust_domain,
            allowed_paths: Vec::new(),
        }
    }

    pub fn with_allowed_path(mut self, path: impl Into<String>) -> Self {
        self.allowed_paths.push(path.into());
        self
    }

    /// Authorizes a peer SVID against the expected trust domain, expiration, and path policy.
    pub fn authorize(&self, svid: &X509Svid, now: SystemTime) -> Result<(), SpiffeError> {
        svid.is_valid_at(now)?;

        if svid.spiffe_id.trust_domain() != &self.expected_trust_domain {
            return Err(SpiffeError::TrustDomainMismatch {
                expected: self.expected_trust_domain.to_string(),
                actual: svid.spiffe_id.trust_domain().to_string(),
            });
        }

        if !self.allowed_paths.is_empty()
            && !self
                .allowed_paths
                .iter()
                .any(|p| p == svid.spiffe_id.path())
        {
            return Err(SpiffeError::UnauthorizedWorkload(
                svid.spiffe_id.path().to_owned(),
            ));
        }

        Ok(())
    }
}

/// A rotating workload identity source that holds active SVIDs and fails closed on outage.
#[derive(Clone, Debug)]
pub struct RotatingWorkloadSource {
    current: Arc<RwLock<Option<X509Svid>>>,
}

impl RotatingWorkloadSource {
    pub fn new() -> Self {
        Self {
            current: Arc::new(RwLock::new(None)),
        }
    }

    /// Updates the active SVID with a newly rotated credential.
    pub fn update_svid(&self, svid: X509Svid) {
        if let Ok(mut lock) = self.current.write() {
            *lock = Some(svid);
        }
    }

    /// Clears the SVID, e.g. when identity provider connection is lost.
    pub fn invalidate(&self) {
        if let Ok(mut lock) = self.current.write() {
            *lock = None;
        }
    }

    /// Fetches the current SVID, verifying that it is not expired.
    pub fn current_svid(&self, now: SystemTime) -> Result<X509Svid, SpiffeError> {
        let lock = self
            .current
            .read()
            .map_err(|_| SpiffeError::SourceUnavailable)?;
        let svid = lock.as_ref().ok_or(SpiffeError::SourceUnavailable)?;
        svid.is_valid_at(now)?;
        Ok(svid.clone())
    }
}

impl Default for RotatingWorkloadSource {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::time::Duration;

    use super::*;

    #[test]
    fn parse_valid_spiffe_id() {
        let id = SpiffeId::parse("spiffe://axvora.test/services/orders").expect("valid id");
        assert_eq!(id.trust_domain().as_str(), "axvora.test");
        assert_eq!(id.path(), "/services/orders");
        assert_eq!(id.uri(), "spiffe://axvora.test/services/orders");
    }

    #[test]
    fn reject_invalid_spiffe_ids() {
        assert!(matches!(
            SpiffeId::parse("https://axvora.test/orders"),
            Err(SpiffeError::InvalidScheme(_))
        ));
        assert!(matches!(
            SpiffeId::parse("spiffe:///orders"),
            Err(SpiffeError::InvalidTrustDomain(_))
        ));
        assert!(matches!(
            SpiffeId::parse("spiffe://axvora.test"),
            Err(SpiffeError::InvalidPath(_))
        ));
    }

    #[test]
    fn svid_authorizer_enforces_trust_domain_and_allowed_paths() {
        let trust_domain = TrustDomain::new("axvora.internal").unwrap();
        let authorizer = SvidAuthorizer::new(trust_domain.clone())
            .with_allowed_path("/services/billing")
            .with_allowed_path("/services/orders");

        let now = SystemTime::now();
        let valid_svid = X509Svid {
            spiffe_id: SpiffeId::new(trust_domain.clone(), "/services/orders").unwrap(),
            not_before: now - Duration::from_secs(60),
            not_after: now + Duration::from_secs(3600),
            cert_der: vec![1, 2, 3],
        };
        assert!(authorizer.authorize(&valid_svid, now).is_ok());

        // Foreign trust domain rejected
        let foreign_svid = X509Svid {
            spiffe_id: SpiffeId::new(TrustDomain::new("other.org").unwrap(), "/services/orders")
                .unwrap(),
            not_before: now - Duration::from_secs(60),
            not_after: now + Duration::from_secs(3600),
            cert_der: vec![1, 2, 3],
        };
        assert!(matches!(
            authorizer.authorize(&foreign_svid, now),
            Err(SpiffeError::TrustDomainMismatch { .. })
        ));

        // Unauthorized path rejected
        let rogue_path_svid = X509Svid {
            spiffe_id: SpiffeId::new(trust_domain, "/services/admin_backdoor").unwrap(),
            not_before: now - Duration::from_secs(60),
            not_after: now + Duration::from_secs(3600),
            cert_der: vec![1, 2, 3],
        };
        assert!(matches!(
            authorizer.authorize(&rogue_path_svid, now),
            Err(SpiffeError::UnauthorizedWorkload(_))
        ));
    }

    #[test]
    fn rotating_source_rotates_and_fails_closed_when_expired_or_invalidated() {
        let source = RotatingWorkloadSource::new();
        let now = SystemTime::now();

        // Fails closed before first SVID
        assert_eq!(
            source.current_svid(now),
            Err(SpiffeError::SourceUnavailable)
        );

        let svid_1 = X509Svid {
            spiffe_id: SpiffeId::parse("spiffe://axvora.test/app").unwrap(),
            not_before: now - Duration::from_secs(10),
            not_after: now + Duration::from_secs(300),
            cert_der: vec![10],
        };
        source.update_svid(svid_1.clone());
        assert_eq!(source.current_svid(now), Ok(svid_1));

        // Outage / invalidation fails closed
        source.invalidate();
        assert_eq!(
            source.current_svid(now),
            Err(SpiffeError::SourceUnavailable)
        );

        // Expired SVID fails closed
        let expired_svid = X509Svid {
            spiffe_id: SpiffeId::parse("spiffe://axvora.test/app").unwrap(),
            not_before: now - Duration::from_secs(3600),
            not_after: now - Duration::from_secs(10),
            cert_der: vec![20],
        };
        source.update_svid(expired_svid);
        assert!(matches!(
            source.current_svid(now),
            Err(SpiffeError::SvidExpired { .. })
        ));
    }
}
