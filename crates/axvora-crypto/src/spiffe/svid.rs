use super::{
    SpiffeError,
    identity::{SpiffeId, TrustDomain},
};
use std::{
    sync::{Arc, RwLock},
    time::SystemTime,
};

/// A short-lived X.509 SVID representation with caller-asserted identity and validity.
///
/// This value does not validate `cert_der`, its signature chain, or the binding
/// between the certificate's URI SAN and `spiffe_id`. Callers must establish
/// those properties against the appropriate SPIFFE trust bundle before using
/// the value for peer authentication.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct X509Svid {
    pub spiffe_id: SpiffeId,
    pub not_before: SystemTime,
    pub not_after: SystemTime,
    pub cert_der: Vec<u8>,
}

impl X509Svid {
    pub fn is_valid_at(&self, now: SystemTime) -> Result<(), SpiffeError> {
        if now < self.not_before {
            return Err(SpiffeError::SvidNotYetValid {
                valid_from: self.not_before,
                now,
            });
        }
        if now >= self.not_after {
            return Err(SpiffeError::SvidExpired {
                expired_at: self.not_after,
                now,
            });
        }
        Ok(())
    }
}

/// SVID policy checker enforcing trust domain, validity-time, and path rules.
///
/// This checker trusts the `X509Svid` metadata it receives; it does not
/// authenticate the certificate or verify that its SAN matches the metadata.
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

    /// Checks the supplied SVID metadata against trust domain, time, and path policy.
    ///
    /// The caller must validate the certificate chain and its URI SAN before
    /// calling this method.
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
