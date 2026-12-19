//! SPIFFE workload identity contracts, ID parsing, and trust domain enforcement.
//!
//! SPIFFE (Secure Production Identity Framework for Everyone) establishes
//! cryptographic identity for workloads in distributed environments without
//! relying on long-lived static API tokens or credentials.
//!
//! An X.509-SVID encodes the workload's SPIFFE ID (`spiffe://<trust-domain>/<path>`)
//! in the Subject Alternative Name (SAN) URI extension.

use std::time::SystemTime;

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
    #[error("SVID is not valid until {valid_from:?}, current time is {now:?}")]
    SvidNotYetValid {
        valid_from: SystemTime,
        now: SystemTime,
    },
    #[error("SVID source unavailable; failing closed")]
    SourceUnavailable,
    #[error("SVID certificate error: {0}")]
    CertificateError(String),
}

/// SPIFFE Trust Domain (e.g. `example.org` or `prod.axvora.internal`).
mod identity;
mod svid;

pub use identity::{SpiffeId, TrustDomain};
pub use svid::{RotatingWorkloadSource, SvidAuthorizer, X509Svid};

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
        assert_eq!(SpiffeId::parse("spiffe://axvora.test").unwrap().path(), "");
        assert!(matches!(
            SpiffeId::parse("spiffe://axvora.test/"),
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
    fn svid_validity_enforces_both_not_before_and_not_after() {
        let now = SystemTime::now();
        let svid = X509Svid {
            spiffe_id: SpiffeId::parse("spiffe://axvora.test/app").unwrap(),
            not_before: now + Duration::from_secs(60),
            not_after: now + Duration::from_secs(120),
            cert_der: vec![1, 2, 3],
        };

        assert!(matches!(
            svid.is_valid_at(now),
            Err(SpiffeError::SvidNotYetValid { .. })
        ));
        assert!(svid.is_valid_at(svid.not_before).is_ok());
        assert!(matches!(
            svid.is_valid_at(svid.not_after + Duration::from_secs(1)),
            Err(SpiffeError::SvidExpired { .. })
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
