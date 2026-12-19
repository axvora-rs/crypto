use std::time::{Duration, SystemTime};

use axvora_crypto::spiffe::{
    RotatingWorkloadSource, SpiffeError, SpiffeId, SvidAuthorizer, TrustDomain, X509Svid,
};

#[test]
fn spiffe_workload_identity_rotation_and_authorization_lifecycle()
-> Result<(), Box<dyn std::error::Error>> {
    let trust_domain = TrustDomain::new("axvora.production")?;
    let authorizer = SvidAuthorizer::new(trust_domain.clone())
        .with_allowed_path("/services/payment-gateway")
        .with_allowed_path("/services/ledger");

    let source = RotatingWorkloadSource::new();
    let now = SystemTime::now();

    // 1. Uninitialized source fails closed
    assert_eq!(
        source.current_svid(now),
        Err(SpiffeError::SourceUnavailable)
    );

    // 2. Issue valid short-lived SVID for payment-gateway
    let initial_svid = X509Svid {
        spiffe_id: SpiffeId::new(trust_domain.clone(), "/services/payment-gateway")?,
        not_before: now - Duration::from_secs(10),
        not_after: now + Duration::from_secs(120),
        cert_der: vec![0x30, 0x82, 0x01],
    };
    source.update_svid(initial_svid.clone());

    let active_svid = source.current_svid(now)?;
    assert_eq!(active_svid, initial_svid);
    assert!(authorizer.authorize(&active_svid, now).is_ok());

    // 3. Unauthorized workload path is rejected
    let rogue_svid = X509Svid {
        spiffe_id: SpiffeId::new(trust_domain.clone(), "/services/unregistered-tool")?,
        not_before: now - Duration::from_secs(10),
        not_after: now + Duration::from_secs(120),
        cert_der: vec![0x30],
    };
    assert!(matches!(
        authorizer.authorize(&rogue_svid, now),
        Err(SpiffeError::UnauthorizedWorkload(_))
    ));

    // 4. Foreign trust domain is rejected
    let foreign_domain = TrustDomain::new("external.partner")?;
    let foreign_svid = X509Svid {
        spiffe_id: SpiffeId::new(foreign_domain, "/services/payment-gateway")?,
        not_before: now - Duration::from_secs(10),
        not_after: now + Duration::from_secs(120),
        cert_der: vec![0x30],
    };
    assert!(matches!(
        authorizer.authorize(&foreign_svid, now),
        Err(SpiffeError::TrustDomainMismatch { .. })
    ));

    // 5. Workload rotation rotates credential seamlessly
    let rotated_svid = X509Svid {
        spiffe_id: SpiffeId::new(trust_domain.clone(), "/services/payment-gateway")?,
        not_before: now,
        not_after: now + Duration::from_secs(300),
        cert_der: vec![0x30, 0x82, 0x02],
    };
    source.update_svid(rotated_svid.clone());
    let current_after_rotation = source.current_svid(now)?;
    assert_eq!(current_after_rotation, rotated_svid);
    assert!(authorizer.authorize(&current_after_rotation, now).is_ok());

    // 6. Provider outage fails closed
    source.invalidate();
    assert_eq!(
        source.current_svid(now),
        Err(SpiffeError::SourceUnavailable)
    );

    Ok(())
}
