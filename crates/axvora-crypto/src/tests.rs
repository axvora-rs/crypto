use super::*;
use std::collections::BTreeSet;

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
            if let Some(error) = self.1.clone() {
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
        providers: Default::default(),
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
fn encryption_context_debug_redacts_identifiers_and_attributes() -> Result<(), KeyManagementError> {
    let context = EncryptionContext::new(
        "tenant-private",
        "resource-private",
        [("private-key".to_owned(), "private-value".to_owned())].into(),
    )?;
    for output in [format!("{context:?}"), format!("{context:#?}")] {
        assert!(output.contains("[REDACTED]"));
        assert!(!output.contains("private"));
    }
    assert_eq!(
        serde_json::to_string(&context).unwrap_or_else(|error| panic!("{error}")),
        r#"{"tenant_id":"tenant-private","resource_id":"resource-private","attributes":{"private-key":"private-value"}}"#
    );
    Ok(())
}

#[test]
fn data_keys_are_redacted_and_key_ids_are_validated() {
    let key = DataKey::from_bytes([0xA5; 32]);
    assert_eq!(format!("{key:?}"), "DataKey([REDACTED])");
    assert!(KeyId::new("kms/team/key-1").is_ok());
    assert!(matches!(
        KeyId::new("bad\nkey").err(),
        Some(KeyManagementError::InvalidKeyId)
    ));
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

    assert!(matches!(
        manager.delete_key(&key_id).await,
        Err(KeyLifecycleError::KeyStillReferenced)
    ));
    assert_eq!(deletions.load(std::sync::atomic::Ordering::SeqCst), 0);

    let references = TestKeyReferences::new(false);
    let manager = KeyLifecycleManager::new(
        TestAdminProvider(deletions.clone(), None),
        references.clone(),
    );
    assert!(manager.delete_key(&key_id).await.is_ok());
    assert_eq!(deletions.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(references.is_deletion_pending());
    let retry = KeyLifecycleManager::new(TestAdminProvider(deletions.clone(), None), references);
    assert!(matches!(
        retry.delete_key(&key_id).await,
        Err(KeyLifecycleError::DeletionPending)
    ));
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
            Some(KeyManagementError::provider_outcome_unknown(
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "injected ambiguous provider failure",
                ),
                "test admin delete",
            )),
        ),
        references.clone(),
    );
    let key_id = KeyId::new("kms/team/key-1").unwrap_or_else(|error| panic!("key id: {error}"));

    assert!(matches!(
        manager.delete_key(&key_id).await,
        Err(KeyLifecycleError::Provider(
            KeyManagementError::ProviderOutcomeUnknown { .. }
        ))
    ));
    assert!(references.is_deletion_pending());

    let retry = KeyLifecycleManager::new(TestAdminProvider(deletions, None), references);
    assert!(matches!(
        retry.delete_key(&key_id).await,
        Err(KeyLifecycleError::DeletionPending)
    ));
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
    assert!(matches!(
        retry.delete_key(&key_id).await,
        Err(KeyLifecycleError::DeletionPending)
    ));
}

#[tokio::test]
async fn definitive_delete_failure_releases_the_fence() {
    use std::sync::{Arc, atomic::AtomicUsize};

    let references = TestKeyReferences::new(false);
    let manager = KeyLifecycleManager::new(
        TestAdminProvider(
            Arc::new(AtomicUsize::new(0)),
            Some(KeyManagementError::provider_failure_message(
                "test admin delete",
                "injected provider failure",
            )),
        ),
        references.clone(),
    );
    let key_id = KeyId::new("kms/team/key-1").unwrap_or_else(|error| panic!("key id: {error}"));

    assert!(matches!(
        manager.delete_key(&key_id).await,
        Err(KeyLifecycleError::Provider(
            KeyManagementError::ProviderFailure { .. }
        ))
    ));
    assert!(!references.is_deletion_pending());
}

struct TestLifecycleProvider {
    revoked: bool,
    audit_operation: &'static str,
    restored_id: Option<KeyId>,
}

impl KeyAdministrationProvider for TestLifecycleProvider {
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
                revoked: self.revoked,
            })
        })
    }

    fn delete_key<'a>(
        &'a self,
        _key_id: &'a KeyId,
        _guard: &'a DeletionGuard,
    ) -> ProviderFuture<'a, ()> {
        Box::pin(async { Err(KeyManagementError::UnsupportedOperation) })
    }
}

impl KeyAuditProvider for TestLifecycleProvider {
    fn audit_events<'a>(&'a self, key_id: &'a KeyId) -> ProviderFuture<'a, Vec<KeyAuditEvent>> {
        Box::pin(async move {
            Ok(vec![KeyAuditEvent {
                key_id: key_id.clone(),
                operation: self.audit_operation.to_owned(),
                actor: "test".to_owned(),
                occurred_at_unix_seconds: 1,
                succeeded: true,
            }])
        })
    }
}

impl KeyRecoveryProvider for TestLifecycleProvider {
    fn backup_key<'a>(&'a self, _key_id: &'a KeyId) -> ProviderFuture<'a, KeyBackup> {
        Box::pin(async { KeyBackup::from_wrapped_bytes(vec![0xA5; 16]) })
    }

    fn restore_key<'a>(
        &'a self,
        key_id: &'a KeyId,
        _backup: &'a KeyBackup,
    ) -> ProviderFuture<'a, KeyMetadata> {
        Box::pin(async move {
            Ok(KeyMetadata {
                id: self.restored_id.clone().unwrap_or_else(|| key_id.clone()),
                version: "3".into(),
                algorithm: "KMS-managed".into(),
                revoked: false,
            })
        })
    }
}

fn lifecycle_provider(
    revoked: bool,
    audit_operation: &'static str,
    restored_id: Option<KeyId>,
) -> TestLifecycleProvider {
    TestLifecycleProvider {
        revoked,
        audit_operation,
        restored_id,
    }
}

#[tokio::test]
async fn rotation_and_revocation_require_provider_confirmation() {
    let key_id = KeyId::new("kms/team/key-1").unwrap_or_else(|error| panic!("key id: {error}"));
    let references = TestKeyReferences::new(false);

    let manager = KeyLifecycleManager::new(
        lifecycle_provider(false, REVOKE_AUDIT_OPERATION, None),
        references.clone(),
    );
    assert_eq!(
        manager
            .rotate_key(&key_id)
            .await
            .unwrap_or_else(|error| panic!("rotate: {error}"))
            .version,
        "2"
    );
    assert!(matches!(
        manager.revoke_key(&key_id).await,
        Err(KeyLifecycleError::RevocationNotConfirmed)
    ));

    let manager = KeyLifecycleManager::new(
        lifecycle_provider(true, REVOKE_AUDIT_OPERATION, None),
        references,
    );
    assert!(
        manager
            .audited_revoke_key(&key_id)
            .await
            .unwrap_or_else(|error| panic!("audited revoke: {error}"))
            .revoked
    );
}

#[tokio::test]
async fn revocation_requires_a_matching_audit_event() {
    let key_id = KeyId::new("kms/team/key-1").unwrap_or_else(|error| panic!("key id: {error}"));
    let manager = KeyLifecycleManager::new(
        lifecycle_provider(true, "delete", None),
        TestKeyReferences::new(false),
    );
    assert!(matches!(
        manager.audited_revoke_key(&key_id).await,
        Err(KeyLifecycleError::RevocationAuditMissing)
    ));
}

#[tokio::test]
async fn backup_and_restore_preserve_the_key_identity() {
    let key_id = KeyId::new("kms/team/key-1").unwrap_or_else(|error| panic!("key id: {error}"));
    let manager = KeyLifecycleManager::new(
        lifecycle_provider(true, REVOKE_AUDIT_OPERATION, None),
        TestKeyReferences::new(false),
    );
    let backup = manager
        .backup_key(&key_id)
        .await
        .unwrap_or_else(|error| panic!("backup: {error}"));
    assert!(!backup.as_bytes().is_empty());
    assert_eq!(
        manager
            .restore_key(&key_id, &backup)
            .await
            .unwrap_or_else(|error| panic!("restore: {error}"))
            .id,
        key_id
    );

    let wrong_id = KeyId::new("kms/team/key-2").unwrap_or_else(|error| panic!("key id: {error}"));
    let manager = KeyLifecycleManager::new(
        lifecycle_provider(true, REVOKE_AUDIT_OPERATION, Some(wrong_id)),
        TestKeyReferences::new(false),
    );
    assert!(matches!(
        manager.restore_key(&key_id, &backup).await,
        Err(KeyLifecycleError::ProviderMetadataMismatch)
    ));
}
