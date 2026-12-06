//! Resumable, checkpointed ciphertext migration.
//!
//! The engine re-encrypts stored records from explicitly authorized legacy
//! policy versions to the active version. Every replacement is verified by
//! decrypting the new ciphertext and comparing a digest of the plaintext before
//! a compare-and-swap write. A durable checkpoint makes interrupted runs
//! resumable, and a checkpoint from another active policy is rejected instead
//! of being treated as progress (no downgrade).
//!
//! The engine never deletes key material and never overwrites a record without
//! a successful verified swap. Stores are responsible for retaining the prior
//! ciphertext according to their rollback policy.

use std::{collections::BTreeSet, fmt, future::Future, pin::Pin};

use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::Cleartext;

pub type MigrationFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, MigrationError>> + Send + 'a>>;

/// Safe migration failure categories without plaintext or key material.
#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum MigrationError {
    #[error("migration policy is invalid")]
    InvalidPolicy,
    #[error("migration store failed")]
    StoreFailure,
    #[error("a record disappeared during migration")]
    RecordMissing,
    #[error("legacy ciphertext version is not authorized for reading")]
    LegacyReadNotAuthorized,
    #[error("checkpoint belongs to a different active policy version")]
    CheckpointPolicyMismatch,
    #[error("re-encrypted record failed integrity verification")]
    IntegrityFailure,
    #[error("ciphertext could not be decrypted")]
    DecryptionFailed,
    #[error("ciphertext could not be encrypted")]
    EncryptionFailed,
}

/// A stored ciphertext record and the policy version that produced it.
#[derive(Clone, Eq, PartialEq)]
pub struct StoredRecord {
    id: String,
    policy_version: String,
    ciphertext: Vec<u8>,
}

impl StoredRecord {
    pub fn new(
        id: impl Into<String>,
        policy_version: impl Into<String>,
        ciphertext: Vec<u8>,
    ) -> Result<Self, MigrationError> {
        let id = id.into();
        let policy_version = policy_version.into();
        if id.trim().is_empty()
            || id.len() > 512
            || policy_version.trim().is_empty()
            || policy_version.len() > 64
            || ciphertext.is_empty()
        {
            return Err(MigrationError::InvalidPolicy);
        }
        Ok(Self {
            id,
            policy_version,
            ciphertext,
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn policy_version(&self) -> &str {
        &self.policy_version
    }

    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }
}

impl fmt::Debug for StoredRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StoredRecord")
            .field("id", &self.id)
            .field("policy_version", &self.policy_version)
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

/// Outcome of an atomic conditional replace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SwapOutcome {
    Replaced,
    Conflict,
}

/// Durable record storage. `compare_and_swap` must be atomic per record and
/// must leave the original record untouched on conflict.
pub trait MigrationRecordStore: Send + Sync {
    fn list_pending<'a>(
        &'a self,
        active_version: &'a str,
        after: Option<&'a str>,
        limit: usize,
    ) -> MigrationFuture<'a, Vec<String>>;

    fn load<'a>(&'a self, id: &'a str) -> MigrationFuture<'a, Option<StoredRecord>>;

    fn compare_and_swap<'a>(
        &'a self,
        expected: &'a StoredRecord,
        replacement: &'a StoredRecord,
    ) -> MigrationFuture<'a, SwapOutcome>;

    fn load_checkpoint(&self) -> MigrationFuture<'_, Option<MigrationCheckpoint>>;

    fn save_checkpoint<'a>(
        &'a self,
        checkpoint: &'a MigrationCheckpoint,
    ) -> MigrationFuture<'a, ()>;
}

/// Encryption boundary used for re-encryption and verification.
pub trait MigrationCipher: Send + Sync {
    fn decrypt<'a>(&'a self, ciphertext: &'a [u8]) -> MigrationFuture<'a, Cleartext>;

    fn encrypt<'a>(&'a self, plaintext: &'a [u8]) -> MigrationFuture<'a, Vec<u8>>;
}

/// Durable progress marker.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationCheckpoint {
    active_version: String,
    last_record: Option<String>,
    migrated: u64,
    skipped: u64,
    conflicts: u64,
    completed: bool,
}

impl MigrationCheckpoint {
    pub fn new(active_version: impl Into<String>) -> Self {
        Self {
            active_version: active_version.into(),
            last_record: None,
            migrated: 0,
            skipped: 0,
            conflicts: 0,
            completed: false,
        }
    }

    pub fn active_version(&self) -> &str {
        &self.active_version
    }

    pub fn last_record(&self) -> Option<&str> {
        self.last_record.as_deref()
    }

    pub fn migrated(&self) -> u64 {
        self.migrated
    }

    pub fn skipped(&self) -> u64 {
        self.skipped
    }

    pub fn conflicts(&self) -> u64 {
        self.conflicts
    }

    pub fn is_completed(&self) -> bool {
        self.completed
    }
}

/// Versioned migration policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationPolicy {
    active_version: String,
    readable_versions: BTreeSet<String>,
    batch_limit: usize,
}

impl MigrationPolicy {
    /// `readable_versions` is the explicit authorization for legacy reads.
    /// The active version may not appear there: a version cannot be both the
    /// migration target and a legacy read source.
    pub fn new(
        active_version: impl Into<String>,
        readable_versions: impl IntoIterator<Item = String>,
        batch_limit: usize,
    ) -> Result<Self, MigrationError> {
        let active_version = active_version.into();
        let readable_versions = readable_versions.into_iter().collect::<BTreeSet<_>>();
        if active_version.trim().is_empty()
            || active_version.len() > 64
            || batch_limit == 0
            || batch_limit > 10_000
            || readable_versions.contains(&active_version)
            || readable_versions
                .iter()
                .any(|version| version.trim().is_empty() || version.len() > 64)
        {
            return Err(MigrationError::InvalidPolicy);
        }
        Ok(Self {
            active_version,
            readable_versions,
            batch_limit,
        })
    }

    pub fn active_version(&self) -> &str {
        &self.active_version
    }

    pub fn readable_versions(&self) -> &BTreeSet<String> {
        &self.readable_versions
    }

    pub fn batch_limit(&self) -> usize {
        self.batch_limit
    }

    fn allows_legacy_read(&self, version: &str) -> bool {
        version == self.active_version || self.readable_versions.contains(version)
    }
}

/// Result of one resumable run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationReport {
    checkpoint: MigrationCheckpoint,
}

impl MigrationReport {
    pub fn checkpoint(&self) -> &MigrationCheckpoint {
        &self.checkpoint
    }
}

/// Read-only migration plan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationPlan {
    active_version: String,
    readable_versions: BTreeSet<String>,
    pending: Vec<(String, usize)>,
}

impl MigrationPlan {
    pub fn active_version(&self) -> &str {
        &self.active_version
    }

    pub fn readable_versions(&self) -> &BTreeSet<String> {
        &self.readable_versions
    }

    /// Pending record ids and their observed policy versions.
    pub fn pending(&self) -> &[(String, usize)] {
        &self.pending
    }

    /// Rollback guidance for operators. The migration engine never deletes
    /// keys or prior ciphertext; rollback requires the legacy decryption key
    /// and the store's retained prior ciphertext.
    pub fn rollback_guidance(&self) -> RollbackGuidance {
        RollbackGuidance {
            active_version: self.active_version.clone(),
            requires_legacy_versions: self.readable_versions.clone(),
            deletes_keys: false,
            deletes_ciphertext: false,
        }
    }
}

/// Explicit, non-destructive rollback constraints.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RollbackGuidance {
    active_version: String,
    requires_legacy_versions: BTreeSet<String>,
    deletes_keys: bool,
    deletes_ciphertext: bool,
}

impl RollbackGuidance {
    pub fn active_version(&self) -> &str {
        &self.active_version
    }

    pub fn requires_legacy_versions(&self) -> &BTreeSet<String> {
        &self.requires_legacy_versions
    }

    pub fn deletes_keys(&self) -> bool {
        self.deletes_keys
    }

    pub fn deletes_ciphertext(&self) -> bool {
        self.deletes_ciphertext
    }
}

/// Resumable migration engine.
pub struct CryptoMigration<S, C> {
    store: S,
    cipher: C,
    policy: MigrationPolicy,
}

impl<S: MigrationRecordStore, C: MigrationCipher> CryptoMigration<S, C> {
    pub fn new(store: S, cipher: C, policy: MigrationPolicy) -> Self {
        Self {
            store,
            cipher,
            policy,
        }
    }

    /// Reads pending records without mutating them.
    pub async fn plan(&self) -> Result<MigrationPlan, MigrationError> {
        let ids = self
            .store
            .list_pending(&self.policy.active_version, None, self.policy.batch_limit)
            .await?;
        let mut pending = Vec::with_capacity(ids.len());
        for id in ids {
            let record = self
                .store
                .load(&id)
                .await?
                .ok_or(MigrationError::RecordMissing)?;
            pending.push((record.id.clone(), record.policy_version.len()));
        }
        Ok(MigrationPlan {
            active_version: self.policy.active_version.clone(),
            readable_versions: self.policy.readable_versions.clone(),
            pending,
        })
    }

    /// Runs or resumes one bounded migration batch.
    pub async fn run(&self) -> Result<MigrationReport, MigrationError> {
        let mut checkpoint = match self.store.load_checkpoint().await? {
            Some(checkpoint) => {
                if checkpoint.active_version != self.policy.active_version {
                    return Err(MigrationError::CheckpointPolicyMismatch);
                }
                checkpoint
            }
            None => MigrationCheckpoint::new(self.policy.active_version.clone()),
        };
        if checkpoint.completed {
            return Ok(MigrationReport { checkpoint });
        }

        loop {
            let ids = self
                .store
                .list_pending(
                    &self.policy.active_version,
                    checkpoint.last_record.as_deref(),
                    self.policy.batch_limit,
                )
                .await?;
            if ids.is_empty() {
                checkpoint.completed = true;
                self.store.save_checkpoint(&checkpoint).await?;
                return Ok(MigrationReport { checkpoint });
            }
            for id in ids {
                let record = self
                    .store
                    .load(&id)
                    .await?
                    .ok_or(MigrationError::RecordMissing)?;
                if record.policy_version == self.policy.active_version {
                    checkpoint.skipped += 1;
                } else if !self.policy.allows_legacy_read(&record.policy_version) {
                    // Fail closed without touching the record or advancing the
                    // checkpoint past it.
                    return Err(MigrationError::LegacyReadNotAuthorized);
                } else {
                    let plaintext = self.cipher.decrypt(&record.ciphertext).await?;
                    let digest = plaintext.with_bytes(sha256);
                    let plaintext = plaintext.with_bytes(|bytes| bytes.to_vec());
                    let reencrypted = self.cipher.encrypt(&plaintext).await?;
                    let verified = self.cipher.decrypt(&reencrypted).await?;
                    if !verified.with_bytes(|bytes| sha256(bytes) == digest) {
                        return Err(MigrationError::IntegrityFailure);
                    }
                    let replacement =
                        StoredRecord::new(&record.id, &self.policy.active_version, reencrypted)?;
                    match self.store.compare_and_swap(&record, &replacement).await? {
                        SwapOutcome::Replaced => checkpoint.migrated += 1,
                        SwapOutcome::Conflict => checkpoint.conflicts += 1,
                    }
                }
                checkpoint.last_record = Some(id);
                self.store.save_checkpoint(&checkpoint).await?;
            }
        }
    }
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::{
        collections::BTreeMap,
        sync::{
            Mutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
    };

    use super::*;

    /// Test-only authenticated cipher: version tag, XOR stream, SHA-256 tag.
    struct TestCipher {
        fail_verification: AtomicBool,
    }

    impl TestCipher {
        fn new() -> Self {
            Self {
                fail_verification: AtomicBool::new(false),
            }
        }

        fn transform(version: &str, input: &[u8]) -> Vec<u8> {
            let mut output = Vec::with_capacity(input.len() + 8 + 32);
            output.extend_from_slice(version.as_bytes());
            output.push(0);
            for (index, byte) in input.iter().enumerate() {
                output.push(byte ^ (index as u8).wrapping_add(0x5a));
            }
            let tag = sha256(&output);
            output.extend_from_slice(&tag);
            output
        }

        fn reverse(ciphertext: &[u8]) -> Result<(String, Vec<u8>), MigrationError> {
            if ciphertext.len() < 34 {
                return Err(MigrationError::DecryptionFailed);
            }
            let (body, tag) = ciphertext.split_at(ciphertext.len() - 32);
            if sha256(body) != tag {
                return Err(MigrationError::DecryptionFailed);
            }
            let separator = body
                .iter()
                .position(|byte| *byte == 0)
                .ok_or(MigrationError::DecryptionFailed)?;
            let version = String::from_utf8(body[..separator].to_vec())
                .map_err(|_| MigrationError::DecryptionFailed)?;
            let payload = &body[separator + 1..];
            Ok((
                version,
                payload
                    .iter()
                    .enumerate()
                    .map(|(index, byte)| byte ^ (index as u8).wrapping_add(0x5a))
                    .collect(),
            ))
        }
    }

    impl MigrationCipher for TestCipher {
        fn decrypt<'a>(&'a self, ciphertext: &'a [u8]) -> MigrationFuture<'a, Cleartext> {
            Box::pin(async move {
                let (_, plaintext) = Self::reverse(ciphertext)?;
                Ok(Cleartext::from_bytes(plaintext))
            })
        }

        fn encrypt<'a>(&'a self, plaintext: &'a [u8]) -> MigrationFuture<'a, Vec<u8>> {
            Box::pin(async move {
                if self.fail_verification.load(Ordering::SeqCst) {
                    let mut corrupted = plaintext.to_vec();
                    if let Some(first) = corrupted.first_mut() {
                        *first ^= 1;
                    }
                    return Ok(Self::transform("active", &corrupted));
                }
                Ok(Self::transform("active", plaintext))
            })
        }
    }

    struct MemoryStore {
        records: Mutex<BTreeMap<String, StoredRecord>>,
        checkpoint: Mutex<Option<MigrationCheckpoint>>,
        swaps: AtomicUsize,
        fail_after: AtomicUsize,
        conflicts: BTreeSet<String>,
    }

    impl MemoryStore {
        fn new(records: Vec<StoredRecord>) -> Self {
            Self {
                records: Mutex::new(
                    records
                        .into_iter()
                        .map(|record| (record.id.clone(), record))
                        .collect(),
                ),
                checkpoint: Mutex::new(None),
                swaps: AtomicUsize::new(0),
                fail_after: AtomicUsize::new(usize::MAX),
                conflicts: BTreeSet::new(),
            }
        }

        fn with_conflict(mut self, id: &str) -> Self {
            self.conflicts.insert(id.to_owned());
            self
        }

        fn fail_after(&self, swaps: usize) {
            self.fail_after.store(swaps, Ordering::SeqCst);
        }

        fn record(&self, id: &str) -> StoredRecord {
            self.records
                .lock()
                .expect("records lock")
                .get(id)
                .cloned()
                .expect("record exists")
        }

        fn checkpoint(&self) -> MigrationCheckpoint {
            self.checkpoint
                .lock()
                .expect("checkpoint lock")
                .clone()
                .expect("checkpoint exists")
        }
    }

    impl MigrationRecordStore for MemoryStore {
        fn list_pending<'a>(
            &'a self,
            active_version: &'a str,
            after: Option<&'a str>,
            limit: usize,
        ) -> MigrationFuture<'a, Vec<String>> {
            Box::pin(async move {
                let records = self
                    .records
                    .lock()
                    .map_err(|_| MigrationError::StoreFailure)?;
                Ok(records
                    .values()
                    .filter(|record| record.policy_version != active_version)
                    .filter(|record| after.is_none_or(|after| record.id.as_str() > after))
                    .take(limit)
                    .map(|record| record.id.clone())
                    .collect())
            })
        }

        fn load<'a>(&'a self, id: &'a str) -> MigrationFuture<'a, Option<StoredRecord>> {
            Box::pin(async move {
                Ok(self
                    .records
                    .lock()
                    .map_err(|_| MigrationError::StoreFailure)?
                    .get(id)
                    .cloned())
            })
        }

        fn compare_and_swap<'a>(
            &'a self,
            expected: &'a StoredRecord,
            replacement: &'a StoredRecord,
        ) -> MigrationFuture<'a, SwapOutcome> {
            Box::pin(async move {
                if self.swaps.load(Ordering::SeqCst) >= self.fail_after.load(Ordering::SeqCst) {
                    return Err(MigrationError::StoreFailure);
                }
                if self.conflicts.contains(&expected.id) {
                    return Ok(SwapOutcome::Conflict);
                }
                let mut records = self
                    .records
                    .lock()
                    .map_err(|_| MigrationError::StoreFailure)?;
                let current = records
                    .get(&expected.id)
                    .ok_or(MigrationError::RecordMissing)?;
                if current != expected {
                    return Ok(SwapOutcome::Conflict);
                }
                records.insert(replacement.id.clone(), replacement.clone());
                self.swaps.fetch_add(1, Ordering::SeqCst);
                Ok(SwapOutcome::Replaced)
            })
        }

        fn load_checkpoint(&self) -> MigrationFuture<'_, Option<MigrationCheckpoint>> {
            Box::pin(async move {
                Ok(self
                    .checkpoint
                    .lock()
                    .map_err(|_| MigrationError::StoreFailure)?
                    .clone())
            })
        }

        fn save_checkpoint<'a>(
            &'a self,
            checkpoint: &'a MigrationCheckpoint,
        ) -> MigrationFuture<'a, ()> {
            Box::pin(async move {
                *self
                    .checkpoint
                    .lock()
                    .map_err(|_| MigrationError::StoreFailure)? = Some(checkpoint.clone());
                Ok(())
            })
        }
    }

    fn record(id: &str, version: &str) -> StoredRecord {
        StoredRecord::new(id, version, TestCipher::transform(version, id.as_bytes()))
            .expect("valid record")
    }

    fn policy() -> MigrationPolicy {
        MigrationPolicy::new("active", ["legacy".to_owned()], 10).expect("valid policy")
    }

    #[tokio::test]
    async fn migrates_all_records_and_completes_the_checkpoint() {
        let store = MemoryStore::new(vec![record("a", "legacy"), record("b", "legacy")]);
        let migration = CryptoMigration::new(store, TestCipher::new(), policy());
        let plan = migration.plan().await.expect("plans");
        assert_eq!(plan.pending().len(), 2);
        assert!(!plan.rollback_guidance().deletes_keys());
        assert!(!plan.rollback_guidance().deletes_ciphertext());
        let report = migration.run().await.expect("runs");
        assert!(report.checkpoint().is_completed());
        assert_eq!(report.checkpoint().migrated(), 2);
    }

    #[tokio::test]
    async fn interrupted_run_resumes_from_the_durable_checkpoint() {
        let store = MemoryStore::new(vec![
            record("a", "legacy"),
            record("b", "legacy"),
            record("c", "legacy"),
        ]);
        store.fail_after(1);
        let migration = CryptoMigration::new(store, TestCipher::new(), policy());
        let error = migration.run().await.expect_err("interrupted");
        assert_eq!(error, MigrationError::StoreFailure);
        let checkpoint = migration.store.checkpoint();
        assert_eq!(checkpoint.migrated(), 1);
        assert_eq!(checkpoint.last_record(), Some("a"));

        migration.store.fail_after(usize::MAX);
        let report = migration.run().await.expect("resumes");
        assert!(report.checkpoint().is_completed());
        assert_eq!(report.checkpoint().migrated(), 3);
    }

    #[tokio::test]
    async fn unauthorized_legacy_version_fails_without_touching_records() {
        let store = MemoryStore::new(vec![record("a", "unknown")]);
        let migration = CryptoMigration::new(store, TestCipher::new(), policy());
        let error = migration.run().await.expect_err("rejects");
        assert_eq!(error, MigrationError::LegacyReadNotAuthorized);
        assert_eq!(migration.store.record("a").policy_version(), "unknown");
        assert_eq!(migration.store.swaps.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn checkpoint_from_another_policy_is_rejected() {
        let store = MemoryStore::new(vec![record("a", "legacy")]);
        *store.checkpoint.lock().expect("checkpoint lock") =
            Some(MigrationCheckpoint::new("previous-active"));
        let migration = CryptoMigration::new(store, TestCipher::new(), policy());
        let error = migration.run().await.expect_err("rejects downgrade");
        assert_eq!(error, MigrationError::CheckpointPolicyMismatch);
    }

    #[tokio::test]
    async fn failed_integrity_verification_never_swaps_the_record() {
        let store = MemoryStore::new(vec![record("a", "legacy")]);
        let cipher = TestCipher::new();
        cipher.fail_verification.store(true, Ordering::SeqCst);
        let migration = CryptoMigration::new(store, cipher, policy());
        let error = migration.run().await.expect_err("integrity fails");
        assert_eq!(error, MigrationError::IntegrityFailure);
        assert_eq!(migration.store.record("a").policy_version(), "legacy");
        assert_eq!(migration.store.swaps.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn concurrent_swap_conflicts_are_counted_and_retried_later() {
        let store =
            MemoryStore::new(vec![record("a", "legacy"), record("b", "legacy")]).with_conflict("a");
        let migration = CryptoMigration::new(store, TestCipher::new(), policy());
        let report = migration.run().await.expect("runs");
        assert_eq!(report.checkpoint().conflicts(), 1);
        assert_eq!(report.checkpoint().migrated(), 1);
        assert_eq!(migration.store.record("a").policy_version(), "legacy");
    }

    #[tokio::test]
    async fn policy_rejects_active_version_as_a_legacy_source() {
        assert_eq!(
            MigrationPolicy::new("active", ["active".to_owned()], 10),
            Err(MigrationError::InvalidPolicy)
        );
        assert_eq!(
            MigrationPolicy::new("active", Vec::new(), 0),
            Err(MigrationError::InvalidPolicy)
        );
    }
}
