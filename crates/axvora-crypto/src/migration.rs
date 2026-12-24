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

use std::{future::Future, pin::Pin};

use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

const MIGRATION_CHECKPOINT_FORMAT_VERSION: u16 = 1;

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
    #[error("checkpoint format version is not supported")]
    UnsupportedCheckpointVersion,
    #[error("re-encrypted record failed integrity verification")]
    IntegrityFailure,
    #[error("ciphertext could not be decrypted")]
    DecryptionFailed,
    #[error("ciphertext could not be encrypted")]
    EncryptionFailed,
}

/// A stored ciphertext record and the policy version that produced it.
mod record;
mod report;

#[cfg(feature = "envelope-age")]
mod envelope;

#[cfg(feature = "envelope-age")]
pub use envelope::EnvelopeMigrationCipher;

pub use record::{MigrationCipher, MigrationRecordStore, StoredRecord, SwapOutcome};
pub use report::{
    MigrationCheckpoint, MigrationPlan, MigrationPolicy, MigrationReport, RollbackGuidance,
};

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
            pending.push((record.id.clone(), record.policy_version.clone()));
        }
        Ok(MigrationPlan {
            active_version: self.policy.active_version.clone(),
            readable_versions: self.policy.readable_versions.clone(),
            pending,
        })
    }

    /// Runs or resumes one bounded migration batch.
    pub async fn run(&self) -> Result<MigrationReport, MigrationError> {
        let mut checkpoint = self.prepare_checkpoint().await?;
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
                return self.finish_empty_batch(&mut checkpoint).await;
            }
            for id in ids {
                let record = self
                    .store
                    .load(&id)
                    .await?
                    .ok_or(MigrationError::RecordMissing)?;
                self.migrate_loaded_record(&record, &mut checkpoint).await?;
                checkpoint.last_record = Some(id);
                self.store.save_checkpoint(&checkpoint).await?;
            }
        }
    }

    /// Loads, upgrades, and normalizes the durable checkpoint for a run.
    async fn prepare_checkpoint(&self) -> Result<MigrationCheckpoint, MigrationError> {
        let mut checkpoint = match self.store.load_checkpoint().await? {
            Some(checkpoint) => {
                if checkpoint.active_version != self.policy.active_version {
                    return Err(MigrationError::CheckpointPolicyMismatch);
                }
                checkpoint
            }
            None => MigrationCheckpoint::new(self.policy.active_version.clone()),
        };
        if checkpoint.format_version > MIGRATION_CHECKPOINT_FORMAT_VERSION {
            return Err(MigrationError::UnsupportedCheckpointVersion);
        }
        if checkpoint.format_version == 0 {
            // Older checkpoint formats could record CAS conflicts and still
            // mark the scan complete. Revisit the keyspace before trusting it.
            if checkpoint.conflicts > 0 {
                checkpoint.completed = false;
                checkpoint.last_record = None;
                checkpoint.retry_conflicts = true;
            }
            checkpoint.format_version = MIGRATION_CHECKPOINT_FORMAT_VERSION;
            self.store.save_checkpoint(&checkpoint).await?;
        }
        if checkpoint.completed && checkpoint.retry_conflicts {
            // A pending retry takes precedence over a stale completion marker.
            checkpoint.completed = false;
        }
        if checkpoint.completed {
            return Ok(checkpoint);
        }
        if checkpoint.retry_conflicts {
            // Restart the ordered scan so records skipped after a previous
            // conflict are reconsidered, including conflicts resolved by a
            // concurrent writer since the last run.
            checkpoint.last_record = None;
            checkpoint.retry_conflicts = false;
            self.store.save_checkpoint(&checkpoint).await?;
        }
        Ok(checkpoint)
    }

    async fn finish_empty_batch(
        &self,
        checkpoint: &mut MigrationCheckpoint,
    ) -> Result<MigrationReport, MigrationError> {
        if checkpoint.retry_conflicts {
            // A conflict means at least one legacy record remains unverified.
            // Keep the migration incomplete and arrange for the next
            // invocation to scan the entire keyspace.
            checkpoint.last_record = None;
            self.store.save_checkpoint(checkpoint).await?;
            return Ok(MigrationReport {
                checkpoint: checkpoint.clone(),
            });
        }
        checkpoint.completed = true;
        self.store.save_checkpoint(checkpoint).await?;
        Ok(MigrationReport {
            checkpoint: checkpoint.clone(),
        })
    }

    async fn migrate_loaded_record(
        &self,
        record: &StoredRecord,
        checkpoint: &mut MigrationCheckpoint,
    ) -> Result<(), MigrationError> {
        if record.policy_version == self.policy.active_version {
            checkpoint.skipped += 1;
            return Ok(());
        }
        if !self.policy.allows_legacy_read(&record.policy_version) {
            // Fail closed without touching the record or advancing the
            // checkpoint past it.
            return Err(MigrationError::LegacyReadNotAuthorized);
        }
        let plaintext = self.cipher.decrypt(&record.ciphertext).await?;
        let digest = plaintext.with_bytes(sha256);
        let plaintext = Zeroizing::new(plaintext.with_bytes(|bytes| bytes.to_vec()));
        let reencrypted = self.cipher.encrypt(plaintext.as_slice()).await?;
        let verified = self.cipher.decrypt(&reencrypted).await?;
        if !verified.with_bytes(|bytes| sha256(bytes) == digest) {
            return Err(MigrationError::IntegrityFailure);
        }
        let replacement = StoredRecord::new(&record.id, &self.policy.active_version, reencrypted)?;
        match self.store.compare_and_swap(record, &replacement).await? {
            SwapOutcome::Replaced => checkpoint.migrated += 1,
            SwapOutcome::Conflict => {
                checkpoint.conflicts += 1;
                checkpoint.retry_conflicts = true;
            }
        }
        Ok(())
    }
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

#[cfg(test)]
#[path = "migration_tests.rs"]
mod tests;
