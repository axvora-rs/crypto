use super::{MigrationError, MigrationFuture, report::MigrationCheckpoint};
use crate::Cleartext;
use std::fmt;

#[derive(Clone, Eq, PartialEq)]
pub struct StoredRecord {
    pub(crate) id: String,
    pub(crate) policy_version: String,
    pub(crate) ciphertext: Vec<u8>,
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
