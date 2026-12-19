use super::{MIGRATION_CHECKPOINT_FORMAT_VERSION, MigrationError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Durable progress marker.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MigrationCheckpoint {
    #[serde(default)]
    pub(crate) format_version: u16,
    pub(crate) active_version: String,
    pub(crate) last_record: Option<String>,
    pub(crate) migrated: u64,
    pub(crate) skipped: u64,
    pub(crate) conflicts: u64,
    #[serde(default)]
    pub(crate) retry_conflicts: bool,
    pub(crate) completed: bool,
}

impl MigrationCheckpoint {
    pub fn new(active_version: impl Into<String>) -> Self {
        Self {
            format_version: MIGRATION_CHECKPOINT_FORMAT_VERSION,
            active_version: active_version.into(),
            last_record: None,
            migrated: 0,
            skipped: 0,
            conflicts: 0,
            retry_conflicts: false,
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

    /// Whether a later run must restart the scan after a compare-and-swap conflict.
    pub fn needs_conflict_retry(&self) -> bool {
        self.retry_conflicts
    }

    pub fn is_completed(&self) -> bool {
        self.completed
    }
}

/// Versioned migration policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationPolicy {
    pub(crate) active_version: String,
    pub(crate) readable_versions: BTreeSet<String>,
    pub(crate) batch_limit: usize,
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

    pub(crate) fn allows_legacy_read(&self, version: &str) -> bool {
        version == self.active_version || self.readable_versions.contains(version)
    }
}

/// Result of one resumable run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationReport {
    pub(crate) checkpoint: MigrationCheckpoint,
}

impl MigrationReport {
    pub fn checkpoint(&self) -> &MigrationCheckpoint {
        &self.checkpoint
    }
}

/// Read-only migration plan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationPlan {
    pub(crate) active_version: String,
    pub(crate) readable_versions: BTreeSet<String>,
    pub(crate) pending: Vec<(String, String)>,
}

impl MigrationPlan {
    pub fn active_version(&self) -> &str {
        &self.active_version
    }

    pub fn readable_versions(&self) -> &BTreeSet<String> {
        &self.readable_versions
    }

    /// Pending record ids and their observed policy versions.
    pub fn pending(&self) -> &[(String, String)] {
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
