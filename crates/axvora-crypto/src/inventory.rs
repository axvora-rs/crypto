use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Machine-readable inventory format identifier.
pub const INVENTORY_SCHEMA: &str = "axvora.crypto-inventory/v1";

/// Assurance status distinguishes standards from support claims.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssuranceStatus {
    Standardized,
    Proposed,
    Experimental,
    Implemented,
    ProductionVerified,
}

/// Cryptographic use and every relevant hop in its deployment path.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InventoryEntry {
    pub id: String,
    pub purpose: String,
    pub algorithms: Vec<String>,
    pub protocols: Vec<String>,
    pub implementation: String,
    pub implementation_version: String,
    pub status: AssuranceStatus,
    pub components: Vec<String>,
    /// Opaque provider key identifier only. Secret or private key bytes have
    /// no field in this schema.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub migration_notes: Vec<String>,
}

/// A versioned inventory that never carries key material.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CryptoInventory {
    pub schema: String,
    pub generated_at: String,
    pub entries: Vec<InventoryEntry>,
}

impl CryptoInventory {
    pub fn new(generated_at: impl Into<String>, entries: Vec<InventoryEntry>) -> Self {
        Self {
            schema: INVENTORY_SCHEMA.to_owned(),
            generated_at: generated_at.into(),
            entries,
        }
    }

    pub fn validate(&self) -> Result<(), InventoryError> {
        if self.schema != INVENTORY_SCHEMA {
            return Err(InventoryError::UnsupportedSchema);
        }
        if self.generated_at.trim().is_empty() {
            return Err(InventoryError::MissingTimestamp);
        }
        let mut ids = BTreeSet::new();
        for entry in &self.entries {
            if entry.id.trim().is_empty()
                || entry.purpose.trim().is_empty()
                || entry.implementation.trim().is_empty()
                || entry.implementation_version.trim().is_empty()
            {
                return Err(InventoryError::IncompleteEntry);
            }
            if !ids.insert(&entry.id) {
                return Err(InventoryError::DuplicateEntry);
            }
        }
        Ok(())
    }

    pub fn to_json(&self) -> Result<String, InventoryError> {
        self.validate()?;
        serde_json::to_string_pretty(self).map_err(|error| InventoryError::Serialization {
            source: std::sync::Arc::new(error),
        })
    }
}

#[derive(Clone, Debug, Error)]
pub enum InventoryError {
    #[error("unsupported crypto inventory schema")]
    UnsupportedSchema,
    #[error("crypto inventory timestamp is required")]
    MissingTimestamp,
    #[error("crypto inventory entry is incomplete")]
    IncompleteEntry,
    #[error("crypto inventory entry identifiers must be unique")]
    DuplicateEntry,
    /// Serialization failure; the codec error stays reachable via
    /// `Error::source` instead of being replaced by a sentinel.
    #[error("crypto inventory could not be serialized")]
    Serialization {
        /// Original codec failure.
        #[source]
        source: std::sync::Arc<serde_json::Error>,
    },
}
