//! Durable references and deletion fences for key-management providers.
//!
//! Each backend serializes reference mutations and key deletion through a
//! per-key state row. Dropping a deletion lease leaves its `pending` state in
//! the database; only a confirmed provider outcome may release or complete it.

use axvora_db::{DatabaseHandle, DatabaseIdentity, DatabaseTransaction};

#[cfg(feature = "key-reference-postgres")]
use axvora_db::postgres::PostgresDatabase;
#[cfg(feature = "key-reference-sqlite")]
use axvora_db::sqlite::SqliteDatabase;
use sqlx::Pool;
#[cfg(feature = "key-reference-postgres")]
use sqlx::Postgres;
#[cfg(feature = "key-reference-sqlite")]
use sqlx::Sqlite;

use crate::{
    DeletionLeaseResult, KeyDeletionLease, KeyExistenceConfirmation, KeyId, KeyManagementError,
    KeyReferenceStore, ProviderFuture,
};

pub(super) const MAX_REFERENCE_BYTES: usize = 512;

#[derive(Clone)]
pub(super) enum StoreBackend {
    #[cfg(feature = "key-reference-sqlite")]
    Sqlite(Pool<Sqlite>),
    #[cfg(feature = "key-reference-postgres")]
    Postgres(Pool<Postgres>),
}

/// Durable key-reference storage using an enabled native AXVORA SQL provider.
#[derive(Clone)]
pub struct KeyReferenceStoreAdapter {
    backend: StoreBackend,
    // Keep the originating engine allocation alive so its opaque identity
    // cannot be reused while this adapter still accepts transactions.
    _database: DatabaseHandle,
    database_identity: DatabaseIdentity,
}

impl KeyReferenceStoreAdapter {
    /// Creates a store from a database handle connected with an enabled SQL
    /// provider feature. The pool remains owned by the application database
    /// handle; this store keeps a clone for its own operations.
    pub fn from_database(database: &DatabaseHandle) -> Result<Self, KeyManagementError> {
        #[cfg(feature = "key-reference-sqlite")]
        if let Some(sqlite) = database
            .engine()
            .native_handle()
            .downcast_ref::<SqliteDatabase>()
        {
            return Ok(Self {
                backend: StoreBackend::Sqlite(sqlite.pool().clone()),
                _database: database.clone(),
                database_identity: database.identity(),
            });
        }

        #[cfg(feature = "key-reference-postgres")]
        if let Some(postgres) = database
            .engine()
            .native_handle()
            .downcast_ref::<PostgresDatabase>()
        {
            return Ok(Self {
                backend: StoreBackend::Postgres(postgres.pool().clone()),
                _database: database.clone(),
                database_identity: database.identity(),
            });
        }

        Err(KeyManagementError::InvalidProviderConfiguration)
    }

    /// Creates the durable schema if it does not already exist. Existing
    /// tables and rows are never dropped or rewritten.
    pub async fn migrate(&self) -> Result<(), KeyManagementError> {
        match &self.backend {
            #[cfg(feature = "key-reference-sqlite")]
            StoreBackend::Sqlite(pool) => migrate_sqlite(pool).await,
            #[cfg(feature = "key-reference-postgres")]
            StoreBackend::Postgres(pool) => migrate_postgres(pool).await,
        }
    }

    /// Registers a ciphertext reference using the caller's existing AXVORA
    /// Data transaction. Commit the reference together with the ciphertext.
    /// A reference identifier is globally bound to one key.
    pub async fn register_reference(
        &self,
        transaction: &mut dyn DatabaseTransaction,
        key_id: &KeyId,
        reference_id: &str,
    ) -> Result<(), KeyManagementError> {
        self.validate_transaction(transaction)?;
        validate_reference_id(reference_id)?;
        match &self.backend {
            #[cfg(feature = "key-reference-sqlite")]
            StoreBackend::Sqlite(_) if transaction.provider_id() == "sqlite" => {
                register_sqlite_connection(
                    sqlite_connection(transaction)?,
                    key_id.as_str(),
                    reference_id,
                )
                .await
            }
            #[cfg(feature = "key-reference-postgres")]
            StoreBackend::Postgres(_) if transaction.provider_id() == "postgres" => {
                register_postgres_connection(
                    postgres_connection(transaction)?,
                    key_id.as_str(),
                    reference_id,
                )
                .await
            }
            _ => Err(KeyManagementError::InvalidProviderConfiguration),
        }
    }

    /// Removes a ciphertext reference using the same transaction that retires
    /// the ciphertext. This prevents a live object from losing its key fence.
    pub async fn remove_reference(
        &self,
        transaction: &mut dyn DatabaseTransaction,
        key_id: &KeyId,
        reference_id: &str,
    ) -> Result<(), KeyManagementError> {
        self.validate_transaction(transaction)?;
        validate_reference_id(reference_id)?;
        match &self.backend {
            #[cfg(feature = "key-reference-sqlite")]
            StoreBackend::Sqlite(_) if transaction.provider_id() == "sqlite" => {
                remove_sqlite_connection(
                    sqlite_connection(transaction)?,
                    key_id.as_str(),
                    reference_id,
                )
                .await
            }
            #[cfg(feature = "key-reference-postgres")]
            StoreBackend::Postgres(_) if transaction.provider_id() == "postgres" => {
                remove_postgres_connection(
                    postgres_connection(transaction)?,
                    key_id.as_str(),
                    reference_id,
                )
                .await
            }
            _ => Err(KeyManagementError::InvalidProviderConfiguration),
        }
    }

    /// Atomically changes which key protects an existing ciphertext
    /// reference. Both key states are locked in stable order so concurrent
    /// deletion or reassignment cannot split the reference update.
    pub async fn reassign_reference(
        &self,
        transaction: &mut dyn DatabaseTransaction,
        old_key_id: &KeyId,
        new_key_id: &KeyId,
        reference_id: &str,
    ) -> Result<(), KeyManagementError> {
        self.validate_transaction(transaction)?;
        validate_reference_id(reference_id)?;
        match &self.backend {
            #[cfg(feature = "key-reference-sqlite")]
            StoreBackend::Sqlite(_) if transaction.provider_id() == "sqlite" => {
                reassign_sqlite_connection(
                    sqlite_connection(transaction)?,
                    old_key_id.as_str(),
                    new_key_id.as_str(),
                    reference_id,
                )
                .await
            }
            #[cfg(feature = "key-reference-postgres")]
            StoreBackend::Postgres(_) if transaction.provider_id() == "postgres" => {
                reassign_postgres_connection(
                    postgres_connection(transaction)?,
                    old_key_id.as_str(),
                    new_key_id.as_str(),
                    reference_id,
                )
                .await
            }
            _ => Err(KeyManagementError::InvalidProviderConfiguration),
        }
    }

    fn validate_transaction(
        &self,
        transaction: &dyn DatabaseTransaction,
    ) -> Result<(), KeyManagementError> {
        if transaction.database_identity() != Some(self.database_identity) {
            return Err(KeyManagementError::InvalidProviderConfiguration);
        }
        Ok(())
    }
}

impl KeyReferenceStore for KeyReferenceStoreAdapter {
    fn acquire_deletion_lease<'a>(
        &'a self,
        key_id: &'a KeyId,
    ) -> ProviderFuture<'a, DeletionLeaseResult> {
        Box::pin(async move {
            let acquired = match &self.backend {
                #[cfg(feature = "key-reference-sqlite")]
                StoreBackend::Sqlite(pool) => acquire_sqlite(pool, key_id.as_str()).await?,
                #[cfg(feature = "key-reference-postgres")]
                StoreBackend::Postgres(pool) => acquire_postgres(pool, key_id.as_str()).await?,
            };
            Ok(match acquired {
                AcquireResult::Acquired => {
                    DeletionLeaseResult::Acquired(Box::new(DurableDeletionLease {
                        backend: self.backend.clone(),
                        key_id: key_id.as_str().to_owned(),
                    }))
                }
                AcquireResult::Referenced => DeletionLeaseResult::KeyReferenced,
                AcquireResult::Pending => DeletionLeaseResult::DeletionPending,
            })
        })
    }

    fn reconcile_key_state<'a>(
        &'a self,
        confirmation: KeyExistenceConfirmation,
    ) -> ProviderFuture<'a, ()> {
        Box::pin(async move {
            match &self.backend {
                #[cfg(feature = "key-reference-sqlite")]
                StoreBackend::Sqlite(pool) => {
                    reconcile_sqlite(pool, confirmation.key_id().as_str(), confirmation.exists())
                        .await
                }
                #[cfg(feature = "key-reference-postgres")]
                StoreBackend::Postgres(pool) => {
                    reconcile_postgres(pool, confirmation.key_id().as_str(), confirmation.exists())
                        .await
                }
            }
        })
    }
}

struct DurableDeletionLease {
    backend: StoreBackend,
    key_id: String,
}

impl KeyDeletionLease for DurableDeletionLease {
    fn release_without_deletion(self: Box<Self>) -> ProviderFuture<'static, ()> {
        let Self { backend, key_id } = *self;
        Box::pin(async move { finish_lease(&backend, &key_id, LeaseFinish::Release).await })
    }

    fn mark_deleted(self: Box<Self>) -> ProviderFuture<'static, ()> {
        let Self { backend, key_id } = *self;
        Box::pin(async move { finish_lease(&backend, &key_id, LeaseFinish::Deleted).await })
    }
}

pub(super) enum AcquireResult {
    Acquired,
    Referenced,
    Pending,
}

pub(super) enum LeaseFinish {
    Release,
    Deleted,
}

async fn finish_lease(
    backend: &StoreBackend,
    key_id: &str,
    finish: LeaseFinish,
) -> Result<(), KeyManagementError> {
    match backend {
        #[cfg(feature = "key-reference-sqlite")]
        StoreBackend::Sqlite(pool) => finish_sqlite(pool, key_id, finish).await,
        #[cfg(feature = "key-reference-postgres")]
        StoreBackend::Postgres(pool) => finish_postgres(pool, key_id, finish).await,
    }
}

fn validate_reference_id(reference_id: &str) -> Result<(), KeyManagementError> {
    if reference_id.is_empty()
        || reference_id.len() > MAX_REFERENCE_BYTES
        || reference_id.chars().any(char::is_control)
    {
        return Err(KeyManagementError::InvalidKeyReference);
    }
    Ok(())
}

#[cfg(any(feature = "key-reference-sqlite", feature = "key-reference-postgres"))]
pub(super) fn store_failure<T>(result: Result<T, sqlx::Error>) -> Result<T, KeyManagementError> {
    result.map_err(|error| KeyManagementError::KeyReferenceStoreFailure {
        operation: "key reference store",
        source: std::sync::Arc::new(error),
    })
}

/// Store failure for a state conflict detected by the adapter itself, where
/// no driver error exists to preserve.
#[cfg(any(feature = "key-reference-sqlite", feature = "key-reference-postgres"))]
pub(super) fn store_failure_message(
    operation: &'static str,
    message: &'static str,
) -> KeyManagementError {
    KeyManagementError::KeyReferenceStoreFailure {
        operation,
        source: std::sync::Arc::new(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            message,
        )),
    }
}

#[cfg(feature = "key-reference-postgres")]
mod postgres_backend;
#[cfg(feature = "key-reference-sqlite")]
mod sqlite_backend;

#[cfg(feature = "key-reference-postgres")]
use postgres_backend::*;
#[cfg(feature = "key-reference-sqlite")]
use sqlite_backend::*;
