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
use sqlx::Row;
#[cfg(feature = "key-reference-sqlite")]
use sqlx::Sqlite;

use crate::{
    DeletionLeaseResult, KeyDeletionLease, KeyExistenceConfirmation, KeyId, KeyManagementError,
    KeyReferenceStore, ProviderFuture,
};

const MAX_REFERENCE_BYTES: usize = 512;

#[derive(Clone)]
enum StoreBackend {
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

enum AcquireResult {
    Acquired,
    Referenced,
    Pending,
}

enum LeaseFinish {
    Release,
    Deleted,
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
fn store_failure<T>(result: Result<T, sqlx::Error>) -> Result<T, KeyManagementError> {
    result.map_err(|_| KeyManagementError::KeyReferenceStoreFailure)
}

#[cfg(feature = "key-reference-sqlite")]
async fn migrate_sqlite(pool: &Pool<Sqlite>) -> Result<(), KeyManagementError> {
    let mut transaction = store_failure(pool.begin().await)?;
    store_failure(
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS axvora_key_reference_schema (\
                version INTEGER PRIMARY KEY CHECK (version = 1)\
            )",
        )
        .execute(&mut *transaction)
        .await,
    )?;
    store_failure(
        sqlx::query(
            "INSERT INTO axvora_key_reference_schema (version) VALUES (1) ON CONFLICT DO NOTHING",
        )
        .execute(&mut *transaction)
        .await,
    )?;
    let version: i64 = store_failure(
        sqlx::query_scalar("SELECT MAX(version) FROM axvora_key_reference_schema")
            .fetch_one(&mut *transaction)
            .await,
    )?;
    if version != 1 {
        return Err(KeyManagementError::KeyReferenceSchemaMismatch);
    }
    store_failure(
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS axvora_key_reference_state (\
                key_id TEXT PRIMARY KEY NOT NULL,\
                status TEXT NOT NULL CHECK (status IN ('active', 'pending', 'deleted'))\
            )",
        )
        .execute(&mut *transaction)
        .await,
    )?;
    store_failure(
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS axvora_key_references (\
                reference_id TEXT PRIMARY KEY NOT NULL,\
                key_id TEXT NOT NULL\
            )",
        )
        .execute(&mut *transaction)
        .await,
    )?;
    store_failure(
        sqlx::query(
            "CREATE INDEX IF NOT EXISTS axvora_key_references_key_id \
             ON axvora_key_references (key_id)",
        )
        .execute(&mut *transaction)
        .await,
    )?;
    let state: Vec<sqlx::sqlite::SqliteRow> = store_failure(
        sqlx::query("PRAGMA table_info(axvora_key_reference_state)")
            .fetch_all(&mut *transaction)
            .await,
    )?;
    let references: Vec<sqlx::sqlite::SqliteRow> = store_failure(
        sqlx::query("PRAGMA table_info(axvora_key_references)")
            .fetch_all(&mut *transaction)
            .await,
    )?;
    let state_valid = state.len() == 2
        && state
            .iter()
            .any(|row| row.get::<String, _>("name") == "key_id" && row.get::<i64, _>("pk") == 1)
        && state
            .iter()
            .any(|row| row.get::<String, _>("name") == "status");
    let references_valid = references.len() == 2
        && references.iter().any(|row| {
            row.get::<String, _>("name") == "reference_id" && row.get::<i64, _>("pk") == 1
        })
        && references
            .iter()
            .any(|row| row.get::<String, _>("name") == "key_id");
    if !state_valid || !references_valid {
        return Err(KeyManagementError::KeyReferenceSchemaMismatch);
    }
    store_failure(transaction.commit().await)
}

#[cfg(feature = "key-reference-postgres")]
async fn migrate_postgres(pool: &Pool<Postgres>) -> Result<(), KeyManagementError> {
    let mut transaction = store_failure(pool.begin().await)?;
    store_failure(
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS axvora_key_reference_schema (\
                version INTEGER PRIMARY KEY CHECK (version = 1)\
            )",
        )
        .execute(&mut *transaction)
        .await,
    )?;
    store_failure(
        sqlx::query(
            "INSERT INTO axvora_key_reference_schema (version) VALUES (1) ON CONFLICT DO NOTHING",
        )
        .execute(&mut *transaction)
        .await,
    )?;
    let version: i32 = store_failure(
        sqlx::query_scalar("SELECT MAX(version) FROM axvora_key_reference_schema")
            .fetch_one(&mut *transaction)
            .await,
    )?;
    if version != 1 {
        return Err(KeyManagementError::KeyReferenceSchemaMismatch);
    }
    store_failure(
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS axvora_key_reference_state (\
                key_id TEXT PRIMARY KEY NOT NULL,\
                status TEXT NOT NULL CHECK (status IN ('active', 'pending', 'deleted'))\
            )",
        )
        .execute(&mut *transaction)
        .await,
    )?;
    store_failure(
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS axvora_key_references (\
                reference_id TEXT PRIMARY KEY NOT NULL,\
                key_id TEXT NOT NULL\
            )",
        )
        .execute(&mut *transaction)
        .await,
    )?;
    store_failure(
        sqlx::query(
            "CREATE INDEX IF NOT EXISTS axvora_key_references_key_id \
             ON axvora_key_references (key_id)",
        )
        .execute(&mut *transaction)
        .await,
    )?;
    let state_primary_key: Vec<String> = store_failure(
        sqlx::query_scalar(
            "SELECT kcu.column_name FROM information_schema.table_constraints tc \
             JOIN information_schema.key_column_usage kcu \
               ON tc.constraint_catalog = kcu.constraint_catalog \
              AND tc.constraint_schema = kcu.constraint_schema \
              AND tc.constraint_name = kcu.constraint_name \
              AND tc.table_name = kcu.table_name \
             WHERE tc.table_schema = current_schema() \
               AND tc.table_name = 'axvora_key_reference_state' \
               AND tc.constraint_type = 'PRIMARY KEY' \
             ORDER BY kcu.ordinal_position",
        )
        .fetch_all(&mut *transaction)
        .await,
    )?;
    let reference_primary_key: Vec<String> = store_failure(
        sqlx::query_scalar(
            "SELECT kcu.column_name FROM information_schema.table_constraints tc \
             JOIN information_schema.key_column_usage kcu \
               ON tc.constraint_catalog = kcu.constraint_catalog \
              AND tc.constraint_schema = kcu.constraint_schema \
              AND tc.constraint_name = kcu.constraint_name \
              AND tc.table_name = kcu.table_name \
             WHERE tc.table_schema = current_schema() \
               AND tc.table_name = 'axvora_key_references' \
               AND tc.constraint_type = 'PRIMARY KEY' \
             ORDER BY kcu.ordinal_position",
        )
        .fetch_all(&mut *transaction)
        .await,
    )?;
    if state_primary_key != ["key_id"] || reference_primary_key != ["reference_id"] {
        return Err(KeyManagementError::KeyReferenceSchemaMismatch);
    }
    store_failure(transaction.commit().await)
}

#[cfg(feature = "key-reference-sqlite")]
async fn lock_sqlite_key(
    transaction: &mut sqlx::Transaction<'_, Sqlite>,
    key_id: &str,
) -> Result<String, KeyManagementError> {
    store_failure(
        sqlx::query(
            "INSERT INTO axvora_key_reference_state (key_id, status) VALUES (?1, 'active') \
             ON CONFLICT (key_id) DO NOTHING",
        )
        .bind(key_id)
        .execute(&mut **transaction)
        .await,
    )?;
    store_failure(
        sqlx::query_scalar("SELECT status FROM axvora_key_reference_state WHERE key_id = ?1")
            .bind(key_id)
            .fetch_one(&mut **transaction)
            .await,
    )
}

#[cfg(feature = "key-reference-postgres")]
async fn lock_postgres_key(
    transaction: &mut sqlx::Transaction<'_, Postgres>,
    key_id: &str,
) -> Result<String, KeyManagementError> {
    store_failure(
        sqlx::query(
            "INSERT INTO axvora_key_reference_state (key_id, status) VALUES ($1, 'active') \
             ON CONFLICT (key_id) DO NOTHING",
        )
        .bind(key_id)
        .execute(&mut **transaction)
        .await,
    )?;
    store_failure(
        sqlx::query_scalar(
            "SELECT status FROM axvora_key_reference_state WHERE key_id = $1 FOR UPDATE",
        )
        .bind(key_id)
        .fetch_one(&mut **transaction)
        .await,
    )
}

#[cfg(feature = "key-reference-sqlite")]
#[cfg(feature = "key-reference-sqlite")]
fn sqlite_connection(
    transaction: &mut dyn DatabaseTransaction,
) -> Result<&mut sqlx::SqliteConnection, KeyManagementError> {
    transaction
        .native_connection()
        .downcast_mut::<sqlx::SqliteConnection>()
        .ok_or(KeyManagementError::InvalidProviderConfiguration)
}

#[cfg(feature = "key-reference-postgres")]
fn postgres_connection(
    transaction: &mut dyn DatabaseTransaction,
) -> Result<&mut sqlx::PgConnection, KeyManagementError> {
    transaction
        .native_connection()
        .downcast_mut::<sqlx::PgConnection>()
        .ok_or(KeyManagementError::InvalidProviderConfiguration)
}

#[cfg(feature = "key-reference-sqlite")]
async fn lock_sqlite_connection(
    connection: &mut sqlx::SqliteConnection,
    key_id: &str,
) -> Result<String, KeyManagementError> {
    store_failure(
        sqlx::query(
            "INSERT INTO axvora_key_reference_state (key_id, status) VALUES (?1, 'active') \
             ON CONFLICT (key_id) DO NOTHING",
        )
        .bind(key_id)
        .execute(&mut *connection)
        .await,
    )?;
    store_failure(
        sqlx::query("UPDATE axvora_key_reference_state SET status = status WHERE key_id = ?1")
            .bind(key_id)
            .execute(&mut *connection)
            .await,
    )?;
    store_failure(
        sqlx::query_scalar("SELECT status FROM axvora_key_reference_state WHERE key_id = ?1")
            .bind(key_id)
            .fetch_one(&mut *connection)
            .await,
    )
}

#[cfg(feature = "key-reference-postgres")]
async fn lock_postgres_connection(
    connection: &mut sqlx::PgConnection,
    key_id: &str,
) -> Result<String, KeyManagementError> {
    store_failure(
        sqlx::query(
            "INSERT INTO axvora_key_reference_state (key_id, status) VALUES ($1, 'active') \
             ON CONFLICT (key_id) DO NOTHING",
        )
        .bind(key_id)
        .execute(&mut *connection)
        .await,
    )?;
    store_failure(
        sqlx::query_scalar(
            "SELECT status FROM axvora_key_reference_state WHERE key_id = $1 FOR UPDATE",
        )
        .bind(key_id)
        .fetch_one(&mut *connection)
        .await,
    )
}

#[cfg(feature = "key-reference-sqlite")]
async fn register_sqlite_connection(
    connection: &mut sqlx::SqliteConnection,
    key_id: &str,
    reference_id: &str,
) -> Result<(), KeyManagementError> {
    if lock_sqlite_connection(connection, key_id).await? != "active" {
        return Err(KeyManagementError::KeyDeletionPending);
    }
    let inserted = store_failure(
        sqlx::query(
            "INSERT INTO axvora_key_references (reference_id, key_id) VALUES (?1, ?2) \
             ON CONFLICT (reference_id) DO NOTHING",
        )
        .bind(reference_id)
        .bind(key_id)
        .execute(&mut *connection)
        .await,
    )?
    .rows_affected();
    if inserted == 0 {
        let existing_key: String = store_failure(
            sqlx::query_scalar("SELECT key_id FROM axvora_key_references WHERE reference_id = ?1")
                .bind(reference_id)
                .fetch_one(&mut *connection)
                .await,
        )?;
        if existing_key != key_id {
            return Err(KeyManagementError::KeyReferenceConflict);
        }
    }
    Ok(())
}

#[cfg(feature = "key-reference-postgres")]
async fn register_postgres_connection(
    connection: &mut sqlx::PgConnection,
    key_id: &str,
    reference_id: &str,
) -> Result<(), KeyManagementError> {
    if lock_postgres_connection(connection, key_id).await? != "active" {
        return Err(KeyManagementError::KeyDeletionPending);
    }
    let inserted = store_failure(
        sqlx::query(
            "INSERT INTO axvora_key_references (reference_id, key_id) VALUES ($1, $2) \
             ON CONFLICT (reference_id) DO NOTHING",
        )
        .bind(reference_id)
        .bind(key_id)
        .execute(&mut *connection)
        .await,
    )?
    .rows_affected();
    if inserted == 0 {
        let existing_key: String = store_failure(
            sqlx::query_scalar("SELECT key_id FROM axvora_key_references WHERE reference_id = $1")
                .bind(reference_id)
                .fetch_one(&mut *connection)
                .await,
        )?;
        if existing_key != key_id {
            return Err(KeyManagementError::KeyReferenceConflict);
        }
    }
    Ok(())
}

#[cfg(feature = "key-reference-sqlite")]
async fn remove_sqlite_connection(
    connection: &mut sqlx::SqliteConnection,
    key_id: &str,
    reference_id: &str,
) -> Result<(), KeyManagementError> {
    if lock_sqlite_connection(connection, key_id).await? != "active" {
        return Err(KeyManagementError::KeyDeletionPending);
    }
    let deleted = store_failure(
        sqlx::query("DELETE FROM axvora_key_references WHERE key_id = ?1 AND reference_id = ?2")
            .bind(key_id)
            .bind(reference_id)
            .execute(&mut *connection)
            .await,
    )?
    .rows_affected();
    if deleted == 0 {
        return Err(KeyManagementError::KeyReferenceNotFound);
    }
    Ok(())
}

#[cfg(feature = "key-reference-postgres")]
async fn remove_postgres_connection(
    connection: &mut sqlx::PgConnection,
    key_id: &str,
    reference_id: &str,
) -> Result<(), KeyManagementError> {
    if lock_postgres_connection(connection, key_id).await? != "active" {
        return Err(KeyManagementError::KeyDeletionPending);
    }
    let deleted = store_failure(
        sqlx::query("DELETE FROM axvora_key_references WHERE key_id = $1 AND reference_id = $2")
            .bind(key_id)
            .bind(reference_id)
            .execute(&mut *connection)
            .await,
    )?
    .rows_affected();
    if deleted == 0 {
        return Err(KeyManagementError::KeyReferenceNotFound);
    }
    Ok(())
}

#[cfg(feature = "key-reference-sqlite")]
async fn reassign_sqlite_connection(
    connection: &mut sqlx::SqliteConnection,
    old_key_id: &str,
    new_key_id: &str,
    reference_id: &str,
) -> Result<(), KeyManagementError> {
    let mut key_ids = [old_key_id, new_key_id];
    key_ids.sort_unstable();
    let first_status = lock_sqlite_connection(connection, key_ids[0]).await?;
    let second_status = if key_ids[0] == key_ids[1] {
        first_status.clone()
    } else {
        lock_sqlite_connection(connection, key_ids[1]).await?
    };
    if first_status != "active" || second_status != "active" {
        return Err(KeyManagementError::KeyDeletionPending);
    }
    let current_key = store_failure(
        sqlx::query_scalar::<_, Option<String>>(
            "SELECT key_id FROM axvora_key_references WHERE reference_id = ?1",
        )
        .bind(reference_id)
        .fetch_optional(&mut *connection)
        .await,
    )?
    .flatten()
    .ok_or(KeyManagementError::KeyReferenceNotFound)?;
    if current_key == new_key_id {
        return Ok(());
    }
    if current_key != old_key_id {
        return Err(KeyManagementError::KeyReferenceConflict);
    }
    store_failure(
        sqlx::query(
            "UPDATE axvora_key_references SET key_id = ?1 \
             WHERE reference_id = ?2 AND key_id = ?3",
        )
        .bind(new_key_id)
        .bind(reference_id)
        .bind(old_key_id)
        .execute(&mut *connection)
        .await,
    )?;
    Ok(())
}

#[cfg(feature = "key-reference-postgres")]
async fn reassign_postgres_connection(
    connection: &mut sqlx::PgConnection,
    old_key_id: &str,
    new_key_id: &str,
    reference_id: &str,
) -> Result<(), KeyManagementError> {
    let mut key_ids = [old_key_id, new_key_id];
    key_ids.sort_unstable();
    let first_status = lock_postgres_connection(connection, key_ids[0]).await?;
    let second_status = if key_ids[0] == key_ids[1] {
        first_status.clone()
    } else {
        lock_postgres_connection(connection, key_ids[1]).await?
    };
    if first_status != "active" || second_status != "active" {
        return Err(KeyManagementError::KeyDeletionPending);
    }
    let current_key = store_failure(
        sqlx::query_scalar::<_, Option<String>>(
            "SELECT key_id FROM axvora_key_references WHERE reference_id = $1",
        )
        .bind(reference_id)
        .fetch_optional(&mut *connection)
        .await,
    )?
    .flatten()
    .ok_or(KeyManagementError::KeyReferenceNotFound)?;
    if current_key == new_key_id {
        return Ok(());
    }
    if current_key != old_key_id {
        return Err(KeyManagementError::KeyReferenceConflict);
    }
    store_failure(
        sqlx::query(
            "UPDATE axvora_key_references SET key_id = $1 \
             WHERE reference_id = $2 AND key_id = $3",
        )
        .bind(new_key_id)
        .bind(reference_id)
        .bind(old_key_id)
        .execute(&mut *connection)
        .await,
    )?;
    Ok(())
}

#[cfg(feature = "key-reference-sqlite")]
async fn acquire_sqlite(
    pool: &Pool<Sqlite>,
    key_id: &str,
) -> Result<AcquireResult, KeyManagementError> {
    let mut transaction = store_failure(pool.begin().await)?;
    let status = lock_sqlite_key(&mut transaction, key_id).await?;
    if status != "active" {
        store_failure(transaction.commit().await)?;
        return Ok(AcquireResult::Pending);
    }
    let referenced: bool = store_failure(
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM axvora_key_references WHERE key_id = ?1)")
            .bind(key_id)
            .fetch_one(&mut *transaction)
            .await,
    )?;
    if referenced {
        store_failure(transaction.commit().await)?;
        return Ok(AcquireResult::Referenced);
    }
    store_failure(
        sqlx::query("UPDATE axvora_key_reference_state SET status = 'pending' WHERE key_id = ?1")
            .bind(key_id)
            .execute(&mut *transaction)
            .await,
    )?;
    store_failure(transaction.commit().await)?;
    Ok(AcquireResult::Acquired)
}

#[cfg(feature = "key-reference-postgres")]
async fn acquire_postgres(
    pool: &Pool<Postgres>,
    key_id: &str,
) -> Result<AcquireResult, KeyManagementError> {
    let mut transaction = store_failure(pool.begin().await)?;
    let status = lock_postgres_key(&mut transaction, key_id).await?;
    if status != "active" {
        store_failure(transaction.commit().await)?;
        return Ok(AcquireResult::Pending);
    }
    let referenced: bool = store_failure(
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM axvora_key_references WHERE key_id = $1)")
            .bind(key_id)
            .fetch_one(&mut *transaction)
            .await,
    )?;
    if referenced {
        store_failure(transaction.commit().await)?;
        return Ok(AcquireResult::Referenced);
    }
    store_failure(
        sqlx::query("UPDATE axvora_key_reference_state SET status = 'pending' WHERE key_id = $1")
            .bind(key_id)
            .execute(&mut *transaction)
            .await,
    )?;
    store_failure(transaction.commit().await)?;
    Ok(AcquireResult::Acquired)
}

#[cfg(feature = "key-reference-sqlite")]
async fn reconcile_sqlite(
    pool: &Pool<Sqlite>,
    key_id: &str,
    exists: bool,
) -> Result<(), KeyManagementError> {
    let mut transaction = store_failure(pool.begin().await)?;
    let status = lock_sqlite_key(&mut transaction, key_id).await?;
    if status == "pending" {
        let referenced: bool = store_failure(
            sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM axvora_key_references WHERE key_id = ?1)",
            )
            .bind(key_id)
            .fetch_one(&mut *transaction)
            .await,
        )?;
        if referenced {
            return Err(KeyManagementError::KeyReferenceStoreFailure);
        }
        let next_status = if exists { "active" } else { "deleted" };
        store_failure(
            sqlx::query("UPDATE axvora_key_reference_state SET status = ?1 WHERE key_id = ?2")
                .bind(next_status)
                .bind(key_id)
                .execute(&mut *transaction)
                .await,
        )?;
    }
    store_failure(transaction.commit().await)?;
    Ok(())
}

#[cfg(feature = "key-reference-postgres")]
async fn reconcile_postgres(
    pool: &Pool<Postgres>,
    key_id: &str,
    exists: bool,
) -> Result<(), KeyManagementError> {
    let mut transaction = store_failure(pool.begin().await)?;
    let status = lock_postgres_key(&mut transaction, key_id).await?;
    if status == "pending" {
        let referenced: bool = store_failure(
            sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM axvora_key_references WHERE key_id = $1)",
            )
            .bind(key_id)
            .fetch_one(&mut *transaction)
            .await,
        )?;
        if referenced {
            return Err(KeyManagementError::KeyReferenceStoreFailure);
        }
        let next_status = if exists { "active" } else { "deleted" };
        store_failure(
            sqlx::query("UPDATE axvora_key_reference_state SET status = $1 WHERE key_id = $2")
                .bind(next_status)
                .bind(key_id)
                .execute(&mut *transaction)
                .await,
        )?;
    }
    store_failure(transaction.commit().await)?;
    Ok(())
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

#[cfg(feature = "key-reference-sqlite")]
async fn finish_sqlite(
    pool: &Pool<Sqlite>,
    key_id: &str,
    finish: LeaseFinish,
) -> Result<(), KeyManagementError> {
    let mut transaction = store_failure(pool.begin().await)?;
    let status = lock_sqlite_key(&mut transaction, key_id).await?;
    if status != "pending" {
        return Err(KeyManagementError::KeyReferenceStoreFailure);
    }
    let statement = match finish {
        LeaseFinish::Release => {
            "UPDATE axvora_key_reference_state SET status = 'active' WHERE key_id = ?1"
        }
        LeaseFinish::Deleted => {
            "UPDATE axvora_key_reference_state SET status = 'deleted' WHERE key_id = ?1"
        }
    };
    store_failure(
        sqlx::query(statement)
            .bind(key_id)
            .execute(&mut *transaction)
            .await,
    )?;
    store_failure(transaction.commit().await)
}

#[cfg(feature = "key-reference-postgres")]
async fn finish_postgres(
    pool: &Pool<Postgres>,
    key_id: &str,
    finish: LeaseFinish,
) -> Result<(), KeyManagementError> {
    let mut transaction = store_failure(pool.begin().await)?;
    let status = lock_postgres_key(&mut transaction, key_id).await?;
    if status != "pending" {
        return Err(KeyManagementError::KeyReferenceStoreFailure);
    }
    let statement = match finish {
        LeaseFinish::Release => {
            "UPDATE axvora_key_reference_state SET status = 'active' WHERE key_id = $1"
        }
        LeaseFinish::Deleted => {
            "UPDATE axvora_key_reference_state SET status = 'deleted' WHERE key_id = $1"
        }
    };
    store_failure(
        sqlx::query(statement)
            .bind(key_id)
            .execute(&mut *transaction)
            .await,
    )?;
    store_failure(transaction.commit().await)
}
