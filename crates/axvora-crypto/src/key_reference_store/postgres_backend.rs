use super::{AcquireResult, LeaseFinish, store_failure, store_failure_message};
use crate::KeyManagementError;
use axvora_db::DatabaseTransaction;
use sqlx::{Pool, Postgres};

#[cfg(feature = "key-reference-postgres")]
pub(super) async fn migrate_postgres(pool: &Pool<Postgres>) -> Result<(), KeyManagementError> {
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

#[cfg(feature = "key-reference-postgres")]
pub(super) async fn lock_postgres_key(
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

#[cfg(feature = "key-reference-postgres")]
pub(super) fn postgres_connection(
    transaction: &mut dyn DatabaseTransaction,
) -> Result<&mut sqlx::PgConnection, KeyManagementError> {
    transaction
        .native_connection()
        .downcast_mut::<sqlx::PgConnection>()
        .ok_or(KeyManagementError::InvalidProviderConfiguration)
}

#[cfg(feature = "key-reference-postgres")]
pub(super) async fn lock_postgres_connection(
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

#[cfg(feature = "key-reference-postgres")]
pub(super) async fn register_postgres_connection(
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

#[cfg(feature = "key-reference-postgres")]
pub(super) async fn remove_postgres_connection(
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

#[cfg(feature = "key-reference-postgres")]
pub(super) async fn reassign_postgres_connection(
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

#[cfg(feature = "key-reference-postgres")]
pub(super) async fn acquire_postgres(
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

#[cfg(feature = "key-reference-postgres")]
pub(super) async fn reconcile_postgres(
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
            return Err(store_failure_message(
                "finish key lease",
                "key is still referenced",
            ));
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

#[cfg(feature = "key-reference-postgres")]
pub(super) async fn finish_postgres(
    pool: &Pool<Postgres>,
    key_id: &str,
    finish: LeaseFinish,
) -> Result<(), KeyManagementError> {
    let mut transaction = store_failure(pool.begin().await)?;
    let status = lock_postgres_key(&mut transaction, key_id).await?;
    if status != "pending" {
        return Err(store_failure_message(
            "finish key lease",
            "key lease is not pending",
        ));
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
