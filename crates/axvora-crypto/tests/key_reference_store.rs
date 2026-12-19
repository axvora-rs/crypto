#![cfg(feature = "key-reference-sqlite")]

use std::sync::Arc;

use axvora_crypto::{
    DeletionGuard, DeletionLeaseResult, KeyAdministrationProvider, KeyId, KeyLifecycleManager,
    KeyManagementError, KeyMetadata, KeyReferenceStore, ProviderFuture,
    key_reference_store::KeyReferenceStoreAdapter,
};
use axvora_db::{
    DatabaseConfig, DatabaseHandle, DatabaseId, DatabaseProvider, sqlite::SqliteProvider,
};

async fn register(
    database: &DatabaseHandle,
    store: &KeyReferenceStoreAdapter,
    key_id: &KeyId,
    reference_id: &str,
) -> Result<(), axvora_crypto::KeyManagementError> {
    let mut transaction = database.begin_transaction().await.map_err(|error| {
        axvora_crypto::KeyManagementError::KeyReferenceStoreFailure {
            operation: "begin key reference transaction",
            source: Arc::new(error),
        }
    })?;
    store
        .register_reference(transaction.as_mut(), key_id, reference_id)
        .await?;
    transaction.commit().await.map_err(|error| {
        axvora_crypto::KeyManagementError::ProviderOutcomeUnknown {
            operation: "commit key reference transaction",
            source: Arc::new(error),
        }
    })
}

async fn remove(
    database: &DatabaseHandle,
    store: &KeyReferenceStoreAdapter,
    key_id: &KeyId,
    reference_id: &str,
) -> Result<(), axvora_crypto::KeyManagementError> {
    let mut transaction = database.begin_transaction().await.map_err(|error| {
        axvora_crypto::KeyManagementError::KeyReferenceStoreFailure {
            operation: "begin key reference transaction",
            source: Arc::new(error),
        }
    })?;
    store
        .remove_reference(transaction.as_mut(), key_id, reference_id)
        .await?;
    transaction.commit().await.map_err(|error| {
        axvora_crypto::KeyManagementError::ProviderOutcomeUnknown {
            operation: "commit key reference transaction",
            source: Arc::new(error),
        }
    })
}

async fn reassign(
    database: &DatabaseHandle,
    store: &KeyReferenceStoreAdapter,
    old_key: &KeyId,
    new_key: &KeyId,
    reference_id: &str,
) -> Result<(), axvora_crypto::KeyManagementError> {
    let mut transaction = database.begin_transaction().await.map_err(|error| {
        axvora_crypto::KeyManagementError::KeyReferenceStoreFailure {
            operation: "begin key reference transaction",
            source: Arc::new(error),
        }
    })?;
    store
        .reassign_reference(transaction.as_mut(), old_key, new_key, reference_id)
        .await?;
    transaction.commit().await.map_err(|error| {
        axvora_crypto::KeyManagementError::ProviderOutcomeUnknown {
            operation: "commit key reference transaction",
            source: Arc::new(error),
        }
    })
}

async fn open_store(
    path: &std::path::Path,
) -> Result<(DatabaseHandle, KeyReferenceStoreAdapter), Box<dyn std::error::Error>> {
    let url = format!("sqlite://{}?mode=rwc", path.display());
    let mut config = DatabaseConfig::new(DatabaseId::new("crypto-refs")?, url)?;
    config.max_connections = 8;
    let engine = SqliteProvider.connect(&config).await?;
    let handle = DatabaseHandle::new(engine);
    let store = KeyReferenceStoreAdapter::from_database(&handle)?;
    store.migrate().await?;
    Ok((handle, store))
}

struct ExistsProvider(Result<bool, KeyManagementError>);

impl KeyAdministrationProvider for ExistsProvider {
    fn rotate_key<'a>(&'a self, _key_id: &'a KeyId) -> ProviderFuture<'a, KeyMetadata> {
        Box::pin(async { Err(KeyManagementError::UnsupportedOperation) })
    }

    fn revoke_key<'a>(&'a self, _key_id: &'a KeyId) -> ProviderFuture<'a, KeyMetadata> {
        Box::pin(async { Err(KeyManagementError::UnsupportedOperation) })
    }

    fn delete_key<'a>(
        &'a self,
        _key_id: &'a KeyId,
        _guard: &'a DeletionGuard,
    ) -> ProviderFuture<'a, ()> {
        Box::pin(async { Err(KeyManagementError::UnsupportedOperation) })
    }

    fn key_exists<'a>(&'a self, _key_id: &'a KeyId) -> ProviderFuture<'a, bool> {
        Box::pin(async move { self.0.clone() })
    }
}

#[tokio::test]
async fn persistent_references_and_deletion_fence_survive_pool_restart()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("crypto.sqlite3");
    let (handle, store) = open_store(&path).await?;
    let key_id = KeyId::new("transit/team/key-1")?;

    register(&handle, &store, &key_id, "document-1").await?;
    assert!(matches!(
        store.acquire_deletion_lease(&key_id).await?,
        DeletionLeaseResult::KeyReferenced
    ));
    remove(&handle, &store, &key_id, "document-1").await?;
    let DeletionLeaseResult::Acquired(lease) = store.acquire_deletion_lease(&key_id).await? else {
        return Err("expected deletion fence".into());
    };
    lease.release_without_deletion().await?;
    let DeletionLeaseResult::Acquired(lease) = store.acquire_deletion_lease(&key_id).await? else {
        return Err("released fence should be acquirable again".into());
    };
    drop(lease);
    drop(store);
    drop(handle);

    let (handle, store) = open_store(&path).await?;
    KeyLifecycleManager::new(ExistsProvider(Ok(true)), store.clone())
        .reconcile_deletion(&key_id)
        .await?;
    let DeletionLeaseResult::Acquired(lease) = store.acquire_deletion_lease(&key_id).await? else {
        return Err("reconciled key should be acquirable again".into());
    };
    drop(lease);
    assert!(matches!(
        store.acquire_deletion_lease(&key_id).await?,
        DeletionLeaseResult::DeletionPending
    ));
    assert!(matches!(
        register(&handle, &store, &key_id, "document-2").await,
        Err(axvora_crypto::KeyManagementError::KeyDeletionPending)
    ));
    drop(store);
    drop(handle);
    Ok(())
}

#[tokio::test]
async fn reconciliation_requires_provider_proof_and_absence_is_terminal()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("crypto.sqlite3");
    let (_handle, store) = open_store(&path).await?;
    let key_id = KeyId::new("transit/team/key-absence")?;

    let DeletionLeaseResult::Acquired(lease) = store.acquire_deletion_lease(&key_id).await? else {
        return Err("expected deletion fence".into());
    };
    drop(lease);

    let unknown = KeyLifecycleManager::new(
        ExistsProvider(Err(KeyManagementError::ProviderFailure {
            operation: "test provider existence check",
            source: Arc::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "injected provider failure",
            )),
        })),
        store.clone(),
    );
    assert!(unknown.reconcile_deletion(&key_id).await.is_err());
    assert!(matches!(
        store.acquire_deletion_lease(&key_id).await?,
        DeletionLeaseResult::DeletionPending
    ));

    KeyLifecycleManager::new(ExistsProvider(Ok(false)), store.clone())
        .reconcile_deletion(&key_id)
        .await?;
    assert!(matches!(
        store.acquire_deletion_lease(&key_id).await?,
        DeletionLeaseResult::DeletionPending
    ));
    Ok(())
}

#[tokio::test]
async fn reference_mutations_reject_transactions_from_another_database_pool()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let (handle, store) = open_store(&directory.path().join("primary.sqlite3")).await?;
    let (other_handle, _) = open_store(&directory.path().join("other.sqlite3")).await?;
    let key_id = KeyId::new("transit/team/key-identity")?;
    let mut transaction = other_handle.begin_transaction().await?;
    let error = match store
        .register_reference(transaction.as_mut(), &key_id, "object-other-db")
        .await
    {
        Ok(()) => return Err("transaction from another pool was accepted".into()),
        Err(error) => error,
    };
    assert!(matches!(
        error,
        KeyManagementError::InvalidProviderConfiguration
    ));
    transaction.rollback().await?;
    drop(handle);
    Ok(())
}

#[tokio::test]
async fn concurrent_reference_creation_and_deletion_are_serialized()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("crypto.sqlite3");
    let (handle, store) = open_store(&path).await?;
    let (second_handle, second) = open_store(&path).await?;
    let key_id = KeyId::new("transit/team/key-2")?;
    let shared_key = Arc::new(key_id);
    let register_key = shared_key.clone();
    let delete_key = shared_key.clone();

    let (registered, deletion) = tokio::join!(
        register(&handle, &store, &register_key, "document-race"),
        second.acquire_deletion_lease(&delete_key)
    );

    match (registered, deletion?) {
        (Ok(()), DeletionLeaseResult::KeyReferenced) => {}
        (
            Err(axvora_crypto::KeyManagementError::KeyDeletionPending),
            DeletionLeaseResult::Acquired(lease),
        ) => {
            drop(lease);
        }
        (registration, deletion) => {
            return Err(format!(
                "reference and deletion were not serialized safely: registration={registration:?}, deletion={}",
                match deletion {
                    DeletionLeaseResult::Acquired(_) => "acquired",
                    DeletionLeaseResult::KeyReferenced => "referenced",
                    DeletionLeaseResult::DeletionPending => "pending",
                }
            )
            .into());
        }
    }

    drop(second);
    drop(second_handle);
    drop(store);
    drop(handle);
    Ok(())
}

#[tokio::test]
async fn key_rotation_reassigns_references_and_deleted_keys_stay_fenced()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("crypto.sqlite3");
    let (handle, store) = open_store(&path).await?;
    let old_key = KeyId::new("transit/team/key-old")?;
    let new_key = KeyId::new("transit/team/key-new")?;
    register(&handle, &store, &old_key, "document-rotation").await?;
    reassign(&handle, &store, &old_key, &new_key, "document-rotation").await?;
    let DeletionLeaseResult::Acquired(lease) = store.acquire_deletion_lease(&old_key).await? else {
        return Err("expected deletion fence".into());
    };
    lease.mark_deleted().await?;
    assert!(matches!(
        register(&handle, &store, &old_key, "document-late-write").await,
        Err(axvora_crypto::KeyManagementError::KeyDeletionPending)
    ));
    assert!(matches!(
        store.acquire_deletion_lease(&new_key).await?,
        DeletionLeaseResult::KeyReferenced
    ));
    drop(store);
    drop(handle);
    Ok(())
}

#[tokio::test]
async fn ciphertext_and_reference_share_the_callers_data_transaction()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("crypto.sqlite3");
    let (handle, store) = open_store(&path).await?;
    let sqlite = handle
        .engine()
        .native_handle()
        .downcast_ref::<axvora_db::sqlite::SqliteDatabase>()
        .ok_or("expected SQLite database")?;
    sqlx::query(
        "CREATE TABLE encrypted_objects (id TEXT PRIMARY KEY NOT NULL, ciphertext BLOB NOT NULL)",
    )
    .execute(sqlite.pool())
    .await?;

    let rolled_back_key = KeyId::new("transit/team/key-rollback")?;
    let mut transaction = handle.begin_transaction().await?;
    let connection = transaction
        .native_connection()
        .downcast_mut::<sqlx::SqliteConnection>()
        .ok_or("expected transaction-bound SQLite connection")?;
    sqlx::query("INSERT INTO encrypted_objects (id, ciphertext) VALUES (?1, ?2)")
        .bind("object-rollback")
        .bind([1_u8, 2, 3].as_slice())
        .execute(connection)
        .await?;
    store
        .register_reference(transaction.as_mut(), &rolled_back_key, "object-rollback")
        .await?;
    transaction.rollback().await?;
    let DeletionLeaseResult::Acquired(lease) =
        store.acquire_deletion_lease(&rolled_back_key).await?
    else {
        return Err("rolled-back ciphertext reference remained visible".into());
    };
    drop(lease);

    let committed_key = KeyId::new("transit/team/key-committed")?;
    let mut transaction = handle.begin_transaction().await?;
    let connection = transaction
        .native_connection()
        .downcast_mut::<sqlx::SqliteConnection>()
        .ok_or("expected transaction-bound SQLite connection")?;
    sqlx::query("INSERT INTO encrypted_objects (id, ciphertext) VALUES (?1, ?2)")
        .bind("object-committed")
        .bind([4_u8, 5, 6].as_slice())
        .execute(connection)
        .await?;
    store
        .register_reference(transaction.as_mut(), &committed_key, "object-committed")
        .await?;
    transaction.commit().await?;
    assert!(matches!(
        store.acquire_deletion_lease(&committed_key).await?,
        DeletionLeaseResult::KeyReferenced
    ));

    let persisted: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM encrypted_objects WHERE id = 'object-committed'")
            .fetch_one(sqlite.pool())
            .await?;
    assert_eq!(persisted, 1);
    Ok(())
}

#[tokio::test]
async fn references_are_idempotent_globally_bound_and_validated()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("crypto.sqlite3");
    let (handle, store) = open_store(&path).await?;
    let first_key = KeyId::new("transit/team/key-first")?;
    let second_key = KeyId::new("transit/team/key-second")?;

    register(&handle, &store, &first_key, "document-bound").await?;
    register(&handle, &store, &first_key, "document-bound").await?;
    assert!(matches!(
        register(&handle, &store, &second_key, "document-bound").await,
        Err(axvora_crypto::KeyManagementError::KeyReferenceConflict)
    ));
    assert!(matches!(
        register(&handle, &store, &first_key, "").await,
        Err(axvora_crypto::KeyManagementError::InvalidKeyReference)
    ));
    assert!(matches!(
        remove(&handle, &store, &second_key, "document-bound").await,
        Err(axvora_crypto::KeyManagementError::KeyReferenceNotFound)
    ));

    drop(store);
    drop(handle);
    Ok(())
}

#[tokio::test]
async fn rejects_transactions_from_another_database_with_the_same_provider()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let first_path = directory.path().join("first.sqlite3");
    let second_path = directory.path().join("second.sqlite3");
    let (first_handle, first_store) = open_store(&first_path).await?;
    let (second_handle, _second_store) = open_store(&second_path).await?;
    let key_id = KeyId::new("transit/team/key-affinity")?;

    let mut transaction = second_handle.begin_transaction().await?;
    assert!(matches!(
        first_store
            .register_reference(transaction.as_mut(), &key_id, "document-wrong-db")
            .await,
        Err(axvora_crypto::KeyManagementError::InvalidProviderConfiguration)
    ));
    transaction.rollback().await?;
    assert!(matches!(
        first_store.acquire_deletion_lease(&key_id).await?,
        DeletionLeaseResult::Acquired(_)
    ));

    drop(first_store);
    drop(first_handle);
    drop(second_handle);
    Ok(())
}

#[tokio::test]
async fn migration_is_idempotent_and_never_drops_existing_tables()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("crypto.sqlite3");
    let (handle, store) = open_store(&path).await?;
    register(
        &handle,
        &store,
        &KeyId::new("transit/team/key-3")?,
        "document-3",
    )
    .await?;
    store.migrate().await?;
    assert!(matches!(
        store
            .acquire_deletion_lease(&KeyId::new("transit/team/key-3")?)
            .await?,
        DeletionLeaseResult::KeyReferenced
    ));
    drop(store);
    drop(handle);
    Ok(())
}

#[tokio::test]
async fn migration_rejects_an_existing_incompatible_schema()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let url = format!(
        "sqlite://{}?mode=rwc",
        directory.path().join("bad.sqlite3").display()
    );
    let config = DatabaseConfig::new(DatabaseId::new("bad-crypto-refs")?, url)?;
    let engine = SqliteProvider.connect(&config).await?;
    let handle = DatabaseHandle::new(engine);
    let native = handle
        .engine()
        .native_handle()
        .downcast_ref::<axvora_db::sqlite::SqliteDatabase>()
        .ok_or("expected SQLite database")?;
    sqlx::query(
        "CREATE TABLE axvora_key_reference_state (key_id TEXT NOT NULL, status TEXT NOT NULL)",
    )
    .execute(native.pool())
    .await?;
    let store = KeyReferenceStoreAdapter::from_database(&handle)?;
    assert!(matches!(
        store.migrate().await,
        Err(KeyManagementError::KeyReferenceSchemaMismatch)
    ));
    Ok(())
}
