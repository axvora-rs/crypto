//! Public-API resumable migration across an interrupted run.
#![allow(clippy::expect_used)] // Test-only fail-fast setup assertions.

use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use axvora_crypto::{
    Cleartext,
    migration::{
        CryptoMigration, MigrationCheckpoint, MigrationCipher, MigrationError, MigrationFuture,
        MigrationPolicy, MigrationRecordStore, StoredRecord, SwapOutcome,
    },
};
use sha2::{Digest, Sha256};

fn tag(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Test-only authenticated encoding: `version\0payload\0sha256`.
fn encode(version: &str, plaintext: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(version.as_bytes());
    body.push(0);
    for (index, byte) in plaintext.iter().enumerate() {
        body.push(byte ^ (index as u8).wrapping_add(0x33));
    }
    let mut output = body.clone();
    output.extend_from_slice(&tag(&body));
    output
}

fn decode(ciphertext: &[u8]) -> Result<Vec<u8>, MigrationError> {
    if ciphertext.len() < 33 {
        return Err(MigrationError::DecryptionFailed);
    }
    let (body, expected) = ciphertext.split_at(ciphertext.len() - 32);
    if tag(body) != expected {
        return Err(MigrationError::DecryptionFailed);
    }
    let separator = body
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(MigrationError::DecryptionFailed)?;
    Ok(body[separator + 1..]
        .iter()
        .enumerate()
        .map(|(index, byte)| byte ^ (index as u8).wrapping_add(0x33))
        .collect())
}

struct Cipher;

impl MigrationCipher for Cipher {
    fn decrypt<'a>(&'a self, ciphertext: &'a [u8]) -> MigrationFuture<'a, Cleartext> {
        Box::pin(async move { Ok(Cleartext::from_bytes(decode(ciphertext)?)) })
    }

    fn encrypt<'a>(&'a self, plaintext: &'a [u8]) -> MigrationFuture<'a, Vec<u8>> {
        Box::pin(async move { Ok(encode("active", plaintext)) })
    }
}

#[derive(Clone)]
struct Store {
    records: Arc<Mutex<BTreeMap<String, StoredRecord>>>,
    checkpoint: Arc<Mutex<Option<MigrationCheckpoint>>>,
    swaps: Arc<AtomicUsize>,
    fail_on_swap: Arc<AtomicUsize>,
    fail_next: Arc<AtomicBool>,
}

impl Store {
    fn new(records: Vec<StoredRecord>) -> Self {
        Self {
            records: Arc::new(Mutex::new(
                records
                    .into_iter()
                    .map(|record| (record.id().to_owned(), record))
                    .collect(),
            )),
            checkpoint: Arc::new(Mutex::new(None)),
            swaps: Arc::new(AtomicUsize::new(0)),
            fail_on_swap: Arc::new(AtomicUsize::new(usize::MAX)),
            fail_next: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl MigrationRecordStore for Store {
    fn list_pending<'a>(
        &'a self,
        active_version: &'a str,
        after: Option<&'a str>,
        limit: usize,
    ) -> MigrationFuture<'a, Vec<String>> {
        Box::pin(async move {
            Ok(self
                .records
                .lock()
                .map_err(|_| MigrationError::StoreFailure)?
                .values()
                .filter(|record| record.policy_version() != active_version)
                .filter(|record| after.is_none_or(|after| record.id() > after))
                .take(limit)
                .map(|record| record.id().to_owned())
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
            if self.fail_next.swap(false, Ordering::SeqCst)
                || self.swaps.load(Ordering::SeqCst) >= self.fail_on_swap.load(Ordering::SeqCst)
            {
                return Err(MigrationError::StoreFailure);
            }
            let mut records = self
                .records
                .lock()
                .map_err(|_| MigrationError::StoreFailure)?;
            if records.get(expected.id()) != Some(expected) {
                return Ok(SwapOutcome::Conflict);
            }
            records.insert(replacement.id().to_owned(), replacement.clone());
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
    StoredRecord::new(id, version, encode(version, id.as_bytes())).expect("valid record")
}

#[tokio::test]
async fn interrupted_migration_resumes_without_losing_or_downgrading_records() {
    let store = Store::new(vec![
        record("a", "legacy"),
        record("b", "legacy"),
        record("c", "legacy"),
    ]);
    store.fail_on_swap.store(1, Ordering::SeqCst);
    let policy = MigrationPolicy::new("active", ["legacy".to_owned()], 10).expect("policy");
    let migration = CryptoMigration::new(store.clone(), Cipher, policy);

    assert_eq!(migration.run().await, Err(MigrationError::StoreFailure));
    let checkpoint = store
        .checkpoint
        .lock()
        .expect("checkpoint lock")
        .clone()
        .expect("checkpoint saved");
    assert_eq!(checkpoint.migrated(), 1);
    assert_eq!(checkpoint.last_record(), Some("a"));

    store.fail_on_swap.store(usize::MAX, Ordering::SeqCst);
    let report = migration.run().await.expect("resumes");
    assert!(report.checkpoint().is_completed());
    assert_eq!(report.checkpoint().migrated(), 3);
    let records = store.records.lock().expect("records lock");
    for id in ["a", "b", "c"] {
        assert_eq!(records.get(id).expect("record").policy_version(), "active");
        assert_eq!(
            decode(records.get(id).expect("record").ciphertext()).expect("decodes"),
            id.as_bytes()
        );
    }
}

#[tokio::test]
async fn unauthorized_legacy_versions_fail_closed() {
    let store = Store::new(vec![record("a", "unknown")]);
    let policy = MigrationPolicy::new("active", ["legacy".to_owned()], 10).expect("policy");
    let migration = CryptoMigration::new(store.clone(), Cipher, policy);
    assert_eq!(
        migration.run().await,
        Err(MigrationError::LegacyReadNotAuthorized)
    );
    let records = store.records.lock().expect("records lock");
    assert_eq!(
        records.get("a").expect("record").policy_version(),
        "unknown"
    );
}
