//! Envelope-backed migration cipher.
//!
//! Wires the resumable migration engine to the authenticated envelope
//! adapter. Re-encryption goes through the configured data-key provider, so
//! the migration engine stays independent of whether that provider is
//! software, HSM, TPM, or a cloud KMS.

use std::{
    io::{Cursor, Write},
    sync::{Arc, Mutex},
};

use crate::{Cleartext, DataKeyProvider, EncryptionContext, envelope::EnvelopeEncryption};

use super::{MigrationCipher, MigrationError, MigrationFuture};

/// Migration cipher that encrypts and decrypts with an [`EnvelopeEncryption`]
/// instance bound to one encryption context.
pub struct EnvelopeMigrationCipher<P> {
    envelope: EnvelopeEncryption<P>,
    context: EncryptionContext,
}

impl<P> EnvelopeMigrationCipher<P> {
    pub fn new(envelope: EnvelopeEncryption<P>, context: EncryptionContext) -> Self {
        Self { envelope, context }
    }
}

impl<P: DataKeyProvider + Send + Sync> MigrationCipher for EnvelopeMigrationCipher<P> {
    fn decrypt<'a>(&'a self, ciphertext: &'a [u8]) -> MigrationFuture<'a, Cleartext> {
        Box::pin(async move {
            let output = SharedBuffer::default();
            self.envelope
                .decrypt_stream(
                    &self.context,
                    Cursor::new(ciphertext.to_vec()),
                    output.writer(),
                )
                .await
                .map_err(|_| MigrationError::DecryptionFailed)?;
            Ok(Cleartext::from_bytes(output.take_bytes()?))
        })
    }

    fn encrypt<'a>(&'a self, plaintext: &'a [u8]) -> MigrationFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let output = SharedBuffer::default();
            self.envelope
                .encrypt_stream(
                    &self.context,
                    Cursor::new(plaintext.to_vec()),
                    output.writer(),
                )
                .await
                .map_err(|_| MigrationError::EncryptionFailed)?;
            output.take_bytes()
        })
    }
}

/// Output buffer shared with the streaming envelope writer. The envelope API
/// consumes its writer, so the bytes are read back through this handle.
#[derive(Clone, Default)]
struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

impl SharedBuffer {
    fn writer(&self) -> SharedWriter {
        SharedWriter(self.clone())
    }

    fn take_bytes(&self) -> Result<Vec<u8>, MigrationError> {
        let mut bytes = self
            .0
            .lock()
            .map_err(|_| MigrationError::EncryptionFailed)?;
        Ok(std::mem::take(&mut *bytes))
    }
}

struct SharedWriter(SharedBuffer);

impl Write for SharedWriter {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        let mut bytes = self
            .0
            .0
            .lock()
            .map_err(|_| std::io::Error::other("migration buffer lock poisoned"))?;
        bytes.extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        sync::{
            Mutex,
            atomic::{AtomicU8, Ordering},
        },
    };

    use super::*;
    use crate::{
        DataKey, EncryptedDataKey, EncryptionContext, GeneratedDataKey, KeyId, KeyManagementError,
        ProviderFuture,
    };

    /// Test-only provider: wrapped keys are opaque identifiers mapped to fixed
    /// 32-byte data keys. It never represents production key handling.
    #[derive(Default)]
    struct MemoryKeys {
        keys: Mutex<BTreeMap<Vec<u8>, [u8; 32]>>,
        counter: AtomicU8,
    }

    impl MemoryKeys {
        fn insert(&self, wrapped: Vec<u8>, bytes: [u8; 32]) -> Result<(), KeyManagementError> {
            self.keys
                .lock()
                .map_err(|_| KeyManagementError::UnsupportedOperation)?
                .insert(wrapped, bytes);
            Ok(())
        }

        fn lookup(&self, wrapped: &[u8]) -> Result<[u8; 32], KeyManagementError> {
            self.keys
                .lock()
                .map_err(|_| KeyManagementError::UnsupportedOperation)?
                .get(wrapped)
                .copied()
                .ok_or(KeyManagementError::UnsupportedOperation)
        }
    }

    impl DataKeyProvider for MemoryKeys {
        fn create_data_key<'a>(
            &'a self,
            key_id: &'a KeyId,
            _context: &'a EncryptionContext,
        ) -> ProviderFuture<'a, GeneratedDataKey> {
            Box::pin(async move {
                let counter = self.counter.fetch_add(1, Ordering::SeqCst);
                let bytes = [counter; 32];
                let wrapped = vec![0xA5, counter];
                self.insert(wrapped.clone(), bytes)?;
                Ok(GeneratedDataKey {
                    plaintext: DataKey::from_bytes(bytes),
                    encrypted: EncryptedDataKey::new(key_id.clone(), "v1", wrapped)?,
                })
            })
        }

        fn unwrap_data_key<'a>(
            &'a self,
            encrypted: &'a EncryptedDataKey,
            _context: &'a EncryptionContext,
        ) -> ProviderFuture<'a, DataKey> {
            Box::pin(async move { Ok(DataKey::from_bytes(self.lookup(encrypted.ciphertext())?)) })
        }

        fn rewrap_data_key<'a>(
            &'a self,
            encrypted: &'a EncryptedDataKey,
            key_id: &'a KeyId,
            _context: &'a EncryptionContext,
        ) -> ProviderFuture<'a, EncryptedDataKey> {
            Box::pin(async move {
                let bytes = self.lookup(encrypted.ciphertext())?;
                let counter = self.counter.fetch_add(1, Ordering::SeqCst);
                let wrapped = vec![0xA5, counter];
                self.insert(wrapped.clone(), bytes)?;
                EncryptedDataKey::new(key_id.clone(), "v1", wrapped)
            })
        }
    }

    fn context() -> EncryptionContext {
        EncryptionContext::new("tenant-a", "migration-test", BTreeMap::new())
            .unwrap_or_else(|error| panic!("context: {error}"))
    }

    fn cipher(keys: MemoryKeys) -> EnvelopeMigrationCipher<MemoryKeys> {
        let key_id = KeyId::new("kms/test/key").unwrap_or_else(|error| panic!("key id: {error}"));
        EnvelopeMigrationCipher::new(EnvelopeEncryption::new(keys, key_id), context())
    }

    #[tokio::test]
    async fn envelope_migration_cipher_round_trips() {
        let cipher = cipher(MemoryKeys::default());
        let plaintext = b"legacy record payload";
        let ciphertext = cipher
            .encrypt(plaintext)
            .await
            .unwrap_or_else(|error| panic!("encrypt: {error}"));
        let decrypted = cipher
            .decrypt(&ciphertext)
            .await
            .unwrap_or_else(|error| panic!("decrypt: {error}"));
        assert_eq!(decrypted.with_bytes(|bytes| bytes.to_vec()), plaintext);
    }

    #[tokio::test]
    async fn envelope_migration_cipher_rejects_wrong_context_and_corruption() {
        let cipher = cipher(MemoryKeys::default());
        let ciphertext = cipher
            .encrypt(b"payload")
            .await
            .unwrap_or_else(|error| panic!("encrypt: {error}"));

        let other = EnvelopeMigrationCipher::new(
            EnvelopeEncryption::new(
                MemoryKeys::default(),
                KeyId::new("kms/test/key").unwrap_or_else(|error| panic!("key id: {error}")),
            ),
            EncryptionContext::new("tenant-b", "migration-test", BTreeMap::new())
                .unwrap_or_else(|error| panic!("context: {error}")),
        );
        assert!(matches!(
            other.decrypt(&ciphertext).await,
            Err(MigrationError::DecryptionFailed)
        ));

        let mut corrupted = ciphertext;
        let last = corrupted.len() - 1;
        corrupted[last] ^= 1;
        assert!(matches!(
            cipher.decrypt(&corrupted).await,
            Err(MigrationError::DecryptionFailed)
        ));
    }
}
