// Test-only fail-fast setup assertions; production paths never panic on
// fallible input.
#![allow(clippy::expect_used)]

use std::{
    collections::BTreeMap,
    io::Cursor,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use super::*;
use crate::{GeneratedDataKey, KeyManagementError, ProviderFuture};

struct MockKeys {
    keys: Mutex<BTreeMap<Vec<u8>, [u8; 32]>>,
    seed: u8,
    unwrap_calls: AtomicUsize,
    fail: AtomicBool,
}

impl MockKeys {
    fn new(seed: u8) -> Self {
        Self {
            keys: Mutex::new(BTreeMap::new()),
            seed,
            unwrap_calls: AtomicUsize::new(0),
            fail: AtomicBool::new(false),
        }
    }

    fn set_fail(&self, fail: bool) {
        self.fail.store(fail, Ordering::SeqCst);
    }

    fn unwrap_calls(&self) -> usize {
        self.unwrap_calls.load(Ordering::SeqCst)
    }
}

impl DataKeyProvider for MockKeys {
    fn create_data_key<'a>(
        &'a self,
        key_id: &'a KeyId,
        _context: &'a EncryptionContext,
    ) -> ProviderFuture<'a, GeneratedDataKey> {
        Box::pin(async move {
            if self.fail.load(Ordering::SeqCst) {
                return Err(KeyManagementError::provider_failure_message(
                    "test data key provider",
                    "injected provider failure",
                ));
            }
            let (wrapped, bytes) = {
                let mut keys = self.keys.lock().map_err(|_| {
                    KeyManagementError::provider_failure_message(
                        "lock test data keys",
                        "test data key lock poisoned",
                    )
                })?;
                let counter = u8::try_from(keys.len()).map_err(|_| {
                    KeyManagementError::provider_failure_message(
                        "lock test data keys",
                        "test data key lock poisoned",
                    )
                })?;
                let wrapped = vec![self.seed, counter, 0, 0];
                let bytes = [self.seed ^ counter; 32];
                keys.insert(wrapped.clone(), bytes);
                (wrapped, bytes)
            };
            Ok(GeneratedDataKey {
                plaintext: DataKey::from_bytes(bytes),
                encrypted: EncryptedDataKey::new(key_id.clone(), "v1", wrapped)?,
            })
        })
    }

    fn unwrap_data_key<'a>(
        &'a self,
        key: &'a EncryptedDataKey,
        _context: &'a EncryptionContext,
    ) -> ProviderFuture<'a, DataKey> {
        self.unwrap_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            if self.fail.load(Ordering::SeqCst) {
                return Err(KeyManagementError::provider_failure_message(
                    "test data key provider",
                    "injected provider failure",
                ));
            }
            let keys = self.keys.lock().map_err(|_| {
                KeyManagementError::provider_failure_message(
                    "lock test data keys",
                    "test data key lock poisoned",
                )
            })?;
            keys.get(key.ciphertext())
                .map(|bytes| DataKey::from_bytes(*bytes))
                .ok_or_else(|| {
                    KeyManagementError::provider_failure_message(
                        "test data key provider",
                        "unknown test wrapped key",
                    )
                })
        })
    }

    fn rewrap_data_key<'a>(
        &'a self,
        _key: &'a EncryptedDataKey,
        _destination: &'a KeyId,
        _context: &'a EncryptionContext,
    ) -> ProviderFuture<'a, EncryptedDataKey> {
        Box::pin(async { Err(KeyManagementError::UnsupportedOperation) })
    }
}

fn key_id() -> KeyId {
    KeyId::new("kek-test-1").expect("valid key id")
}

/// `'static` writer used to observe streamed output.
#[derive(Clone, Default)]
struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

impl SharedBuffer {
    fn bytes(&self) -> Vec<u8> {
        self.0.lock().expect("test buffer lock").clone()
    }
}

impl std::io::Write for SharedBuffer {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .expect("test buffer lock")
            .extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn context(tenant: &str, resource: &str) -> EncryptionContext {
    EncryptionContext::new(tenant, resource, BTreeMap::new()).expect("valid context")
}

fn provider(seed: u8) -> EnvelopeEncryption<MockKeys> {
    EnvelopeEncryption::new(MockKeys::new(seed), key_id())
}

fn split(envelope: &[u8]) -> (Header, Vec<u8>) {
    let mut cursor = Cursor::new(envelope);
    let header = Header::read(&mut cursor).expect("valid header");
    let position = cursor.position() as usize;
    (header, envelope[position..].to_vec())
}

fn join(header: &Header, payload: &[u8]) -> Vec<u8> {
    let mut output = Vec::new();
    header.write(&mut output).expect("header writes");
    output.extend_from_slice(payload);
    output
}

#[tokio::test]
async fn round_trip_binds_context() {
    let provider = provider(7);
    let context = context("tenant-a", "document/1");
    let plaintext = b"secret payload";
    let envelope = provider
        .encrypt(&context, plaintext)
        .await
        .expect("encrypts");
    assert!(envelope.starts_with(b"AXVE"));
    let (_, payload) = split(&envelope);
    assert!(envelope.len() - payload.len() <= MAX_HEADER_BYTES);
    let cleartext = provider
        .decrypt(&context, &envelope)
        .await
        .expect("decrypts");
    assert_eq!(cleartext.with_bytes(|bytes| bytes.to_vec()), plaintext);
    assert_eq!(format!("{cleartext:?}"), "Cleartext([REDACTED])");
}

#[tokio::test]
async fn context_mismatch_fails_before_the_key_provider() {
    let provider = provider(7);
    let envelope = provider
        .encrypt(&context("tenant-a", "document/1"), b"secret")
        .await
        .expect("encrypts");
    let error = provider
        .decrypt(&context("tenant-b", "document/1"), &envelope)
        .await
        .expect_err("context mismatch fails");
    assert!(matches!(error, EnvelopeError::ContextMismatch));
    assert_eq!(provider.keys.unwrap_calls(), 0);
}

#[tokio::test]
async fn wrong_key_and_tampered_wrapped_key_fail_closed() {
    let encrypting = provider(7);
    let envelope = encrypting
        .encrypt(&context("tenant-a", "document/1"), b"secret")
        .await
        .expect("encrypts");
    let other = provider(9);
    let error = other
        .decrypt(&context("tenant-a", "document/1"), &envelope)
        .await
        .expect_err("wrong key fails");
    assert!(matches!(
        error,
        EnvelopeError::KeyProvider(KeyManagementError::ProviderFailure { .. })
    ));

    let (mut header, payload) = split(&envelope);
    header.wrapped_key[0] ^= 1;
    let error = encrypting
        .decrypt(&context("tenant-a", "document/1"), &join(&header, &payload))
        .await
        .expect_err("tampered wrapped key fails");
    assert!(matches!(
        error,
        EnvelopeError::KeyProvider(KeyManagementError::ProviderFailure { .. })
    ));
}

#[tokio::test]
async fn tampered_context_hash_and_payload_fail_closed() {
    let provider = provider(7);
    let context = context("tenant-a", "document/1");
    let envelope = provider
        .encrypt(&context, b"secret")
        .await
        .expect("encrypts");

    let (mut header, payload) = split(&envelope);
    header.context_hash[0] ^= 1;
    let error = provider
        .decrypt(&context, &join(&header, &payload))
        .await
        .expect_err("tampered context hash fails");
    assert!(matches!(error, EnvelopeError::ContextMismatch));

    let (header, mut payload) = split(&envelope);
    let last = payload.len() - 1;
    payload[last] ^= 1;
    let error = provider
        .decrypt(&context, &join(&header, &payload))
        .await
        .expect_err("tampered payload fails");
    assert!(matches!(error, EnvelopeError::DecryptionFailed));
}

#[tokio::test]
async fn truncated_and_oversized_headers_are_rejected() {
    let provider = provider(7);
    let context = context("tenant-a", "document/1");
    let envelope = provider
        .encrypt(&context, b"secret")
        .await
        .expect("encrypts");
    let error = provider
        .decrypt(&context, &envelope[..10])
        .await
        .expect_err("truncated header fails");
    assert!(matches!(error, EnvelopeError::InvalidHeader));

    let mut oversized = envelope.clone();
    // key id length is the first big-endian u16 after magic/version/flags.
    oversized[6] = 0xFF;
    oversized[7] = 0xFF;
    let error = provider
        .decrypt(&context, &oversized)
        .await
        .expect_err("oversized key id fails");
    assert!(matches!(error, EnvelopeError::InvalidHeader));

    let mut unsupported = envelope.clone();
    unsupported[4] = 2;
    let error = provider
        .decrypt(&context, &unsupported)
        .await
        .expect_err("unsupported version fails");
    assert!(matches!(error, EnvelopeError::UnsupportedVersion));
}

#[tokio::test]
async fn key_provider_failure_never_produces_plaintext() {
    let provider = provider(7);
    let context = context("tenant-a", "document/1");
    let envelope = provider
        .encrypt(&context, b"secret")
        .await
        .expect("encrypts");
    provider.keys.set_fail(true);
    let output = SharedBuffer::default();
    let error = provider
        .decrypt_stream(&context, Cursor::new(envelope), output.clone())
        .await
        .expect_err("provider failure fails");
    assert!(matches!(
        error,
        EnvelopeError::KeyProvider(KeyManagementError::ProviderFailure { .. })
    ));
    assert!(output.bytes().is_empty());

    provider.keys.set_fail(true);
    let error = provider
        .encrypt(&context, b"secret")
        .await
        .expect_err("provider failure fails encryption");
    assert!(matches!(
        error,
        EnvelopeError::KeyProvider(KeyManagementError::ProviderFailure { .. })
    ));
}

#[tokio::test]
async fn large_objects_stream_through_the_standard_age_format() {
    let provider = provider(7);
    let context = context("tenant-a", "backup/1");
    let plaintext: Vec<u8> = (0..1_048_576).map(|index| (index % 251) as u8).collect();
    let envelope = SharedBuffer::default();
    provider
        .encrypt_stream(&context, Cursor::new(plaintext.clone()), envelope.clone())
        .await
        .expect("streams encryption");
    let envelope = envelope.bytes();
    // The payload after the header is a standard age v1 file.
    let (_, payload) = split(&envelope);
    assert!(payload.starts_with(b"age-encryption.org/v1\n"));

    let decrypted = SharedBuffer::default();
    provider
        .decrypt_stream(&context, Cursor::new(envelope), decrypted.clone())
        .await
        .expect("streams decryption");
    assert_eq!(decrypted.bytes(), plaintext);
}

#[tokio::test]
async fn cross_resource_envelope_swap_is_rejected() {
    let provider = provider(7);
    let first = provider
        .encrypt(&context("tenant-a", "document/1"), b"first")
        .await
        .expect("encrypts");
    let second = provider
        .encrypt(&context("tenant-a", "document/2"), b"second")
        .await
        .expect("encrypts");
    let (_, second_payload) = split(&second);
    let (first_header, _) = split(&first);
    let error = provider
        .decrypt(
            &context("tenant-a", "document/1"),
            &join(&first_header, &second_payload),
        )
        .await
        .expect_err("swapped payload fails");
    assert!(matches!(error, EnvelopeError::DecryptionFailed));
}

#[tokio::test]
async fn empty_and_short_keys_are_rejected() {
    let provider = provider(7);
    let context = context("tenant-a", "document/1");
    let envelope = provider
        .encrypt(&context, b"secret")
        .await
        .expect("encrypts");
    let (mut header, _) = split(&envelope);
    header.wrapped_key.clear();
    let mut output = Vec::new();
    assert!(matches!(
        header.write(&mut output),
        Err(EnvelopeError::InvalidHeader)
    ));
}

/// Property-based tests for the header codec and the context hash. They run
/// with the `envelope-age` feature (CI uses `--all-features`).
mod properties {
    use super::*;
    use proptest::prelude::*;

    fn header_strategy() -> impl Strategy<Value = Header> {
        (
            "[A-Za-z0-9][A-Za-z0-9._/-]{0,31}",
            "[A-Za-z0-9][A-Za-z0-9._-]{0,15}",
            any::<[u8; 32]>(),
            prop::collection::vec(any::<u8>(), 1..=64),
        )
            .prop_map(|(key_id, key_version, context_hash, wrapped_key)| Header {
                key_id: KeyId::new(key_id).expect("generated key id is valid"),
                key_version,
                context_hash,
                wrapped_key,
            })
    }

    fn context_strategy() -> impl Strategy<Value = EncryptionContext> {
        (
            "[A-Za-z0-9][A-Za-z0-9._/-]{0,31}",
            "[A-Za-z0-9][A-Za-z0-9._/-]{0,31}",
            prop::collection::btree_map("[A-Za-z0-9._-]{1,16}", ".{0,32}", 0..=8),
        )
            .prop_map(|(tenant, resource, attributes)| {
                EncryptionContext::new(tenant, resource, attributes)
                    .expect("generated context is valid")
            })
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 128, ..ProptestConfig::default() })]

        /// Any byte string is either a header whose fields respect the
        /// documented bounds or a typed error; it never panics. An accepted
        /// header always re-encodes to itself.
        #[test]
        fn prop_header_read_is_total(
            bytes in prop::collection::vec(any::<u8>(), 0..=MAX_HEADER_BYTES + 32)
        ) {
            match Header::read(&mut Cursor::new(bytes)) {
                Ok(header) => {
                    prop_assert!(!header.key_id.as_str().is_empty());
                    prop_assert!(header.key_id.as_str().len() <= MAX_KEY_ID_BYTES);
                    prop_assert!(!header.key_version.is_empty());
                    prop_assert!(header.key_version.len() <= MAX_KEY_VERSION_BYTES);
                    prop_assert!(!header.wrapped_key.is_empty());
                    prop_assert!(header.wrapped_key.len() <= MAX_WRAPPED_KEY_BYTES);
                    let mut encoded = Vec::new();
                    header.write(&mut encoded).expect("decoded header re-encodes");
                    prop_assert!(encoded.len() <= MAX_HEADER_BYTES);
                    let redecoded = Header::read(&mut Cursor::new(encoded))
                        .expect("re-encoded header decodes");
                    prop_assert_eq!(redecoded, header);
                }
                Err(error) => prop_assert!(matches!(
                    error,
                    EnvelopeError::InvalidHeader | EnvelopeError::UnsupportedVersion
                )),
            }
        }

        /// Valid headers survive write -> read unchanged.
        #[test]
        fn prop_header_write_read_round_trips(header in header_strategy()) {
            let mut encoded = Vec::new();
            header.write(&mut encoded).expect("header encodes");
            let decoded = Header::read(&mut Cursor::new(encoded)).expect("encoded header decodes");
            prop_assert_eq!(decoded, header);
        }

        /// A truncated header is rejected: the codec never returns a partial
        /// header for a prefix of a valid encoding.
        #[test]
        fn prop_truncated_header_is_rejected(
            header in header_strategy(),
            position in 0u16..1000,
        ) {
            let mut encoded = Vec::new();
            header.write(&mut encoded).expect("header encodes");
            let cut = (usize::from(position) * encoded.len()) / 1000;
            prop_assert!(cut < encoded.len());
            prop_assert!(Header::read(&mut Cursor::new(&encoded[..cut])).is_err());
        }

        /// The context hash is deterministic and, in bounded samples, distinct
        /// contexts never share a hash.
        #[test]
        fn prop_context_hash_is_deterministic_and_distinguishes_contexts(
            left in context_strategy(),
            right in context_strategy(),
        ) {
            prop_assert_eq!(context_hash(&left).ok(), context_hash(&left).ok());
            if let (Some(left_hash), Some(right_hash)) =
                (context_hash(&left).ok(), context_hash(&right).ok())
                && left != right
            {
                prop_assert_ne!(left_hash, right_hash);
            }
        }
    }
}
