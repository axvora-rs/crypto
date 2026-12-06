//! Authenticated streaming envelope encryption built on the age v1 format.
//!
//! Every object gets a random 256-bit data-encryption key (DEK) from the
//! configured [`DataKeyProvider`]. The DEK is the seed of an age post-quantum
//! (X-Wing) recipient, and only its provider-wrapped form is stored in the
//! envelope header. The payload is encrypted with the standard age v1
//! streaming construction (ChaCha20-Poly1305 STREAM plus an authenticated
//! header), so no streaming protocol is invented here.
//!
//! The header is a small versioned container:
//!
//! ```text
//! "AXVE" | version u8 | flags u8 | key id | key version |
//! context hash [32] | wrapped DEK
//! ```
//!
//! The context hash binds the envelope to the caller's tenant, resource, and
//! attributes. It is verified before the key provider is called. The wrapped
//! DEK is authenticated by the key provider under the same context, so header
//! tampering, wrong keys, and cross-tenant swaps fail closed.

use std::{
    io::{BufReader, Read, Write},
    str::FromStr,
};

use age::secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    AuthenticatedEncryptionProvider, Cleartext, DataKey, DataKeyProvider, EncryptedDataKey,
    EncryptionContext, EncryptionFuture, EnvelopeError, KeyId,
};

/// Magic bytes identifying an AXVORA envelope.
const MAGIC: [u8; 4] = *b"AXVE";
/// Envelope header format version.
const FORMAT_VERSION: u8 = 1;
const MAX_KEY_ID_BYTES: usize = 256;
const MAX_KEY_VERSION_BYTES: usize = 128;
const MAX_WRAPPED_KEY_BYTES: usize = 4096;
const MAX_HEADER_BYTES: usize =
    8 + MAX_KEY_ID_BYTES + 2 + MAX_KEY_VERSION_BYTES + 32 + 2 + MAX_WRAPPED_KEY_BYTES;
/// Domain separator for the envelope context hash.
const CONTEXT_HASH_DOMAIN: &[u8] = b"axvora-envelope-context-v1";
/// age identity prefix used for the post-quantum recipient.
const AGE_PQ_IDENTITY_HRP: &str = "AGE-SECRET-KEY-PQ-";
/// Copy buffer for streaming payloads.
const COPY_BUFFER_BYTES: usize = 64 * 1024;

/// Envelope header. It contains metadata and a provider-wrapped DEK only.
#[derive(Debug, Eq, PartialEq)]
struct Header {
    key_id: KeyId,
    key_version: String,
    context_hash: [u8; 32],
    wrapped_key: Vec<u8>,
}

impl Header {
    fn write(&self, output: &mut impl Write) -> Result<(), EnvelopeError> {
        let key_id = self.key_id.as_str().as_bytes();
        let key_version = self.key_version.as_bytes();
        if key_id.is_empty()
            || key_id.len() > MAX_KEY_ID_BYTES
            || key_version.is_empty()
            || key_version.len() > MAX_KEY_VERSION_BYTES
            || self.wrapped_key.is_empty()
            || self.wrapped_key.len() > MAX_WRAPPED_KEY_BYTES
        {
            return Err(EnvelopeError::InvalidHeader);
        }
        let total = 8 + key_id.len() + 2 + key_version.len() + 32 + 2 + self.wrapped_key.len();
        if total > MAX_HEADER_BYTES {
            return Err(EnvelopeError::InvalidHeader);
        }
        output
            .write_all(&MAGIC)
            .map_err(|_| EnvelopeError::IoFailed)?;
        output
            .write_all(&[FORMAT_VERSION, 0])
            .map_err(|_| EnvelopeError::IoFailed)?;
        write_u16(output, key_id.len())?;
        output
            .write_all(key_id)
            .map_err(|_| EnvelopeError::IoFailed)?;
        write_u16(output, key_version.len())?;
        output
            .write_all(key_version)
            .map_err(|_| EnvelopeError::IoFailed)?;
        output
            .write_all(&self.context_hash)
            .map_err(|_| EnvelopeError::IoFailed)?;
        write_u16(output, self.wrapped_key.len())?;
        output
            .write_all(&self.wrapped_key)
            .map_err(|_| EnvelopeError::IoFailed)
    }

    fn read(input: &mut impl Read) -> Result<Self, EnvelopeError> {
        let mut prefix = [0_u8; 8];
        read_exact(input, &mut prefix)?;
        if prefix[0..4] != MAGIC {
            return Err(EnvelopeError::InvalidHeader);
        }
        if prefix[4] != FORMAT_VERSION {
            return Err(EnvelopeError::UnsupportedVersion);
        }
        if prefix[5] != 0 {
            return Err(EnvelopeError::InvalidHeader);
        }
        let key_id_len = usize::from(u16::from_be_bytes([prefix[6], prefix[7]]));
        if key_id_len == 0 || key_id_len > MAX_KEY_ID_BYTES {
            return Err(EnvelopeError::InvalidHeader);
        }
        let key_id_bytes = read_vec(input, key_id_len)?;
        let key_id =
            KeyId::new(String::from_utf8(key_id_bytes).map_err(|_| EnvelopeError::InvalidHeader)?)
                .map_err(|_| EnvelopeError::InvalidHeader)?;

        let mut version_len = [0_u8; 2];
        read_exact(input, &mut version_len)?;
        let version_len = usize::from(u16::from_be_bytes(version_len));
        if version_len == 0 || version_len > MAX_KEY_VERSION_BYTES {
            return Err(EnvelopeError::InvalidHeader);
        }
        let key_version = String::from_utf8(read_vec(input, version_len)?)
            .map_err(|_| EnvelopeError::InvalidHeader)?;
        if key_version.trim().is_empty() || key_version.chars().any(char::is_control) {
            return Err(EnvelopeError::InvalidHeader);
        }

        let mut context_hash = [0_u8; 32];
        read_exact(input, &mut context_hash)?;

        let mut wrapped_len = [0_u8; 2];
        read_exact(input, &mut wrapped_len)?;
        let wrapped_len = usize::from(u16::from_be_bytes(wrapped_len));
        if wrapped_len == 0 || wrapped_len > MAX_WRAPPED_KEY_BYTES {
            return Err(EnvelopeError::InvalidHeader);
        }
        let wrapped_key = read_vec(input, wrapped_len)?;
        Ok(Self {
            key_id,
            key_version,
            context_hash,
            wrapped_key,
        })
    }
}

fn write_u16(output: &mut impl Write, value: usize) -> Result<(), EnvelopeError> {
    let value = u16::try_from(value).map_err(|_| EnvelopeError::InvalidHeader)?;
    output
        .write_all(&value.to_be_bytes())
        .map_err(|_| EnvelopeError::IoFailed)
}

fn read_exact(input: &mut impl Read, buffer: &mut [u8]) -> Result<(), EnvelopeError> {
    input
        .read_exact(buffer)
        .map_err(|_| EnvelopeError::InvalidHeader)
}

fn read_vec(input: &mut impl Read, len: usize) -> Result<Vec<u8>, EnvelopeError> {
    // The length is validated against a fixed bound before allocation.
    let mut buffer = vec![0_u8; len];
    read_exact(input, &mut buffer)?;
    Ok(buffer)
}

/// Computes the domain-separated hash of the caller's authenticated context.
fn context_hash(context: &EncryptionContext) -> Result<[u8; 32], EnvelopeError> {
    let canonical = context
        .canonical_bytes()
        .map_err(EnvelopeError::KeyProvider)?;
    let mut hasher = Sha256::new();
    hasher.update(CONTEXT_HASH_DOMAIN);
    hasher.update([0_u8]);
    hasher.update(&canonical);
    Ok(hasher.finalize().into())
}

/// Builds an age post-quantum identity from a data key.
///
/// The DEK is high-entropy key material, so it is a valid X-Wing seed. The
/// intermediate Bech32 text is zeroized after parsing.
fn pq_identity(dek: &DataKey) -> Result<age::pq::Identity, EnvelopeError> {
    dek.with_bytes(|bytes| {
        let hrp = bech32::Hrp::parse_unchecked(AGE_PQ_IDENTITY_HRP);
        let encoded =
            Zeroizing::new(age_core::primitives::bech32_encode(hrp, bytes).to_uppercase());
        let secret = SecretString::from(encoded.as_str().to_owned());
        age::pq::Identity::from_str(secret.expose_secret())
            .map_err(|_| EnvelopeError::EncryptionFailed)
    })
}

/// Envelope encryption backed by a data-key provider.
///
/// `key_id` identifies the key-encryption key (KEK). Data keys are generated
/// and unwrapped by the provider; the KEK never enters this process in
/// plaintext.
pub struct EnvelopeEncryption<P> {
    keys: P,
    key_id: KeyId,
}

impl<P: DataKeyProvider> EnvelopeEncryption<P> {
    pub fn new(keys: P, key_id: KeyId) -> Self {
        Self { keys, key_id }
    }

    /// Encrypts a stream. `input` and `output` are processed in the blocking
    /// pool when a Tokio runtime is available. On error the output must be
    /// discarded; callers writing to durable storage should stage and commit
    /// atomically.
    pub async fn encrypt_stream<R, W>(
        &self,
        context: &EncryptionContext,
        input: R,
        output: W,
    ) -> Result<(), EnvelopeError>
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
    {
        self.encrypt_inner(context, input, output).await.map(|_| ())
    }

    /// Decrypts a stream into `output`. The context must match the one used at
    /// encryption time. On error the output must be discarded.
    pub async fn decrypt_stream<R, W>(
        &self,
        context: &EncryptionContext,
        input: R,
        output: W,
    ) -> Result<(), EnvelopeError>
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
    {
        self.decrypt_inner(context, input, output).await.map(|_| ())
    }

    async fn encrypt_inner<R, W>(
        &self,
        context: &EncryptionContext,
        input: R,
        mut output: W,
    ) -> Result<W, EnvelopeError>
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
    {
        let generated = self
            .keys
            .create_data_key(&self.key_id, context)
            .await
            .map_err(EnvelopeError::KeyProvider)?;
        let header = Header {
            key_id: generated.encrypted.key_id().clone(),
            key_version: generated.encrypted.key_version().to_owned(),
            context_hash: context_hash(context)?,
            wrapped_key: generated.encrypted.ciphertext().to_vec(),
        };
        header.write(&mut output)?;
        let dek = generated.plaintext;
        run_blocking(move || encrypt_payload(&dek, input, output)).await
    }

    async fn decrypt_inner<R, W>(
        &self,
        context: &EncryptionContext,
        mut input: R,
        output: W,
    ) -> Result<W, EnvelopeError>
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
    {
        let header = Header::read(&mut input)?;
        let expected = context_hash(context)?;
        if header.context_hash != expected {
            return Err(EnvelopeError::ContextMismatch);
        }
        let wrapped = EncryptedDataKey::new(header.key_id, header.key_version, header.wrapped_key)
            .map_err(EnvelopeError::KeyProvider)?;
        let dek = self
            .keys
            .unwrap_data_key(&wrapped, context)
            .await
            .map_err(EnvelopeError::KeyProvider)?;
        run_blocking(move || decrypt_payload(&dek, input, output)).await
    }
}

impl<P: DataKeyProvider> AuthenticatedEncryptionProvider for EnvelopeEncryption<P> {
    fn encrypt<'a>(
        &'a self,
        context: &'a EncryptionContext,
        plaintext: &'a [u8],
    ) -> EncryptionFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let input = std::io::Cursor::new(plaintext.to_vec());
            self.encrypt_inner(context, input, Vec::new()).await
        })
    }

    fn decrypt<'a>(
        &'a self,
        context: &'a EncryptionContext,
        ciphertext: &'a [u8],
    ) -> EncryptionFuture<'a, Cleartext> {
        Box::pin(async move {
            let input = std::io::Cursor::new(ciphertext.to_vec());
            let plaintext = self.decrypt_inner(context, input, Vec::new()).await?;
            Ok(Cleartext::from_bytes(plaintext))
        })
    }
}

/// Runs the blocking age payload work without stalling an async executor.
async fn run_blocking<T, F>(task: F) -> Result<T, EnvelopeError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, EnvelopeError> + Send + 'static,
{
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => handle
            .spawn_blocking(task)
            .await
            .map_err(|_| EnvelopeError::TaskFailed)?,
        Err(_) => task(),
    }
}

fn encrypt_payload<R: Read, W: Write>(
    dek: &DataKey,
    mut input: R,
    output: W,
) -> Result<W, EnvelopeError> {
    let identity = pq_identity(dek)?;
    let recipient = identity.to_public();
    let encryptor =
        age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
            .map_err(|_| EnvelopeError::EncryptionFailed)?;
    let mut writer = encryptor
        .wrap_output(output)
        .map_err(|_| EnvelopeError::IoFailed)?;
    copy(&mut input, &mut writer).map_err(|error| match error {
        CopyError::Read => EnvelopeError::IoFailed,
        CopyError::Write => EnvelopeError::IoFailed,
    })?;
    writer.finish().map_err(|_| EnvelopeError::IoFailed)
}

fn decrypt_payload<R: Read, W: Write>(
    dek: &DataKey,
    input: R,
    mut output: W,
) -> Result<W, EnvelopeError> {
    let identity = pq_identity(dek)?;
    let decryptor = age::Decryptor::new_buffered(BufReader::new(input))
        .map_err(|_| EnvelopeError::DecryptionFailed)?;
    let mut reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(|_| EnvelopeError::DecryptionFailed)?;
    let mut buffer = [0_u8; COPY_BUFFER_BYTES];
    loop {
        let read = reader
            .read(&mut buffer)
            .map_err(|_| EnvelopeError::DecryptionFailed)?;
        if read == 0 {
            break;
        }
        output
            .write_all(&buffer[..read])
            .map_err(|_| EnvelopeError::IoFailed)?;
    }
    Ok(output)
}

enum CopyError {
    Read,
    Write,
}

fn copy(input: &mut impl Read, output: &mut impl Write) -> Result<(), CopyError> {
    let mut buffer = [0_u8; COPY_BUFFER_BYTES];
    loop {
        let read = input.read(&mut buffer).map_err(|_| CopyError::Read)?;
        if read == 0 {
            return Ok(());
        }
        output
            .write_all(&buffer[..read])
            .map_err(|_| CopyError::Write)?;
    }
}

#[cfg(test)]
mod tests {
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
                    return Err(KeyManagementError::ProviderFailure);
                }
                let (wrapped, bytes) = {
                    let mut keys = self
                        .keys
                        .lock()
                        .map_err(|_| KeyManagementError::ProviderFailure)?;
                    let counter = u8::try_from(keys.len())
                        .map_err(|_| KeyManagementError::ProviderFailure)?;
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
                    return Err(KeyManagementError::ProviderFailure);
                }
                let keys = self
                    .keys
                    .lock()
                    .map_err(|_| KeyManagementError::ProviderFailure)?;
                keys.get(key.ciphertext())
                    .map(|bytes| DataKey::from_bytes(*bytes))
                    .ok_or(KeyManagementError::ProviderFailure)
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
        assert_eq!(error, EnvelopeError::ContextMismatch);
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
        assert_eq!(
            error,
            EnvelopeError::KeyProvider(KeyManagementError::ProviderFailure)
        );

        let (mut header, payload) = split(&envelope);
        header.wrapped_key[0] ^= 1;
        let error = encrypting
            .decrypt(&context("tenant-a", "document/1"), &join(&header, &payload))
            .await
            .expect_err("tampered wrapped key fails");
        assert_eq!(
            error,
            EnvelopeError::KeyProvider(KeyManagementError::ProviderFailure)
        );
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
        assert_eq!(error, EnvelopeError::ContextMismatch);

        let (header, mut payload) = split(&envelope);
        let last = payload.len() - 1;
        payload[last] ^= 1;
        let error = provider
            .decrypt(&context, &join(&header, &payload))
            .await
            .expect_err("tampered payload fails");
        assert_eq!(error, EnvelopeError::DecryptionFailed);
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
        assert_eq!(error, EnvelopeError::InvalidHeader);

        let mut oversized = envelope.clone();
        // key id length is the first big-endian u16 after magic/version/flags.
        oversized[6] = 0xFF;
        oversized[7] = 0xFF;
        let error = provider
            .decrypt(&context, &oversized)
            .await
            .expect_err("oversized key id fails");
        assert_eq!(error, EnvelopeError::InvalidHeader);

        let mut unsupported = envelope.clone();
        unsupported[4] = 2;
        let error = provider
            .decrypt(&context, &unsupported)
            .await
            .expect_err("unsupported version fails");
        assert_eq!(error, EnvelopeError::UnsupportedVersion);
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
        assert_eq!(
            error,
            EnvelopeError::KeyProvider(KeyManagementError::ProviderFailure)
        );
        assert!(output.bytes().is_empty());

        provider.keys.set_fail(true);
        let error = provider
            .encrypt(&context, b"secret")
            .await
            .expect_err("provider failure fails encryption");
        assert_eq!(
            error,
            EnvelopeError::KeyProvider(KeyManagementError::ProviderFailure)
        );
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
        assert_eq!(error, EnvelopeError::DecryptionFailed);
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
        assert_eq!(header.write(&mut output), Err(EnvelopeError::InvalidHeader));
    }
}
