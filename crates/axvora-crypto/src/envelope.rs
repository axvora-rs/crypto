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

use std::io::{BufReader, Read, Write};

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
mod codec;

use codec::{Header, context_hash, pq_identity};

/// Parses one envelope header from `input`.
///
/// This is a hidden entry point for the out-of-tree cargo-fuzz targets in
/// `fuzz/`, enabled only by the `fuzzing` feature. It exercises exactly the
/// same codec as decryption without requiring a key provider or runtime.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn fuzz_read_header(input: &[u8]) -> Result<(), EnvelopeError> {
    Header::read(&mut std::io::Cursor::new(input)).map(|_| ())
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
        let dek = generated.plaintext;
        run_blocking(move || {
            header.write(&mut output)?;
            encrypt_payload(&dek, input, output)
        })
        .await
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
        let (header, input) = run_blocking(move || {
            let header = Header::read(&mut input)?;
            Ok((header, input))
        })
        .await?;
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
            let plaintext = Zeroizing::new(plaintext.to_vec());
            let input = std::io::Cursor::new(plaintext);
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
    let mut buffer = Zeroizing::new([0_u8; COPY_BUFFER_BYTES]);
    loop {
        let read = reader
            .read(&mut buffer[..])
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
    let mut buffer = Zeroizing::new([0_u8; COPY_BUFFER_BYTES]);
    loop {
        let read = input.read(&mut buffer[..]).map_err(|_| CopyError::Read)?;
        if read == 0 {
            return Ok(());
        }
        output
            .write_all(&buffer[..read])
            .map_err(|_| CopyError::Write)?;
    }
}

#[cfg(test)]
#[path = "envelope_tests.rs"]
mod tests;
