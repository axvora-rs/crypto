use super::{
    AGE_PQ_IDENTITY_HRP, CONTEXT_HASH_DOMAIN, FORMAT_VERSION, MAGIC, MAX_HEADER_BYTES,
    MAX_KEY_ID_BYTES, MAX_KEY_VERSION_BYTES, MAX_WRAPPED_KEY_BYTES,
};
use crate::{DataKey, EncryptionContext, EnvelopeError, KeyId};
use age::secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    str::FromStr,
};
use zeroize::Zeroizing;

#[derive(Debug, Eq, PartialEq)]
pub(super) struct Header {
    pub(super) key_id: KeyId,
    pub(super) key_version: String,
    pub(super) context_hash: [u8; 32],
    pub(super) wrapped_key: Vec<u8>,
}

impl Header {
    pub(super) fn write(&self, output: &mut impl Write) -> Result<(), EnvelopeError> {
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

    pub(super) fn read(input: &mut impl Read) -> Result<Self, EnvelopeError> {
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

pub(super) fn write_u16(output: &mut impl Write, value: usize) -> Result<(), EnvelopeError> {
    let value = u16::try_from(value).map_err(|_| EnvelopeError::InvalidHeader)?;
    output
        .write_all(&value.to_be_bytes())
        .map_err(|_| EnvelopeError::IoFailed)
}

pub(super) fn read_exact(input: &mut impl Read, buffer: &mut [u8]) -> Result<(), EnvelopeError> {
    input
        .read_exact(buffer)
        .map_err(|_| EnvelopeError::InvalidHeader)
}

pub(super) fn read_vec(input: &mut impl Read, len: usize) -> Result<Vec<u8>, EnvelopeError> {
    // The length is validated against a fixed bound before allocation.
    let mut buffer = vec![0_u8; len];
    read_exact(input, &mut buffer)?;
    Ok(buffer)
}

/// Computes the domain-separated hash of the caller's authenticated context.
pub(super) fn context_hash(context: &EncryptionContext) -> Result<[u8; 32], EnvelopeError> {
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
pub(super) fn pq_identity(dek: &DataKey) -> Result<age::pq::Identity, EnvelopeError> {
    dek.with_bytes(|bytes| {
        let hrp = bech32::Hrp::parse_unchecked(AGE_PQ_IDENTITY_HRP);
        let encoded =
            Zeroizing::new(age_core::primitives::bech32_encode(hrp, bytes).to_uppercase());
        let secret = SecretString::from(encoded.as_str().to_owned());
        age::pq::Identity::from_str(secret.expose_secret())
            .map_err(|_| EnvelopeError::EncryptionFailed)
    })
}
