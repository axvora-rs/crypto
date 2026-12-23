use std::{fmt, future::Future, pin::Pin};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::key_management::{EncryptionContext, KeyManagementError};

/// Decrypted application data held in zeroizing memory. Access is
/// closure-scoped so the bytes cannot be formatted or serialized accidentally.
pub struct Cleartext(Zeroizing<Vec<u8>>);

impl Cleartext {
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn with_bytes<T>(&self, operation: impl FnOnce(&[u8]) -> T) -> T {
        operation(&self.0)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Cleartext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Cleartext([REDACTED])")
    }
}

/// Safe envelope-encryption failure categories. Implementations must not
/// include key material, plaintext, or provider payloads in these values.
#[derive(Clone, Debug, Error)]
pub enum EnvelopeError {
    #[error("envelope header is invalid or truncated")]
    InvalidHeader,
    #[error("envelope format version is not supported")]
    UnsupportedVersion,
    #[error("envelope encryption context does not match")]
    ContextMismatch,
    #[error("key provider operation failed")]
    KeyProvider(KeyManagementError),
    #[error("authenticated decryption failed")]
    DecryptionFailed,
    #[error("envelope encryption failed")]
    EncryptionFailed,
    #[error("envelope input or output failed")]
    IoFailed,
    #[error("envelope worker task failed")]
    TaskFailed,
}

pub type EncryptionFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, EnvelopeError>> + Send + 'a>>;

/// Bounded authenticated encryption over application data. Streaming and
/// provider-specific extensions live on the concrete implementations.
pub trait AuthenticatedEncryptionProvider: Send + Sync {
    fn encrypt<'a>(
        &'a self,
        context: &'a EncryptionContext,
        plaintext: &'a [u8],
    ) -> EncryptionFuture<'a, Vec<u8>>;

    fn decrypt<'a>(
        &'a self,
        context: &'a EncryptionContext,
        ciphertext: &'a [u8],
    ) -> EncryptionFuture<'a, Cleartext>;
}

/// Standardized signature algorithm identifiers. Only algorithms with a
/// maintained implementation in this crate are represented.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SignatureAlgorithm {
    MlDsa44,
    MlDsa65,
    MlDsa87,
    /// SLH-DSA (FIPS 205) with SHAKE-128f parameters.
    SlhDsaShake128f,
}

impl SignatureAlgorithm {
    /// Standardized algorithm name (FIPS 204 / RFC 9964, FIPS 205).
    pub const fn identifier(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
            Self::SlhDsaShake128f => "SLH-DSA-SHAKE-128f",
        }
    }

    /// Accepts only exact standardized identifiers. Arbitrary JWT `alg`
    /// strings, legacy Dilithium names, and `none` are rejected.
    pub fn from_identifier(identifier: &str) -> Result<Self, SignatureError> {
        match identifier {
            "ML-DSA-44" => Ok(Self::MlDsa44),
            "ML-DSA-65" => Ok(Self::MlDsa65),
            "ML-DSA-87" => Ok(Self::MlDsa87),
            "SLH-DSA-SHAKE-128f" => Ok(Self::SlhDsaShake128f),
            _ => Err(SignatureError::UnsupportedAlgorithm),
        }
    }
}

/// Safe signature failure categories without key or payload material.
#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum SignatureError {
    #[error("signature algorithm is not supported")]
    UnsupportedAlgorithm,
    #[error("signing key is invalid")]
    InvalidKey,
    #[error("signature is invalid or does not match the message and key")]
    InvalidSignature,
    #[error("signature generation failed")]
    SigningFailed,
}

/// Digital signatures over application data. Implementations keep private
/// key material internal and expose only the public verifying key.
pub trait SignatureProvider: Send + Sync {
    fn algorithm(&self) -> SignatureAlgorithm;

    /// Encoded public verifying key. This is public information.
    fn verifying_key(&self) -> Vec<u8>;

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignatureError>;

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), SignatureError>;
}
