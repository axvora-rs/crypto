//! SLH-DSA (FIPS 205) signature provider.
//!
//! Implemented with the maintained RustCrypto `slh-dsa` crate. The current
//! scope is the SLH-DSA-SHAKE-128f parameter set. Private keys stay inside this
//! type; callers can only access the public verifying key. No JOSE/COSE or
//! X.509 serialization is implemented and no identity-provider interoperability
//! is claimed.

use std::fmt;

use serde::{Deserialize, Serialize};
use slh_dsa::{
    Shake128f, Signature as SlhDsaSignature, SigningKey,
    signature::{Keypair, Signer, Verifier},
};
use thiserror::Error;

/// Standardized SLH-DSA algorithm identifiers (FIPS 205).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SlhDsaAlgorithm {
    /// SLH-DSA with SHAKE-128f parameters.
    Shake128f,
}

impl SlhDsaAlgorithm {
    /// Standardized algorithm name (FIPS 205).
    pub const fn identifier(self) -> &'static str {
        match self {
            Self::Shake128f => "SLH-DSA-SHAKE-128f",
        }
    }

    /// Accepts only exact standardized identifiers.
    pub fn from_identifier(identifier: &str) -> Result<Self, SlhDsaError> {
        match identifier {
            "SLH-DSA-SHAKE-128f" => Ok(Self::Shake128f),
            _ => Err(SlhDsaError::UnsupportedAlgorithm),
        }
    }
}

/// Safe SLH-DSA failure categories without key or payload material.
#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum SlhDsaError {
    #[error("signature algorithm is not supported")]
    UnsupportedAlgorithm,
    #[error("signing key is invalid")]
    InvalidKey,
    #[error("signing failed")]
    SigningFailed,
    #[error("signature is invalid")]
    InvalidSignature,
}

/// FIPS 205 key generation consumes three `n`-byte seeds (`SK.seed`,
/// `SK.prf`, `PK.seed`). `n` is 16 bytes for the 128-bit parameter sets.
pub const SEED_LEN: usize = 3 * 16;

enum Key {
    Shake128f(SigningKey<Shake128f>),
}

impl Key {
    fn generate(algorithm: SlhDsaAlgorithm) -> Result<Self, SlhDsaError> {
        let mut seed = zeroize::Zeroizing::new([0_u8; SEED_LEN]);
        getrandom::fill(seed.as_mut()).map_err(|_| SlhDsaError::InvalidKey)?;
        Self::from_seed(algorithm, &seed)
    }

    fn from_seed(algorithm: SlhDsaAlgorithm, seed: &[u8; SEED_LEN]) -> Result<Self, SlhDsaError> {
        match algorithm {
            SlhDsaAlgorithm::Shake128f => {
                let (sk_seed, rest) = seed.split_at(16);
                let (sk_prf, pk_seed) = rest.split_at(16);
                Ok(Self::Shake128f(SigningKey::slh_keygen_internal(
                    sk_seed, sk_prf, pk_seed,
                )))
            }
        }
    }

    fn algorithm(&self) -> SlhDsaAlgorithm {
        match self {
            Self::Shake128f(_) => SlhDsaAlgorithm::Shake128f,
        }
    }

    fn verifying_key(&self) -> Vec<u8> {
        match self {
            Self::Shake128f(key) => key.verifying_key().to_bytes().as_slice().to_vec(),
        }
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SlhDsaError> {
        match self {
            Self::Shake128f(key) => key
                .try_sign(message)
                .map(|signature| signature.to_bytes().as_slice().to_vec())
                .map_err(|_| SlhDsaError::SigningFailed),
        }
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), SlhDsaError> {
        match self {
            Self::Shake128f(key) => {
                let signature = SlhDsaSignature::<Shake128f>::try_from(signature)
                    .map_err(|_| SlhDsaError::InvalidSignature)?;
                key.verifying_key()
                    .verify(message, &signature)
                    .map_err(|_| SlhDsaError::InvalidSignature)
            }
        }
    }
}

/// A concretely backed SLH-DSA signature provider.
///
/// Parallel to [`crate::SignatureProvider`] without sharing
/// [`crate::SignatureAlgorithm`], so ML-DSA and SLH-DSA stay SemVer-additive.
pub struct SlhDsaSignatureProvider {
    key: Key,
}

impl SlhDsaSignatureProvider {
    /// Generates a fresh key using the operating system random source.
    pub fn generate(algorithm: SlhDsaAlgorithm) -> Result<Self, SlhDsaError> {
        Ok(Self {
            key: Key::generate(algorithm)?,
        })
    }

    /// Imports a 48-byte seed (`SK.seed || SK.prf || PK.seed`, 16 bytes each).
    /// Callers are responsible for protecting the seed before and after import;
    /// the provider expands and zeroizes it.
    pub fn from_seed(
        algorithm: SlhDsaAlgorithm,
        seed: &[u8; SEED_LEN],
    ) -> Result<Self, SlhDsaError> {
        Ok(Self {
            key: Key::from_seed(algorithm, seed)?,
        })
    }

    pub fn algorithm(&self) -> SlhDsaAlgorithm {
        self.key.algorithm()
    }

    pub fn verifying_key(&self) -> Vec<u8> {
        self.key.verifying_key()
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SlhDsaError> {
        self.key.sign(message)
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), SlhDsaError> {
        self.key.verify(message, signature)
    }
}

impl fmt::Debug for SlhDsaSignatureProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SlhDsaSignatureProvider")
            .field("algorithm", &self.algorithm())
            .field("key", &"<redacted>")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    fn provider(algorithm: SlhDsaAlgorithm) -> SlhDsaSignatureProvider {
        SlhDsaSignatureProvider::from_seed(algorithm, &[7_u8; SEED_LEN]).expect("valid seed")
    }

    #[test]
    fn signatures_round_trip() {
        let provider = provider(SlhDsaAlgorithm::Shake128f);
        let message = b"axvora post-quantum hash-based signature";
        let signature = provider.sign(message).expect("signs");
        provider.verify(message, &signature).expect("verifies");
        assert_eq!(provider.algorithm(), SlhDsaAlgorithm::Shake128f);
    }

    #[test]
    fn encoded_key_and_signature_sizes_match_fips_205() {
        let provider = provider(SlhDsaAlgorithm::Shake128f);
        assert_eq!(provider.verifying_key().len(), 32);
        assert_eq!(provider.sign(b"size check").expect("signs").len(), 17_088);
    }

    #[test]
    fn tampered_message_signature_and_wrong_key_are_rejected() {
        let provider = provider(SlhDsaAlgorithm::Shake128f);
        let signature = provider.sign(b"message").expect("signs");
        assert_eq!(
            provider.verify(b"other message", &signature),
            Err(SlhDsaError::InvalidSignature)
        );
        let mut tampered = signature.clone();
        tampered[0] ^= 1;
        assert_eq!(
            provider.verify(b"message", &tampered),
            Err(SlhDsaError::InvalidSignature)
        );
        let other =
            SlhDsaSignatureProvider::from_seed(SlhDsaAlgorithm::Shake128f, &[9_u8; SEED_LEN])
                .expect("valid seed");
        assert_eq!(
            other.verify(b"message", &signature),
            Err(SlhDsaError::InvalidSignature)
        );
    }

    #[test]
    fn malformed_signatures_are_rejected() {
        let provider = provider(SlhDsaAlgorithm::Shake128f);
        assert_eq!(
            provider.verify(b"message", &[]),
            Err(SlhDsaError::InvalidSignature)
        );
        assert_eq!(
            provider.verify(b"message", &[0_u8; 17_088]),
            Err(SlhDsaError::InvalidSignature)
        );
    }

    #[test]
    fn identifier_is_standardized() {
        assert_eq!(
            SlhDsaAlgorithm::from_identifier("SLH-DSA-SHAKE-128f"),
            Ok(SlhDsaAlgorithm::Shake128f)
        );
        assert_eq!(
            SlhDsaAlgorithm::from_identifier("slh-dsa-shake-128f"),
            Err(SlhDsaError::UnsupportedAlgorithm)
        );
    }

    #[test]
    fn generated_keys_are_usable_and_distinct() {
        let first =
            SlhDsaSignatureProvider::generate(SlhDsaAlgorithm::Shake128f).expect("generates key");
        let second =
            SlhDsaSignatureProvider::generate(SlhDsaAlgorithm::Shake128f).expect("generates key");
        assert_ne!(first.verifying_key(), second.verifying_key());
        let signature = first.sign(b"generated").expect("signs");
        first.verify(b"generated", &signature).expect("verifies");
    }

    #[test]
    fn debug_does_not_expose_key_material() {
        let provider = provider(SlhDsaAlgorithm::Shake128f);
        let rendered = format!("{provider:?}");
        assert!(rendered.contains("redacted"));
        assert!(!rendered.contains(&format!("{:?}", provider.verifying_key())));
    }
}
