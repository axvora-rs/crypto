//! ML-DSA (FIPS 204) signature provider.
//!
//! Implemented with the maintained RustCrypto `ml-dsa` crate. Private keys
//! stay inside this type; callers can only access the public verifying key.
//! JOSE/COSE (RFC 9964) and X.509 (RFC 9881) serialization of these keys is
//! not implemented, and no identity-provider interoperability is claimed.

use ml_dsa::{
    MlDsa44, MlDsa65, MlDsa87, Seed, Signature as MlDsaSignature, SigningKey,
    signature::{Keypair, Signer, Verifier},
};

use crate::{SignatureAlgorithm, SignatureError, SignatureProvider};

enum Key {
    MlDsa44(SigningKey<MlDsa44>),
    MlDsa65(SigningKey<MlDsa65>),
    MlDsa87(SigningKey<MlDsa87>),
}

impl Key {
    fn generate(algorithm: SignatureAlgorithm) -> Result<Self, SignatureError> {
        let mut seed = zeroize::Zeroizing::new([0_u8; 32]);
        getrandom::fill(seed.as_mut()).map_err(|_| SignatureError::InvalidKey)?;
        Self::from_seed(algorithm, &seed)
    }

    fn from_seed(algorithm: SignatureAlgorithm, seed: &[u8; 32]) -> Result<Self, SignatureError> {
        let seed = Seed::try_from(seed.as_slice()).map_err(|_| SignatureError::InvalidKey)?;
        match algorithm {
            SignatureAlgorithm::MlDsa44 => Ok(Self::MlDsa44(SigningKey::from_seed(&seed))),
            SignatureAlgorithm::MlDsa65 => Ok(Self::MlDsa65(SigningKey::from_seed(&seed))),
            SignatureAlgorithm::MlDsa87 => Ok(Self::MlDsa87(SigningKey::from_seed(&seed))),
            _ => Err(SignatureError::UnsupportedAlgorithm),
        }
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        match self {
            Self::MlDsa44(_) => SignatureAlgorithm::MlDsa44,
            Self::MlDsa65(_) => SignatureAlgorithm::MlDsa65,
            Self::MlDsa87(_) => SignatureAlgorithm::MlDsa87,
        }
    }

    fn verifying_key(&self) -> Vec<u8> {
        use ml_dsa::KeyExport;
        match self {
            Self::MlDsa44(key) => key.verifying_key().to_bytes().as_slice().to_vec(),
            Self::MlDsa65(key) => key.verifying_key().to_bytes().as_slice().to_vec(),
            Self::MlDsa87(key) => key.verifying_key().to_bytes().as_slice().to_vec(),
        }
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignatureError> {
        match self {
            Self::MlDsa44(key) => key
                .try_sign(message)
                .map(|signature| signature.encode().as_slice().to_vec())
                .map_err(|_| SignatureError::SigningFailed),
            Self::MlDsa65(key) => key
                .try_sign(message)
                .map(|signature| signature.encode().as_slice().to_vec())
                .map_err(|_| SignatureError::SigningFailed),
            Self::MlDsa87(key) => key
                .try_sign(message)
                .map(|signature| signature.encode().as_slice().to_vec())
                .map_err(|_| SignatureError::SigningFailed),
        }
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), SignatureError> {
        match self {
            Self::MlDsa44(key) => verify::<MlDsa44>(key.verifying_key(), message, signature),
            Self::MlDsa65(key) => verify::<MlDsa65>(key.verifying_key(), message, signature),
            Self::MlDsa87(key) => verify::<MlDsa87>(key.verifying_key(), message, signature),
        }
    }
}

fn verify<P>(
    key: ml_dsa::VerifyingKey<P>,
    message: &[u8],
    signature: &[u8],
) -> Result<(), SignatureError>
where
    P: ml_dsa::MlDsaParams,
{
    let signature =
        MlDsaSignature::<P>::try_from(signature).map_err(|_| SignatureError::InvalidSignature)?;
    key.verify(message, &signature)
        .map_err(|_| SignatureError::InvalidSignature)
}

/// A concretely backed ML-DSA signature provider.
pub struct MlDsaSignatureProvider {
    key: Key,
}

impl MlDsaSignatureProvider {
    /// Generates a fresh key using the operating system random source.
    pub fn generate(algorithm: SignatureAlgorithm) -> Result<Self, SignatureError> {
        Ok(Self {
            key: Key::generate(algorithm)?,
        })
    }

    /// Imports a FIPS 204 32-byte seed. Callers are responsible for protecting
    /// the seed before and after import; the provider expands and zeroizes it.
    pub fn from_seed(
        algorithm: SignatureAlgorithm,
        seed: &[u8; 32],
    ) -> Result<Self, SignatureError> {
        Ok(Self {
            key: Key::from_seed(algorithm, seed)?,
        })
    }
}

impl SignatureProvider for MlDsaSignatureProvider {
    fn algorithm(&self) -> SignatureAlgorithm {
        self.key.algorithm()
    }

    fn verifying_key(&self) -> Vec<u8> {
        self.key.verifying_key()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignatureError> {
        self.key.sign(message)
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), SignatureError> {
        self.key.verify(message, signature)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    fn provider(algorithm: SignatureAlgorithm) -> MlDsaSignatureProvider {
        MlDsaSignatureProvider::from_seed(algorithm, &[7_u8; 32]).expect("valid seed")
    }

    #[test]
    fn signatures_round_trip_for_all_parameter_sets() {
        for algorithm in [
            SignatureAlgorithm::MlDsa44,
            SignatureAlgorithm::MlDsa65,
            SignatureAlgorithm::MlDsa87,
        ] {
            let provider = provider(algorithm);
            let message = b"axvora post-quantum signature";
            let signature = provider.sign(message).expect("signs");
            provider.verify(message, &signature).expect("verifies");
            assert_eq!(provider.algorithm(), algorithm);
        }
    }

    #[test]
    fn encoded_key_and_signature_sizes_match_fips_204() {
        for (algorithm, key_len, signature_len) in [
            (SignatureAlgorithm::MlDsa44, 1312, 2420),
            (SignatureAlgorithm::MlDsa65, 1952, 3309),
            (SignatureAlgorithm::MlDsa87, 2592, 4627),
        ] {
            let provider = provider(algorithm);
            assert_eq!(provider.verifying_key().len(), key_len);
            assert_eq!(
                provider.sign(b"size check").expect("signs").len(),
                signature_len
            );
        }
    }

    #[test]
    fn tampered_message_signature_and_wrong_key_are_rejected() {
        let provider = provider(SignatureAlgorithm::MlDsa44);
        let signature = provider.sign(b"message").expect("signs");
        assert_eq!(
            provider.verify(b"other message", &signature),
            Err(SignatureError::InvalidSignature)
        );
        let mut tampered = signature.clone();
        tampered[0] ^= 1;
        assert_eq!(
            provider.verify(b"message", &tampered),
            Err(SignatureError::InvalidSignature)
        );
        let other = MlDsaSignatureProvider::from_seed(SignatureAlgorithm::MlDsa44, &[9_u8; 32])
            .expect("valid seed");
        assert_eq!(
            other.verify(b"message", &signature),
            Err(SignatureError::InvalidSignature)
        );
    }

    #[test]
    fn malformed_signatures_and_cross_parameter_sets_are_rejected() {
        let weak = provider(SignatureAlgorithm::MlDsa44);
        assert_eq!(
            weak.verify(b"message", &[]),
            Err(SignatureError::InvalidSignature)
        );
        assert_eq!(
            weak.verify(b"message", &[0_u8; 2420]),
            Err(SignatureError::InvalidSignature)
        );
        let stronger = provider(SignatureAlgorithm::MlDsa65);
        let signature = stronger.sign(b"message").expect("signs");
        assert_eq!(
            weak.verify(b"message", &signature),
            Err(SignatureError::InvalidSignature)
        );
    }

    #[test]
    fn only_standardized_identifiers_are_accepted() {
        assert_eq!(
            SignatureAlgorithm::from_identifier("ML-DSA-44"),
            Ok(SignatureAlgorithm::MlDsa44)
        );
        for unsupported in ["none", "HS256", "Dilithium3", "ml-dsa-44", "", "ML-DSA-88"] {
            assert_eq!(
                SignatureAlgorithm::from_identifier(unsupported),
                Err(SignatureError::UnsupportedAlgorithm)
            );
        }
    }

    #[test]
    fn generated_keys_are_usable_and_distinct() {
        let first =
            MlDsaSignatureProvider::generate(SignatureAlgorithm::MlDsa44).expect("generates key");
        let second =
            MlDsaSignatureProvider::generate(SignatureAlgorithm::MlDsa44).expect("generates key");
        assert_ne!(first.verifying_key(), second.verifying_key());
        let signature = first.sign(b"generated").expect("signs");
        first.verify(b"generated", &signature).expect("verifies");
    }
}
