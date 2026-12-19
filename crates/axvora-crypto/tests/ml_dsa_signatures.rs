#![cfg(feature = "ml-dsa")]
// Test-only fail-fast setup assertions; production paths never panic on
// fallible input.
#![allow(clippy::expect_used)]

//! Public-API interoperability for the ML-DSA signature provider.

use axvora_crypto::{
    SignatureAlgorithm, SignatureError, SignatureProvider, ml_dsa::MlDsaSignatureProvider,
};

#[test]
fn independently_constructed_providers_interoperate() {
    let seed = [3_u8; 32];
    let signer =
        MlDsaSignatureProvider::from_seed(SignatureAlgorithm::MlDsa65, &seed).expect("signer");
    let verifier =
        MlDsaSignatureProvider::from_seed(SignatureAlgorithm::MlDsa65, &seed).expect("verifier");
    assert_eq!(signer.verifying_key(), verifier.verifying_key());

    let message = b"interoperable artifact";
    let signature = signer.sign(message).expect("signs");
    verifier.verify(message, &signature).expect("verifies");
}

#[test]
fn identifiers_round_trip_and_unknown_identifiers_are_rejected() {
    for algorithm in [
        SignatureAlgorithm::MlDsa44,
        SignatureAlgorithm::MlDsa65,
        SignatureAlgorithm::MlDsa87,
    ] {
        let identifier = algorithm.identifier();
        assert_eq!(
            SignatureAlgorithm::from_identifier(identifier),
            Ok(algorithm)
        );
        let json = serde_json::to_string(&algorithm).expect("serializes");
        let restored: SignatureAlgorithm = serde_json::from_str(&json).expect("deserializes");
        assert_eq!(restored, algorithm);
    }
    assert_eq!(
        SignatureAlgorithm::from_identifier("EdDSA"),
        Err(SignatureError::UnsupportedAlgorithm)
    );
}

#[test]
fn signatures_do_not_verify_under_a_different_algorithm() {
    let seed = [5_u8; 32];
    let weak = MlDsaSignatureProvider::from_seed(SignatureAlgorithm::MlDsa44, &seed).expect("key");
    let strong =
        MlDsaSignatureProvider::from_seed(SignatureAlgorithm::MlDsa87, &seed).expect("key");
    let signature = strong.sign(b"message").expect("signs");
    assert_eq!(
        weak.verify(b"message", &signature),
        Err(SignatureError::InvalidSignature)
    );
}
