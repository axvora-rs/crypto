#![cfg(feature = "slh-dsa")]
// Test-only fail-fast setup assertions; production paths never panic on
// fallible input.
#![allow(clippy::expect_used)]

//! External-implementation interoperability for SLH-DSA against OpenSSL.
//!
//! Two directions are exercised against an OpenSSL build that advertises
//! SLH-DSA-SHAKE-128f support:
//!
//! - Rust -> OpenSSL: the Rust provider generates a key and signs, its raw
//!   FIPS 205 verifying key is wrapped in a SubjectPublicKeyInfo, and OpenSSL
//!   verifies the signature.
//! - OpenSSL -> Rust: OpenSSL generates a key and signs, and the raw public key
//!   and signature are verified by the RustCrypto verifying key.
//!
//! Key material only lives in memory or in a temporary directory removed on
//! drop; only algorithm names and pass/fail results are printed. If OpenSSL or
//! its SLH-DSA support is missing the test returns early with an explicit
//! message (visible with `--nocapture`); it never claims interoperability
//! silently.
//!
//! Run with:
//! `cargo test -p axvora-crypto --all-features --test slh_dsa_openssl_interop -- --ignored --nocapture`

use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use axvora_crypto::{SignatureAlgorithm, SignatureProvider, slh_dsa::SlhDsaSignatureProvider};
use slh_dsa::{Shake128f, Signature as SlhDsaSignature, VerifyingKey, signature::Verifier};

/// DER-encoded `id-slh-dsa-shake-128f` OBJECT IDENTIFIER
/// (2.16.840.1.101.3.4.3.27).
const SLH_DSA_SHAKE_128F_OID: &[u8] = &[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1b,
];

const ALGORITHM: &str = "SLH-DSA-SHAKE-128f";
const MESSAGE: &[u8] = b"axvora SLH-DSA OpenSSL interoperability";

#[test]
#[ignore = "requires an OpenSSL build with SLH-DSA support"]
fn openssl_interoperability_both_directions() {
    let Some(openssl) = openssl_with_slh_dsa() else {
        return;
    };
    let dir = tempfile::tempdir().expect("temporary directory");

    rust_signs_openssl_verifies(&openssl, dir.path());
    openssl_signs_rust_verifies(&openssl, dir.path());
    println!("{ALGORITHM}: Rust -> OpenSSL verified; OpenSSL -> Rust verified");
}

/// Finds an OpenSSL executable that advertises SLH-DSA-SHAKE-128f support.
///
/// `AXVORA_OPENSSL` overrides discovery. Returns `None` with an explicit
/// message when no suitable build exists.
fn openssl_with_slh_dsa() -> Option<PathBuf> {
    let candidates = [
        std::env::var_os("AXVORA_OPENSSL").map(PathBuf::from),
        Some(PathBuf::from("/opt/homebrew/bin/openssl")),
        Some(PathBuf::from("openssl")),
    ];
    for candidate in candidates.into_iter().flatten() {
        let Ok(output) = Command::new(&candidate)
            .args(["list", "-signature-algorithms"])
            .output()
        else {
            continue;
        };
        if output.status.success() && String::from_utf8_lossy(&output.stdout).contains(ALGORITHM) {
            return Some(candidate);
        }
    }
    eprintln!(
        "SKIP: no OpenSSL build with SLH-DSA support found (set AXVORA_OPENSSL to override); \
         interoperability is NOT claimed"
    );
    None
}

/// Rust provider signs; OpenSSL verifies from a constructed SPKI.
fn rust_signs_openssl_verifies(openssl: &Path, dir: &Path) {
    let provider =
        SlhDsaSignatureProvider::from_seed(SignatureAlgorithm::SlhDsaShake128f, &[0x2a; 48])
            .expect("seeded key");
    let signature = provider.sign(MESSAGE).expect("Rust signs");
    let spki = spki_der(SLH_DSA_SHAKE_128F_OID, &provider.verifying_key());

    let public = dir.join("rust-public.der");
    let message = dir.join("rust-message.bin");
    let signature_path = dir.join("rust-signature.bin");
    let tampered_message = dir.join("rust-message-tampered.bin");
    fs::write(&public, &spki).expect("write public key");
    fs::write(&message, MESSAGE).expect("write message");
    fs::write(&signature_path, &signature).expect("write signature");
    let mut tampered = MESSAGE.to_vec();
    tampered[0] ^= 1;
    fs::write(&tampered_message, &tampered).expect("write tampered message");

    let verified = openssl_verify(openssl, &public, &message, &signature_path);
    assert!(
        verified.status.success(),
        "OpenSSL rejected a Rust SLH-DSA signature for {ALGORITHM}: {}",
        String::from_utf8_lossy(&verified.stderr)
    );

    let rejected = openssl_verify(openssl, &public, &tampered_message, &signature_path);
    assert!(
        !rejected.status.success(),
        "OpenSSL accepted a Rust SLH-DSA signature over a modified message for {ALGORITHM}"
    );
}

fn openssl_verify(openssl: &Path, public: &Path, message: &Path, signature: &Path) -> Output {
    Command::new(openssl)
        .args(["pkeyutl", "-verify", "-pubin", "-keyform", "DER"])
        .arg("-inkey")
        .arg(public)
        .args(["-rawin", "-in"])
        .arg(message)
        .arg("-sigfile")
        .arg(signature)
        .output()
        .expect("run openssl pkeyutl -verify")
}

/// OpenSSL generates a key and signs; the RustCrypto verifying key verifies.
fn openssl_signs_rust_verifies(openssl: &Path, dir: &Path) {
    let key = dir.join("openssl-key.pem");
    let public = dir.join("openssl-public.der");
    let message = dir.join("openssl-message.bin");
    let signature_path = dir.join("openssl-signature.bin");
    fs::write(&message, MESSAGE).expect("write message");

    run_openssl(
        openssl,
        &[
            "genpkey".into(),
            "-algorithm".into(),
            ALGORITHM.into(),
            "-out".into(),
            key.as_os_str().into(),
        ],
    );
    run_openssl(
        openssl,
        &[
            "pkey".into(),
            "-in".into(),
            key.as_os_str().into(),
            "-pubout".into(),
            "-outform".into(),
            "DER".into(),
            "-out".into(),
            public.as_os_str().into(),
        ],
    );
    run_openssl(
        openssl,
        &[
            "pkeyutl".into(),
            "-sign".into(),
            "-inkey".into(),
            key.as_os_str().into(),
            "-rawin".into(),
            "-in".into(),
            message.as_os_str().into(),
            "-out".into(),
            signature_path.as_os_str().into(),
        ],
    );

    let spki = fs::read(&public).expect("read public key");
    let raw = spki_public_key(&spki);
    let verifying_key =
        VerifyingKey::<Shake128f>::try_from(raw.as_slice()).expect("verifying key length matches");
    let signature_bytes = fs::read(&signature_path).expect("read signature");
    let signature = SlhDsaSignature::<Shake128f>::try_from(signature_bytes.as_slice())
        .expect("signature decodes");
    verifying_key
        .verify(MESSAGE, &signature)
        .expect("OpenSSL signature verifies in Rust");

    let mut tampered = MESSAGE.to_vec();
    tampered[0] ^= 1;
    assert!(
        verifying_key.verify(&tampered, &signature).is_err(),
        "Rust accepted an OpenSSL SLH-DSA signature over a modified message for {ALGORITHM}"
    );
}

fn run_openssl(openssl: &Path, args: &[OsString]) {
    let output = Command::new(openssl)
        .args(args)
        .output()
        .expect("run openssl");
    assert!(
        output.status.success(),
        "openssl {args:?} failed for {ALGORITHM}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Extracts the raw public key from a SubjectPublicKeyInfo.
fn spki_public_key(der: &[u8]) -> Vec<u8> {
    let (tag, body, rest) = der_tlv_read(der);
    assert_eq!(tag, 0x30, "SPKI is a SEQUENCE");
    assert!(rest.is_empty(), "SPKI has no trailing data");
    let (algorithm_tag, _algorithm, rest) = der_tlv_read(body);
    assert_eq!(algorithm_tag, 0x30, "algorithm is a SEQUENCE");
    let (bit_string_tag, bit_string, rest) = der_tlv_read(rest);
    assert_eq!(bit_string_tag, 0x03, "public key is a BIT STRING");
    assert!(rest.is_empty(), "SPKI ends after the BIT STRING");
    assert_eq!(bit_string.first(), Some(&0), "no unused bits");
    bit_string[1..].to_vec()
}

fn der_tlv_read(input: &[u8]) -> (u8, &[u8], &[u8]) {
    let (&tag, rest) = input.split_first().expect("tag");
    let (&first_len, rest) = rest.split_first().expect("length");
    let (len, rest) = if first_len < 0x80 {
        (usize::from(first_len), rest)
    } else {
        let count = usize::from(first_len & 0x7f);
        let (len_bytes, rest) = rest.split_at(count);
        let len = len_bytes
            .iter()
            .fold(0_usize, |acc, &byte| (acc << 8) | usize::from(byte));
        (len, rest)
    };
    let (content, rest) = rest.split_at(len);
    (tag, content, rest)
}

/// Wraps a raw FIPS 205 verifying key in a SubjectPublicKeyInfo.
fn spki_der(oid: &[u8], raw_key: &[u8]) -> Vec<u8> {
    let algorithm = der_tlv(0x30, oid);
    let mut bits = vec![0_u8];
    bits.extend_from_slice(raw_key);
    let bit_string = der_tlv(0x03, &bits);
    let mut body = algorithm;
    body.extend_from_slice(&bit_string);
    der_tlv(0x30, &body)
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let start = bytes
            .iter()
            .position(|&byte| byte != 0)
            .unwrap_or(bytes.len() - 1);
        let significant = &bytes[start..];
        out.push(0x80 | significant.len() as u8);
        out.extend_from_slice(significant);
    }
    out.extend_from_slice(content);
    out
}
