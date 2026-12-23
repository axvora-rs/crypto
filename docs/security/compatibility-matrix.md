# Cryptographic compatibility matrix

| Component | Resolved version | Capability observed | State |
| --- | --- | --- | --- |
| rustls | 0.23.48 | TLS 1.3; AWS-LC-RS hybrid X25519MLKEM768 and SecP256r1MLKEM768 | Optional adapter; both groups tested in-memory and loopback TCP; hybrid resumption tested in-memory; trust-domain identity unavailable; external network path unverified |
| aws-lc-rs | 1.19.0 | Rustls provider backend; also selected by jsonwebtoken feature | Dependency present; AXVORA-specific crypto assurance unverified |
| jsonwebtoken | 10.3.0 | Existing HS256/RS256 verification surfaces in `axvora-auth` | Existing feature; no PQ JWT interoperability |
| SQLx | 0.9.1 | Existing database providers configure Rustls with native roots | Database connection behavior is tracked separately; full TLS path unverified |
| OpenBao Transit SDK | 2.3.0 | Data-key generation, decrypt, same-key rewrap, cross-key decrypt/encrypt, key rotation, read-only key-existence check | Optional `openbao-transit`; isolated live integration passed against OpenBao 2.7.3 dev mode over HTTPS using a pinned test CA and TLS 1.3; production topology remains unverified |
| AXVORA key-reference store | SQLx 0.9.1 | Durable key references and deletion-pending/deleted fences; transaction-bound mutations; SQLite and PostgreSQL adapters | Optional `key-reference-sqlite` / `key-reference-postgres`; SQLite behavior tests pass; PostgreSQL compile-only, live cross-replica guarantees unverified |
| age Rust | 0.13.0 | age v1 streaming format (ChaCha20-Poly1305 STREAM, header MAC) with native X-Wing PQ recipient; used for envelope payloads | Adopted behind `envelope-age`; unit tests and an isolated OpenBao-backed round trip pass; no independent review or benchmark |
| ml-dsa RustCrypto | 0.1.2 | ML-DSA-44/65/87 signing and verification; FIPS 204 encodings | Adopted behind `ml-dsa`; sizes and negative cases tested; no JOSE/COSE or X.509 serialization and no IdP interoperability |
| slh-dsa RustCrypto | 0.2.0 | SLH-DSA-SHAKE-128f signing and verification; FIPS 205 encodings | Evaluated and adopted as an optional secondary provider behind `slh-dsa`; sizes and negative cases tested; OpenSSL 4.1.1 interoperability verified in both directions; only one parameter set, no JOSE/COSE or X.509 serialization |
| AWS Encryption SDK for Rust | `aws-esdk` 1.2.4 candidate | Small-message envelope encryption, authenticated encryption context, key commitment, AWS KMS keyrings; no streaming | Evaluated, not added; adapter, dependency/advisory review, interop tests, and performance measurements pending |
| Google Tink Rust | `tink-streaming-aead` 0.3.0 / `tink-ffi` 0.1.3 candidates | Streaming AEAD available through unofficial Rust port or C++ FFI wrapper | Evaluated, not added; Rust support/provenance, dependency review, and OpenBao interoperability are not verified |
| OpenSSL | Not resolved | No direct provider integration | Not implemented |
| SPIFFE/SPIRE | `spiffe` 0.19.0 / `spiffe-rustls` 0.11.0 available | Workload API X.509-SVID source and rustls mTLS integration exist upstream | SPIFFE identity contracts implemented in AXVORA (`src/spiffe.rs`, workload test passes); SPIRE Workload API source and `spiffe-rustls` mTLS integration not implemented; no SPIRE deployment available for verification |

The matrix is a repository snapshot, not an upstream support promise. Verify
versions, advisories, licenses, target platforms, and provider behavior again
before release. Rustls group support is not proof of end-to-end PQ protection.
