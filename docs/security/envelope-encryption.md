# Envelope encryption

AXVORA provides authenticated streaming envelope encryption in
`axvora-crypto` behind the optional `envelope-age` Cargo feature. It is not
enabled by default and it does not create a key-management dependency for
applications that do not encrypt application data.

## Design

Each object is encrypted with a fresh 256-bit data-encryption key (DEK) created
by the configured `DataKeyProvider` (for example OpenBao Transit). The DEK is
used as the seed of an age post-quantum (X-Wing: ML-KEM-768 + X25519) recipient,
and only the provider-wrapped DEK is stored. The key-encryption key (KEK) stays
in the provider; AXVORA never receives it.

The ciphertext is an AXVORA header followed by a standard age v1 file:

```text
"AXVE" | version u8 | flags u8 | key id | key version |
context hash [32] | wrapped DEK
age v1 header + authenticated payload chunks
```

- The age v1 format is established and specified by C2SP. Its payload uses
  ChaCha20-Poly1305 in the STREAM construction with a final-chunk marker, so
  truncation, reordering, and tampering are detected.
- The age header MAC commits to the file key, so a wrong DEK fails before
  payload plaintext is produced.
- The context hash is SHA-256 over a domain separator and the canonical
  encryption context (tenant, resource, attributes). It is verified before the
  key provider is called, so cross-tenant or cross-resource envelope swaps fail
  closed without a decryption attempt.
- The wrapped DEK is authenticated by the key provider under the same context.
  Tampering with the key id, key version, or wrapped bytes makes unwrapping
  fail.
- The DEK is unique per object, which binds the header to its payload: a
  payload from another object cannot be decrypted with this header's DEK.

## API

`EnvelopeEncryption<P>` implements the bounded `AuthenticatedEncryptionProvider`
trait and adds streaming methods:

```rust,ignore
let envelope = EnvelopeEncryption::new(openbao_provider, key_id);
let ciphertext = envelope.encrypt(&context, plaintext).await?;
let cleartext = envelope.decrypt(&context, &ciphertext).await?;
cleartext.with_bytes(|bytes| { /* use */ });

envelope.encrypt_stream(&context, reader, writer).await?;
envelope.decrypt_stream(&context, reader, writer).await?;
```

Streaming payload work runs on the Tokio blocking pool when a runtime is
present, and inline otherwise. The in-memory variants are intended for bounded
records.

## Guarantees and non-guarantees

- Key-provider failure returns an error and never falls back to plaintext.
- On any streaming error, the produced output must be discarded. Write to a
  temporary object and commit atomically.
- A resumed/rewrapped DEK is not implemented yet; key rotation relies on the
  provider.
- Encryption context binding is enforced by the header check and the
  provider's authenticated context. The age payload itself has no AAD field;
  binding to the payload rests on DEK uniqueness. Callers should include a
  purpose attribute in the context when several object classes share a
  tenant/resource pair.
- Deterministic or searchable encryption is deliberately not provided. Such
  modes leak equality and frequency information.
- Application-level encryption does not protect data from a compromised
  application that is authorized to decrypt it. It protects stored data and
  backups from parties without decryption authority.
- The post-quantum age recipient protects payload confidentiality, but it does
  not make the KMS KEK post-quantum secure. KEK protection depends on the
  provider's key type and deployment.

## Verified behavior

Unit tests with a mock data-key provider cover round trips, tenant/resource
context mismatch before provider access, wrong-key rejection, tampered wrapped
key, tampered context hash, tampered and truncated payload, unsupported header
version, oversized header lengths, provider failure without plaintext output,
cross-resource payload swaps, and a 1 MiB streaming round trip. An isolated
OpenBao 2.7.3 integration test additionally verifies a 256 KiB envelope round
trip through Transit, cross-tenant rejection before the provider, and tampered
payload rejection.

Cross-provider interoperability, throughput and memory benchmarks, key
rotation and rewrapping, and independent cryptographic review remain
unverified. See the [compatibility matrix](compatibility-matrix.md) and
[implementation status](../implementation-status.md).

## Sources

- [age v1 format (C2SP)](https://c2sp.org/age%40v1.1.0)
- [age Rust crate](https://docs.rs/age/latest/age/)
- [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)
