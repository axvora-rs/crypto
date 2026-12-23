# Cryptographic migration

`axvora-crypto::migration` provides a resumable ciphertext migration engine.
It is a core contract (no optional feature) and it never rotates, rewraps, or
deletes key material by itself.

## Model

- `StoredRecord` pairs a record id with the policy version that produced its
  ciphertext.
- `MigrationPolicy` names the active version and the explicitly authorized
  legacy read versions. The active version cannot also be a legacy source.
- `MigrationRecordStore` supplies pending ids, loads records, performs atomic
  compare-and-swap replacements, and persists a `MigrationCheckpoint`.
- `MigrationCipher` supplies decrypt/encrypt through the configured
  authenticated encryption provider.
- `CryptoMigration::run` re-encrypts each authorized legacy record, decrypts
  the new ciphertext, compares a SHA-256 digest of the plaintext, and only then
  swaps the record. The checkpoint is saved after every record.

## Guarantees

- Interrupted runs resume after the last durable checkpoint.
- A checkpoint from a different active version is rejected; migration never
  treats another policy's progress as its own.
- Records with an unauthorized legacy version fail closed without being
  modified or skipped past.
- Failed integrity verification leaves the original record untouched.
- Concurrent writers cause a compare-and-swap conflict, which is counted and
  retried in a later run rather than overwriting newer data.
- The engine deletes no keys and no ciphertext. `MigrationPlan::rollback_guidance`
  records that rollback requires the legacy keys and the store's retained prior
  ciphertext.

## Envelope adapter

`EnvelopeMigrationCipher` (enabled by the `envelope-age` feature) implements
`MigrationCipher` over `EnvelopeEncryption`. One adapter instance is bound to
one `EncryptionContext`; ciphertext from another tenant or resource fails
closed. Re-encryption obtains fresh data keys from the configured
`DataKeyProvider`, so the same wiring reaches a software provider, an HSM or
TPM provider, or a KMS such as the OpenBao Transit adapter. The migration
engine never sees provider-specific types.

## Not yet implemented or verified

- A live external KMS migration run; the adapter tests use an in-memory
  data-key provider.
- Key rewrapping during migration and automated background scheduling.
- Progress reporting beyond the durable checkpoint and run report.
- Auditing of policy changes to an external audit store.
- Real database-backed stores; the tested stores are in-memory.
