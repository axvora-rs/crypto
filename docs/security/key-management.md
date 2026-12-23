# Key management

`axvora-crypto` exposes opt-in data-key, administrative, audit, and recovery
provider contracts. `DataKey` is zeroized on drop and redacted from debug
output; wrapped data keys and backup artifacts do not expose plaintext key
bytes. Data-key and administrative operations are separate traits so
applications can configure distinct least-privilege identities.

`KeyLifecycleManager` requires a reference store to atomically confirm that no
retained ciphertext depends on a key and persist a deletion-pending fence
before it calls the provider. The optional `key-reference-sqlite` and
`key-reference-postgres` features provide a durable adapter over AXVORA Data
handles. SQLite serializes writers in its database transaction; PostgreSQL
locks each key-state row. Callers register, remove, or reassign a reference
inside the same `DatabaseHandle::begin_transaction` transaction that writes
the corresponding ciphertext. The adapter checks the transaction's database
identity so a transaction from a different pool cannot bypass the fence.

The fence remains after success, ambiguous provider error, or task
cancellation. A retry reports `DeletionPending`, distinct from retained
ciphertext reporting `KeyStillReferenced`. Recovery calls
`KeyLifecycleManager::reconcile_deletion`, which first asks the configured
provider whether the key exists. Only confirmed presence releases the fence;
confirmed absence marks it terminally deleted. Provider errors leave it
pending. A definitive pre-request failure releases the fence. Existing schema
objects are not dropped or rewritten by `migrate`.

SQLite tests cover durable file storage across pool recreation, concurrent
independent pools, shared caller transactions, rotation/reassignment, and
fence recovery. This is not a process-restart test. PostgreSQL builds, but no
live PostgreSQL or multi-replica conformance test has run; that guarantee is
not verified. Schema drift validation and versioned migrations are also not
implemented yet.

The optional OpenBao Transit adapter is locally integration-tested against an
isolated OpenBao 2.7.3 instance over HTTPS with a test CA explicitly pinned to
the client. The live test uses separate data-plane and administrative tokens
and confirms the data-plane token cannot rotate keys. It covers key
generation, context-bound unwrap, same-key rotation/rewrap, and cross-key
re-encryption. This isolated dev-server test does not validate a deployed
production TLS topology. See [`OpenBao Transit`](openbao-transit.md) for
permissions and limitations.

OpenBao does not currently implement AXVORA's audit, backup, restore, or
revocation traits; those operations return an explicit unsupported result or
remain contract-only. Cloud KMS, Vault, PKCS#11, and application envelope
encryption are not implemented. Applications that do not opt into
application-level encryption have no remote KMS dependency. Provider errors
are surfaced; no AXVORA encrypted-data consumer is wired yet.

The typed `ProviderRegistry` registers each provider under a `ProviderId` and
an explicit `ProviderKind` (`software`, `hsm`, `tpm`, `cloud_kms`). The same
capability traits serve every kind, so HSM and TPM interfaces are supported
without a separate contract, and a provider's kind cannot change after its
first registration. `CryptoPolicy::select_providers` performs explicit,
fail-closed selection; there is no default provider. The lifecycle manager
also requires provider confirmation for rotation and revocation, an audit
event for audited revocation, and identity-confirmed restore. No HSM or TPM
adapter is implemented or tested against hardware; the kind only declares the
infrastructure class.
