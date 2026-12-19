# OpenBao Transit provider

## Status

`axvora-crypto/openbao-transit` is an optional OpenBao Transit data-key adapter.
The provider has passed a live integration test against an isolated OpenBao
2.7.3 dev instance using the typed `openbao-sdk` 2.3.0 API. The test covered
data-key generation, context mismatch, ciphertext modification, native
same-key rewrap, cross-key rewrap, rotation, and separate data/admin ACLs.
The test ran over sensitive HTTP on loopback; it does not verify production TLS
or OpenBao deployment hardening.

Enable `crypto-openbao-transit` on the `axvora` facade. The provider constructs
the SDK client internally, fixes its minimum TLS version at 1.3, and uses the
SDK's normal certificate and hostname validation for HTTPS. The active
`CryptoPolicy` is required when constructing either adapter. Mandatory hybrid
or post-quantum-preferred policies fail closed because this SDK path does not
prove hybrid key exchange. The policy's allowed group set must include the
groups in the current resolved SDK feature set. The adapter also rejects
disabled session resumption and explicit trust-domain allowlists, which this
SDK integration does not enforce.

## Key setup and permissions

Provision each Transit key outside the request-serving process with:

- Type `aes256-gcm96` and derivation enabled.
- Export disabled and plaintext backup disabled.
- Key versions retained until every dependent ciphertext has migrated or been
  deleted under the AXVORA retention guard.

Issue separate OpenBao tokens to the data and administrative adapters. The
data adapter needs only the paths used by its operations; destination encrypt
is needed for cross-key rewrap:

```hcl
path "transit/datakey/plaintext/*" { capabilities = ["update"] }
path "transit/decrypt/*"           { capabilities = ["update"] }
path "transit/encrypt/*"           { capabilities = ["update"] }
path "transit/rewrap/*"            { capabilities = ["update"] }
```

These are mount-wide example policies. In multi-tenant deployments, scope the
paths to the keys owned by that service or use separate mounts and identities.
The Rust API accepts separate data and admin tokens, but OpenBao ACL policies
enforce the privilege boundary; callers can still misconfigure both adapters
with the same token.

The administrative adapter uses key metadata reads and rotation:

```hcl
path "transit/keys/*"       { capabilities = ["read"] }
path "transit/keys/+/rotate" { capabilities = ["update"] }
```

Deletion is intentionally absent from that example. Add the narrow delete
capability only to an authorized maintenance identity, enable deletion on the
target key through a reviewed administrative workflow, and call deletion
through `KeyLifecycleManager`. Its reference store must persist a
deletion-pending fence before the provider call and retain that fence after
success, an ambiguous transport failure, or cancellation. A definite failure
before the provider request releases it. Clear a pending fence only after
independent reconciliation confirms the key still exists. Provider delete and
rotation transport failures report an unknown outcome.
Revocation, key provisioning, audit export, backup, and restoration are not
implemented by this adapter.

## Context and rewrap behavior

Tenant ID, resource ID, and sorted attributes are validated and serialized as
the Transit derivation context. Contexts are bounded to 64 attributes, bounded
field lengths, and 16 KiB encoded size. A context mismatch or modified wrapped
ciphertext fails closed.

Rewrapping to another version of the same Transit key uses OpenBao's native
rewrap operation. Moving a wrapped DEK to a different Transit key requires
decrypt then encrypt inside the adapter because the Transit rewrap API only
supports versions of one key. The plaintext DEK is held transiently in the
adapter process in a zeroizing SDK buffer and is never returned to business
logic. This path requires both source decrypt and destination encrypt
permissions and has a larger process-memory exposure window than native
same-key rewrap.

## Live integration test

The integration test is ignored by default. Run it only against a disposable,
loopback-only OpenBao server and provide short-lived, separate root/setup,
data-plane, and admin test tokens through `OPENBAO_TOKEN`,
`OPENBAO_DATA_TOKEN`, and `OPENBAO_ADMIN_TOKEN`. The gate enables OpenBao's
ephemeral TLS development listener, configures the client to trust only its
generated CA, and connects by the listener's IP SAN. The adapter enforces TLS
1.3 and the SDK verifies the certificate chain and hostname.

The harness gate starts its own disposable dev server and mints temporary test
tokens. Provide a locally verified OpenBao 2.7.3 binary:

```sh
OPENBAO_TEST_BINARY=/absolute/path/to/bao just harness verify T-CRYPTO-004
```

The gate binds the server to loopback, scopes its temporary tokens, and removes
its temporary data and certificates when it exits. It does not download or
verify the binary; follow the official OpenBao signature and checksum process
before supplying it.

This integration test checks the TLS client configuration and a representative
Transit workflow against an isolated server. It does not constitute a complete
ACL audit, production deployment verification, key-reference recovery test,
formal cryptographic audit, or production-readiness claim.
