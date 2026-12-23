# Cryptographic threat model

## Assets

- Confidentiality and integrity of transport and retained application data.
- Authenticity of services, users, signed artifacts, and policy changes.
- Availability of key providers and the ability to recover retained data.
- Policy, migration, inventory, and audit records.

## Trust boundaries

Clients, gateways, proxies, service meshes, databases, brokers, object stores,
identity providers, KMS/HSM services, backups, and application processes are
separate cryptographic hops. A TLS setting on one connection proves nothing
about the next hop. The application process is authorized to see plaintext
after decryption; database encryption cannot protect plaintext from a
compromised authorized application.

## Threats and controls

| Threat | Required control |
| --- | --- |
| Classical-only downgrade where hybrid is mandatory | Offer only policy-approved hybrid groups and fail the handshake if none match |
| Invalid peer or hostname | Use the provider's normal chain and hostname verification; no bypass API |
| Replay through TLS early data | Disable 0-RTT until operations carry an explicit replay-safe contract |
| Key-provider outage | Fail closed; do not write or return plaintext |
| Tenant or object ciphertext substitution | Bind tenant, resource, purpose, and format version as authenticated context |
| Lost, revoked, or prematurely deleted keys | Retain recovery access and require an auditable migration/deletion plan |
| Algorithm or dependency drift | Version policy and inventory; run RustSec, license, source, and consistency gates |
| Secret leakage | Keep key bytes out of inventory, diagnostics, debug output, errors, and logs |

## Limits

Stored-data encryption, external key-provider adapters, and workload identity are
opt-in capabilities, not defaults. No production readiness, regulatory
compliance, or full quantum-resistant authentication is claimed. Independent
cryptographic review is required before a high-assurance production claim.

## Long-term confidentiality (harvest now, decrypt later)

An adversary can record ciphertext today and decrypt it after a quantum computer
becomes practical. The assessment against this threat model:

- Transport and envelope confidentiality use hybrid X-Wing (ML-KEM-768 plus
  X25519) when the application enables it. Recorded ciphertext then requires
  breaking ML-KEM-768, not only elliptic-curve key agreement.
- Key wrapping through a KMS, HSM, or TPM is not itself post-quantum unless that
  provider is. Retained ciphertext is only as confidential as the key-encryption
  key and its provider's long-term security. This is a residual risk that
  provider choice, rotation, and migration reduce but do not remove.
- Signatures (JWT, X.509, signed artifacts) are not yet post-quantum
  authenticated end to end. That weakens authenticity after a quantum break, not
  the confidentiality of recorded traffic. ML-DSA is available as an opt-in
  signature provider.
- Re-encryption is supported by versioned policy, the resumable migration
  engine, and the crypto inventory/CBOM, so a later provider change can rewrite
  retained data instead of leaving it on a weakened algorithm.

Decision: hybrid key establishment stays mandatory where policy requires it, and
stored-data migration to a post-quantum KMS remains an operator decision recorded
in policy. No long-term-confidentiality guarantee beyond these controls is
claimed.

## Confidential computing evaluation

Confidential-computing environments (Intel TDX/SGX, AMD SEV-SNP, Arm CCA) could
protect plaintext from a compromised host operator. Evaluated against this
threat model:

- The application process is authorized to see plaintext after decryption, so a
  TEE does not replace tenant isolation, authenticated encryption context,
  key-provider policy, or least privilege inside the process.
- A TEE protects data in use from the host, while this model already treats the
  host of an approved deployment as trusted; it protects less against a
  compromised application.
- Attestation, sealed keys, and remote verification would be new trust
  dependencies and are not implemented.

Decision: no TEE integration is adopted now. Self-hosted operators may run
AXVORA inside a TEE, but AXVORA does not attest to it or claim its protection.
Re-evaluate when a deployment profile requires protecting data in use from the
host operator, together with a concrete attestation design. No confidential-
computing guarantee is claimed.
