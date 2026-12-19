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

The current implementation does not encrypt stored data, manage external keys,
provide SPIFFE identity, or verify every deployed network hop. No production
readiness, regulatory compliance, or full quantum-resistant authentication is
claimed. Independent cryptographic review is required before a high-assurance
production claim.
