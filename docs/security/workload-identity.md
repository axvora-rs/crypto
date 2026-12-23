# Workload identity

SPIFFE identity *contracts* are implemented in
`crates/axvora-crypto/src/spiffe.rs` (implementation status: `partial`,
verification: `partially verified`): `SpiffeId`/`TrustDomain` parsing and
enforcement, `X509Svid` validity checks, `SvidAuthorizer` peer authorization,
and `RotatingWorkloadSource` for SVID rotation. The lifecycle is covered by
`crates/axvora-crypto/tests/spiffe_workload.rs`
(`spiffe_workload_identity_rotation_and_authorization_lifecycle`).

SPIFFE/SPIRE *integration* is not implemented: there is no SPIRE agent or
Workload API client that fetches SVIDs, and no `spiffe-rustls` mTLS
integration. No SPIRE deployment interoperability is verified. Workload
identity remains separate from end-user OIDC/JWT identity.

A future provider must validate its trust domain, use short-lived
X.509-SVIDs, rotate credentials automatically, and authorize the peer service
explicitly. Network location alone is not identity.
