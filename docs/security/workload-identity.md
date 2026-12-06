# Workload identity

SPIFFE/SPIRE integration is not implemented. Workload identity remains
separate from end-user OIDC/JWT identity. A future provider must validate its
trust domain, use short-lived X.509-SVIDs, rotate credentials automatically,
and authorize the peer service explicitly. Network location alone is not
identity. No SPIFFE provider or deployment interoperability is currently
verified.
