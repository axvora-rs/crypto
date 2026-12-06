# Cryptographic inventory

The checked-in [inventory](crypto-inventory.json) uses the
`axvora.crypto-inventory/v1` schema. It records intended use, algorithms,
protocols, libraries, versions, assurance state, and dependencies in the
communication path. It records no private keys, secret bytes, credentials, or
authentication tokens.

`scripts/check_crypto_inventory.py` verifies schema shape, unique identifiers,
secret-field exclusion, and listed package versions against `Cargo.lock`. It is
a manually maintained source inventory plus a dependency consistency check;
it is not runtime discovery and does not claim complete CBOM coverage.

CycloneDX-compatible CBOM output is deferred until the target CBOM schema and
the repository's component/use-case mapping are verified. Do not label the
AXVORA JSON document as CycloneDX.
