# Cryptographic inventory

The checked-in [inventory](crypto-inventory.json) uses the
`axvora.crypto-inventory/v1` schema. It records intended use, algorithms,
protocols, libraries, versions, assurance state, and dependencies in the
communication path. It records no private keys, secret bytes, credentials, or
authentication tokens.

`tools/axvora-crypto-tools` (`inventory`) verifies schema shape, unique
identifiers, secret-field exclusion, and listed package versions against the
lockfiles of every checked-out repository (explicit `--lockfile` arguments
override discovery). Its `--self-test` mode proves it accepts a dependency
found in any lockfile and rejects a missing or mismatched one. It is a manually
maintained source inventory plus a dependency consistency check; it is not
runtime discovery and does not claim complete CBOM coverage. Run it with
`just crypto-inventory` from the ecosystem root.

CycloneDX-compatible CBOM output is generated from this inventory by
`tools/axvora-crypto-tools` (`export-cbom`) into [cbom.cdx.json](cbom.cdx.json).
Each inventory entry maps to exactly one CycloneDX 1.6 `cryptographic-asset`
component through an explicit reviewed mapping; an unmapped entry fails the
export instead of producing an incomplete CBOM. `check-cbom` validates the
output against the vendored official schema (`schemas/cyclonedx-1.6/`, including
the referenced SPDX and JSF schemas), cross-checks components against inventory
entries, and rejects a document that mislabels the AXVORA inventory. Its
`--self-test` mode proves the gate rejects invalid asset types, missing
components, and a wrong specification version.

The AXVORA JSON document keeps the `axvora.crypto-inventory/v1` schema and is
never labeled as CycloneDX; the CBOM is a separate generated artifact. The CBOM
is a static mapping of the maintained inventory, not runtime discovery.
