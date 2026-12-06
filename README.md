# AXVORA Crypto

Cryptographic policy, key-reference and provider capabilities for AXVORA. This repository is independently buildable. Its source is not published yet; crates.io installation instructions become usable after an authorized release.

## Local ecosystem build

From the local ecosystem root, the workspace Cargo config patches the unpublished `axvora-db` dependency to `data`. This keeps machine-specific paths out of this package's manifests.

## Features

Features remain opt-in: `rustls-aws-lc`, `openbao-transit`, `envelope-age`, `ml-dsa`, `key-reference-sqlite`, and `key-reference-postgres`.
