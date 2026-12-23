# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Release target

- `0.2.1` - Stabilization & Hardening (supersedes the unpublished `0.0.2`).

### Added

- Envelope encryption and hybrid downgrade protection (`f3e114e`)
- Crypto migration engine (`2d7bfbc`)
- Key generation, rotation and management (`6651f3b`)
- Provider registry, policy and OpenBao transit (`a888905`)
- Post-quantum ML-DSA (`e2dc863`)
- Post-quantum SLH-DSA evaluation (`d518cac`)
- Crypto inventory, CBOM and policy docs (`b65ab53`)
- Fuzz targets, property tests and schemas (`542d6c3`)

### Changed

- Workspace dependency lockfile refresh (`712c244`)
- Coordinated workspace version bump to `0.0.2` (superseded by the `0.2.1` stabilization release) (`f4be642`)
- Version policy: `0.0.1 -> 0.0.2 -> 0.2.1` is authoritative; the crates.io `0.1.0`/`0.2.0` artifacts are premature and preserved, never yanked.

## [0.0.1] - 2026-12-19

### Added

- Initial `0.0.1` release.
- Packages: `axvora-crypto`.
- Initial commit (`1b14361`).

### Changed

- Pin first-party dependencies to 0.0.1 commits (`1d330c5`).
- Rename default branch from main to master (`02a6e17`).
- Record first-party git sources in lockfiles (`0c3c202`).

## Published crates.io artifacts (no matching tag)

- `0.1.0` - published 2026-12-06.
- `0.2.0` - published 2026-12-16.

These artifacts predate the corrected version policy. No `v0.1.0` or `v0.2.0` tag exists in this repository, and they are preserved for transparency - never yanked or deleted without explicit maintainer authorization. Their archive `.cargo_vcs_info.json` commits do not exist in this history (see `release/historical-archives.json`).

[Unreleased]: https://github.com/axvora-rs/crypto/compare/v0.0.1...HEAD
[0.0.1]: https://github.com/axvora-rs/crypto/releases/tag/v0.0.1
