<div align="center">

# AXVORA Crypto

**Cryptographic policy, key-reference and provider capabilities for AXVORA.**

[![crates.io](https://img.shields.io/crates/v/axvora-crypto?style=flat-square)](https://crates.io/crates/axvora-crypto)
[![docs.rs](https://img.shields.io/docsrs/axvora-crypto?style=flat-square)](https://docs.rs/axvora-crypto)
[![License](https://img.shields.io/badge/License-Apache%202.0-2563eb?style=flat-square)](LICENSE)
[![MSRV](https://img.shields.io/badge/MSRV-1.94-d97706?style=flat-square)](Cargo.toml)

[Framework](https://github.com/axvora-rs/axvora) · [Security docs](docs/security/) · [Implementation status](https://github.com/axvora-rs/axvora/blob/master/docs/implementation-status.md)

</div>

---

Cryptographic policy, key-reference and provider capabilities for AXVORA. This repository is independently buildable.

## Install (pin 0.2.1 explicitly)

```toml
[dependencies]
axvora-crypto = "0.2.1"
```

Requires Rust 1.94 or newer. Pre-1.0: APIs may change between minor releases.
The authoritative ecosystem line is `0.2.1`; pin it explicitly — a bare
`cargo add` resolves the historical `0.2.0` artifact, a premature release kept
only for transparency. Until `0.2.1` is published (publication requires
separate authorization), pin the Git revision. This checkout's history carries
the local `v0.0.1` tag; see [CHANGELOG.md](CHANGELOG.md) and the
[version policy](https://github.com/axvora-rs/axvora/blob/master/docs/version-policy.md)
(branch `master`, unreleased).

Features remain opt-in: `rustls-aws-lc`, `openbao-transit`, `envelope-age`, `ml-dsa`, `slh-dsa`, `key-reference-sqlite`, and `key-reference-postgres`.

> Verification level: targeted local and isolated-provider tests (hybrid TLS on loopback, OpenBao dev-server). No security certification is claimed; see the [implementation status](https://github.com/axvora-rs/axvora/blob/master/docs/implementation-status.md) and [SECURITY policy](https://github.com/axvora-rs/axvora/blob/master/SECURITY.md).

## Local ecosystem build

From the local ecosystem root, the workspace Cargo config patches the git-pinned `axvora-db` dependency to `data` for cross-repository development. This keeps machine-specific paths out of this package's manifests.

## Verification

```sh
cargo fmt --all -- --check
cargo check --workspace --all-targets --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo doc --workspace --no-deps
```

## Support & community

- Questions and ideas: [GitHub Discussions on axvora](https://github.com/axvora-rs/axvora/discussions)
- Bugs and docs fixes: reporting guidance in the [axvora repository](https://github.com/axvora-rs/axvora/blob/master/CONTRIBUTING.md#reporting-bugs); please check the repository-local `AGENTS.md` and the [contribution guide](https://github.com/axvora-rs/axvora/blob/master/CONTRIBUTING.md) first.
- Security issues: follow the [security policy](https://github.com/axvora-rs/axvora/blob/master/SECURITY.md); do not open a public issue with exploit details.

## License

Apache-2.0. See [LICENSE](LICENSE).

## Release notes

See [CHANGELOG.md](CHANGELOG.md) for version changes.
