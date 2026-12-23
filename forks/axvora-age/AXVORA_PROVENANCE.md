# AXVORA provenance

- Upstream: `age` 0.13.0 from https://github.com/str4d/rage
- Source: crates.io registry tarball (`~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/age-0.13.0`)
- License: MIT OR Apache-2.0 (as declared by upstream Cargo.toml)
- Local modification (2026-12-16): removed `i18n-embed` / `i18n-embed-fl` / `i18n` localization dependency chain and replaced `src/i18n.rs` with a plain-string stub; removed `pub use i18n::localizer;` from `src/lib.rs`. No cryptographic logic changed.
- Reason: clear RustSec RUSTSEC-2026-0374 (unmaintained `basic-toml` pulled via i18n-config) for AXVORA strict audit, while preserving `envelope-age` functionality.

Compare this directory with the extracted crates.io `age-0.13.0` source. The upstream archive contains generated Cargo metadata; AXVORA also changes the package name, lint settings, and benchmark dependencies.

- License files added (2026-12-16): `LICENSE-MIT`, `LICENSE-APACHE` (upstream age 0.13.0, MIT OR Apache-2.0).

- Registry package: `axvora-age` 0.13.0, library name `age`. The separate package name ensures consumers receive this reviewed localization change without relying on a Cargo Git override. The unused `rust-embed` dependency was removed.

- Benchmark profiling through `pprof` was removed because its `inferno` dependency pulls vulnerable `quick-xml` 0.26. The Criterion benchmarks remain available. Formatting and lint fixes preserve behavior. The fork forbids unsafe code.

- The local manifest omits unused direct `blowfish`, `ml-kem`, `num-traits`,
  `salsa20`, and `sha3` dependencies. Hybrid encryption uses `hpke`; no
  source or public feature changes are required.
- The internal identity-file entry boxes the large post-quantum identity to
  satisfy the current Clippy size check and bound per-entry memory overhead.
