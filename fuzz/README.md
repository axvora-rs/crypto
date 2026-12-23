# Fuzz targets

Out-of-tree [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets for
`axvora-crypto`. They are not part of the workspace build; `cargo fuzz` builds
them against the `fuzzing` feature of the crate.

| Target | Code under test | Invariant |
|---|---|---|
| `envelope_header` | `envelope::codec::Header::read` (`AXVE` header parser) | Typed error or bounded header; no panic, hang, or unbounded allocation |
| `checkpoint_decode` | `MigrationCheckpoint` serde decoder | Typed error on malformed JSON; accepted checkpoints are stable under re-encoding |

## Requirements

- A nightly toolchain (`rustup toolchain install nightly`), because
  `cargo-fuzz` builds with `-Z sanitizer=address`.
- `cargo install cargo-fuzz --version 0.13.2 --locked`.

## Run

From `crypto/fuzz/`:

```sh
# Bounded smoke run (what CI does)
cargo +nightly fuzz run envelope_header -- -max_total_time=30 -rss_limit_mb=2048
cargo +nightly fuzz run checkpoint_decode -- -max_total_time=30 -rss_limit_mb=2048

# Longer local run
cargo +nightly fuzz run envelope_header -- -max_total_time=600 -jobs=4
```

Seeds live in `corpus/<target>/`. libFuzzer grows the corpus in place and
writes crashes to `artifacts/<target>/`.

## Triage

1. Reproduce: `cargo +nightly fuzz run <target> artifacts/<target>/<crash-file>`.
2. Minimise: `cargo +nightly fuzz tmin <target> artifacts/<target>/<crash-file>`.
3. Turn the minimised input into a regression test (unit test in the crate or a
   seed file in `corpus/<target>/`).
4. Fix the bug, re-run the target for the bounded time above, and confirm the
   crash no longer reproduces before deleting the artifact.

There are no known crashes at the time of writing.
