# Crypto repository instructions

- Preserve fail-closed key handling, explicit cryptographic policy, and secret redaction.
- Keep provider integrations feature-gated and test minimal and combined feature graphs.
- Never introduce unsafe code or custom cryptography without a separately reviewed design.
- Keep key material out of logs, errors, fixtures, and generated artifacts.

## Graph-first discovery

- Query `graphify-out/graph.json` (`graphify explain|path` from the ecosystem root) and `.harness/context/` before broad grep/read scans; verify every hit against source.
- Before trusting a graph, check freshness at the ecosystem root: `just graph-status`; rebuild stale graphs with `just graph-sync` (code-only, no LLM).
- Use `rtk <cmd>` (e.g. `rtk cargo test`, `rtk git status`) for verbose command output; check savings with `rtk gain`.
- If the same command fails twice with the same error, stop retrying it unchanged: diagnose, change approach, or report the blocker.

## Documentation

- Discovery entry point: [docs/index.md](docs/index.md) - routes architecture, reference, security, operations and implementation status.
- Update the affected document when behavior, configuration, public contracts or evidence change (documentation impact assessment).
- The ecosystem standard lives in the coordinator checkout at `docs/engineering/documentation-architecture.md`; this repository stays independently understandable.
