# Crypto repository instructions

- Preserve fail-closed key handling, explicit cryptographic policy, and secret redaction.
- Keep provider integrations feature-gated and test minimal and combined feature graphs.
- Never introduce unsafe code or custom cryptography without a separately reviewed design.
- Keep key material out of logs, errors, fixtures, and generated artifacts.
