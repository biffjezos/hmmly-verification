# Changelog

> **Review status:** written and reviewed only by AI agents. There has been **no independent human review**.

## Unreleased
- Repository scaffold (layout, CI reference copy, deny/rustfmt/toolchain files, CLAUDE.md). The code is moved
  unchanged from bbn `services/verification-service` in the next commit, then decoupled from bbn in separate commits.
- `core/` is now the crate `hmmly-verification-core` (channel, detector, sessions, models) with `hmmly-keys-core` v0.5.0 (git tag) as its only git dependency. Temporary lint relaxations in `core/Cargo.toml` are removed one by one. The attestation, headshot store and service logic are not ported yet.
