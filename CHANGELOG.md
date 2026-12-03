# Changelog

> **Review status:** written and reviewed only by AI agents. There has been **no independent human review**.

## Unreleased
- Repository scaffold (layout, CI reference copy, deny/rustfmt/toolchain files, CLAUDE.md). The code is moved
  unchanged from bbn `services/verification-service` in the next commit, then decoupled from bbn in separate commits.
- `core/` is now the crate `hmmly-verification-core` (channel, detector, sessions, models) with `hmmly-keys-core` v0.5.0 (git tag) as its only git dependency. Temporary lint relaxations in `core/Cargo.toml` are removed one by one. The attestation, headshot store and service logic are not ported yet.
- `store`: `HeadshotStore` trait (async, one sealed headshot per account), `SealedHeadshot` (only bytes shaped like a sealed box: 100 B to 256 KiB, version byte 0x01; Debug never prints bytes), `MemoryStore` for tests, and with feature `conformance` the checks `store::conformance::run` every implementation must pass. The MongoDB implementation stays in the application.
- Pin `hmmly-keys-core` v0.5.1 (commit 0eacf123b554d989d27ee533d3e8d3e724167721), which fixes RUSTSEC-2026-0387 (`crypto-bigint` 0.7.11, `p256` 0.14); `cargo deny` needs no ignore. Seal API and wire format unchanged (the browser-sealed fixture still opens). Minimum Rust version stays 1.91 (tract).
