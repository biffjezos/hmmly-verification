# hmmly-verification

> **Review status:** written and reviewed only by AI agents. There has been **no independent human review**.

Live-presence check for browser sign-ups: a sealed frame channel (hmmly-keys sealed box), a pose detector that runs on
in-memory frames with a pure-Rust ONNX runtime (tract), short-lived sessions, and attestation payloads (hmmly-auth `Attested` tokens).
Public repository. **Pre-release, scaffold only; no license yet.**

See [`API.md`](API.md) for the consumer contract, [`CHANGELOG.md`](CHANGELOG.md), `ci/README.md` for CI.

## Build and test
    cargo fmt --all --check
    cargo build --workspace --locked
    cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
    cargo test --workspace --all-features --locked
    cargo deny check
