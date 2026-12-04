# Changelog

> **Review status:** written and reviewed only by AI agents. There has been **no independent human review**.

## Unreleased
- Repository scaffold (layout, CI reference copy, deny/rustfmt/toolchain files, CLAUDE.md). The code is moved
  unchanged from bbn `services/verification-service` in the next commit, then decoupled from bbn in separate commits.
- `core/` is now the crate `hmmly-verification-core` (channel, detector, sessions, models) with `hmmly-keys-core` v0.5.0 (git tag) as its only git dependency. The crate uses the workspace lints with no crate-level allow (`[lints] workspace = true`); the only exceptions are three scoped `#[expect]`s listed in `CLAUDE.md`. The attestation, headshot store and service logic are not ported yet.
- `store`: `HeadshotStore` trait (async, one sealed headshot per account), `SealedHeadshot` (only bytes shaped like a sealed box: 100 B to 256 KiB, version byte 0x01; Debug never prints bytes), `MemoryStore` for tests, and with feature `conformance` the checks `store::conformance::run` every implementation must pass. The MongoDB implementation stays in the application.
- Pin `hmmly-keys-core` v0.5.1 (commit 0eacf123b554d989d27ee533d3e8d3e724167721), which fixes RUSTSEC-2026-0387 (`crypto-bigint` 0.7.11, `p256` 0.14); `cargo deny` needs no ignore. Seal API and wire format unchanged (the browser-sealed fixture still opens). Minimum Rust version stays 1.91 (tract).
- `detect::Models` (the four ONNX files) is handed to `Detector::new(&Models)`; `Models::EMBEDDED` is the set compiled into the crate (checksum test and CI step unchanged). `Detector::load()` is gone. **Breaking vs bbn's module.**
- `Sessions::open` and `Sessions::take` take the caller's `Instant` (`now`); the library no longer reads a clock for sessions, so expiry is tested without sleeping. **Breaking vs bbn's module.**
- `store::MemoryStore` exists only with feature `testing` (or in the crate's own tests), so a production build cannot contain it.

## To remove in bbn when it adopts this library
This list is the cross-repo duplication the gate tracks; it ends only when bbn deletes its copies.
- `services/verification-service/src/{channel,session,detect/*}`, `models/` and `tests/fixtures/js_sealed_frames.json`: replaced by this crate.
- `store.rs` (`Store` enum, the Mongo half stays as bbn's `HeadshotStore` implementation, to be run through `store::conformance::run`); the headshot shape check in `http.rs` `store_headshot` (now `SealedHeadshot::from_bytes`).
- `Detector::load()` call in `main.rs` becomes `Detector::new(&Models::EMBEDDED)`; `Sessions::open/take` calls pass `Instant::now()`.
- Stays in bbn: `main.rs`, `http.rs` routes, `mode.rs`/`VerificationMode`, `attest.rs` wiring (until the attestation step lands here), env handling, the Mongo store.
- `attest`: `Attester` issues the key proof (audience `browser`, 150 s) and the pass (audience `authority`, 15 min) through `hmmly-auth-core` v0.5.0 (git tag, lock commit dbeb3ef5402e76cc34633bb6eb3e3789caec033c; `deny.toml` allow-git entry added with it). Ports bbn's `AttestationIssuer` with the same issuer, audiences, lifetimes and claims, but takes the keys from the application and fails closed unless the key pair matches. Single use stays with the consumer.
- To remove in bbn: `auth-adapter/src/attest.rs` `AttestationIssuer` and `verification-service/src/attest.rs` once bbn builds `Attester::new(key, public)` from its env.
- Docs: the claim/constant table of `attest` lives in `API.md`; claims about "no native code" are limited to tract, since `ring` (via hmmly-auth-core) is C/assembly-backed.
- `service`: `Service::start` and `Service::check` port the session/check flow of `verification-service/src/http.rs` without axum, bbn_auth, tokio, Mongo or `VerificationMode` (the mode, the registered-account rule, the concurrency bound and the wire formats stay in the application). Adds `Reason::code()`; `sha2` and `base64` become normal dependencies.
- To remove in bbn: `verification-service/src/http.rs` `start_session`, `run_check`, `reason_code`, `sha256_hex`, `PoseCheck`, and the session/pose parts of `Core`.
- Stays in bbn, and **MUST be kept** (the library cannot enforce them): (1) a bound on parallel `check` calls, refusing new attempts BEFORE the call (bbn: a semaphore around `run_check`): the detector is CPU-heavy, so without it a few clients can starve the host; (2) the request-size bounds before any base64 decoding (bbn: 3 MiB body, base64 length per frame), because `check` takes frames already decoded and `check_shape` can only refuse what the application has already allocated; (3) the registered-account rule for the headshot get/put/delete (guests may `start` and `check`), because a headshot belongs to an account; (4) the verification mode and who may call; (5) single-use acceptance of the pass (`consume_attestation`).
- `service`: `Debug` of `Started` and `Outcome` is hand-written and prints `[redacted]` for the session id and the tokens (the pass is a bearer token).
- Tests: the five required properties each have one test under a fixed name (listed in `README.md`): `headshot_only_sealed` (now also with a real sealed box), `frames_never_stored` and `key_proof_before_channel_opens` (new), `single_use_short_lived_pass` and `fail_closed_without_a_key` (renamed; the pass lifetime is asserted as the literal 900 s of the contract). No library code changed.
- Removed: `Sessions::len` (it is test-only now; the application never needed it).
- Behavioural: `Sessions::take` now fails closed when `now` is earlier than the session's opening instant (it used to count as age zero, so a backwards clock kept the session alive); the owner's call still removes the session and returns `None`, a stranger's call never removes it. The sweep in `Sessions::open` is unchanged for expired sessions and never drops a session on an older clock reading (it keeps one dated after its `now`).
