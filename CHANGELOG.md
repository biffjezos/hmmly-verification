# Changelog

> **Review status:** written and reviewed only by AI agents. There has been **no independent human review**.

## Unreleased

## 0.1.2 (the owner tags `v0.1.2`)
### Changed
- `hmmly-auth-core` v0.5.0 -> v0.6.0 (git tag, lock commit 123ddf655149da96d3f8e13b4afcbd073c122403), so a consumer that adopts hmmly-auth v0.6.0 has one `hmmly-auth-core` in its lock. No source change was needed: the attestation API this crate uses (`Attestation`, `AttestationSigner`, `AttestationVerifier`) is untouched. `deny.toml` is unchanged (same repository).
- Public API, claims, audiences and lifetimes unchanged. Nothing to migrate beyond pinning `v0.1.2`.

## 0.1.1 (the owner tags `v0.1.1`)
### Changed
- `Detector::embedded()` hashes the four embedded models against pinned SHA-256 digests (constants in the crate, kept equal to `core/models/SHA256SUMS` by a test) before loading, and fails closed with `model_hash_mismatch: <file>` on a difference. About 13 MB hashed at startup. The digests are compiled in, so this guards against a swapped or corrupted model file in a vendored copy or build pipeline, not against someone who can change the library source.
- No API signature change; the only new behaviour is the extra `Err` from `embedded()`. Nothing to migrate.

## 0.1.0 (first release; the owner tags `v0.1.0`)
The library extracted from bbn's `services/verification-service`, decoupled from bbn: crate `hmmly-verification-core`
(`core/`), pinned by git tag, no bbn dependency. Contract: `API.md`.

### What it offers
- `channel`: sealed frames (hmmly-keys sealed box, HPKE P-256) opened all-or-none; the frame context is a compatibility contract.
- `service`: `Service::start` and `Service::check` port the session/check flow of `verification-service/src/http.rs` without axum, bbn_auth, tokio, Mongo or `VerificationMode` (the mode, the registered-account rule, the concurrency bound and the wire formats stay in the application). `Reason::code()` gives the stable wire word. `Debug` of `Started` and `Outcome` is hand-written and prints `[redacted]` for the session id and the tokens (the pass is a bearer token).
- `session`: in-memory single-use sessions on the caller's `Instant` clock (120 s, at most 5000).
- `detect`: the pose detector (tract ONNX, zune-jpeg) with `Models::EMBEDDED` (the four models, checksum test and CI step) or `Detector::new(&Models)`. Every numeric conversion is exact or saturating; every threshold check is NaN-closed (`not_above`, `not_at_least`); the crop, presence and point-count guards are pure functions with edge-value tests.
- `attest`: `Attester` issues the key proof (audience `browser`, 150 s) and the pass (audience `authority`, 15 min) through `hmmly-auth-core` v0.5.0 (git tag, lock commit dbeb3ef5402e76cc34633bb6eb3e3789caec033c; `deny.toml` allow-git entry). Ports bbn's `AttestationIssuer` with the same issuer, audiences, lifetimes and claims, but takes the keys from the application and fails closed unless the key pair matches. Single use stays with the consumer (`consume_attestation`). The claim/constant table lives in `API.md`; claims about "no native code" are limited to tract, since `ring` (via hmmly-auth-core) is C/assembly-backed.
- `store`: `HeadshotStore` trait (async, one sealed headshot per account), `SealedHeadshot` (only bytes shaped like a sealed box: 100 B to 256 KiB, version byte 0x01; Debug never prints bytes), `MemoryStore` for tests (only with feature `testing`, so a production build cannot contain it), and with feature `conformance` the checks `store::conformance::run` every implementation must pass. The MongoDB implementation stays in the application.
- Pins `hmmly-keys-core` v0.5.1 (commit 0eacf123b554d989d27ee533d3e8d3e724167721), which fixes RUSTSEC-2026-0387 (`crypto-bigint` 0.7.11, `p256` 0.14); `cargo deny` needs no ignore. Seal API and wire format unchanged (the browser-sealed fixture still opens). Minimum Rust version 1.91 (tract).
- Lints: the crate uses the workspace lints with no crate-level allow (`[lints] workspace = true`); the only exceptions are three scoped `#[expect]`s listed in `CLAUDE.md`.
- Tests: the five required properties each have one test under a fixed name (listed in `README.md`): `headshot_only_sealed`, `frames_never_stored`, `single_use_short_lived_pass`, `key_proof_before_channel_opens`, `fail_closed_without_a_key`.

### Breaking and behavioural, vs bbn's module (in one place)
- **Breaking:** `Detector::load()` is gone; use `Detector::embedded()` or `Detector::new(&Models)`.
- **Breaking:** `Sessions::open` and `Sessions::take` take the caller's `Instant` (`now`); the library no longer reads a clock for sessions, so expiry is tested without sleeping.
- **Breaking:** `Sessions::len` is removed (it is test-only now; the application never needed it).
- **Breaking:** `store::MemoryStore` exists only with feature `testing` (or in the crate's own tests).
- **Behavioural:** `Sessions::take` fails closed when `now` is earlier than the session's opening instant (it used to count as age zero, so a backwards clock kept the session alive); the owner's call still removes the session and returns `None`, a stranger's call never removes it. The sweep in `Sessions::open` is unchanged for expired sessions and never drops a session on an older clock reading (it keeps one dated after its `now`).
- **Behavioural:** `Debug` of `Started` and `Outcome` no longer prints the session id or the tokens.

### Stays in bbn, and MUST be kept (the library cannot enforce them)
(1) a bound on parallel `check` calls, refusing new attempts BEFORE the call (bbn: a semaphore around `run_check`): the detector is CPU-heavy, so without it a few clients can starve the host; (2) the request-size bounds before any base64 decoding (bbn: 3 MiB body, base64 length per frame), because `check` takes frames already decoded and `check_shape` can only refuse what the application has already allocated; (3) the registered-account rule for the headshot get/put/delete (guests may `start` and `check`), because a headshot belongs to an account; (4) the verification mode and who may call; (5) single-use acceptance of the pass (`consume_attestation`). Also in bbn: the HTTP routes, `mode.rs`/`VerificationMode`, env handling and the Mongo store.

## To remove in bbn when it adopts this library
This list is the cross-repo duplication the gate tracks; it ends only when bbn deletes its copies.
- `services/verification-service/src/{channel,session,detect/*}`, `models/` and `tests/fixtures/js_sealed_frames.json`: replaced by this crate.
- `store.rs` (`Store` enum; the Mongo half stays as bbn's `HeadshotStore` implementation, to be run through `store::conformance::run`); the headshot shape check in `http.rs` `store_headshot` (now `SealedHeadshot::from_bytes`).
- `Detector::load()` call in `main.rs` becomes `Detector::embedded()` (or `Detector::new(&Models::EMBEDDED)`); `Sessions::open/take` calls pass `Instant::now()`.
- `auth-adapter/src/attest.rs` `AttestationIssuer` and `verification-service/src/attest.rs`, once bbn builds `Attester::new(key, public)` from its env.
- `verification-service/src/http.rs` `start_session`, `run_check`, `reason_code`, `sha256_hex`, `PoseCheck`, and the session/pose parts of `Core`.
