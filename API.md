# API (`hmmly-verification-core` 0.1.0)

> **Review status:** written and reviewed only by AI agents; no independent human review. Pre-1.0: a breaking change
> bumps the minor version. Pin the tag `v0.1.1` (created by the owner); this file describes that release.

Consumers pin a git tag, never a branch. The crate has no database, HTTP framework, global state or environment
reads: the application hands in models, time, keys and storage.

## `channel`: sealed frames
- The browser seals every JPEG frame to the session's public key with the hmmly-keys sealed box (HPKE, P-256; pinned
  `hmmly-keys-core` tag in `Cargo.toml`).
- `frame_context(session_id, count, index) -> Vec<u8>` is the sealed-box context, exactly
  `bbn/verify/frames/v1/{session_id}/{count}/{index}`. The browser must build the same bytes; a fixture sealed by the
  real browser code is part of the tests (`core/tests/fixtures/js_sealed_frames.json`). The prefix is a compatibility
  contract and is application-specific today; changing it is a breaking change.
- `open_frames(private_key_pkcs8, session_id, &[Vec<u8>]) -> Result<Vec<Zeroizing<Vec<u8>>>, ChannelError>` opens all
  or none. `ChannelError::Shape` (count outside `MIN_FRAMES..=MAX_FRAMES`, an empty frame, a frame over
  `MAX_SEALED_FRAME`) is decided before any decryption; `ChannelError::Open` covers every other failure (wrong
  session, count, position, key, or an altered frame) and gives no more detail. Plaintext is wiped when dropped.

## `service`: the whole flow
`Service::new(pose, attester)` with `pose: impl PoseCheck` (`Detector` implements it; tests use a fake) and an
`Attester`. Everything else stays with the application: HTTP and JSON, base64 of the frames, the verification mode,
who may call, and the headshot rules (a registered account only; store a `SealedHeadshot` through `HeadshotStore`).
- `start(now, owner) -> Result<Started, ServiceError>`: opens a session; `Started` has `session_id`, `challenge`
  (wire name), `public_key` (base64) and `key_proof` (the token for the browser) and `expires_in`.
- `check(now, owner, session_id, &[Vec<u8>]) -> Result<Outcome, ServiceError>`: one attempt with the sealed frames in
  capture order, the last of which is the headshot. `Outcome::Passed { challenge, attestation }` (the pass carries
  the SHA-256 of the last frame) or `Outcome::Failed(Reason)`; `Reason::code()` gives the stable wire word.
- Errors (`ServiceError::code()`): `BAD_REQUEST` (bad id or frame set, session **not** used up), `SESSION_GONE`
  (unknown, expired, used, or another owner's; a stranger does not use it up), `FRAMES_REJECTED` (did not open,
  session used up), `BUSY` (too many open sessions), `KEYGEN_FAILED`, `SIGNING_FAILED`.
- `check` runs the detector on the calling thread and a call uses up the session: a server runs it on a blocking
  thread and refuses new attempts when too many run at once **before** calling it. No frame is stored or logged.
- `Started` and `Outcome` print `[redacted]` for the session id and the tokens in `Debug`: the pass is a bearer token.
- `check` takes frames already decoded, so the application bounds the request size (body and per-frame base64 length)
  before decoding; `check` itself allocates nothing for the frame set before `check_shape` has accepted it.

## `session`: one attempt, in memory
- `Sessions::open(now, owner, challenge, private_key) -> Result<id, OpenError::Full>`: at most `MAX_SESSIONS` (5000)
  open; the owner's earlier session is dropped and its key wiped; ids are 128 random bits as hex.
- `Sessions::take(now, id, owner) -> Option<Session>`: single use. `None` for an unknown id, another owner (who also
  does not consume it), or an expired one. Sessions live `TTL` (120 s); at exactly `TTL` they are expired.
- **`now` is the caller's clock** and must be a monotonic `std::time::Instant` taken in the same process. The library
  never reads a clock for sessions. `take` fails closed: a `now` EARLIER than the session's opening (a clock that
  ran backwards) counts as expired for the owner's own call. `open`'s sweep drops only sessions that are provably
  expired and never a session on a caller's older clock reading (another request may have opened it with a later
  `now` while this one waited for the lock). A clock that stands still means sessions never expire. `take` removes
  the session even when it is expired (a stranger's call never removes it).
- `pick_challenge()` uses the operating system's random source; `wire_name(challenge)` gives the name the browser
  knows (`fingers_4`, `fist_and_palm`, `both_palms`, `blink`).

## `detect`: the check
- `Detector::embedded()` loads the models shipped in the crate (`Models::EMBEDDED`, pinned by `core/models/SHA256SUMS`,
  checked by a test and by CI). Build it once at start; it first hashes the models against the pinned SHA-256 digests
  and fails with `model_hash_mismatch: <file>` if one differs, and fails if a model does not load. The application
  must then not start.
- `Detector::new(&Models)` takes other model bytes. **Nothing checks them**: using models other than the shipped
  ones is the application's own trust decision.
- `Detector::check(&[&[u8]] jpeg_frames, Challenge) -> Verdict { passed, reason }`. Only the coarse `Reason` leaves
  the module (no scores, landmarks or pixels). Frames are untrusted input: decoded in memory, size-limited from the
  headers first, and never written anywhere. A NaN score fails closed.
- Detection accuracy on real webcams has not been measured (see `core/models/NOTICE.md`).

## `attest`: key proof and pass
- `Attester::new(signing_key_pkcs8, public_key)`: the service's own Ed25519 key, handed in by the application (nothing
  is read from the environment). A token signed by the key must verify with `public_key` under the key id
  `verification`, otherwise there is no `Attester` (`KEY_PAIR_MISMATCH`, or `BAD_SIGNING_KEY` for an unusable key).
- `key_proof(session_id, challenge, public_key_b64)` and `pass(session_id, challenge, headshot_sha256)`. The page
  checks the key proof against the pinned public key before it seals a frame.
- Both are hmmly-auth `Attested` tokens (header type `hmmly-attestation+jwt`; `hmmly-auth-core` pinned in
  `Cargo.toml`). **Accepting a pass once is the consumer's job** (`hmmly_auth_core::consume_attestation` with an
  atomic `UsedTokens` store); this crate does not implement it. Errors are `AttestError` with a stable `code()` only.

The contract (single source; changing any value is a breaking change):

| | key proof | pass |
|---|---|---|
| `iss` and key id (`kid`) | `verification` (`ISSUER`) | `verification` |
| `aud` | `browser` (`AUDIENCE_BROWSER`) | `authority` (`AUDIENCE_AUTHORITY`) |
| lifetime | 150 s (`KEY_PROOF_TTL`) | 15 minutes (`PASS_TTL`) |
| `sub` | the session id given by the caller | the session id given by the caller |
| `jti` | random, from hmmly-auth | random, from hmmly-auth |
| extension claims | `challenge`, `pk` (the key as sent to the browser, base64) | `challenge`, `hs` (SHA-256 hex of the headshot frame; omitted when absent) |

bbn's `AttestationIssuer` (auth-adapter) issues the same values today; the tests assert them.

## `store`: the sealed headshot
- `HeadshotStore` (async trait: `put(account, SealedHeadshot, now_ms)`, `get`, `delete`): one headshot per account.
  Implement it for your database and run `store::conformance::run(&store)` (feature `conformance`) in your tests.
- `SealedHeadshot::from_bytes` accepts only bytes shaped like a sealed box (100 B to 256 KiB, first byte `0x01`), so
  plain image bytes cannot be stored. Only the shape can be checked; the content is ciphertext. `Debug` prints only the
  byte count. `StoreError` carries no detail.
- `MemoryStore` exists only with feature `testing` (never enable it in a release build).

## Dependencies
`hmmly-keys-core` (sealed box) and `hmmly-auth-core` (attestation tokens) as git dependencies pinned by tag and
lock commit; `tract-onnx` (pure Rust) and `zune-jpeg` for the detector. The crate is **not** free of native code:
`ring` (C/assembly-backed) comes in through `hmmly-auth-core`.

## Features
`conformance` (the store checks), `testing` (`MemoryStore`). Neither is on by default.

## Errors
Errors are values with no user-facing text; applications map them to messages and never show internals.
