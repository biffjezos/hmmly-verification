# hmmly-verification

Live-presence check library (Rust): sealed frame channel, pose detector, sessions, attestation payloads.
Public repository. This session owns ONLY this library; never assume anything about a particular application.
Sister projects: hmmly-auth and hmmly-keys (read-only for us; requests go to their owners as GitHub issues or
messages) and the first consumer (bbn, which keeps the binary, HTTP routes, MongoDB store, env handling and
`VerificationMode`).

## Goals
- As small as possible: no repeated code, strong abstractions, minimal public surface.
- Security first. When two designs compete, the one with the smaller attack surface and less data exposure wins.
- Pure core, narrow trait-based interface: store, clock and models are injected; no globals, no environment reads.

## Rules
- No dependency on any bbn crate. No database dependency: storage only through traits, with an in-memory impl and
  conformance tests. No HTTP framework unless hmmly-auth's released API fits (decided with its owner).
- Single-use pass and attestation consumption live in hmmly-auth (`consume_attestation`); never reimplement them.
- Fail closed: unknown mode, state or pass means refuse; no key configured means refuse.
- Footage is never stored or logged; the headshot is only ever stored sealed. Wipe key material and frames on drop.
- The sealed-frame context (session id, count, position), key-proof contents and attestation claims are compatibility
  contracts: change only with a minor bump (while < 1.0) and a migration note.
- Required named tests: headshot only sealed, frames never stored, single-use short-lived pass, key proof before the
  channel opens, fail closed without a key.
- `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, clippy pedantic clean (`cargo clippy --all-targets -- -D warnings`).
- No duplicated code, no dead code or speculative features. No user-facing text: errors carry stable codes.
- The ONNX models are binaries: each has provenance, licence and a SHA-256 in a checksum file verified by CI.

## Contract with consumers
- `API.md` is the only thing consumers read. Keep it accurate with every change.
- `CHANGELOG.md` for every release. Semver git tags `vX.Y.Z`. While < 1.0 a breaking change bumps the minor version.
- Consumers pin a tag, never a branch. Change requests arrive as GitHub issues or agent messages.
- This repo is public: never put secrets, keys, real emails or user data in code, tests, issues or commits.

## Working rules
- `cargo fmt`, `cargo clippy`, `cargo test --workspace`, a plain `cargo build --workspace --locked` and `cargo doc`
  must pass before every commit; before a release also `cargo deny check` and `cargo +1.91.0 check --workspace --locked`.
- Standards gate: install the gate's pre-push hook (not committed). Before every push send the gate repo, branch, base
  sha, candidate sha and `git diff <base>...HEAD -U2`; push only after its ALLOW for that exact sha, then
  `git config gate.cleared <sha>`. Never `--no-verify`.
- Pull requests (owner's rule): push only to the dedicated branch `claude/wonderful-clarke-m8vvwu` and open a PR to
  `main`; the owner merges. Never push to `main`. After a merge, fast-forward the branch to `main` and check that
  `main`'s tree equals the cleared head's tree. The bot cannot push `.github/workflows`: the owner copies
  `ci/workflows/ci.yml` there. After any toolchain or `rust-version` change rerun all checks on 1.97.0 and 1.91.0.
- The code is imported in separate, judgeable steps: scaffold, byte-for-byte move, models, then decoupling commits.

## Lint ledger (may only shrink)
Workspace lints are `unsafe_code = forbid`, `missing_docs = deny`, clippy pedantic deny. `core/Cargo.toml` relaxes them
for the code moved unchanged from bbn. A NEW allow (here or as `#[allow]` in code) needs the gate's clearance; it
counts as a standards regression. Each row is removed in its own commit; remove the row with it.

| Allow in `core/Cargo.toml` | Why | Removed by |
|---|---|---|
| group docs: `doc_markdown`, `must_use_candidate`, `missing_panics_doc` | 8 findings, docs and attributes | 4g, own commit |
| group style: `redundant_closure_for_method_calls`, `wildcard_imports`, `explicit_iter_loop`, `map_unwrap_or`, `needless_pass_by_value`, `similar_names`, `format_collect`, `format_push_string` | ~19 findings, no behaviour | 4g, own commit |
| group time: `duration_suboptimal_units`, `unchecked_time_subtraction` | 4 findings | 4g, own commit |
| group float: `manual_midpoint`, `float_cmp` | 5 findings in the detector | 4g, own commit, detector tests green |
| group casts: `cast_precision_loss`, `cast_possible_truncation`, `cast_sign_loss`, `cast_possible_wrap` | 23 findings in the detector | 4g, own commit, detector tests green |
| `missing_errors_doc` | allowed by the workspace too; goes with the switch to `[lints] workspace = true` | last 4g commit |
| `neg_cmp_op_on_partial_ord` | PERMANENT: `!(x > t)` is true for NaN, so a NaN score fails closed; `<=` would let NaN pass. Keep a comment at each use. | never |
