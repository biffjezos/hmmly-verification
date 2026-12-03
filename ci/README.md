# CI workflows

`ci/workflows/ci.yml` is the reference copy of the GitHub Actions workflow (adapted from hmmly-keys, without the wasm
job: this library has no browser build). The copy GitHub runs lives in `.github/workflows/`; the build bot cannot push
there (and cannot create tags), so the repository owner copies it and creates tags in the web UI:

    mkdir -p .github/workflows && cp ci/workflows/*.yml .github/workflows/

Status: not enabled yet.
- `ci.yml`: fmt, plain build, clippy, tests, docs, MSRV (1.85), `cargo deny`.
- No release workflow: consumers use a git dependency pinned to a tag (`tag = "vX.Y.Z"`), there is no artifact to attach.
  A consumer rebuilds and checks a tag itself.
- The detector models (ONNX) are verified against `SHA256SUMS` in CI once they are added (see CHANGELOG).
