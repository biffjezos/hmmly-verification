//! Live-presence check library: sealed frame channel, pose detector and sessions.
//! Moved from bbn's verification-service; the remaining parts (attestation, headshot store, service logic) follow
//! in separate commits (see `CHANGELOG.md`).

pub mod attest;
pub mod channel;
pub mod detect;
pub mod session;
pub mod store;

#[cfg(test)]
mod testutil;
