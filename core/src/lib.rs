//! Live-presence check library: sealed frame channel, pose detector and sessions.
//! Moved from bbn's verification-service and decoupled from it (see `CHANGELOG.md`).

pub mod attest;
pub mod channel;
pub mod detect;
pub mod service;
pub mod session;
pub mod store;

#[cfg(test)]
mod testutil;
