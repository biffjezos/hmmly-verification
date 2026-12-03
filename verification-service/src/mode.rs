//! The mode of the live human check: the one definition lives in `bbn-auth` (shared by every service that reads it).
//! This service owns the VALUE (env `VERIFICATION_MODE`, `Mode::from_env`).

pub use bbn_auth::VerificationMode as Mode;
