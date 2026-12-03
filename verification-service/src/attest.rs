//! The two signed statements this service makes, with its own long-lived Ed25519 key (`bbn-auth` attestation tokens):
//!
//! * `key_proof`: "this public key belongs to this session" (audience: the browser). It lets the page notice an
//!   attacker on an internal hop who swapped the key to read the frames.
//! * `pass`: "this session passed its challenge", with the SHA-256 of the headshot frame (audience: the authority,
//!   which registers the account and accepts the pass once).

use bbn_auth::{AttestationIssuer, Role};

pub trait Attester: Send + Sync + 'static {
    /// A signed proof that `public_key_b64` (the text sent to the browser) is the key of `session_id`.
    fn key_proof(&self, session_id: &str, challenge: &str, public_key_b64: &str) -> Result<String, String>;
    /// A signed proof that `session_id` passed `challenge`; `headshot_sha256` is the hex digest of the headshot frame.
    fn pass(&self, session_id: &str, challenge: &str, headshot_sha256: &str) -> Result<String, String>;
}

struct Issuer(AttestationIssuer);

impl Attester for Issuer {
    fn key_proof(&self, session_id: &str, challenge: &str, public_key_b64: &str) -> Result<String, String> {
        self.0.key_proof(session_id, challenge, public_key_b64).map_err(|e| e.to_string())
    }
    fn pass(&self, session_id: &str, challenge: &str, headshot_sha256: &str) -> Result<String, String> {
        self.0.pass(session_id, challenge, Some(headshot_sha256)).map_err(|e| e.to_string())
    }
}

/// At start: `ATTESTATION_SIGNING_KEY` and `ATTESTATION_PUBLIC_KEYS` (see `bbn-auth` config); the service stops here
/// if they are missing or do not match.
pub fn from_env() -> Result<Box<dyn Attester>, String> {
    Ok(Box::new(Issuer(AttestationIssuer::from_env(Role::VERIFICATION)?)))
}
