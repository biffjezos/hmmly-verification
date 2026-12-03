//! The two signed statements of the check, made with the service's own Ed25519 key (hmmly-auth attestation tokens:
//! own header type, `iss` = the key id `verification`, `aud` and `jti` required, never valid as any other token kind).
//!
//! * [`Attester::key_proof`], for the BROWSER: "this public key is the key of this session". The page checks it
//!   against the pinned public key before it seals a single camera frame to that key.
//! * [`Attester::pass`], for the AUTHORITY: "this session passed its challenge", with the SHA-256 of the headshot
//!   frame so a later age check can compare. Accepting a pass once is the consumer's job (hmmly-auth
//!   `consume_attestation` with its own `UsedTokens` store); this crate never reimplements it.
//!
//! The key is handed in by the application; nothing is read from the environment, and without a matching key pair
//! there is no [`Attester`] (fail closed).

use std::time::Duration;

use hmmly_auth_core::{Attestation, AttestationSigner, AttestationVerifier};
use serde::{Deserialize, Serialize};

/// The issuer AND the key id: hmmly-auth refuses a token whose `iss` differs from the key id it was signed with.
pub const ISSUER: &str = "verification";
/// Audience of the key proof: the browser.
pub const AUDIENCE_BROWSER: &str = "browser";
/// Audience of the pass: the authority that registers the account.
pub const AUDIENCE_AUTHORITY: &str = "authority";

/// Longer than a session lives (two minutes), short enough to be useless afterwards.
pub const KEY_PROOF_TTL: Duration = Duration::from_secs(150);
/// How long a passed check may be used to register.
pub const PASS_TTL: Duration = Duration::from_secs(15 * 60);

/// What the browser is told about the session key. `pk` is the same base64 text the service answered with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyProofExt {
    /// The challenge name of the session.
    pub challenge: String,
    /// The session's public key, base64, exactly as sent to the browser.
    pub pk: String,
}

/// What the authority is told about a passed check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassExt {
    /// The challenge name that was passed.
    pub challenge: String,
    /// SHA-256 (hex) of the headshot frame the check saw.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hs: Option<String>,
}

/// Why no attestation could be made. Only a stable code, never a message with key or token details.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttestError(&'static str);

impl AttestError {
    /// The stable error code (`BAD_SIGNING_KEY`, `KEY_PAIR_MISMATCH`, or an hmmly-auth code such as `INTERNAL`).
    #[must_use]
    pub fn code(&self) -> &'static str {
        self.0
    }
}

/// Signs key proofs and passes.
pub struct Attester {
    signer: AttestationSigner,
}

impl Attester {
    /// `signing_key_pkcs8` is the service's Ed25519 key, `public_key` the raw public key that goes into the page and
    /// into the authority. The two are checked against each other at once: a token signed by this key must verify
    /// with `public_key` under the key id `verification`, otherwise there is no `Attester`.
    ///
    /// # Errors
    /// `BAD_SIGNING_KEY` if the key is not a usable Ed25519 key, `KEY_PAIR_MISMATCH` if the public key is not its
    /// pair (or cannot sign).
    pub fn new(signing_key_pkcs8: &[u8], public_key: &[u8]) -> Result<Self, AttestError> {
        let signer =
            AttestationSigner::ed25519(signing_key_pkcs8, ISSUER).map_err(|_| AttestError("BAD_SIGNING_KEY"))?;
        let probe = Attestation::new(
            ISSUER,
            "probe",
            "probe",
            Duration::from_secs(60),
            PassExt { challenge: "probe".into(), hs: None },
        )
        .map_err(|_| AttestError("KEY_PAIR_MISMATCH"))?;
        let token = signer.issue(&probe).map_err(|_| AttestError("KEY_PAIR_MISMATCH"))?;
        AttestationVerifier::new()
            .with_ed25519(ISSUER, public_key)
            .map_err(|_| AttestError("KEY_PAIR_MISMATCH"))?
            .expect_audience("probe")
            .verify_attestation::<PassExt>(&token)
            .map_err(|_| AttestError("KEY_PAIR_MISMATCH"))?;
        Ok(Self { signer })
    }

    /// "This public key (base64, as sent to the browser) belongs to this session and this challenge."
    ///
    /// # Errors
    /// The hmmly-auth error code if the token cannot be made.
    pub fn key_proof(&self, session_id: &str, challenge: &str, public_key_b64: &str) -> Result<String, AttestError> {
        let ext = KeyProofExt { challenge: challenge.to_string(), pk: public_key_b64.to_string() };
        self.issue(session_id, AUDIENCE_BROWSER, KEY_PROOF_TTL, ext)
    }

    /// "This session passed this challenge", for the authority; `headshot_sha256` is the hex digest of the headshot
    /// frame.
    ///
    /// # Errors
    /// The hmmly-auth error code if the token cannot be made.
    pub fn pass(
        &self,
        session_id: &str,
        challenge: &str,
        headshot_sha256: Option<&str>,
    ) -> Result<String, AttestError> {
        let ext = PassExt { challenge: challenge.to_string(), hs: headshot_sha256.map(str::to_string) };
        self.issue(session_id, AUDIENCE_AUTHORITY, PASS_TTL, ext)
    }

    fn issue<E: Serialize>(
        &self,
        session_id: &str,
        audience: &str,
        ttl: Duration,
        ext: E,
    ) -> Result<String, AttestError> {
        let attestation =
            Attestation::new(ISSUER, session_id, audience, ttl, ext).map_err(|e| AttestError(e.code()))?;
        self.signer.issue(&attestation).map_err(|e| AttestError(e.code()))
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashSet, sync::Mutex};

    use hmmly_auth_core::{Error, UsedTokens, consume_attestation, generate_ed25519};

    use super::*;
    use crate::testutil::block_on;

    /// Remembers token ids; the single atomic insert of a real store, in memory.
    #[derive(Default)]
    struct Used(Mutex<HashSet<String>>);

    impl UsedTokens for Used {
        async fn first_use(&self, jti: &str, _expires_at: u64) -> Result<bool, Error> {
            Ok(self.0.lock().unwrap().insert(jti.to_string()))
        }
    }

    fn pair() -> (Attester, Vec<u8>) {
        let (pkcs8, public) = generate_ed25519().unwrap();
        (Attester::new(&pkcs8, &public).unwrap(), public)
    }

    fn verifier(public: &[u8], audience: &str) -> AttestationVerifier {
        AttestationVerifier::new().with_ed25519(ISSUER, public).unwrap().expect_audience(audience)
    }

    #[test]
    fn a_key_proof_binds_session_challenge_and_key_for_the_browser() {
        let (attester, public) = pair();
        let token = attester.key_proof("session-1", "blink", "BASE64KEY").unwrap();
        let a = verifier(&public, AUDIENCE_BROWSER).verify_attestation::<KeyProofExt>(&token).unwrap();
        assert_eq!((a.sub.as_str(), a.iss.as_str(), a.aud.as_str()), ("session-1", ISSUER, AUDIENCE_BROWSER));
        assert_eq!(a.ext, KeyProofExt { challenge: "blink".into(), pk: "BASE64KEY".into() });
        assert_eq!(a.exp - a.iat, KEY_PROOF_TTL.as_secs(), "longer than a session, not much longer");
        // The authority must not accept a key proof as a pass, nor the browser a pass as a key proof.
        let as_pass = verifier(&public, AUDIENCE_AUTHORITY).verify_attestation::<KeyProofExt>(&token);
        assert!(as_pass.is_err(), "a key proof is not valid for the authority");
    }

    #[test]
    fn single_use_short_lived_pass() {
        let (attester, public) = pair();
        let token = attester.pass("session-2", "fingers_4", Some("ab12")).unwrap();
        let authority = verifier(&public, AUDIENCE_AUTHORITY);
        let a = authority.verify_attestation::<PassExt>(&token).unwrap();
        assert_eq!(a.exp - a.iat, 900, "a pass lives 15 minutes (the contract in API.md), no longer");
        assert_eq!(PASS_TTL.as_secs(), 900);
        assert_eq!(a.ext, PassExt { challenge: "fingers_4".into(), hs: Some("ab12".into()) });

        let used = Used::default();
        assert!(block_on(consume_attestation::<PassExt>(&authority, &used, &token)).is_ok(), "first use is accepted");
        let again = block_on(consume_attestation::<PassExt>(&authority, &used, &token)).err().unwrap();
        assert_eq!(again.code(), "ATTESTATION_USED", "the same pass is never accepted twice");
        let other = attester.pass("session-2", "fingers_4", Some("ab12")).unwrap();
        assert!(block_on(consume_attestation::<PassExt>(&authority, &used, &other)).is_ok(), "ids are per token");
        let for_browser = verifier(&public, AUDIENCE_BROWSER).verify_attestation::<PassExt>(&token);
        assert!(for_browser.is_err(), "a pass is not valid for any other audience");
    }

    #[test]
    fn fail_closed_without_a_key() {
        let (pkcs8, _) = generate_ed25519().unwrap();
        let (_, other_public) = generate_ed25519().unwrap();
        assert_eq!(Attester::new(&pkcs8, &other_public).err().map(|e| e.code()), Some("KEY_PAIR_MISMATCH"));
        assert_eq!(Attester::new(&pkcs8, b"short").err().map(|e| e.code()), Some("KEY_PAIR_MISMATCH"));
        let (_, public) = generate_ed25519().unwrap();
        assert_eq!(Attester::new(b"not a key", &public).err().map(|e| e.code()), Some("BAD_SIGNING_KEY"));
        assert_eq!(Attester::new(&[], &[]).err().map(|e| e.code()), Some("BAD_SIGNING_KEY"));
    }

    #[test]
    fn a_token_signed_by_another_key_is_refused_by_the_authority() {
        let (attester, _) = pair();
        let (_, someone_elses_public) = generate_ed25519().unwrap();
        let token = attester.pass("s", "blink", None).unwrap();
        let wrong = verifier(&someone_elses_public, AUDIENCE_AUTHORITY).verify_attestation::<PassExt>(&token);
        assert!(wrong.is_err());
    }

    #[test]
    fn the_extension_claims_are_a_compatibility_contract() {
        let key = serde_json::to_value(KeyProofExt { challenge: "blink".into(), pk: "K".into() }).unwrap();
        assert_eq!(key, serde_json::json!({ "challenge": "blink", "pk": "K" }));
        let with = serde_json::to_value(PassExt { challenge: "blink".into(), hs: Some("d".into()) }).unwrap();
        assert_eq!(with, serde_json::json!({ "challenge": "blink", "hs": "d" }));
        let without = serde_json::to_value(PassExt { challenge: "blink".into(), hs: None }).unwrap();
        assert_eq!(without, serde_json::json!({ "challenge": "blink" }), "no digest, no `hs` claim");
    }

    #[test]
    fn errors_carry_only_a_code() {
        assert_eq!(format!("{:?}", AttestError("BAD_SIGNING_KEY")), "AttestError(\"BAD_SIGNING_KEY\")");
    }
}
