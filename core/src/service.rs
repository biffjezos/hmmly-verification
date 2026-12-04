//! The check as one flow: open a session, then run one attempt on it.
//!
//! No HTTP, no async runtime, no clock reads and no mode: the application hands in the pose check, the attester and
//! `now`, and decides who may call (the verification mode, the registered-account rule for headshots, the number of
//! checks running at once). [`Service::check`] runs the detector on the calling thread, so an application that
//! serves requests concurrently runs it on a blocking thread and refuses new attempts when too many are running
//! BEFORE it calls `check`, because a call uses up the session.
//!
//! Nothing here stores or logs a frame. The headshot's digest goes into the pass; the headshot itself stays in the
//! application's sealed store ([`crate::store`]).

use std::{
    fmt,
    time::{Duration, Instant},
};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use hmmly_keys_core::seal;
use sha2::{Digest, Sha256};

use crate::{
    attest::Attester,
    channel::{self, ChannelError},
    detect::{Challenge, Detector, Reason, Verdict},
    session::{self, OpenError, Sessions},
};

/// The part of the detector the service needs, so a test can stand in for the models.
pub trait PoseCheck: Send + Sync {
    /// Judge `frames` (decoded JPEGs, in capture order) against `challenge`.
    fn check(&self, frames: &[&[u8]], challenge: Challenge) -> Verdict;
}

impl PoseCheck for Detector {
    fn check(&self, frames: &[&[u8]], challenge: Challenge) -> Verdict {
        Detector::check(self, frames, challenge)
    }
}

/// Why a step was refused. Only a stable code, never a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceError(&'static str);

impl ServiceError {
    /// `BUSY` (too many open sessions, try again), `KEYGEN_FAILED`, `SIGNING_FAILED`, `BAD_REQUEST` (malformed id or
    /// frame set; the session is NOT used up), `SESSION_GONE` (unknown, expired, used or someone else's) or
    /// `FRAMES_REJECTED` (the frames did not open; the session is used up).
    #[must_use]
    pub fn code(&self) -> &'static str {
        self.0
    }
}

/// What the browser needs to start.
#[derive(Clone, PartialEq, Eq)]
pub struct Started {
    /// The session id (128 random bits, hex).
    pub session_id: String,
    /// The challenge's wire name.
    pub challenge: &'static str,
    /// The session's public key, base64: the frames are sealed to it.
    pub public_key: String,
    /// The key proof (an attestation token for the browser to check against the pinned public key).
    pub key_proof: String,
    /// How long the session waits for its frames.
    pub expires_in: Duration,
}

/// The result of one attempt.
#[derive(Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The challenge failed; only the coarse reason is returned.
    Failed(Reason),
    /// The challenge passed.
    Passed {
        /// The challenge's wire name.
        challenge: &'static str,
        /// The pass (an attestation token for the authority), carrying the digest of the last frame.
        attestation: String,
    },
}

// The session id and the tokens are credentials (the pass is a bearer token): `{:?}` in a log line or a panic message
// must not write them out, so only the public facts are printed.
impl fmt::Debug for Started {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Started")
            .field("session_id", &"[redacted]")
            .field("challenge", &self.challenge)
            .field("public_key", &self.public_key)
            .field("key_proof", &"[redacted]")
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

impl fmt::Debug for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Failed(reason) => f.debug_tuple("Failed").field(reason).finish(),
            Self::Passed { challenge, .. } => {
                f.debug_struct("Passed").field("challenge", challenge).field("attestation", &"[redacted]").finish()
            }
        }
    }
}

/// Sessions, the pose check and the attester.
pub struct Service<P> {
    sessions: Sessions,
    pose: P,
    attester: Attester,
}

fn err(code: &'static str) -> ServiceError {
    ServiceError(code)
}

impl<P: PoseCheck> Service<P> {
    /// A service with no open sessions.
    pub fn new(pose: P, attester: Attester) -> Self {
        Self { sessions: Sessions::default(), pose, attester }
    }

    /// Open a session for `owner` (the caller's authenticated subject); its earlier session is dropped.
    ///
    /// # Errors
    /// `BUSY`, `KEYGEN_FAILED` or `SIGNING_FAILED`.
    pub fn start(&self, now: Instant, owner: &str) -> Result<Started, ServiceError> {
        let challenge = session::pick_challenge();
        let (private_key, public_key) = seal::generate_keypair().map_err(|_| err("KEYGEN_FAILED"))?;
        let session_id =
            self.sessions.open(now, owner, challenge, private_key).map_err(|OpenError::Full| err("BUSY"))?;
        let name = session::wire_name(challenge);
        let public_key = B64.encode(public_key);
        let key_proof = self.attester.key_proof(&session_id, name, &public_key).map_err(|_| err("SIGNING_FAILED"))?;
        Ok(Started { session_id, challenge: name, public_key, key_proof, expires_in: session::TTL })
    }

    /// One attempt on `session_id`: the sealed frames in capture order, the last of which is the headshot.
    /// The session is used up by a pass, a fail and a `FRAMES_REJECTED`, never by a malformed request or a
    /// stranger.
    ///
    /// # Errors
    /// `BAD_REQUEST`, `SESSION_GONE`, `FRAMES_REJECTED` or `SIGNING_FAILED`.
    pub fn check(
        &self,
        now: Instant,
        owner: &str,
        session_id: &str,
        sealed: &[Vec<u8>],
    ) -> Result<Outcome, ServiceError> {
        // Shape first, before the session is touched or anything is decrypted.
        let id_ok = session_id.len() == 32 && session_id.bytes().all(|b| b.is_ascii_hexdigit());
        if !id_ok || channel::check_shape(sealed).is_err() {
            return Err(err("BAD_REQUEST"));
        }
        let session = self.sessions.take(now, session_id, owner).ok_or(err("SESSION_GONE"))?;
        let frames = channel::open_frames(&session.private_key, session_id, sealed).map_err(|e| match e {
            ChannelError::Shape | ChannelError::Open => err("FRAMES_REJECTED"),
        })?;
        let refs: Vec<&[u8]> = frames.iter().map(|f| f.as_slice()).collect();
        let verdict = self.pose.check(&refs, session.challenge);
        if !verdict.passed {
            return Ok(Outcome::Failed(verdict.reason));
        }
        // The last frame is the headshot the browser keeps: its digest goes into the pass, so a later check can
        // compare the stored headshot with the frame that was verified.
        let digest = session::hex(&Sha256::digest(refs.last().copied().unwrap_or_default()));
        let challenge = session::wire_name(session.challenge);
        let attestation =
            self.attester.pass(session_id, challenge, Some(&digest)).map_err(|_| err("SIGNING_FAILED"))?;
        Ok(Outcome::Passed { challenge, attestation })
    }
}

#[cfg(test)]
mod tests {
    use std::{fmt::Write as _, sync::Mutex};

    use hmmly_auth_core::{AttestationVerifier, generate_ed25519};

    use super::*;
    use crate::{
        attest::{AUDIENCE_AUTHORITY, AUDIENCE_BROWSER, ISSUER, KeyProofExt, PassExt},
        session::MAX_SESSIONS,
    };

    /// Records what the detector was asked and answers with a fixed verdict.
    struct FakePose(Verdict, Mutex<Vec<usize>>);
    impl PoseCheck for FakePose {
        fn check(&self, frames: &[&[u8]], _: Challenge) -> Verdict {
            self.1.lock().unwrap().push(frames.len());
            self.0
        }
    }

    const PASS: Verdict = Verdict { passed: true, reason: Reason::Passed };
    const FAIL: Verdict = Verdict { passed: false, reason: Reason::NoHand };

    fn service(v: Verdict) -> (Service<FakePose>, Vec<u8>) {
        let (pkcs8, public) = generate_ed25519().unwrap();
        let attester = Attester::new(&pkcs8, &public).unwrap();
        (Service::new(FakePose(v, Mutex::new(vec![])), attester), public)
    }

    fn verifier(public: &[u8], audience: &str) -> AttestationVerifier {
        AttestationVerifier::new().with_ed25519(ISSUER, public).unwrap().expect_audience(audience)
    }

    fn calls(s: &Service<FakePose>) -> Vec<usize> {
        s.pose.1.lock().unwrap().clone()
    }

    /// What the browser does: seal every frame to the key it was given.
    fn browser_frames(started: &Started, n: usize) -> Vec<Vec<u8>> {
        let public = B64.decode(&started.public_key).unwrap();
        (0..n)
            .map(|i| {
                let ctx = channel::frame_context(&started.session_id, n, i);
                seal::seal(&public, format!("jpeg {i}").as_bytes(), &ctx).unwrap()
            })
            .collect()
    }

    #[test]
    fn a_pass_names_the_session_and_the_headshot_and_the_key_proof_the_key() {
        let (s, public) = service(PASS);
        let t0 = Instant::now();
        let started = s.start(t0, "guest-1").unwrap();
        assert_eq!(started.expires_in, session::TTL);
        assert_eq!(B64.decode(&started.public_key).unwrap().len(), 65);
        let proof = verifier(&public, AUDIENCE_BROWSER).verify_attestation::<KeyProofExt>(&started.key_proof).unwrap();
        assert_eq!(
            (proof.sub.as_str(), proof.ext.pk.as_str()),
            (started.session_id.as_str(), started.public_key.as_str())
        );

        let Outcome::Passed { challenge, attestation } =
            s.check(t0, "guest-1", &started.session_id, &browser_frames(&started, 6)).unwrap()
        else {
            panic!("expected a pass")
        };
        assert_eq!(challenge, started.challenge);
        let pass = verifier(&public, AUDIENCE_AUTHORITY).verify_attestation::<PassExt>(&attestation).unwrap();
        assert_eq!(pass.sub, started.session_id);
        // the digest is that of the LAST frame ("jpeg 5")
        assert_eq!(pass.ext.hs.as_deref(), Some(session::hex(&Sha256::digest(b"jpeg 5")).as_str()));
        assert_eq!(calls(&s), vec![6], "the detector got all six frames, opened");
    }

    #[test]
    fn a_failed_attempt_gets_no_pass_and_uses_up_the_session() {
        let (s, _) = service(FAIL);
        let t0 = Instant::now();
        let started = s.start(t0, "g").unwrap();
        let out = s.check(t0, "g", &started.session_id, &browser_frames(&started, 5));
        assert_eq!(out, Ok(Outcome::Failed(Reason::NoHand)));
        let again = s.check(t0, "g", &started.session_id, &browser_frames(&started, 5));
        assert_eq!(again.unwrap_err().code(), "SESSION_GONE", "one attempt only");
    }

    #[test]
    fn a_session_belongs_to_its_owner_and_a_stranger_does_not_use_it_up() {
        let (s, _) = service(PASS);
        let t0 = Instant::now();
        let started = s.start(t0, "alice").unwrap();
        let frames = browser_frames(&started, 5);
        assert_eq!(s.check(t0, "mallory", &started.session_id, &frames).unwrap_err().code(), "SESSION_GONE");
        assert!(calls(&s).is_empty(), "nothing was decrypted or checked");
        assert!(matches!(s.check(t0, "alice", &started.session_id, &frames), Ok(Outcome::Passed { .. })));
    }

    #[test]
    fn frames_for_another_session_or_altered_are_rejected_before_the_detector() {
        let (s, _) = service(PASS);
        let t0 = Instant::now();
        let (a, b) = (s.start(t0, "a").unwrap(), s.start(t0, "b").unwrap());
        // b's frames, sent as a's session
        let wrong = s.check(t0, "a", &a.session_id, &browser_frames(&b, 5));
        assert_eq!(wrong.unwrap_err().code(), "FRAMES_REJECTED");
        let mut altered = browser_frames(&b, 5);
        let last = altered[2].len() - 1;
        altered[2][last] ^= 1;
        assert_eq!(s.check(t0, "b", &b.session_id, &altered).unwrap_err().code(), "FRAMES_REJECTED");
        assert!(calls(&s).is_empty());
    }

    #[test]
    fn malformed_requests_are_refused_without_using_up_the_session() {
        let (s, _) = service(PASS);
        let t0 = Instant::now();
        let started = s.start(t0, "g").unwrap();
        let good = browser_frames(&started, 5);
        let bad = [
            ("short", good.clone()),
            (started.session_id.as_str(), good[..4].to_vec()),
            (started.session_id.as_str(), vec![good[0].clone(); channel::MAX_FRAMES + 1]),
            (started.session_id.as_str(), vec![vec![]; 5]),
        ];
        for (id, frames) in bad {
            assert_eq!(s.check(t0, "g", id, &frames).unwrap_err().code(), "BAD_REQUEST");
        }
        assert!(matches!(s.check(t0, "g", &started.session_id, &good), Ok(Outcome::Passed { .. })));
    }

    #[test]
    fn an_expired_session_is_gone_and_a_full_service_is_busy() {
        let (s, _) = service(PASS);
        let t0 = Instant::now();
        let started = s.start(t0, "g").unwrap();
        let late = t0 + session::TTL;
        assert_eq!(
            s.check(late, "g", &started.session_id, &browser_frames(&started, 5)).unwrap_err().code(),
            "SESSION_GONE"
        );
        for i in 0..MAX_SESSIONS {
            let key = zeroize::Zeroizing::new(vec![0u8; 8]);
            s.sessions.open(late, &format!("o{i}"), Challenge::Blink, key).unwrap();
        }
        assert_eq!(s.start(late, "one-too-many").unwrap_err().code(), "BUSY");
    }

    #[test]
    fn debug_output_never_contains_a_token_or_the_session_id() {
        let (s, _) = service(PASS);
        let t0 = Instant::now();
        let started = s.start(t0, "g").unwrap();
        let Outcome::Passed { challenge, attestation } =
            s.check(t0, "g", &started.session_id, &browser_frames(&started, 5)).unwrap()
        else {
            panic!("expected a pass")
        };
        let passed = Outcome::Passed { challenge, attestation: attestation.clone() };
        let text = format!("{passed:?}");
        assert_eq!(text, format!("Passed {{ challenge: {challenge:?}, attestation: \"[redacted]\" }}"));
        assert!(!text.contains(&attestation));
        let text = format!("{started:?}");
        assert_eq!(
            text,
            format!(
                "Started {{ session_id: \"[redacted]\", challenge: {:?}, public_key: {:?}, key_proof: \"[redacted]\", expires_in: 120s }}",
                started.challenge, started.public_key
            )
        );
        assert!(!text.contains(&started.key_proof) && !text.contains(&started.session_id));
        assert_eq!(format!("{:?}", Outcome::Failed(Reason::NoHand)), "Failed(NoHand)");
    }

    thread_local! {
        /// What the current thread has logged since `logged` last cleared it.
        static LOG: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
    }

    /// Records every tracing event and span field into the logging thread's own buffer.
    struct Capture;
    impl tracing::field::Visit for Capture {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
            LOG.with(|l| write!(l.borrow_mut(), "{}={value:?};", field.name()).unwrap());
        }
    }
    impl tracing::Subscriber for Capture {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, attrs: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            attrs.record(&mut Capture);
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, values: &tracing::span::Record<'_>) {
            values.record(&mut Capture);
        }
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            event.record(&mut Capture);
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// Runs `f` and returns everything it logged on this thread. The subscriber is installed once for the whole
    /// process: a subscriber set per test would race with other tests that reach the same callsite first and make
    /// tracing cache "nobody listens". (The detector logs on the calling thread only.)
    fn logged(f: impl FnOnce()) -> String {
        static INSTALL: std::sync::Once = std::sync::Once::new();
        INSTALL.call_once(|| tracing::subscriber::set_global_default(Capture).expect("no other global subscriber"));
        LOG.with(|l| l.borrow_mut().clear());
        f();
        LOG.with(|l| l.borrow().clone())
    }

    /// A real JPEG of noise: what a webcam frame is to the pipeline, for the real detector.
    fn noise_jpeg(seed: u32) -> Vec<u8> {
        let mut state = seed.wrapping_mul(2_654_435_761).wrapping_add(1);
        let data: Vec<u8> = (0..64 * 64 * 3)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (state >> 24) as u8
            })
            .collect();
        let mut out = Vec::new();
        jpeg_encoder::Encoder::new(&mut out, 85).encode(&data, 64, 64, jpeg_encoder::ColorType::Rgb).unwrap();
        out
    }

    /// Frames never stored (and never logged): the whole flow, on the real detector and on a passing fake, leaves
    /// nothing behind. (1) Everything logged while the real code runs contains none of the secrets or frame bytes,
    /// and the capture is proven live by the detector's own debug event. (2) No session survives an attempt, so the
    /// frames' key is gone with them. (3) The modules the frames pass through name no storage, file or network
    /// API: `Service` has no store to call, and the only persistence trait (`HeadshotStore`) is not used by them.
    #[test]
    fn frames_never_stored() {
        let real = {
            let (pkcs8, public) = generate_ed25519().unwrap();
            Service::new(Detector::embedded().unwrap(), Attester::new(&pkcs8, &public).unwrap())
        };
        let (fake, _) = service(PASS);
        let t0 = Instant::now();
        let mut secrets: Vec<String> = Vec::new();
        let text = logged(|| {
            // the real detector on real JPEGs: a fail (noise has no hand)
            let started = real.start(t0, "g").unwrap();
            let jpegs: Vec<Vec<u8>> = (0..6).map(noise_jpeg).collect();
            let public_key = B64.decode(&started.public_key).unwrap();
            let sealed: Vec<Vec<u8>> = jpegs
                .iter()
                .enumerate()
                .map(|(i, j)| {
                    seal::seal(&public_key, j, &channel::frame_context(&started.session_id, jpegs.len(), i)).unwrap()
                })
                .collect();
            let out = real.check(t0, "g", &started.session_id, &sealed).unwrap();
            assert!(matches!(out, Outcome::Failed(_)), "noise is not a pass: {out:?}");
            secrets.extend([started.session_id, started.public_key, started.key_proof]);
            // the passing fake: a pass, with a token and a headshot digest
            let started = fake.start(t0, "g").unwrap();
            let Outcome::Passed { attestation, .. } =
                fake.check(t0, "g", &started.session_id, &browser_frames(&started, 6)).unwrap()
            else {
                panic!("expected a pass")
            };
            secrets.extend([started.session_id, started.public_key, started.key_proof, attestation]);
            secrets.push(session::hex(&Sha256::digest(b"jpeg 5")));
        });
        assert!(text.contains("detect finished"), "the capture sees the real code's logging: {text:?}");
        for secret in &secrets {
            assert!(!text.contains(secret.as_str()), "a secret was logged");
        }
        assert!(!text.contains("255, 216") && !text.contains("jpeg "), "frame bytes were logged: {text:?}");
        // nothing is kept: every attempt used up its session
        assert_eq!((real.sessions.len(), fake.sessions.len()), (0, 0));
        // the modules the frames pass through have no way to write them anywhere
        let sources = [
            include_str!("service.rs").split("#[cfg(test)]").next().unwrap(),
            include_str!("channel.rs").split("#[cfg(test)]").next().unwrap(),
            include_str!("session.rs").split("#[cfg(test)]").next().unwrap(),
            include_str!("detect/mod.rs").split("#[cfg(test)]").next().unwrap(),
            include_str!("detect/image.rs"),
            include_str!("detect/net.rs"),
        ];
        let banned = [
            ["std::", "fs"].concat(),
            ["std::", "net"].concat(),
            ["File", "::"].concat(),
            ["Headshot", "Store"].concat(),
            ["store", "::"].concat(),
            ["tokio", "::"].concat(),
        ];
        for (source, word) in sources.iter().flat_map(|s| banned.iter().map(move |w| (s, w))) {
            assert!(!source.contains(word.as_str()), "the frame path mentions {word}");
        }
    }

    /// The key proof comes before the channel opens: the browser is given the proof WITH the key, the proof binds
    /// exactly the key the frames must be sealed to, and frames sealed to any other key are refused.
    #[test]
    fn key_proof_before_channel_opens() {
        let (s, public) = service(PASS);
        let t0 = Instant::now();
        let started = s.start(t0, "g").unwrap();
        // what the browser does first: check the proof against the pinned public key
        let proof = verifier(&public, AUDIENCE_BROWSER).verify_attestation::<KeyProofExt>(&started.key_proof).unwrap();
        assert_eq!((proof.sub.as_str(), proof.iss.as_str()), (started.session_id.as_str(), ISSUER));
        assert_eq!(proof.ext, KeyProofExt { challenge: started.challenge.to_string(), pk: started.public_key.clone() });
        assert_eq!(proof.exp - proof.iat, crate::attest::KEY_PROOF_TTL.as_secs());
        // a proof made for another session does not vouch for this key
        let other = s.start(t0, "h").unwrap();
        let other_proof =
            verifier(&public, AUDIENCE_BROWSER).verify_attestation::<KeyProofExt>(&other.key_proof).unwrap();
        assert_ne!((other_proof.sub, other_proof.ext.pk), (proof.sub.clone(), proof.ext.pk.clone()));
        // frames sealed to a key the proof does not vouch for are refused, and never reach the detector
        let (_, stranger) = seal::generate_keypair().unwrap();
        let to_stranger: Vec<Vec<u8>> = (0..5)
            .map(|i| seal::seal(&stranger, b"frame", &channel::frame_context(&started.session_id, 5, i)).unwrap())
            .collect();
        assert_eq!(s.check(t0, "g", &started.session_id, &to_stranger).unwrap_err().code(), "FRAMES_REJECTED");
        assert!(calls(&s).is_empty());
        // there is no channel for a session nobody started
        let unstarted = "0".repeat(32);
        assert_eq!(s.check(t0, "g", &unstarted, &browser_frames(&started, 5)).unwrap_err().code(), "SESSION_GONE");
        // the key the proof names (read from the verified token) is the one that opens the channel
        let started = s.start(t0, "g").unwrap();
        let proof = verifier(&public, AUDIENCE_BROWSER).verify_attestation::<KeyProofExt>(&started.key_proof).unwrap();
        let vouched = B64.decode(&proof.ext.pk).unwrap();
        let frames: Vec<Vec<u8>> = (0..5)
            .map(|i| seal::seal(&vouched, b"frame", &channel::frame_context(&started.session_id, 5, i)).unwrap())
            .collect();
        assert!(matches!(s.check(t0, "g", &started.session_id, &frames), Ok(Outcome::Passed { .. })));
    }
}
