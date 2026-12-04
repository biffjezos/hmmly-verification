//! Verification sessions: in RAM only, short-lived, one attempt each.
//!
//! A session holds the ephemeral private key the browser's frames are sealed to. It is removed on the first
//! attempt (pass or fail), after two minutes, or when its owner opens another session; whenever it goes, the key
//! is wiped (`Zeroizing`). Nothing here is ever written anywhere.

use std::{
    collections::HashMap,
    fmt::Write,
    sync::{Mutex, PoisonError},
    time::{Duration, Instant},
};

use rand::{RngCore, rngs::OsRng};
use zeroize::Zeroizing;

use crate::detect::Challenge;

/// How long a session may wait for its frames.
pub const TTL: Duration = Duration::from_mins(2);
/// Open sessions at most (each holds one small key): a flood cannot grow memory without bound.
pub const MAX_SESSIONS: usize = 5_000;

/// One open attempt: whose it is, what was asked and the key its frames are sealed to.
pub struct Session {
    /// The account or guest the session belongs to (the gateway's `sub`): nobody else may use it.
    pub owner: String,
    /// What the person was asked to show.
    pub challenge: Challenge,
    /// PKCS#8 of the ephemeral P-256 key the frames are sealed to.
    pub private_key: Zeroizing<Vec<u8>>,
    opened: Instant,
}

impl Session {
    /// Younger than `TTL` at `now`. A `now` earlier than the opening (a clock that ran backwards) is NOT live: fail
    /// closed. Used by `take`, for the owner's own attempt.
    fn is_live(&self, now: Instant) -> bool {
        now.checked_duration_since(self.opened).is_some_and(|age| age < TTL)
    }

    /// Provably older than `TTL` at `now`. A session dated after `now` is NOT expired: callers read their clock before
    /// taking the lock, so another request's later `now` may already have opened it, and the sweep must not drop
    /// another owner's session on this caller's older clock reading.
    fn is_expired(&self, now: Instant) -> bool {
        now.checked_duration_since(self.opened).is_some_and(|age| age >= TTL)
    }
}

/// Why a session could not be opened.
#[derive(Debug, PartialEq, Eq)]
pub enum OpenError {
    /// `MAX_SESSIONS` are open already.
    Full,
}

/// The open sessions, in memory.
#[derive(Default)]
pub struct Sessions {
    inner: Mutex<HashMap<String, Session>>,
}

/// Lower-case hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// 128 random bits as hex.
fn random_id() -> String {
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    hex(&b)
}

/// A random challenge, from the operating system's random source (not from anything the client sends).
#[must_use]
pub fn pick_challenge() -> Challenge {
    const ALL: [Challenge; 4] =
        [Challenge::FourFingers, Challenge::FistAndPalm, Challenge::BothPalms, Challenge::Blink];
    let mut b = [0u8; 1];
    OsRng.fill_bytes(&mut b);
    ALL[usize::from(b[0]) % ALL.len()]
}

/// The name the browser knows a challenge by.
#[must_use]
pub fn wire_name(c: Challenge) -> &'static str {
    match c {
        Challenge::FourFingers => "fingers_4",
        Challenge::FistAndPalm => "fist_and_palm",
        Challenge::BothPalms => "both_palms",
        Challenge::Blink => "blink",
    }
}

impl Sessions {
    /// Open a session for `owner` and return its id. The owner's earlier session (if any) is dropped, key wiped.
    /// `now` is the caller's clock (a monotonic `Instant`); the library never reads one itself.
    pub fn open(
        &self,
        now: Instant,
        owner: &str,
        challenge: Challenge,
        private_key: Zeroizing<Vec<u8>>,
    ) -> Result<String, OpenError> {
        let mut map = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        map.retain(|_, s| !s.is_expired(now) && s.owner != owner);
        if map.len() >= MAX_SESSIONS {
            return Err(OpenError::Full);
        }
        let id = random_id();
        map.insert(id.clone(), Session { owner: owner.to_string(), challenge, private_key, opened: now });
        Ok(id)
    }

    /// Take the session out (one attempt only). `None` if it does not exist, has expired, or belongs to someone
    /// else; an expired or foreign session is not consumed by a stranger's guess.
    pub fn take(&self, now: Instant, id: &str, owner: &str) -> Option<Session> {
        let mut map = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let s = map.get(id)?;
        if s.owner != owner {
            return None;
        }
        let s = map.remove(id)?;
        s.is_live(now).then_some(s)
    }

    /// How many sessions are open (expired ones count until the next `open` sweeps them). Tests only: the
    /// application has no use for it, so it is not part of the public surface.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> Zeroizing<Vec<u8>> {
        Zeroizing::new(vec![7u8; 8])
    }

    #[test]
    fn a_session_can_be_taken_once_by_its_owner() {
        let (s, t0) = (Sessions::default(), Instant::now());
        let id = s.open(t0, "guest-1", Challenge::Blink, key()).unwrap();
        assert!(s.take(t0, &id, "someone-else").is_none(), "a stranger must not use or consume it");
        assert!(s.take(t0, &id, "guest-1").is_some());
        assert!(s.take(t0, &id, "guest-1").is_none(), "one attempt only");
    }

    #[test]
    fn a_new_session_replaces_the_owners_old_one() {
        let (s, t0) = (Sessions::default(), Instant::now());
        let first = s.open(t0, "guest-1", Challenge::Blink, key()).unwrap();
        let second = s.open(t0, "guest-1", Challenge::Blink, key()).unwrap();
        assert_ne!(first, second);
        assert!(s.take(t0, &first, "guest-1").is_none());
        assert!(s.take(t0, &second, "guest-1").is_some());
        assert_eq!(s.len(), 0);
    }

    #[test]
    fn a_session_lives_for_the_ttl_and_not_one_tick_longer() {
        let (s, t0) = (Sessions::default(), Instant::now());
        assert_eq!(TTL.as_secs(), 120, "two minutes: the contract in API.md");
        let id = s.open(t0, "a", Challenge::Blink, key()).unwrap();
        assert!(
            s.take(t0 + TTL.checked_sub(Duration::from_millis(1)).unwrap(), &id, "a").is_some(),
            "still valid just before the end"
        );
        let id = s.open(t0, "a", Challenge::Blink, key()).unwrap();
        assert!(s.take(t0 + TTL, &id, "a").is_none(), "expired at exactly the TTL: fail closed");
    }

    #[test]
    fn a_clock_that_runs_backwards_expires_sessions_instead_of_keeping_them() {
        let (s, t0) = (Sessions::default(), Instant::now());
        let later = t0 + Duration::from_secs(10);
        // `take` with a `now` before the opening: not live. The owner's call consumes (removes) it, as for any
        // expired session; a stranger's call does not.
        let id = s.open(later, "a", Challenge::Blink, key()).unwrap();
        assert!(s.take(t0, &id, "stranger").is_none());
        assert_eq!(s.len(), 1, "a stranger does not consume it");
        assert!(s.take(t0, &id, "a").is_none(), "earlier than the opening is expired: fail closed");
        assert_eq!(s.len(), 0, "the owner's attempt consumed it");
        // the same moment as the opening is live (the TTL boundary itself is covered by the ttl test)
        let id = s.open(later, "a", Challenge::Blink, key()).unwrap();
        assert!(s.take(later, &id, "a").is_some(), "age zero is live");
        // the sweep in `open` never drops a session on an OLDER clock reading (another request may have opened it
        // with a later `now` while this one was waiting for the lock); it still drops a provably expired one
        s.open(later, "b", Challenge::Blink, key()).unwrap();
        s.open(later, "c", Challenge::Blink, key()).unwrap();
        s.open(t0, "d", Challenge::Blink, key()).unwrap();
        assert_eq!(s.len(), 3, "b and c are kept: they are not expired at `d`'s older now");
        let id_b = s.open(later, "b", Challenge::Blink, key()).unwrap();
        s.open(later + TTL, "e", Challenge::Blink, key()).unwrap();
        assert_eq!(s.len(), 1, "everything opened at `later` is expired by `later + TTL`: swept; only e is left");
        assert!(s.take(later + TTL, &id_b, "b").is_none());
    }

    #[test]
    fn expired_sessions_are_swept_when_the_next_one_opens() {
        let (s, t0) = (Sessions::default(), Instant::now());
        s.open(t0, "a", Challenge::Blink, key()).unwrap();
        s.open(t0 + TTL + Duration::from_secs(1), "b", Challenge::Blink, key()).unwrap();
        assert_eq!(s.len(), 1, "the expired one is gone, its key wiped");
    }

    #[test]
    fn the_store_is_bounded() {
        let (s, t0) = (Sessions::default(), Instant::now());
        for i in 0..MAX_SESSIONS {
            s.open(t0, &format!("o{i}"), Challenge::Blink, key()).unwrap();
        }
        assert_eq!(s.open(t0, "one-too-many", Challenge::Blink, key()), Err(OpenError::Full));
        // the same owner may still replace its own
        assert!(s.open(t0, "o1", Challenge::Blink, key()).is_ok());
    }

    #[test]
    fn hex_is_lower_case_two_digits_per_byte() {
        assert_eq!(hex(&[0x00, 0xab, 0xff, 0x07]), "00abff07");
        assert_eq!(hex(&[]), "");
    }

    #[test]
    fn ids_are_long_and_random_and_challenges_vary() {
        let a = random_id();
        assert_eq!(a.len(), 32);
        assert_ne!(a, random_id());
        let seen: std::collections::HashSet<_> = (0..200).map(|_| wire_name(pick_challenge())).collect();
        assert_eq!(seen.len(), 4);
    }
}
