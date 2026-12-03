//! Where the sealed headshot lives: ONE ciphertext per account, nothing else.
//!
//! The library never sees a headshot in the clear after the check: the browser seals it to a key derived from the
//! owner's own account key, so what is stored can only be opened by the owner. Storage is a trait; the application
//! implements it for its database (with [`conformance::run`] to check the implementation) and the library ships
//! [`MemoryStore`] for tests (feature `testing`, so a production build does not contain it). A store only accepts a
//! [`SealedHeadshot`], a value that can be built only from bytes shaped like a sealed box, so plain image bytes
//! cannot be handed to it by accident.

#[cfg(any(test, feature = "testing"))]
use std::{collections::HashMap, sync::Mutex};
use std::{fmt, future::Future};

/// The most bytes a sealed headshot may have (a JPEG plus 82 bytes of sealed-box overhead).
pub const MAX_SEALED_HEADSHOT: usize = 256 * 1024;
/// The fewest: a sealed box is the version byte, a 65-byte ephemeral key and a 16-byte tag around the content.
pub const MIN_SEALED_HEADSHOT: usize = 100;
/// The first byte of every sealed box (hmmly-keys format version).
const SEALED_VERSION: u8 = 0x01;

/// The headshot bytes did not look like a sealed box (too short, too long or wrong version byte).
#[derive(Debug, PartialEq, Eq)]
pub struct NotSealed;

/// Ciphertext of a headshot. Only the shape can be checked here (the content is encrypted).
#[derive(Clone, PartialEq, Eq)]
pub struct SealedHeadshot(Vec<u8>);

impl SealedHeadshot {
    /// Accepts bytes that have the size and the version byte of a sealed box.
    ///
    /// # Errors
    /// [`NotSealed`] if the bytes cannot be a sealed box.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, NotSealed> {
        if (MIN_SEALED_HEADSHOT..=MAX_SEALED_HEADSHOT).contains(&bytes.len()) && bytes[0] == SEALED_VERSION {
            Ok(Self(bytes))
        } else {
            Err(NotSealed)
        }
    }

    /// The ciphertext.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The ciphertext, consumed.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

// Never print the bytes (not even ciphertext): logs stay free of anything about the headshot.
impl fmt::Debug for SealedHeadshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SealedHeadshot({} bytes)", self.0.len())
    }
}

/// A stored headshot: the ciphertext and when it was stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Headshot {
    /// The ciphertext.
    pub sealed: SealedHeadshot,
    /// Milliseconds since the Unix epoch, as given to [`HeadshotStore::put`].
    pub created_ms: i64,
}

/// The store could not do what was asked (unreachable, or the stored record is damaged). Callers answer with a
/// generic failure; no detail is carried, so nothing about an account or a record can leak through it.
#[derive(Debug, PartialEq, Eq)]
pub struct StoreError;

/// One sealed headshot per account. Implementations must keep accounts apart and never log what they hold.
pub trait HeadshotStore: Send + Sync {
    /// Store the account's headshot, replacing any earlier one. `now_ms` is the time to record.
    fn put(
        &self,
        account: &str,
        sealed: SealedHeadshot,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// The account's headshot, if any.
    fn get(&self, account: &str) -> impl Future<Output = Result<Option<Headshot>, StoreError>> + Send;

    /// Delete the account's headshot; true if there was one.
    fn delete(&self, account: &str) -> impl Future<Output = Result<bool, StoreError>> + Send;
}

/// In memory, for tests and nothing else: it forgets everything when dropped. Only built with the `testing`
/// feature (or in this crate's own tests).
#[cfg(any(test, feature = "testing"))]
#[derive(Default)]
pub struct MemoryStore {
    inner: Mutex<HashMap<String, Headshot>>,
}

#[cfg(any(test, feature = "testing"))]
impl MemoryStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<String, Headshot>> {
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(any(test, feature = "testing"))]
impl HeadshotStore for MemoryStore {
    async fn put(&self, account: &str, sealed: SealedHeadshot, now_ms: i64) -> Result<(), StoreError> {
        self.map().insert(account.to_string(), Headshot { sealed, created_ms: now_ms });
        Ok(())
    }

    async fn get(&self, account: &str) -> Result<Option<Headshot>, StoreError> {
        Ok(self.map().get(account).cloned())
    }

    async fn delete(&self, account: &str) -> Result<bool, StoreError> {
        Ok(self.map().remove(account).is_some())
    }
}

/// The checks every [`HeadshotStore`] must pass. Run it against your implementation (a real database included).
#[cfg(feature = "conformance")]
pub mod conformance {
    use super::{Headshot, HeadshotStore, SealedHeadshot};

    fn sealed(fill: u8, len: usize) -> SealedHeadshot {
        let mut bytes = vec![fill; len];
        bytes[0] = super::SEALED_VERSION;
        SealedHeadshot::from_bytes(bytes).expect("a valid shape")
    }

    /// Runs the checks against `store`, which should be empty for the accounts `conformance-a` and `conformance-b`;
    /// they are deleted again at the end.
    ///
    /// # Panics
    /// With a message naming the rule a store breaks.
    pub async fn run<S: HeadshotStore>(store: &S) {
        let (a, b) = ("conformance-a", "conformance-b");
        assert_eq!(store.get(a).await.unwrap(), None, "a missing headshot reads as None");
        assert!(!store.delete(a).await.unwrap(), "deleting nothing reports false");

        let first = sealed(1, 200);
        store.put(a, first.clone(), 1_000).await.unwrap();
        assert_eq!(
            store.get(a).await.unwrap(),
            Some(Headshot { sealed: first, created_ms: 1_000 }),
            "what was put is what is read, with the time given"
        );

        let second = sealed(2, 300);
        store.put(a, second.clone(), 2_000).await.unwrap();
        assert_eq!(
            store.get(a).await.unwrap(),
            Some(Headshot { sealed: second, created_ms: 2_000 }),
            "one headshot per account: a second put replaces the first"
        );

        assert_eq!(store.get(b).await.unwrap(), None, "accounts are kept apart");
        let other = sealed(3, 150);
        store.put(b, other.clone(), 3_000).await.unwrap();
        assert!(store.delete(a).await.unwrap(), "deleting a stored headshot reports true");
        assert_eq!(store.get(a).await.unwrap(), None, "a deleted headshot is gone");
        assert_eq!(
            store.get(b).await.unwrap().map(|h| h.sealed),
            Some(other),
            "deleting one account leaves the others"
        );
        assert!(!store.delete(a).await.unwrap(), "deleting twice reports false the second time");
        assert!(store.delete(b).await.unwrap());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::block_on;

    #[test]
    fn headshot_only_sealed() {
        assert_eq!(SealedHeadshot::from_bytes(vec![]), Err(NotSealed));
        assert_eq!(SealedHeadshot::from_bytes(vec![1; MIN_SEALED_HEADSHOT - 1]), Err(NotSealed), "too short");
        assert_eq!(SealedHeadshot::from_bytes(vec![1; MAX_SEALED_HEADSHOT + 1]), Err(NotSealed), "too long");
        // A plain JPEG starts with 0xFF 0xD8: it is refused whatever its size.
        let mut jpeg = vec![0u8; 5_000];
        jpeg[..2].copy_from_slice(&[0xFF, 0xD8]);
        assert_eq!(SealedHeadshot::from_bytes(jpeg), Err(NotSealed), "image bytes are not a sealed box");
        assert!(SealedHeadshot::from_bytes(vec![1; MIN_SEALED_HEADSHOT]).is_ok());
        assert!(SealedHeadshot::from_bytes(vec![1; MAX_SEALED_HEADSHOT]).is_ok());
        // A real JPEG (what the browser has before sealing) is refused; the same JPEG sealed is stored as
        // ciphertext, and what the store hands back is exactly that ciphertext, never the picture.
        let mut picture = Vec::new();
        jpeg_encoder::Encoder::new(&mut picture, 85)
            .encode(&[90u8; 32 * 32 * 3], 32, 32, jpeg_encoder::ColorType::Rgb)
            .unwrap();
        assert_eq!(SealedHeadshot::from_bytes(picture.clone()), Err(NotSealed), "a plain picture is not stored");
        let (_, public) = hmmly_keys_core::seal::generate_keypair().unwrap();
        let sealed = hmmly_keys_core::seal::seal(&public, &picture, b"headshot/test").unwrap();
        let store = MemoryStore::new();
        block_on(store.put("acc", SealedHeadshot::from_bytes(sealed.clone()).unwrap(), 1)).unwrap();
        let stored = block_on(store.get("acc")).unwrap().unwrap().sealed.into_bytes();
        assert_eq!(stored, sealed);
        assert!(
            !stored.windows(32).any(|w| picture.windows(32).any(|p| p == w)),
            "no part of the picture is in what is stored"
        );
    }

    #[test]
    fn the_headshot_never_appears_in_debug_output() {
        let mut bytes = vec![0xAB; 200];
        bytes[0] = SEALED_VERSION;
        let shot = Headshot { sealed: SealedHeadshot::from_bytes(bytes).unwrap(), created_ms: 7 };
        assert_eq!(format!("{:?}", shot.sealed), "SealedHeadshot(200 bytes)");
        assert_eq!(format!("{shot:?}"), "Headshot { sealed: SealedHeadshot(200 bytes), created_ms: 7 }");
    }

    #[cfg(feature = "conformance")]
    #[test]
    fn the_memory_store_passes_the_conformance_checks() {
        block_on(conformance::run(&MemoryStore::new()));
    }

    #[test]
    fn put_get_delete_round_trip() {
        let store = MemoryStore::new();
        let mut bytes = vec![9u8; 128];
        bytes[0] = SEALED_VERSION;
        let shot = SealedHeadshot::from_bytes(bytes).unwrap();
        block_on(store.put("acc", shot.clone(), 5)).unwrap();
        assert_eq!(block_on(store.get("acc")).unwrap().unwrap().sealed, shot);
        assert!(block_on(store.delete("acc")).unwrap());
        assert!(block_on(store.get("acc")).unwrap().is_none());
    }
}
