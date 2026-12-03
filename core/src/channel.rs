//! The encrypted channel for the camera frames.
//!
//! The browser seals every frame to the session's ephemeral public key (`hmmly-keys` sealed box, HPKE). A frame is
//! bound to its session, to how many frames there are and to its own position, so a sealed frame cannot be moved
//! to another session, dropped, repeated or reordered without the opening failing. The plaintext lives in a
//! `Zeroizing` buffer and is wiped when dropped.

use hmmly_keys_core::seal;
use zeroize::Zeroizing;

/// The most and fewest frames of one attempt (a blink needs several frames to be seen at all): the detector's own
/// bounds, so the two can never disagree. 24 frames cover a blink at 10 frames per second.
pub use crate::detect::{MAX_FRAMES, MIN_FRAMES};
/// A sealed frame is larger than its JPEG by 82 bytes; a webcam JPEG of this size is already generous.
pub const MAX_SEALED_FRAME: usize = 256 * 1024;

/// Why a set of sealed frames could not be opened.
#[derive(Debug, PartialEq, Eq)]
pub enum ChannelError {
    /// Wrong number of frames, or one is empty or too large.
    Shape,
    /// A frame did not open (wrong session, count, position, key, or altered).
    Open,
}

/// The sealed-box context of frame `index` of `count` in `session_id`. The browser builds the same string.
#[must_use]
pub fn frame_context(session_id: &str, count: usize, index: usize) -> Vec<u8> {
    format!("bbn/verify/frames/v1/{session_id}/{count}/{index}").into_bytes()
}

/// The shape of a set of sealed frames, decided before anything is decrypted.
pub(crate) fn check_shape(sealed: &[Vec<u8>]) -> Result<(), ChannelError> {
    if (MIN_FRAMES..=MAX_FRAMES).contains(&sealed.len())
        && sealed.iter().all(|f| !f.is_empty() && f.len() <= MAX_SEALED_FRAME)
    {
        Ok(())
    } else {
        Err(ChannelError::Shape)
    }
}

/// Open every frame, in order. All or nothing: one bad frame fails the attempt.
pub fn open_frames(
    private_key: &[u8],
    session_id: &str,
    sealed: &[Vec<u8>],
) -> Result<Vec<Zeroizing<Vec<u8>>>, ChannelError> {
    check_shape(sealed)?;
    let count = sealed.len();
    sealed
        .iter()
        .enumerate()
        .map(|(i, f)| seal::open(private_key, f, &frame_context(session_id, count, i)).map_err(|_| ChannelError::Open))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sealed_set(public: &[u8], session: &str, count: usize) -> Vec<Vec<u8>> {
        (0..count)
            .map(|i| seal::seal(public, format!("frame {i}").as_bytes(), &frame_context(session, count, i)).unwrap())
            .collect()
    }

    #[test]
    fn frames_open_in_order() {
        let (private, public) = seal::generate_keypair().unwrap();
        let frames = open_frames(&private, "s1", &sealed_set(&public, "s1", 6)).unwrap();
        assert_eq!(frames.len(), 6);
        assert_eq!(&frames[3][..], b"frame 3");
    }

    #[test]
    fn a_frame_is_bound_to_its_session_count_and_position() {
        let (private, public) = seal::generate_keypair().unwrap();
        let set = sealed_set(&public, "s1", 6);
        // another session
        assert_eq!(open_frames(&private, "s2", &set).err(), Some(ChannelError::Open));
        // reordered
        let mut swapped = set.clone();
        swapped.swap(1, 2);
        assert_eq!(open_frames(&private, "s1", &swapped).err(), Some(ChannelError::Open));
        // one repeated in place of another
        let mut repeated = set.clone();
        repeated[4] = set[3].clone();
        assert_eq!(open_frames(&private, "s1", &repeated).err(), Some(ChannelError::Open));
        // truncated (count is part of the context)
        assert_eq!(open_frames(&private, "s1", &set[..5]).err(), Some(ChannelError::Open));
    }

    #[test]
    fn another_key_or_an_altered_frame_does_not_open() {
        let (_, public) = seal::generate_keypair().unwrap();
        let (other_private, _) = seal::generate_keypair().unwrap();
        let (private, _) = seal::generate_keypair().unwrap();
        let set = sealed_set(&public, "s1", 5);
        assert_eq!(open_frames(&other_private, "s1", &set).err(), Some(ChannelError::Open));
        assert_eq!(open_frames(&private, "s1", &set).err(), Some(ChannelError::Open));
        let (private, public) = seal::generate_keypair().unwrap();
        let mut set = sealed_set(&public, "s1", 5);
        let last = set[2].len() - 1;
        set[2][last] ^= 1;
        assert_eq!(open_frames(&private, "s1", &set).err(), Some(ChannelError::Open));
    }

    #[test]
    fn the_shape_is_checked_before_any_decryption() {
        let (private, public) = seal::generate_keypair().unwrap();
        assert_eq!(
            open_frames(&private, "s", &sealed_set(&public, "s", MIN_FRAMES - 1)).err(),
            Some(ChannelError::Shape)
        );
        let too_many = vec![vec![1u8; 100]; MAX_FRAMES + 1];
        assert_eq!(open_frames(&private, "s", &too_many).err(), Some(ChannelError::Shape));
        let mut empty = sealed_set(&public, "s", 5);
        empty[0].clear();
        assert_eq!(open_frames(&private, "s", &empty).err(), Some(ChannelError::Shape));
        let mut big = sealed_set(&public, "s", 5);
        big[0] = vec![0u8; MAX_SEALED_FRAME + 1];
        assert_eq!(open_frames(&private, "s", &big).err(), Some(ChannelError::Shape));
    }

    // The fixture was sealed in a real browser by ui/scripts/lib/verify-channel.js (scripts/browser-tests/
    // verify_channel_test.js writes it). If either side changes the context or the format, this fails.
    #[test]
    fn frames_sealed_by_the_browser_code_open_in_the_service() {
        use base64::{Engine, engine::general_purpose::STANDARD as B64};
        let fx: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/js_sealed_frames.json")).unwrap();
        let text = |k: &str| fx[k].as_str().unwrap().to_string();
        let private = B64.decode(text("privateKeyPkcs8")).unwrap();
        let sealed: Vec<Vec<u8>> =
            fx["sealedFrames"].as_array().unwrap().iter().map(|f| B64.decode(f.as_str().unwrap()).unwrap()).collect();
        let frames =
            open_frames(&private, &text("sessionId"), &sealed).expect("the service opens what the browser sealed");
        let hex: Vec<String> = frames.iter().map(|f| f.iter().map(|b| format!("{b:02x}")).collect()).collect();
        let expected: Vec<String> =
            fx["plaintextHex"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
        assert_eq!(hex, expected);
        // and the browser's own context string is the one this service builds
        assert_eq!(String::from_utf8(frame_context("abc", 6, 3)).unwrap(), "bbn/verify/frames/v1/abc/6/3");
        // the same fixture under another session id must not open
        assert_eq!(open_frames(&private, &"0".repeat(32), &sealed).err(), Some(ChannelError::Open));
    }
}
