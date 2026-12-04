//! Live-human check: decides from a few webcam frames whether a person did the challenge.
//! Frames come from untrusted clients: they are decoded in memory, one per thread at a time,
//! and only the coarse `Verdict` ever leaves this module (no scores, landmarks or pixels).

mod boxes;
mod face;
mod hand;
mod image;
mod net;
mod num;
mod pose;
mod thresholds;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use image::ImageError;
use net::Plan;
use num::f32_of;
use pose::FrameObs;
use sha2::{Digest, Sha256};
use thresholds::{MAX_THREADS, STATIC_EPS, STATIC_MIN_CHANGED_PERCENT};
// One definition of the frame bounds: the channel and the HTTP layer use the same numbers as the detector.
pub use thresholds::{MAX_FRAMES, MIN_FRAMES};

/// What the person is asked to show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Challenge {
    /// One hand with four fingers extended.
    FourFingers,
    /// A fist and an open palm.
    FistAndPalm,
    /// Both palms open.
    BothPalms,
    /// A blink of the eyes.
    Blink,
}

/// The coarse outcome of a check: the only detail a caller (and so a client) ever gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// The challenge was shown.
    Passed,
    /// Fewer than `MIN_FRAMES` frames.
    TooFewFrames,
    /// More than `MAX_FRAMES` frames.
    TooManyFrames,
    /// A frame is not a decodable JPEG.
    BadImage,
    /// A frame is larger than the decoder accepts.
    ImageTooLarge,
    /// The frames show no movement (a still picture).
    Static,
    /// No hand was seen in enough frames.
    NoHand,
    /// A hand was seen but not in the asked pose.
    WrongPose,
    /// No face was seen in enough frames.
    NoFace,
    /// A face was seen but did not blink.
    NoBlink,
}

impl Reason {
    /// The stable wire code of the reason (a compatibility contract).
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::TooFewFrames => "too_few_frames",
            Self::TooManyFrames => "too_many_frames",
            Self::BadImage => "bad_image",
            Self::ImageTooLarge => "image_too_large",
            Self::Static => "static",
            Self::NoHand => "no_hand",
            Self::WrongPose => "wrong_pose",
            Self::NoFace => "no_face",
            Self::NoBlink => "no_blink",
        }
    }
}

/// The only thing callers learn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
    /// Whether the challenge was shown.
    pub passed: bool,
    /// Why (`Reason::Passed` exactly when `passed`).
    pub reason: Reason,
}

fn verdict(reason: Reason) -> Verdict {
    Verdict { passed: reason == Reason::Passed, reason }
}

/// The four models, parsed and optimised once at startup.
pub struct Detector {
    palm: Plan,
    hand: Plan,
    face_det: Plan,
    face_mesh: Plan,
    palm_anchors: Vec<(f32, f32)>,
    face_anchors: Vec<(f32, f32)>,
}

/// The four ONNX files, handed in by the application. [`Models::EMBEDDED`] is the set shipped in this crate
/// (`models/SHA256SUMS` pins it; CI, a test and [`Detector::embedded`] check it).
#[derive(Clone, Copy)]
pub struct Models<'a> {
    /// `MediaPipe` palm detector.
    pub palm_detection: &'a [u8],
    /// `MediaPipe` hand landmarks.
    pub hand_landmarks: &'a [u8],
    /// `MediaPipe` `BlazeFace` short-range face detector.
    pub face_detector: &'a [u8],
    /// `MediaPipe` face landmarks.
    pub face_landmarks: &'a [u8],
}

impl Models<'static> {
    /// The models compiled into this crate: nothing is read from disk or downloaded.
    pub const EMBEDDED: Self = Self {
        palm_detection: include_bytes!("../../models/palm_detection.onnx"),
        hand_landmarks: include_bytes!("../../models/hand_landmarks.onnx"),
        face_detector: include_bytes!("../../models/face_detector.onnx"),
        face_landmarks: include_bytes!("../../models/face_landmarks.onnx"),
    };
}

/// SHA-256 (lower-case hex) of each file of [`Models::EMBEDDED`], in the order of [`Models::files`]; a test keeps
/// them equal to `models/SHA256SUMS`.
const EMBEDDED_SHA256: [&str; 4] = [
    "78ff51c38496b7fc8b8ebdb6cc8c1abb02fa6c38427c6848254cdaba57fcce7c",
    "db0898ae717b76b075d9bf563af315b29562e11f8df5027a1ef07b02bef6d81c",
    "b43af66accc895be46a2d714067a4c97d0ab0e226cd04589b1ac6f76e5e5c53a",
    "7dac2a917db25334b27d340a6a876550b32dfe045ec3a0d9f5d06458b73cab14",
];

impl Models<'_> {
    /// The four files with the names they have in `models/SHA256SUMS`.
    fn files(&self) -> [(&'static str, &[u8]); 4] {
        [
            ("palm_detection.onnx", self.palm_detection),
            ("hand_landmarks.onnx", self.hand_landmarks),
            ("face_detector.onnx", self.face_detector),
            ("face_landmarks.onnx", self.face_landmarks),
        ]
    }

    /// Fails on the first file whose SHA-256 is not the pinned one.
    fn verify(&self, pinned: &[&str; 4]) -> Result<(), String> {
        for ((name, bytes), want) in self.files().into_iter().zip(pinned) {
            if crate::session::hex(&Sha256::digest(bytes)) != *want {
                return Err(format!("model_hash_mismatch: {name}"));
            }
        }
        Ok(())
    }
}

impl Detector {
    /// The detector with the models shipped in this crate ([`Models::EMBEDDED`]): the default for applications.
    /// The bytes are hashed against the pinned SHA-256 digests first (about 13 MB, at startup only).
    ///
    /// # Errors
    /// `model_hash_mismatch: <file>` if a model is not the pinned one, else a description of the model that could
    /// not be loaded.
    pub fn embedded() -> Result<Self, String> {
        Self::verified(&Models::EMBEDDED, &EMBEDDED_SHA256)
    }

    /// [`Models::verify`] on the exact bytes, then [`Detector::new`] on the same bytes.
    fn verified(models: &Models<'_>, pinned: &[&str; 4]) -> Result<Self, String> {
        models.verify(pinned)?;
        Self::new(models)
    }

    /// Parses and optimises the four models. Fails (and the caller must not start) if one does not load.
    /// Models other than [`Models::EMBEDDED`] are the application's own trust decision: nothing here checks them.
    ///
    /// # Errors
    /// A description of the model that could not be loaded.
    pub fn new(models: &Models<'_>) -> Result<Self, String> {
        Ok(Self {
            palm: net::load(models.palm_detection, 192)?,
            hand: net::load(models.hand_landmarks, 224)?,
            face_det: net::load(models.face_detector, 128)?,
            face_mesh: net::load(models.face_landmarks, 256)?,
            palm_anchors: boxes::palm_anchors(),
            face_anchors: boxes::face_anchors(),
        })
    }

    /// `frames` are JPEG files in capture order (oldest first).
    pub fn check(&self, frames: &[&[u8]], challenge: Challenge) -> Verdict {
        if frames.len() < MIN_FRAMES {
            return verdict(Reason::TooFewFrames);
        }
        if frames.len() > MAX_FRAMES {
            return verdict(Reason::TooManyFrames);
        }
        let started = Instant::now();

        // Size limits first, from the headers alone, before anything is decoded.
        let mut bad = false;
        for f in frames {
            match image::check_header(f) {
                Ok(_) => {}
                Err(ImageError::TooLarge) => return verdict(Reason::ImageTooLarge),
                Err(ImageError::Bad) => bad = true,
            }
        }
        if bad {
            return verdict(Reason::BadImage);
        }

        // Pass 1: cheap thumbnails only, to reject a still photo before running any model.
        let thumbs = par_map(frames, |bytes| image::decode(bytes).map(|img| image::gray_thumbnail(&img)));
        let mut grays = Vec::with_capacity(thumbs.len());
        for t in thumbs {
            match t {
                Ok(g) => grays.push(g),
                Err(ImageError::TooLarge) => return verdict(Reason::ImageTooLarge),
                Err(ImageError::Bad) => return verdict(Reason::BadImage),
            }
        }
        if is_static(&grays) {
            return verdict(Reason::Static);
        }

        // Pass 2: decode again (cheap next to inference) so no frame's pixels are kept around.
        let observed = par_map(frames, |bytes| {
            let img = image::decode(bytes)?;
            Ok(self.observe(&img, challenge))
        });
        let mut obs = Vec::with_capacity(observed.len());
        for o in observed {
            match o {
                Ok(o) => obs.push(o),
                Err(ImageError::TooLarge) => return verdict(Reason::ImageTooLarge),
                Err(ImageError::Bad) => return verdict(Reason::BadImage),
            }
        }
        tracing::debug!(
            frames = frames.len(),
            elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            "detect finished"
        );
        verdict(pose::decide(challenge, &obs))
    }

    fn observe(&self, img: &image::Rgb, challenge: Challenge) -> FrameObs {
        match challenge {
            Challenge::Blink => FrameObs {
                hands: Vec::new(),
                ear: face::observe(&self.face_det, &self.face_mesh, img, &self.face_anchors),
            },
            _ => FrameObs { hands: hand::observe(&self.palm, &self.hand, img, &self.palm_anchors), ear: None },
        }
    }
}

/// True when too few consecutive thumbnail pairs differ: a photo held up to the camera.
fn is_static(grays: &[Vec<f32>]) -> bool {
    let pairs = grays.len().saturating_sub(1);
    if pairs == 0 {
        return true;
    }
    let changed = grays
        .windows(2)
        .filter(|w| {
            let sum: f32 = w[0].iter().zip(&w[1]).map(|(a, b)| (a - b).abs()).sum();
            sum / f32_of(w[0].len().max(1)) > STATIC_EPS
        })
        .count();
    changed * 100 < STATIC_MIN_CHANGED_PERCENT * pairs
}

/// Runs `f` on every frame with a few worker threads, keeping the input order. A panic inside
/// `f` (a decoder bug on hostile input) becomes `BadImage` instead of taking the service down.
fn par_map<T, F>(frames: &[&[u8]], f: F) -> Vec<Result<T, ImageError>>
where
    T: Send,
    F: Fn(&[u8]) -> Result<T, ImageError> + Sync,
{
    let cores = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    let workers = cores.min(MAX_THREADS).min(frames.len()).max(1);
    let next = AtomicUsize::new(0);
    let slots: Mutex<Vec<Option<Result<T, ImageError>>>> = Mutex::new(frames.iter().map(|_| None).collect());
    let work = || {
        loop {
            let i = next.fetch_add(1, Ordering::Relaxed);
            let Some(bytes) = frames.get(i) else { break };
            let r = catch_unwind(AssertUnwindSafe(|| f(bytes))).unwrap_or(Err(ImageError::Bad));
            if let Ok(mut s) = slots.lock()
                && let Some(slot) = s.get_mut(i)
            {
                *slot = Some(r);
            }
        }
    };
    std::thread::scope(|scope| {
        // Spawned threads get a roomy stack for the nets; the caller works too, so a failed
        // spawn only means less parallelism.
        for _ in 1..workers {
            let _ = std::thread::Builder::new().stack_size(16 << 20).spawn_scoped(scope, work);
        }
        work();
    });
    let slots = slots.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner);
    slots.into_iter().map(|s| s.unwrap_or(Err(ImageError::Bad))).collect()
}

#[cfg(test)]
mod tests;
