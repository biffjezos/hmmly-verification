//! Every tunable number of the live-human check lives in this one file, so it can be tuned on
//! real webcam footage without hunting through the code. Nothing here is a security boundary
//! on its own; the check is one layer among several.

// ---- Input limits (enforced before any pixel is decoded) ----

/// Fewest frames we accept. Fewer cannot show a gesture or a blink.
pub const MIN_FRAMES: usize = 5;
/// Most frames we accept. Bounds CPU per request.
pub const MAX_FRAMES: usize = 24;
/// Longest allowed image side in pixels (read from the JPEG header).
pub const MAX_SIDE: u32 = 2048;
/// Largest allowed width*height in pixels (read from the JPEG header). Stops decompression bombs.
pub const MAX_PIXELS: u64 = 1_100_000;
/// Shortest allowed side. Anything smaller cannot hold a hand or face and is treated as garbage.
pub const MIN_SIDE: u32 = 32;
/// Upper bound on worker threads (also capped by the machine's parallelism).
pub const MAX_THREADS: usize = 4;

// ---- Static (photo) check ----

/// Side of the grayscale thumbnail used to compare consecutive frames.
pub const STATIC_GRID: usize = 32;
/// Mean absolute grey difference (0..255) above which two consecutive thumbnails count as
/// "changed". A re-encoded still photo gives ~0; a live sensor gives more.
pub const STATIC_EPS: f32 = 0.5;
/// If fewer than this percentage of consecutive pairs changed, the clip is "Static".
pub const STATIC_MIN_CHANGED_PERCENT: usize = 25;

// ---- Frame voting (all challenges) ----

/// Percentage of frames that must satisfy the challenge (or show a face for Blink).
pub const MIN_FRAME_PERCENT: usize = 60;
/// Absolute minimum number of qualifying frames, whatever the percentage says.
pub const MIN_FRAMES_OK: usize = 3;

// ---- Palm detector ----

/// Palm score (after sigmoid) a candidate box must exceed.
pub const PALM_SCORE_MIN: f32 = 0.5;
/// Overlap above which a weaker palm box is suppressed in favour of a stronger one.
pub const PALM_NMS_IOU: f32 = 0.3;
/// Most palms refined per frame (the cost grows with this).
pub const MAX_PALMS: usize = 3;
/// Shift of the hand crop along the hand's "up" axis, as a fraction of the palm landmark box
/// height (`OpenCV` Zoo `PALM_BOX_SHIFT_VECTOR` = [0, -0.4]; negative is toward the fingers).
pub const PALM_SHIFT_UP: f32 = 0.4;
/// Crop side as a multiple of the longer side of the palm landmark box
/// (`OpenCV` Zoo `PALM_BOX_ENLARGE_FACTOR` = 3; the brief said ~2.6, the reference code wins).
pub const PALM_ENLARGE: f32 = 3.0;

// ---- Hand landmarks and finger state ----

/// Hand presence probability the landmark model must report (the model output is already a
/// probability: the Zoo code compares it to 0.8 directly).
pub const HAND_PRESENCE_MIN: f32 = 0.8;
/// A finger is extended when its tip is farther from the wrist than its middle joint by more
/// than this fraction of the hand size (wrist to middle-finger base). Needs real-footage tuning.
pub const FINGER_MARGIN: f32 = 0.15;
/// Fingers (of index..pinky) that must be extended for the `FourFingers` pose.
pub const FOUR_FINGERS_MIN_EXTENDED: u8 = 4;
/// Fingers (of index..pinky) that must be extended to call a hand an open palm.
pub const OPEN_PALM_MIN_EXTENDED: u8 = 4;
/// Most extended fingers a fist may have.
pub const FIST_MAX_EXTENDED: u8 = 0;
const _: () = assert!(FIST_MAX_EXTENDED == 0, "is_fist compares with ==; update it if this changes");
/// Two hands whose boxes overlap (`IoU`) at or above this are treated as one hand.
pub const HAND_DISTINCT_IOU: f32 = 0.3;

// ---- Face detector and mesh ----

/// Face score (after sigmoid) a candidate box must exceed.
pub const FACE_SCORE_MIN: f32 = 0.5;
/// Overlap above which a weaker face box is suppressed.
pub const FACE_NMS_IOU: f32 = 0.3;
/// Face crop side as a multiple of the longer detected box side.
pub const FACE_ENLARGE: f32 = 1.5;
/// Face-presence logit the mesh model must exceed (0 = 50 percent).
pub const FACE_PRESENCE_LOGIT_MIN: f32 = 0.0;

// ---- Blink ----

/// A frame is "closed" when its eye aspect ratio is below this fraction of the sequence median...
pub const EAR_CLOSED_RATIO: f32 = 0.7;
/// ...and below this absolute ceiling (so a wide-eyed person with a high median cannot pass by
/// merely squinting).
pub const EAR_CLOSED_CEILING: f32 = 0.25;
/// A later frame is "open" again at or above this fraction of the sequence median.
pub const EAR_OPEN_RATIO: f32 = 0.85;
