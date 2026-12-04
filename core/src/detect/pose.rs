//! The pass/fail decision for each challenge, as pure functions over plain per-frame
//! observations (no models, no pixels), so the rules can be unit-tested directly.

use super::boxes::iou;
use super::thresholds::{
    EAR_CLOSED_CEILING, EAR_CLOSED_RATIO, EAR_OPEN_RATIO, FIST_MAX_EXTENDED, FOUR_FINGERS_MIN_EXTENDED,
    HAND_DISTINCT_IOU, MIN_FRAME_PERCENT, MIN_FRAMES_OK, OPEN_PALM_MIN_EXTENDED,
};
use super::{Challenge, Reason};

/// One detected hand in one frame.
#[derive(Clone, Copy, Debug)]
pub struct HandObs {
    /// Landmark bounding box `[x0, y0, x1, y1]` in frame pixels.
    pub bbox: [f32; 4],
    /// How many of index, middle, ring and pinky are extended (0..=4). The thumb is ignored.
    pub extended: u8,
}

/// Everything extracted from one frame.
#[derive(Clone, Debug, Default)]
pub struct FrameObs {
    pub hands: Vec<HandObs>,
    /// Eye aspect ratio, `None` when no face was found.
    pub ear: Option<f32>,
}

/// True when `count` out of `total` frames reaches the vote threshold.
fn enough(count: usize, total: usize) -> bool {
    count >= MIN_FRAMES_OK && count * 100 >= MIN_FRAME_PERCENT * total
}

/// Hands that are really different: a hand overlapping an earlier kept one is a duplicate
/// detection of the same hand. Based on overlap, not handedness, because the image may be mirrored.
pub fn distinct_hands(hands: &[HandObs]) -> Vec<HandObs> {
    let mut kept: Vec<HandObs> = Vec::new();
    for h in hands {
        if kept.iter().all(|k| iou(h.bbox, k.bbox) < HAND_DISTINCT_IOU) {
            kept.push(*h);
        }
    }
    kept
}

fn is_open(h: &HandObs) -> bool {
    h.extended >= OPEN_PALM_MIN_EXTENDED
}

fn is_fist(h: &HandObs) -> bool {
    // `extended` is unsigned and FIST_MAX_EXTENDED is 0, so "at most" is "exactly".
    h.extended == FIST_MAX_EXTENDED
}

fn frame_matches(challenge: Challenge, hands: &[HandObs]) -> bool {
    let hands = distinct_hands(hands);
    match challenge {
        Challenge::FourFingers => hands.len() == 1 && hands[0].extended >= FOUR_FINGERS_MIN_EXTENDED,
        Challenge::FistAndPalm => hands
            .iter()
            .enumerate()
            .any(|(i, a)| hands.iter().enumerate().any(|(j, b)| i != j && is_fist(a) && is_open(b))),
        Challenge::BothPalms => hands.iter().filter(|h| is_open(h)).count() >= 2,
        Challenge::Blink => false,
    }
}

/// Median of a non-empty slice of finite numbers.
fn median(values: &[f32]) -> f32 {
    let mut v = values.to_vec();
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mid = v.len() / 2;
    if v.len() % 2 == 1 { v[mid] } else { f32::midpoint(v[mid - 1], v[mid]) }
}

fn decide_blink(frames: &[FrameObs]) -> Reason {
    let ears: Vec<f32> = frames.iter().filter_map(|f| f.ear).filter(|e| e.is_finite() && *e > 0.0).collect();
    if !enough(ears.len(), frames.len()) {
        return Reason::NoFace;
    }
    let med = median(&ears);
    let closed_below = (EAR_CLOSED_RATIO * med).min(EAR_CLOSED_CEILING);
    let open_from = EAR_OPEN_RATIO * med;
    // Closed first, then open again later: a still photo, or a face that stays open, never passes.
    let first_closed = ears.iter().position(|&e| e < closed_below);
    match first_closed {
        Some(i) if ears[i + 1..].iter().any(|&e| e >= open_from) => Reason::Passed,
        _ => Reason::NoBlink,
    }
}

/// Final decision for a clip that already passed the size, count and static checks.
pub fn decide(challenge: Challenge, frames: &[FrameObs]) -> Reason {
    if challenge == Challenge::Blink {
        return decide_blink(frames);
    }
    let total = frames.len();
    let matching = frames.iter().filter(|f| frame_matches(challenge, &f.hands)).count();
    if enough(matching, total) {
        return Reason::Passed;
    }
    let with_hand = frames.iter().filter(|f| !f.hands.is_empty()).count();
    if with_hand < MIN_FRAMES_OK { Reason::NoHand } else { Reason::WrongPose }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The detector averages two numbers with `f32::midpoint` (face, hand, median). It must give the very same bits
    /// as the `(a + b) / 2.0` it replaced, for NaN, infinities, zeros, subnormals and the extremes alike, with one
    /// documented exception: when `a + b` itself overflows f32 the old formula gave an infinity, the new one a
    /// finite number. (That needs both inputs near 1e38; the detector's values are pixel coordinates and ratios, and
    /// `face::ear` additionally refuses anything non-finite.)
    #[test]
    fn midpoint_gives_the_same_bits_as_the_average_it_replaced() {
        let values = [
            0.0,
            -0.0,
            1.0,
            -1.0,
            0.1,
            0.3,
            0.9,
            123.456,
            -987.25,
            1e6,
            1e-30,
            f32::MIN_POSITIVE,
            1e-45,
            -1e-45,
            1e30,
            -1e30,
            f32::MAX,
            f32::MIN,
            f32::EPSILON,
            f32::INFINITY,
            f32::NEG_INFINITY,
            f32::NAN,
        ];
        for a in values {
            for b in values {
                // `* 0.5` is bit-for-bit `/ 2.0` (both are exact); it is spelled so to keep clippy's manual_midpoint quiet
                let (old, new) = ((a + b) * 0.5, f32::midpoint(a, b));
                if a.is_finite() && b.is_finite() && (a + b).is_infinite() {
                    assert!(new.is_finite(), "{a} {b}: the overflow case is finite now");
                } else {
                    assert!(
                        old.to_bits() == new.to_bits() || (old.is_nan() && new.is_nan()),
                        "{a} {b}: {old} vs {new}"
                    );
                }
            }
        }
        // and the median of an even count is that average
        assert_eq!(median(&[4.0, 1.0, 3.0, 2.0]).to_bits(), 2.5_f32.to_bits());
        assert_eq!(median(&[0.1, 0.3]).to_bits(), ((0.1_f32 + 0.3) * 0.5).to_bits());
    }

    fn hand(x: f32, extended: u8) -> HandObs {
        HandObs { bbox: [x, 0.0, x + 100.0, 100.0], extended }
    }

    /// `n` frames, the first `good` of them carrying `hands`.
    fn clip(n: usize, good: usize, hands: &[HandObs]) -> Vec<FrameObs> {
        (0..n).map(|i| FrameObs { hands: if i < good { hands.to_vec() } else { Vec::new() }, ear: None }).collect()
    }

    #[test]
    fn four_fingers_vote_boundaries() {
        let h = [hand(0.0, 4)];
        // 16 frames: 9 is 56 percent (fail), 10 is 62 percent (pass).
        assert_eq!(decide(Challenge::FourFingers, &clip(16, 9, &h)), Reason::WrongPose);
        assert_eq!(decide(Challenge::FourFingers, &clip(16, 10, &h)), Reason::Passed);
        // 10 frames: 5 is 50 percent, 6 is exactly 60 percent.
        assert_eq!(decide(Challenge::FourFingers, &clip(10, 5, &h)), Reason::WrongPose);
        assert_eq!(decide(Challenge::FourFingers, &clip(10, 6, &h)), Reason::Passed);
        // 5 frames: 2 frames is below the minimum count, 3 is 60 percent.
        assert_eq!(decide(Challenge::FourFingers, &clip(5, 2, &h)), Reason::NoHand);
        assert_eq!(decide(Challenge::FourFingers, &clip(5, 3, &h)), Reason::Passed);
    }

    #[test]
    fn four_fingers_needs_exactly_one_hand_and_four_fingers() {
        assert_eq!(decide(Challenge::FourFingers, &clip(8, 8, &[hand(0.0, 4), hand(500.0, 4)])), Reason::WrongPose);
        assert_eq!(decide(Challenge::FourFingers, &clip(8, 8, &[hand(0.0, 3)])), Reason::WrongPose);
        assert_eq!(decide(Challenge::FourFingers, &clip(8, 0, &[])), Reason::NoHand);
        // Two detections of the same hand count as one hand.
        assert_eq!(decide(Challenge::FourFingers, &clip(8, 8, &[hand(0.0, 4), hand(5.0, 4)])), Reason::Passed);
    }

    #[test]
    fn fist_and_palm_needs_two_distinct_hands() {
        let both = [hand(0.0, 0), hand(500.0, 4)];
        assert_eq!(decide(Challenge::FistAndPalm, &clip(8, 8, &both)), Reason::Passed);
        // The same hand twice (overlapping boxes, even with conflicting states) is not two hands.
        let same = [hand(0.0, 0), hand(10.0, 4)];
        assert_eq!(decide(Challenge::FistAndPalm, &clip(8, 8, &same)), Reason::WrongPose);
        // Two palms, or two fists, are the wrong pose.
        assert_eq!(decide(Challenge::FistAndPalm, &clip(8, 8, &[hand(0.0, 4), hand(500.0, 4)])), Reason::WrongPose);
        assert_eq!(decide(Challenge::FistAndPalm, &clip(8, 8, &[hand(0.0, 0), hand(500.0, 0)])), Reason::WrongPose);
        assert_eq!(decide(Challenge::FistAndPalm, &clip(8, 8, &[hand(0.0, 0)])), Reason::WrongPose);
    }

    #[test]
    fn both_palms_rules() {
        assert_eq!(decide(Challenge::BothPalms, &clip(8, 8, &[hand(0.0, 4), hand(500.0, 4)])), Reason::Passed);
        assert_eq!(decide(Challenge::BothPalms, &clip(8, 8, &[hand(0.0, 4), hand(500.0, 0)])), Reason::WrongPose);
        assert_eq!(decide(Challenge::BothPalms, &clip(8, 8, &[hand(0.0, 4), hand(20.0, 4)])), Reason::WrongPose);
        assert_eq!(decide(Challenge::BothPalms, &clip(16, 9, &[hand(0.0, 4), hand(500.0, 4)])), Reason::WrongPose);
    }

    fn ears(v: &[Option<f32>]) -> Vec<FrameObs> {
        v.iter().map(|&ear| FrameObs { hands: Vec::new(), ear }).collect()
    }

    #[test]
    fn blink_needs_closed_then_open() {
        let (o, c) = (Some(0.30), Some(0.10));
        assert_eq!(decide(Challenge::Blink, &ears(&[o, o, c, c, o, o])), Reason::Passed);
        assert_eq!(decide(Challenge::Blink, &ears(&[o, o, o, c, o])), Reason::Passed);
        // Open-then-closed is not a blink: the eyes never reopen.
        assert_eq!(decide(Challenge::Blink, &ears(&[o, o, o, c, c, c])), Reason::NoBlink);
        // A face that stays constant never blinks.
        assert_eq!(decide(Challenge::Blink, &ears(&[o; 8])), Reason::NoBlink);
        assert_eq!(decide(Challenge::Blink, &ears(&[c; 8])), Reason::NoBlink);
    }

    #[test]
    fn blink_noise_and_missing_faces() {
        let o = Some(0.30);
        // One lone upward spike is not a blink.
        assert_eq!(decide(Challenge::Blink, &ears(&[o, o, Some(0.9), o, o, o])), Reason::NoBlink);
        // A face in a single frame is far too little.
        let mut one = vec![None; 6];
        one[2] = Some(0.1);
        assert_eq!(decide(Challenge::Blink, &ears(&one)), Reason::NoFace);
        // Face found in 3 of 6 is 50 percent: not enough; 4 of 6 is enough.
        let (c, n) = (Some(0.1), None);
        assert_eq!(decide(Challenge::Blink, &ears(&[o, c, o, n, n, n])), Reason::NoFace);
        assert_eq!(decide(Challenge::Blink, &ears(&[o, c, o, o, n, n])), Reason::Passed);
        // Closed ratio alone is not enough: the absolute ceiling also applies.
        let big = Some(0.60);
        assert_eq!(decide(Challenge::Blink, &ears(&[big, big, Some(0.40), big, big, big])), Reason::NoBlink);
    }
}
