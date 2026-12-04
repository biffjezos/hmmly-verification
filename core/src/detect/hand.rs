//! Palm detection, hand landmarks and finger state.

use super::boxes;
use super::image::{Affine, Rgb, crop_side_ok, letterbox_to_frame, warp};
use super::net::{self, Plan};
use super::num::{f32_of, not_above, not_at_least};
use super::pose::{HandObs, distinct_hands};
use super::thresholds::{
    FINGER_MARGIN, HAND_PRESENCE_MIN, MAX_PALMS, PALM_ENLARGE, PALM_NMS_IOU, PALM_SCORE_MIN, PALM_SHIFT_UP,
};

const PALM_SIDE: usize = 192;
const LM_SIDE: usize = 224;
/// Landmark indices: (middle joint, tip) for index, middle, ring, pinky. The thumb is ignored.
const FINGERS: [(usize, usize); 4] = [(6, 8), (10, 12), (14, 16), (18, 20)];

fn dist(a: (f32, f32), b: (f32, f32)) -> f32 {
    ((a.0 - b.0).powi(2) + (a.1 - b.1).powi(2)).sqrt()
}

/// Counts extended fingers among index..pinky. Only distances to the wrist are used, so the
/// result does not depend on how the hand is rotated or whether the image is mirrored.
pub fn fingers_extended(lm: &[(f32, f32)]) -> u8 {
    let (Some(&wrist), Some(&mid_base)) = (lm.first(), lm.get(9)) else { return 0 };
    let size = dist(wrist, mid_base);
    if not_above(size, 1e-3) {
        return 0;
    }
    // At most `FINGERS.len()` (four) ones are added, so the `u8` sum cannot overflow.
    FINGERS
        .iter()
        .map(|&(pip, tip)| match (lm.get(pip), lm.get(tip)) {
            (Some(&p), Some(&t)) => u8::from(dist(t, wrist) > dist(p, wrist) + FINGER_MARGIN * size),
            _ => 0,
        })
        .sum()
}

/// Crop transform for one palm: turns the hand so wrist -> middle-finger base points up, shifts
/// toward the fingers and enlarges (constants from the `OpenCV` Zoo reference). Maps crop pixels
/// to frame pixels.
fn hand_crop(kps: &[(f32, f32)]) -> Option<Affine> {
    let wrist = *kps.first()?;
    let mid = *kps.get(2)?;
    // Crop "up" (local -y) must map to the wrist->middle direction.
    let rot = (mid.1 - wrist.1).atan2(mid.0 - wrist.0) + std::f32::consts::FRAC_PI_2;
    let (sin, cos) = rot.sin_cos();
    let n = f32_of(kps.len().min(7));
    let c0 = (kps.iter().take(7).map(|p| p.0).sum::<f32>() / n, kps.iter().take(7).map(|p| p.1).sum::<f32>() / n);
    // Palm keypoints in the turned frame, to get the box the reference measures.
    let (mut lo, mut hi) = ((f32::MAX, f32::MAX), (f32::MIN, f32::MIN));
    for p in kps.iter().take(7) {
        let (dx, dy) = (p.0 - c0.0, p.1 - c0.1);
        let l = (cos * dx + sin * dy, -sin * dx + cos * dy);
        lo = (lo.0.min(l.0), lo.1.min(l.1));
        hi = (hi.0.max(l.0), hi.1.max(l.1));
    }
    let (w, h) = (hi.0 - lo.0, hi.1 - lo.1);
    let lc = (f32::midpoint(lo.0, hi.0), f32::midpoint(lo.1, hi.1) - PALM_SHIFT_UP * h);
    let side = PALM_ENLARGE * w.max(h);
    if !crop_side_ok(side) {
        return None;
    }
    let center = (c0.0 + cos * lc.0 - sin * lc.1, c0.1 + sin * lc.0 + cos * lc.1);
    Some(Affine::crop(center, side, rot, LM_SIDE))
}

/// The 21 landmarks of one hand in frame pixels, from the landmark net's outputs (`[landmarks, presence]`). `None`
/// unless the net says a hand is there (presence at least `HAND_PRESENCE_MIN`; NaN or a missing value fails closed)
/// and all 21 points are finite.
fn hand_points(outs: &[Vec<f32>], crop: &Affine) -> Option<Vec<(f32, f32)>> {
    let presence = outs.get(1).and_then(|v| v.first().copied()).unwrap_or(0.0);
    if not_at_least(presence, HAND_PRESENCE_MIN) {
        return None;
    }
    let pts: Vec<(f32, f32)> = outs.first()?.chunks_exact(3).take(21).map(|c| crop.apply(c[0], c[1])).collect();
    if pts.len() < 21 || pts.iter().any(|p| !p.0.is_finite() || !p.1.is_finite()) {
        return None;
    }
    Some(pts)
}

/// Finds hands in one frame. Returns an empty list when nothing is found or a model run fails.
pub fn observe(palm_net: &Plan, lm_net: &Plan, img: &Rgb, anchors: &[(f32, f32)]) -> Vec<HandObs> {
    let to_frame = letterbox_to_frame(img.w, img.h, PALM_SIDE);
    let input = warp(img, &to_frame, PALM_SIDE);
    let Some(outs) = net::run(palm_net, PALM_SIDE, &input) else { return Vec::new() };
    let (Some(raw), Some(logits)) = (outs.first(), outs.get(1)) else { return Vec::new() };
    let mut palms = boxes::decode(raw, logits, anchors, f32_of(PALM_SIDE), 7, PALM_SCORE_MIN, PALM_NMS_IOU);
    palms.truncate(MAX_PALMS);

    let mut hands = Vec::new();
    for palm in &palms {
        // Move the palm from letterbox pixels to frame pixels.
        let kps: Vec<(f32, f32)> = palm.kps.iter().map(|&(x, y)| to_frame.apply(x, y)).collect();
        let Some(crop) = hand_crop(&kps) else { continue };
        let Some(outs) = net::run(lm_net, LM_SIDE, &warp(img, &crop, LM_SIDE)) else { continue };
        let Some(pts) = hand_points(&outs, &crop) else { continue };
        let bbox = pts.iter().fold([f32::MAX, f32::MAX, f32::MIN, f32::MIN], |b, p| {
            [b[0].min(p.0), b[1].min(p.1), b[2].max(p.0), b[3].max(p.1)]
        });
        hands.push(HandObs { bbox, extended: fingers_extended(&pts) });
    }
    // Two palm boxes can land on the same hand; keep one observation per real hand.
    distinct_hands(&hands)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Synthetic hand, fingers pointing up (-y), unit hand size. Fingers 5..=20 in groups of 4.
    fn hand(extended: [bool; 4], thumb_out: bool) -> Vec<(f32, f32)> {
        let mut p = vec![(0.0f32, 0.0f32); 21];
        // Thumb (ignored by the rule): either tucked at the side or sticking out.
        let t = if thumb_out { 1.2 } else { 0.4 };
        p[1] = (0.3, -0.2);
        p[2] = (0.3 + 0.3 * t, -0.4);
        p[3] = (0.3 + 0.6 * t, -0.5);
        p[4] = (0.3 + 0.9 * t, -0.6);
        for (f, &ext) in extended.iter().enumerate() {
            let x = -0.3 + 0.2 * f32_of(f);
            // Middle finger base (index 9) must sit one unit from the wrist.
            let base = if f == 1 { -1.0 } else { -0.95 };
            let i = 5 + 4 * f;
            p[i] = (x, base);
            if ext {
                p[i + 1] = (x, base - 0.45);
                p[i + 2] = (x, base - 0.75);
                p[i + 3] = (x, base - 1.0);
            } else {
                // Curled: the tip folds back toward the palm.
                p[i + 1] = (x, base - 0.35);
                p[i + 2] = (x, base - 0.1);
                p[i + 3] = (x, base + 0.15);
            }
        }
        p
    }

    fn rotate(p: &[(f32, f32)], deg: f32, mirror: bool) -> Vec<(f32, f32)> {
        let (s, c) = deg.to_radians().sin_cos();
        p.iter()
            .map(|&(x, y)| {
                let x = if mirror { -x } else { x };
                (c * x - s * y + 50.0, s * x + c * y - 20.0)
            })
            .collect()
    }

    #[test]
    fn finger_state_is_rotation_and_mirror_invariant() {
        let cases =
            [([false; 4], 0u8), ([true; 4], 4), ([true, false, false, false], 1), ([true, true, true, false], 3)];
        for (ext, want) in cases {
            for thumb in [false, true] {
                for deg in [0.0, 90.0, 180.0, 270.0, 33.0] {
                    for mirror in [false, true] {
                        let lm = rotate(&hand(ext, thumb), deg, mirror);
                        assert_eq!(fingers_extended(&lm), want, "{ext:?} thumb={thumb} {deg} {mirror}");
                    }
                }
            }
        }
    }

    #[test]
    fn degenerate_landmarks_count_as_no_fingers() {
        assert_eq!(fingers_extended(&[]), 0);
        assert_eq!(fingers_extended(&[(1.0, 1.0); 21]), 0);
        // A hand with fewer points than the finger tips has no extended finger among the missing ones.
        let mut short = vec![(0.0, 0.0); 10];
        short[9] = (0.0, -1.0);
        assert_eq!(fingers_extended(&short), 0);
    }

    #[test]
    fn a_hand_must_have_a_size_above_the_threshold() {
        // Wrist at the origin, middle-finger base at distance `size`, every tip far out and every pip at the wrist.
        let hand_of = |size: f32| {
            let mut lm = vec![(0.0, 0.0); 21];
            lm[9] = (0.0, -size);
            for (_, tip) in FINGERS {
                lm[tip] = (10.0, 0.0);
            }
            lm
        };
        assert_eq!(dist((0.0, 0.0), (0.0, -1e-3)).to_bits(), 1e-3_f32.to_bits(), "the size is exactly 1e-3");
        assert_eq!(fingers_extended(&hand_of(1.0)), 4);
        assert_eq!(fingers_extended(&hand_of(1e-3)), 0, "exactly the threshold is not above it");
        assert_eq!(fingers_extended(&hand_of(f32::from_bits(1e-3_f32.to_bits() + 1))), 4, "just above");
        assert_eq!(fingers_extended(&hand_of(f32::NAN)), 0, "NaN size fails closed");
    }

    /// Net outputs: 21 landmarks (x, y, z) and a presence score.
    fn lm_outs(presence: f32) -> Vec<Vec<f32>> {
        vec![(0_u32..63).map(f32_of).collect(), vec![presence]]
    }

    #[test]
    fn a_hand_needs_the_presence_score_at_least_the_minimum() {
        let near = |p: f32| hand_points(&lm_outs(p), &Affine::IDENTITY).is_some();
        assert!(near(1.0));
        assert!(near(HAND_PRESENCE_MIN), "exactly the minimum counts (at least)");
        assert!(!near(f32::from_bits(HAND_PRESENCE_MIN.to_bits() - 1)), "just below");
        assert!(near(f32::from_bits(HAND_PRESENCE_MIN.to_bits() + 1)), "just above");
        assert!(!near(f32::NAN), "NaN fails closed");
        assert!(!near(f32::NEG_INFINITY) && near(f32::INFINITY));
        assert!(hand_points(&lm_outs(1.0)[..1], &Affine::IDENTITY).is_none(), "no presence output: refused");
        assert!(hand_points(&[], &Affine::IDENTITY).is_none());
    }

    #[test]
    fn hand_points_are_21_finite_points_in_frame_pixels() {
        let pts = hand_points(&lm_outs(1.0), &Affine::IDENTITY).expect("a present hand");
        assert_eq!((pts.len(), pts[0], pts[20]), (21, (0.0, 1.0), (60.0, 61.0)), "x, y of each triple, z dropped");
        let mut short = lm_outs(1.0);
        short[0].truncate(62);
        assert!(hand_points(&short, &Affine::IDENTITY).is_none(), "a missing point");
        let mut bad = lm_outs(1.0);
        bad[0][30] = f32::NAN;
        assert!(hand_points(&bad, &Affine::IDENTITY).is_none(), "a NaN landmark");
        bad[0][30] = f32::INFINITY;
        assert!(hand_points(&bad, &Affine::IDENTITY).is_none(), "an infinite landmark");
    }

    #[test]
    fn a_palm_crop_needs_a_side_above_one() {
        // Palm points whose turned frame is the image frame: wrist (0,0), middle (0,-e) points straight up, and the
        // box is e wide and e high, so the crop side is PALM_ENLARGE * e.
        let palm = |e: f32| {
            let mut kps = vec![(0.0, 0.0); 7];
            kps[1] = (e, 0.0);
            kps[2] = (0.0, -e);
            kps
        };
        assert!(hand_crop(&palm(0.5)).is_some(), "side 1.5");
        assert!(hand_crop(&palm(0.3)).is_none(), "side 0.9");
        assert!(hand_crop(&palm(0.0)).is_none(), "no extent");
        assert!(hand_crop(&palm(f32::NAN)).is_none(), "NaN fails closed");
        assert!(hand_crop(&palm(f32::INFINITY)).is_none(), "infinite is refused");
    }
}
