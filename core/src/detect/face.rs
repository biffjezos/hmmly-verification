//! Face detection, face mesh and the eye aspect ratio used for the blink challenge.

use super::boxes;
use super::image::{Affine, Rgb, crop_side_ok, letterbox_to_frame, warp};
use super::net::{self, Plan};
use super::num::{f32_of, not_above};
use super::thresholds::{FACE_ENLARGE, FACE_NMS_IOU, FACE_PRESENCE_LOGIT_MIN, FACE_SCORE_MIN};

const DET_SIDE: usize = 128;
const MESH_SIDE: usize = 256;
/// Mesh landmark indices per eye, in the order p1..p6 of the EAR formula (p1/p4 are the
/// corners, p2/p3 the upper lid, p6/p5 the matching lower lid).
const RIGHT_EYE: [usize; 6] = [33, 160, 158, 133, 153, 144];
const LEFT_EYE: [usize; 6] = [362, 385, 387, 263, 373, 380];

/// Scales a 0..1 pixel to the range the face detector was trained on (-1..1).
fn detector_norm(v: f32) -> f32 {
    v * 2.0 - 1.0
}

/// Scales a 0..1 pixel for the face mesh model. ASSUMPTION (not verified against reference
/// code): the model wants plain 0..1. Only the presence logit being high on real faces proves
/// it, so this is the single place to change if footage shows otherwise.
fn mesh_norm(v: f32) -> f32 {
    v
}

fn dist(a: (f32, f32), b: (f32, f32)) -> f32 {
    ((a.0 - b.0).powi(2) + (a.1 - b.1).powi(2)).sqrt()
}

fn eye_ratio(pts: &[(f32, f32)], idx: [usize; 6]) -> Option<f32> {
    let p = |k: usize| pts.get(idx[k]).copied();
    let (p1, p2, p3, p4, p5, p6) = (p(0)?, p(1)?, p(2)?, p(3)?, p(4)?, p(5)?);
    let width = dist(p1, p4);
    if not_above(width, 1e-3) {
        return None;
    }
    Some((dist(p2, p6) + dist(p3, p5)) / (2.0 * width))
}

/// Eye aspect ratio averaged over both eyes. Only distances are used, so scale and roll do not matter.
pub fn ear(pts: &[(f32, f32)]) -> Option<f32> {
    let v = f32::midpoint(eye_ratio(pts, RIGHT_EYE)?, eye_ratio(pts, LEFT_EYE)?);
    v.is_finite().then_some(v)
}

/// Returns the eye aspect ratio of the best face in the frame, or `None` if there is none.
pub fn observe(det_net: &Plan, mesh_net: &Plan, img: &Rgb, anchors: &[(f32, f32)]) -> Option<f32> {
    let to_frame = letterbox_to_frame(img.w, img.h, DET_SIDE);
    let input: Vec<f32> = warp(img, &to_frame, DET_SIDE).into_iter().map(detector_norm).collect();
    let outs = net::run(det_net, DET_SIDE, &input)?;
    let faces = boxes::decode(outs.first()?, outs.get(1)?, anchors, f32_of(DET_SIDE), 6, FACE_SCORE_MIN, FACE_NMS_IOU);
    let best = faces.first()?;
    let (e0, e1) = (
        to_frame.apply(best.kps.first()?.0, best.kps.first()?.1),
        to_frame.apply(best.kps.get(1)?.0, best.kps.get(1)?.1),
    );
    let crop = face_crop(e0, e1, (to_frame.apply(best.x0, best.y0), to_frame.apply(best.x1, best.y1)))?;
    let input: Vec<f32> = warp(img, &crop, MESH_SIDE).into_iter().map(mesh_norm).collect();
    let outs = net::run(mesh_net, MESH_SIDE, &input)?;
    ear(&mesh_points(&outs, &crop)?)
}

/// The crop around a face (frame pixels): its box corners `(p0, p1)` enlarged, turned so the line between the eyes
/// `e0 -> e1` is horizontal. `None` when the crop is degenerate (side not above one pixel, NaN or infinite).
fn face_crop(e0: (f32, f32), e1: (f32, f32), (p0, p1): ((f32, f32), (f32, f32))) -> Option<Affine> {
    let rot = (e1.1 - e0.1).atan2(e1.0 - e0.0);
    let side = FACE_ENLARGE * (p1.0 - p0.0).abs().max((p1.1 - p0.1).abs());
    if !crop_side_ok(side) || !rot.is_finite() {
        return None;
    }
    Some(Affine::crop((f32::midpoint(p0.0, p1.0), f32::midpoint(p0.1, p1.1)), side, rot, MESH_SIDE))
}

/// The 478 mesh points in frame pixels, from the mesh net's outputs (`[points, presence logit]`). `None` unless the
/// presence logit is above `FACE_PRESENCE_LOGIT_MIN` (NaN or a missing value fails closed) and all points are there.
fn mesh_points(outs: &[Vec<f32>], crop: &Affine) -> Option<Vec<(f32, f32)>> {
    if not_above(outs.get(1)?.first().copied()?, FACE_PRESENCE_LOGIT_MIN) {
        return None;
    }
    let pts: Vec<(f32, f32)> = outs.first()?.chunks_exact(3).take(478).map(|c| crop.apply(c[0], c[1])).collect();
    (pts.len() == 478).then_some(pts)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Six eye points on a line of length `width` with lids one unit apart: ratio = 2 / (2 * width).
    fn eye(width: f32) -> [(f32, f32); 6] {
        [(0.0, 0.0), (0.25 * width, 0.5), (0.75 * width, 0.5), (width, 0.0), (0.75 * width, -0.5), (0.25 * width, -0.5)]
    }

    fn mesh_outs(logit: f32) -> Vec<Vec<f32>> {
        vec![(0_u32..478 * 3).map(f32_of).collect(), vec![logit]]
    }

    #[test]
    fn a_face_needs_a_presence_logit_above_the_minimum() {
        let present = |l: f32| mesh_points(&mesh_outs(l), &Affine::IDENTITY).is_some();
        assert!(present(5.0));
        assert!(!present(FACE_PRESENCE_LOGIT_MIN), "exactly the minimum is not above it");
        assert!(present(f32::from_bits(FACE_PRESENCE_LOGIT_MIN.to_bits() + 1)), "just above");
        assert!(!present(-f32::from_bits(1)), "just below");
        assert!(!present(f32::NAN), "NaN fails closed");
        assert!(!present(f32::NEG_INFINITY) && present(f32::INFINITY));
        assert!(mesh_points(&mesh_outs(5.0)[..1], &Affine::IDENTITY).is_none(), "no presence output: refused");
        assert!(mesh_points(&[], &Affine::IDENTITY).is_none());
        let mut short = mesh_outs(5.0);
        short[0].truncate(478 * 3 - 1);
        assert!(mesh_points(&short, &Affine::IDENTITY).is_none(), "a missing point");
        let pts = mesh_points(&mesh_outs(5.0), &Affine::IDENTITY).expect("present");
        assert_eq!((pts.len(), pts[1], pts[477]), (478, (3.0, 4.0), (1431.0, 1432.0)));
    }

    #[test]
    fn a_face_crop_is_centred_turned_and_never_degenerate() {
        let crop = face_crop((10.0, 20.0), (30.0, 20.0), ((0.0, 0.0), (40.0, 40.0))).expect("a normal face");
        // Eyes level: no turn. The crop shows 1.5 x 40 = 60 pixels around the box centre (20, 20).
        let (cx, cy) = crop.apply(128.0, 128.0);
        assert!((cx - 20.0).abs() < 1e-3 && (cy - 20.0).abs() < 1e-3, "{cx} {cy}");
        let (x0, _) = crop.apply(0.0, 0.0);
        assert!((x0 - -10.0).abs() < 1e-3, "{x0}");
        let turned =
            face_crop((10.0, 20.0), (10.0, 40.0), ((0.0, 0.0), (40.0, 40.0))).expect("eyes one above the other");
        assert!((turned.apply(256.0, 0.0).1 - 20.0 - 30.0).abs() < 1e-3, "turned a quarter circle");
        let tiny = ((0.0, 0.0), (0.5, 0.5));
        assert!(face_crop((10.0, 20.0), (30.0, 20.0), tiny).is_none(), "side 0.75 is not above one pixel");
        let nan = (f32::NAN, 0.0);
        assert!(face_crop((10.0, 20.0), (30.0, 20.0), ((0.0, 0.0), nan)).is_none(), "NaN box");
        assert!(face_crop(nan, (30.0, 20.0), ((0.0, 0.0), (40.0, 40.0))).is_none(), "NaN eye gives no angle");
        let inf = (f32::INFINITY, 0.0);
        assert!(face_crop((10.0, 20.0), (30.0, 20.0), ((0.0, 0.0), inf)).is_none(), "infinite box");
    }

    #[test]
    fn eye_ratio_needs_a_real_eye_width() {
        let idx = [0, 1, 2, 3, 4, 5];
        let ratio = eye_ratio(&eye(2.0), idx).expect("a normal eye");
        assert!((ratio - 0.5).abs() < 1e-6, "{ratio}");
        // The width threshold is 1e-3 and the width must be above it; a NaN width fails closed.
        let exact = [(0.0, 0.0), (0.0, 1.0), (0.0, 1.0), (1e-3, 0.0), (0.0, -1.0), (0.0, -1.0)];
        assert_eq!(dist(exact[0], exact[3]).to_bits(), 1e-3_f32.to_bits(), "the test point has width exactly 1e-3");
        assert!(eye_ratio(&exact, idx).is_none(), "exactly the threshold is not above it");
        let mut above = exact;
        above[3].0 = f32::from_bits(1e-3_f32.to_bits() + 1);
        assert!(eye_ratio(&above, idx).is_some(), "just above the threshold");
        assert!(eye_ratio(&eye(0.0), idx).is_none(), "no width");
        assert!(eye_ratio(&eye(f32::NAN), idx).is_none(), "NaN width");
        assert!(eye_ratio(&eye(2.0)[..5], idx).is_none(), "a missing point");
    }
}
