//! Anchors, box decoding and non-maximum suppression shared by the palm and face detectors
//! (both are SSD-style `MediaPipe` nets with anchor width = height = 1).

use super::num::{f32_of, not_above};

/// One detection in the detector's input pixel space.
#[derive(Clone, Debug)]
pub struct Det {
    pub x0: f32,
    pub y0: f32,
    pub x1: f32,
    pub y1: f32,
    pub score: f32,
    pub kps: Vec<(f32, f32)>,
}

/// Anchor centres in 0..1. `layers` is a list of (grid size, anchors per cell); anchors are
/// ordered row by row, then column, then repeats per cell (the reference order).
pub fn anchors(layers: &[(usize, usize)]) -> Vec<(f32, f32)> {
    let mut out = Vec::new();
    for &(grid, per_cell) in layers {
        for y in 0..grid {
            for x in 0..grid {
                for _ in 0..per_cell {
                    out.push(((f32_of(x) + 0.5) / f32_of(grid), (f32_of(y) + 0.5) / f32_of(grid)));
                }
            }
        }
    }
    out
}

/// Palm detector on a 192 input: 24x24x2 + 12x12x6 = 2016 anchors.
pub fn palm_anchors() -> Vec<(f32, f32)> {
    anchors(&[(24, 2), (12, 6)])
}

/// Face detector on a 128 input: 16x16x2 + 8x8x6 = 896 anchors.
pub fn face_anchors() -> Vec<(f32, f32)> {
    anchors(&[(16, 2), (8, 6)])
}

pub fn sigmoid(x: f32) -> f32 {
    1.0 / (1.0 + (-x).exp())
}

pub fn iou(a: [f32; 4], b: [f32; 4]) -> f32 {
    let iw = (a[2].min(b[2]) - a[0].max(b[0])).max(0.0);
    let ih = (a[3].min(b[3]) - a[1].max(b[1])).max(0.0);
    let inter = iw * ih;
    let area = |r: [f32; 4]| (r[2] - r[0]).max(0.0) * (r[3] - r[1]).max(0.0);
    let union = area(a) + area(b) - inter;
    if union <= 0.0 { 0.0 } else { inter / union }
}

/// Greedy NMS: strongest first, drop anything overlapping a kept box by more than `thr`.
pub fn nms(mut dets: Vec<Det>, thr: f32) -> Vec<Det> {
    dets.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal));
    let mut kept: Vec<Det> = Vec::new();
    for d in dets {
        let r = [d.x0, d.y0, d.x1, d.y1];
        if kept.iter().all(|k| iou(r, [k.x0, k.y0, k.x1, k.y1]) <= thr) {
            kept.push(d);
        }
    }
    kept
}

/// Decodes raw detector outputs. `raw` is [N, 4 + 2*`n_kp`] row-major, `logits` is [N].
/// Result is in input pixels (`input` = 192 or 128). Rows are skipped if the slices are short.
pub fn decode(
    raw: &[f32],
    logits: &[f32],
    anchors: &[(f32, f32)],
    input: f32,
    n_kp: usize,
    score_min: f32,
    nms_iou: f32,
) -> Vec<Det> {
    let stride = 4 + 2 * n_kp;
    let mut cands = Vec::new();
    for (i, &(ax, ay)) in anchors.iter().enumerate() {
        let (Some(&logit), Some(row)) = (logits.get(i), raw.get(i * stride..(i + 1) * stride)) else {
            break;
        };
        let score = sigmoid(logit);
        if not_above(score, score_min) {
            continue;
        }
        let cx = (row[0] / input + ax) * input;
        let cy = (row[1] / input + ay) * input;
        let (w, h) = (row[2], row[3]);
        let kps =
            (0..n_kp).map(|k| ((row[4 + 2 * k] / input + ax) * input, (row[5 + 2 * k] / input + ay) * input)).collect();
        cands.push(Det { x0: cx - w / 2.0, y0: cy - h / 2.0, x1: cx + w / 2.0, y1: cy + h / 2.0, score, kps });
    }
    nms(cands, nms_iou)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn det(x0: f32, y0: f32, x1: f32, y1: f32, score: f32) -> Det {
        Det { x0, y0, x1, y1, score, kps: Vec::new() }
    }

    #[test]
    fn anchor_counts_and_first_anchor() {
        let p = palm_anchors();
        assert_eq!(p.len(), 2016);
        // Hand-checked against the reference table: (0 + 0.5) / 24, repeated twice per cell.
        assert!((p[0].0 - 0.020_833_33).abs() < 1e-6 && (p[0].1 - 0.020_833_33).abs() < 1e-6);
        assert_eq!(p[0], p[1]);
        assert!((p[2].0 - 0.0625).abs() < 1e-6, "next cell is x = 1.5 / 24");
        // First 12x12 anchor starts after 24*24*2 = 1152 entries.
        assert!((p[1152].0 - 0.5 / 12.0).abs() < 1e-6);
        assert!((p[2015].0 - 11.5 / 12.0).abs() < 1e-6 && (p[2015].1 - 11.5 / 12.0).abs() < 1e-6);
        let f = face_anchors();
        assert_eq!(f.len(), 896);
        assert!((f[0].0 - 0.5 / 16.0).abs() < 1e-6);
        assert!((f[512].0 - 0.5 / 8.0).abs() < 1e-6);
    }

    #[test]
    fn nms_keeps_best_of_overlapping_and_both_disjoint() {
        let kept = nms(vec![det(0.0, 0.0, 10.0, 10.0, 0.6), det(1.0, 1.0, 11.0, 11.0, 0.9)], 0.3);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].score.to_bits(), 0.9_f32.to_bits(), "the score is kept exactly as given");
        let kept = nms(vec![det(0.0, 0.0, 10.0, 10.0, 0.6), det(50.0, 50.0, 60.0, 60.0, 0.9)], 0.3);
        assert_eq!(kept.len(), 2);
    }

    #[test]
    fn decode_places_box_on_anchor() {
        let anchors = [(0.5, 0.5)];
        // Zero centre delta, 38.4 px box, logit 5 (score ~0.99).
        let raw = [0.0, 0.0, 38.4, 38.4];
        let d = decode(&raw, &[5.0], &anchors, 192.0, 0, 0.5, 0.3);
        assert_eq!(d.len(), 1);
        assert!((d[0].x0 - (96.0 - 19.2)).abs() < 1e-3 && (d[0].y1 - (96.0 + 19.2)).abs() < 1e-3);
        assert!(decode(&raw, &[-5.0], &anchors, 192.0, 0, 0.5, 0.3).is_empty());
    }

    #[test]
    fn a_score_at_the_minimum_or_not_a_number_is_dropped() {
        let (anchors, raw) = ([(0.5, 0.5)], [0.0, 0.0, 38.4, 38.4]);
        let min = sigmoid(5.0);
        let below = f32::from_bits(min.to_bits() - 1);
        assert!(decode(&raw, &[5.0], &anchors, 192.0, 0, min, 0.3).is_empty(), "exactly the minimum is not above it");
        assert_eq!(decode(&raw, &[5.0], &anchors, 192.0, 0, below, 0.3).len(), 1, "just above the minimum is kept");
        assert!(decode(&raw, &[f32::NAN], &anchors, 192.0, 0, 0.5, 0.3).is_empty(), "a NaN score fails closed");
        assert!(decode(&raw, &[5.0], &anchors, 192.0, 0, f32::NAN, 0.3).is_empty(), "a NaN minimum rejects all");
    }
}
