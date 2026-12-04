//! Tests that need the real models or real JPEG files. The pure rules are tested next to the code.

use super::*;
use jpeg_encoder::{ColorType, Encoder};
use std::sync::OnceLock;

fn detector() -> &'static Detector {
    static DET: OnceLock<Detector> = OnceLock::new();
    DET.get_or_init(|| Detector::embedded().expect("models load"))
}

/// The low byte of `v` (what `v as u8` kept), for test patterns that wrap on purpose.
fn low(v: usize) -> u8 {
    v.to_le_bytes()[0]
}

fn jpeg_of(w: u16, h: u16, color: ColorType, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    Encoder::new(&mut out, 85).encode(data, w, h, color).expect("encode");
    out
}

fn rgb_jpeg(w: u16, h: u16, mut f: impl FnMut(usize, usize) -> [u8; 3]) -> Vec<u8> {
    let mut data = Vec::with_capacity(w as usize * h as usize * 3);
    for y in 0..h as usize {
        for x in 0..w as usize {
            data.extend_from_slice(&f(x, y));
        }
    }
    jpeg_of(w, h, ColorType::Rgb, &data)
}

fn gray_rgb(w: u16, h: u16, v: u8) -> Vec<u8> {
    rgb_jpeg(w, h, |_, _| [v, v, v])
}

fn noise(w: u16, h: u16, seed: u32) -> Vec<u8> {
    let mut s = seed.wrapping_mul(2_654_435_761).wrapping_add(1);
    rgb_jpeg(w, h, move |_, _| {
        s = s.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let v = (s >> 24) as u8;
        [v, v.wrapping_add(40), v.wrapping_sub(40)]
    })
}

fn refs(v: &[Vec<u8>]) -> Vec<&[u8]> {
    v.iter().map(Vec::as_slice).collect()
}

const ALL: [Challenge; 4] = [Challenge::FourFingers, Challenge::FistAndPalm, Challenge::BothPalms, Challenge::Blink];

#[test]
fn pinned_digests_match_sha256sums() {
    let sums = include_str!("../../models/SHA256SUMS");
    for ((name, _), pinned) in Models::EMBEDDED.files().into_iter().zip(EMBEDDED_SHA256) {
        let want = sums
            .lines()
            .find_map(|l| {
                let (hash, file) = l.split_once(char::is_whitespace)?;
                (file.trim().trim_start_matches('*') == name).then_some(hash)
            })
            .expect("listed in SHA256SUMS");
        assert_eq!(pinned, want, "{name}");
    }
}

#[test]
fn embedded_models_match_pinned_digests() {
    assert_eq!(Models::EMBEDDED.verify(&EMBEDDED_SHA256), Ok(()));
}

#[test]
fn a_changed_model_is_refused_by_name_before_loading() {
    let e = Models::EMBEDDED;
    let names = ["palm_detection.onnx", "hand_landmarks.onnx", "face_detector.onnx", "face_landmarks.onnx"];
    for (i, name) in names.into_iter().enumerate() {
        let mut bytes = [e.palm_detection, e.hand_landmarks, e.face_detector, e.face_landmarks].map(<[u8]>::to_vec);
        bytes[i][0] ^= 1;
        let other = Models {
            palm_detection: &bytes[0],
            hand_landmarks: &bytes[1],
            face_detector: &bytes[2],
            face_landmarks: &bytes[3],
        };
        assert_eq!(Detector::verified(&other, &EMBEDDED_SHA256).err(), Some(format!("model_hash_mismatch: {name}")));
    }
}

/// Tripwire: `embedded()` must hand the real models and the real pinned digests to `verified`, nothing else.
#[test]
fn embedded_checks_the_real_models_against_the_real_digests() {
    let squashed: String = include_str!("mod.rs").split_whitespace().collect();
    assert!(
        squashed.contains("pubfnembedded()->Result<Self,String>{Self::verified(&Models::EMBEDDED,&EMBEDDED_SHA256)}")
    );
}

#[test]
fn detector_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Detector>();
}

#[test]
fn frame_count_guard() {
    let f = gray_rgb(64, 64, 100);
    let four = vec![f.clone(); 4];
    let many = vec![f.clone(); MAX_FRAMES + 1];
    assert_eq!(detector().check(&refs(&four), Challenge::Blink).reason, Reason::TooFewFrames);
    assert_eq!(detector().check(&refs(&many), Challenge::Blink).reason, Reason::TooManyFrames);
    assert_eq!(detector().check(&[], Challenge::Blink).reason, Reason::TooFewFrames);
}

#[test]
fn garbage_empty_and_truncated_are_bad_image() {
    let good = noise(160, 120, 1);
    let frames = |bad: Vec<u8>| -> Vec<Vec<u8>> {
        let mut v = vec![good.clone(); 4];
        v.push(bad);
        v
    };
    let cases = [
        vec![],
        vec![0u8; 100],
        b"definitely not a jpeg".to_vec(),
        good[..10].to_vec(),
        good[..good.len() / 2].to_vec(),
        // Valid start, garbage afterwards.
        [&good[..60], &[0xAB; 500][..]].concat(),
    ];
    for (n, bad) in cases.into_iter().enumerate() {
        let f = frames(bad);
        let v = detector().check(&refs(&f), Challenge::FourFingers);
        assert_eq!(v, Verdict { passed: false, reason: Reason::BadImage }, "case {n}");
    }
    // Too small to hold anything useful.
    let tiny = vec![gray_rgb(1, 1, 9); 5];
    assert_eq!(detector().check(&refs(&tiny), Challenge::Blink).reason, Reason::BadImage);
}

#[test]
fn huge_declared_size_is_rejected_before_decoding() {
    let mut big = gray_rgb(64, 64, 120);
    // SOF0 layout after the marker: length(2) precision(1) height(2) width(2).
    let i = big.windows(2).position(|w| w == [0xFF, 0xC0]).expect("SOF0");
    big[i + 5..i + 7].copy_from_slice(&5000u16.to_be_bytes());
    big[i + 7..i + 9].copy_from_slice(&5000u16.to_be_bytes());
    let frames = vec![big; 5];
    assert_eq!(detector().check(&refs(&frames), Challenge::Blink).reason, Reason::ImageTooLarge);
    // Under the side limit but over the pixel limit: 3000 x 2000.
    let mut wide = gray_rgb(64, 64, 120);
    wide[i + 5..i + 7].copy_from_slice(&2000u16.to_be_bytes());
    wide[i + 7..i + 9].copy_from_slice(&3000u16.to_be_bytes());
    let frames = vec![wide; 5];
    assert_eq!(detector().check(&refs(&frames), Challenge::Blink).reason, Reason::ImageTooLarge);
}

#[test]
fn identical_frames_are_static() {
    let f = noise(320, 240, 7);
    let frames = vec![f; 6];
    for c in ALL {
        assert_eq!(detector().check(&refs(&frames), c).reason, Reason::Static);
    }
}

#[test]
fn blank_gray_noise_and_gradient_do_not_pass_and_do_not_panic() {
    let sets: Vec<Vec<Vec<u8>>> = vec![
        (0..6).map(|i| gray_rgb(640, 480, 90 + 12 * i)).collect(),
        (0..6u8).map(|i| noise(320, 240, u32::from(i))).collect(),
        (0..6).map(|i| rgb_jpeg(256, 192, |x, y| [low(x + i * 9), low(y), low(x + y)])).collect(),
        // Grayscale JPEGs (one component) with varying content.
        (0..6)
            .map(|i| {
                let d: Vec<u8> = (0..128 * 96).map(|p| low((p + i * 977) % 251)).collect();
                jpeg_of(128, 96, ColorType::Luma, &d)
            })
            .collect(),
    ];
    for set in &sets {
        for c in ALL {
            let v = detector().check(&refs(set), c);
            assert!(!v.passed, "{c:?} {v:?}");
            let ok = match c {
                Challenge::Blink => matches!(v.reason, Reason::NoFace | Reason::BadImage),
                _ => matches!(v.reason, Reason::NoHand | Reason::BadImage),
            };
            assert!(ok, "{c:?} {v:?}");
        }
    }
}

#[test]
fn cmyk_jpeg_does_not_panic() {
    let d: Vec<u8> = (0..64 * 64 * 4).map(|p| low(p % 253)).collect();
    let f = jpeg_of(64, 64, ColorType::Cmyk, &d);
    let frames = vec![f; 5];
    let v = detector().check(&refs(&frames), Challenge::Blink);
    assert!(!v.passed);
}

#[test]
fn model_smoke_test_prints_timing() {
    let t = std::time::Instant::now();
    let d = Detector::new(&Models::EMBEDDED).expect("load");
    println!("load: {:?}", t.elapsed());
    let frames: Vec<Vec<u8>> = (0..5).map(|i| gray_rgb(640, 480, 110 + 8 * i)).collect();
    for c in ALL {
        let t = std::time::Instant::now();
        let v = d.check(&refs(&frames), c);
        println!("{c:?}: {v:?} in {:?}", t.elapsed());
    }
}
