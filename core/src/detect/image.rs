//! JPEG decoding with hard limits, plus the small amount of image maths the models need:
//! letterbox, bilinear affine warp and a tiny grayscale thumbnail. Everything is bounds-safe.

use super::num::{f32_of, not_above};
use super::thresholds::{MAX_PIXELS, MAX_SIDE, MIN_SIDE, STATIC_GRID};
use zune_jpeg::JpegDecoder;
use zune_jpeg::zune_core::colorspace::ColorSpace;
use zune_jpeg::zune_core::options::DecoderOptions;

/// Why a frame was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageError {
    Bad,
    TooLarge,
}

/// Interleaved 8-bit RGB pixels.
pub struct Rgb {
    pub w: usize,
    pub h: usize,
    pub data: Vec<u8>,
}

fn options() -> DecoderOptions {
    // Strict mode makes truncated files an error instead of a half-grey picture.
    DecoderOptions::default().set_strict_mode(true).jpeg_set_out_colorspace(ColorSpace::RGB)
}

/// Reads only the JPEG header and applies the size limits. Cheap, so it runs on every frame
/// before any frame is decoded.
pub fn check_header(bytes: &[u8]) -> Result<(usize, usize), ImageError> {
    // The decoder happily fills a cut-off picture with grey, so insist on the end-of-image
    // marker near the end (a little trailing padding is tolerated).
    let tail = &bytes[bytes.len().saturating_sub(64)..];
    if !tail.windows(2).any(|w| w == [0xFF, 0xD9]) {
        return Err(ImageError::Bad);
    }
    let mut dec = JpegDecoder::new_with_options(bytes, options());
    dec.decode_headers().map_err(|_| ImageError::Bad)?;
    let info = dec.info().ok_or(ImageError::Bad)?;
    let (w, h) = (u32::from(info.width), u32::from(info.height));
    if w > MAX_SIDE || h > MAX_SIDE || u64::from(w) * u64::from(h) > MAX_PIXELS {
        return Err(ImageError::TooLarge);
    }
    if w < MIN_SIDE || h < MIN_SIDE {
        return Err(ImageError::Bad);
    }
    Ok((w as usize, h as usize))
}

/// Decodes one frame to RGB (grayscale and CMYK are converted by the decoder or refused).
pub fn decode(bytes: &[u8]) -> Result<Rgb, ImageError> {
    let (w, h) = check_header(bytes)?;
    let mut dec = JpegDecoder::new_with_options(bytes, options());
    dec.decode_headers().map_err(|_| ImageError::Bad)?;
    let size = dec.output_buffer_size().ok_or(ImageError::Bad)?;
    if size != w * h * 3 {
        return Err(ImageError::Bad);
    }
    let mut data = vec![0u8; size];
    dec.decode_into(&mut data).map_err(|_| ImageError::Bad)?;
    Ok(Rgb { w, h, data })
}

/// 32x32 grayscale thumbnail (area average), flattened row by row, values 0..255.
pub fn gray_thumbnail(img: &Rgb) -> Vec<f32> {
    let g = STATIC_GRID;
    let mut out = vec![0.0f32; g * g];
    for gy in 0..g {
        let y0 = gy * img.h / g;
        let y1 = ((gy + 1) * img.h / g).max(y0 + 1).min(img.h);
        for gx in 0..g {
            let x0 = gx * img.w / g;
            let x1 = ((gx + 1) * img.w / g).max(x0 + 1).min(img.w);
            let (mut sum, mut n) = (0u64, 0u64);
            for y in y0..y1 {
                for x in x0..x1 {
                    if let Some(p) = img.data.get((y * img.w + x) * 3..(y * img.w + x) * 3 + 3) {
                        sum += (77 * u64::from(p[0]) + 150 * u64::from(p[1]) + 29 * u64::from(p[2])) >> 8;
                        n += 1;
                    }
                }
            }
            if let Some(v) = out.get_mut(gy * g + gx) {
                *v = if n == 0 { 0.0 } else { f32_of(sum) / f32_of(n) };
            }
        }
    }
    out
}

/// 2D affine map `(x, y) -> (a*x + b*y + tx, c*x + d*y + ty)`.
#[derive(Clone, Copy, Debug)]
pub struct Affine {
    pub a: f32,
    pub b: f32,
    pub c: f32,
    pub d: f32,
    pub tx: f32,
    pub ty: f32,
}

impl Affine {
    pub fn apply(&self, x: f32, y: f32) -> (f32, f32) {
        (self.a * x + self.b * y + self.tx, self.c * x + self.d * y + self.ty)
    }

    #[cfg(test)]
    pub fn inverse(&self) -> Option<Affine> {
        let det = self.a * self.d - self.b * self.c;
        if !det.is_finite() || det.abs() < 1e-12 {
            return None;
        }
        let (ia, ib, ic, id) = (self.d / det, -self.b / det, -self.c / det, self.a / det);
        Some(Affine {
            a: ia,
            b: ib,
            c: ic,
            d: id,
            tx: -(ia * self.tx + ib * self.ty),
            ty: -(ic * self.tx + id * self.ty),
        })
    }

    /// Leaves every point where it is (tests).
    #[cfg(test)]
    pub const IDENTITY: Self = Self { a: 1.0, b: 0.0, c: 0.0, d: 1.0, tx: 0.0, ty: 0.0 };

    /// Length factor of the map (source pixels per output pixel for a warp).
    pub fn scale(&self) -> f32 {
        (self.a * self.d - self.b * self.c).abs().sqrt()
    }

    /// Map from a `size`x`size` crop image to frame pixels: the crop shows a square of side
    /// `span` centred on `center`, turned by `rot` radians (crop +x points along angle `rot`).
    pub fn crop(center: (f32, f32), span: f32, rot: f32, size: usize) -> Affine {
        let (sin, cos) = rot.sin_cos();
        let s = span / f32_of(size);
        let h = span / 2.0;
        Affine {
            a: cos * s,
            b: -sin * s,
            c: sin * s,
            d: cos * s,
            tx: center.0 - h * (cos - sin),
            ty: center.1 - h * (sin + cos),
        }
    }
}

/// A crop is usable when its side (frame pixels) is finite and above one pixel; NaN is refused.
pub fn crop_side_ok(side: f32) -> bool {
    !not_above(side, 1.0) && side.is_finite()
}

/// Map from a `size`x`size` letterboxed square (frame scaled to fit, centred, zero padding)
/// back to frame pixels.
pub fn letterbox_to_frame(w: usize, h: usize, size: usize) -> Affine {
    let k = f32_of(size) / f32_of(w.max(h).max(1));
    let pad_x = (f32_of(size) - f32_of(w) * k) / 2.0;
    let pad_y = (f32_of(size) - f32_of(h) * k) / 2.0;
    Affine { a: 1.0 / k, b: 0.0, c: 0.0, d: 1.0 / k, tx: -pad_x / k, ty: -pad_y / k }
}

/// Averages 2x2 blocks. Used before big downscales so thin fingers do not alias away.
fn halve(img: &Rgb) -> Rgb {
    let (w, h) = ((img.w / 2).max(1), (img.h / 2).max(1));
    let mut data = vec![0u8; w * h * 3];
    for y in 0..h {
        for x in 0..w {
            for c in 0..3 {
                let mut sum = 0u32;
                for (dx, dy) in [(0, 0), (1, 0), (0, 1), (1, 1)] {
                    let (sx, sy) = ((2 * x + dx).min(img.w - 1), (2 * y + dy).min(img.h - 1));
                    sum += u32::from(img.data.get((sy * img.w + sx) * 3 + c).copied().unwrap_or(0));
                }
                if let Some(o) = data.get_mut((y * w + x) * 3 + c) {
                    // At most (4 * 255 + 2) / 4 = 255, so the conversion never saturates.
                    *o = u8::try_from((sum + 2) / 4).unwrap_or(u8::MAX);
                }
            }
        }
    }
    Rgb { w, h, data }
}

/// A whole float as an `i64`. The only float-to-integer cast of the detector: a Rust `as` from a float saturates
/// and maps NaN to 0, so it cannot wrap or be undefined; the caller has already clamped the value to +-1e6.
#[expect(clippy::cast_possible_truncation, reason = "float to int saturates in Rust and the value is pre-clamped")]
fn to_i64(whole: f32) -> i64 {
    whole as i64
}

fn sample(img: &Rgb, x: f32, y: f32) -> [f32; 3] {
    // Pixel k has its centre at k + 0.5. Clamping keeps the float-to-int casts sane.
    let fx = (x - 0.5).clamp(-1e6, 1e6);
    let fy = (y - 0.5).clamp(-1e6, 1e6);
    let (x0, y0) = (fx.floor(), fy.floor());
    let (tx, ty) = (fx - x0, fy - y0);
    let (xi, yi) = (to_i64(x0), to_i64(y0));
    let px = |xx: i64, yy: i64| -> [f32; 3] {
        // A negative coordinate has no `usize`: it is outside the image, so black.
        let (Ok(xx), Ok(yy)) = (usize::try_from(xx), usize::try_from(yy)) else { return [0.0; 3] };
        if xx >= img.w || yy >= img.h {
            return [0.0; 3];
        }
        let i = (yy * img.w + xx) * 3;
        match img.data.get(i..i + 3) {
            Some(p) => [f32::from(p[0]), f32::from(p[1]), f32::from(p[2])],
            None => [0.0; 3],
        }
    };
    let (p00, p10, p01, p11) = (px(xi, yi), px(xi + 1, yi), px(xi, yi + 1), px(xi + 1, yi + 1));
    let mut out = [0.0f32; 3];
    for c in 0..3 {
        let top = p00[c] * (1.0 - tx) + p10[c] * tx;
        let bot = p01[c] * (1.0 - tx) + p11[c] * tx;
        out[c] = (top * (1.0 - ty) + bot * ty) / 255.0;
    }
    out
}

/// Bilinear warp into a `size`x`size` RGB float image (values 0..1, NHWC order without the
/// batch). `to_src` maps output pixel coordinates to source pixel coordinates. Pixels that fall
/// outside the source are black, which doubles as the letterbox padding.
pub fn warp(src: &Rgb, to_src: &Affine, size: usize) -> Vec<f32> {
    let mut a = *to_src;
    let mut halved: Option<Rgb> = None;
    // Halve while the map shrinks by 2x or more; the coordinates scale by exactly 0.5 each time.
    while a.scale() >= 2.0 {
        let cur = halved.as_ref().unwrap_or(src);
        if cur.w < 2 || cur.h < 2 {
            break;
        }
        let next = halve(cur);
        halved = Some(next);
        a = Affine { a: a.a * 0.5, b: a.b * 0.5, c: a.c * 0.5, d: a.d * 0.5, tx: a.tx * 0.5, ty: a.ty * 0.5 };
    }
    let img = halved.as_ref().unwrap_or(src);
    let mut out = Vec::with_capacity(size * size * 3);
    for y in 0..size {
        for x in 0..size {
            let (sx, sy) = a.apply(f32_of(x) + 0.5, f32_of(y) + 0.5);
            out.extend_from_slice(&sample(img, sx, sy));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn letterbox_round_trip() {
        let to_frame = letterbox_to_frame(640, 480, 192);
        let to_box = to_frame.inverse().expect("invertible");
        // 640x480 scaled by 0.3 gives 192x144, so 24 px of padding above and below.
        let (x, y) = to_box.apply(320.0, 240.0);
        assert!((x - 96.0).abs() < 1e-3 && (y - 96.0).abs() < 1e-3);
        let (bx, by) = to_box.apply(100.0, 50.0);
        let (fx, fy) = to_frame.apply(bx, by);
        assert!((fx - 100.0).abs() < 1e-3 && (fy - 50.0).abs() < 1e-3);
        assert!((to_box.apply(0.0, 0.0).1 - 24.0).abs() < 1e-3);
    }

    #[test]
    fn crop_warp_and_inverse_map_a_point_back() {
        let crop = Affine::crop((300.0, 200.0), 150.0, 0.7, 224);
        let inv = crop.inverse().expect("invertible");
        let (fx, fy) = crop.apply(37.5, 180.25);
        let (cx, cy) = inv.apply(fx, fy);
        assert!((cx - 37.5).abs() < 1e-3 && (cy - 180.25).abs() < 1e-3);
        // The crop centre lands on the requested centre.
        let (mx, my) = crop.apply(112.0, 112.0);
        assert!((mx - 300.0).abs() < 1e-3 && (my - 200.0).abs() < 1e-3);
    }

    #[test]
    fn warp_samples_a_known_pixel_and_pads_black() {
        // 64x64 image, left half white. An identity-ish warp must keep that layout.
        let mut data = vec![0u8; 64 * 64 * 3];
        for y in 0..64 {
            for x in 0..32 {
                data[(y * 64 + x) * 3..(y * 64 + x) * 3 + 3].copy_from_slice(&[255, 255, 255]);
            }
        }
        let img = Rgb { w: 64, h: 64, data };
        let id = Affine::IDENTITY;
        let out = warp(&img, &id, 64);
        assert!(out[(10 * 64 + 5) * 3] > 0.99 && out[(10 * 64 + 60) * 3] < 0.01);
        // Shifted far outside the source: all black.
        let far = Affine { tx: 1000.0, ..id };
        assert!(warp(&img, &far, 16).iter().all(|&v| v == 0.0));
    }

    #[test]
    fn a_crop_side_must_be_finite_and_above_one_pixel() {
        let up = f32::from_bits(1.0_f32.to_bits() + 1);
        let down = f32::from_bits(1.0_f32.to_bits() - 1);
        for (side, ok) in [
            (2.0, true),
            (up, true),
            (1.0, false),
            (down, false),
            (0.0, false),
            (-3.0, false),
            (f32::NAN, false),
            (f32::INFINITY, false),
            (f32::NEG_INFINITY, false),
        ] {
            assert_eq!(crop_side_ok(side), ok, "{side}");
        }
    }

    #[test]
    fn halve_rounds_the_block_mean_to_nearest() {
        // One 2x2 block, one channel value per pixel in all three channels: mean 0.5 rounds up, 0.25 down.
        let block = |v: [u8; 4]| Rgb { w: 2, h: 2, data: v.iter().flat_map(|&b| [b; 3]).collect() };
        for (px, want) in [([1, 0, 0, 0], 0), ([1, 1, 0, 0], 1), ([1, 1, 1, 0], 1), ([255; 4], 255), ([0; 4], 0)] {
            assert_eq!(halve(&block(px)).data, [want; 3], "{px:?}");
        }
    }

    #[test]
    fn sample_blends_with_black_outside_every_edge() {
        // All-white 4x3 image: a sample half a pixel outside an edge is half white, further out it is black,
        // whatever the sign or size of the coordinate.
        let img = Rgb { w: 4, h: 3, data: vec![255; 4 * 3 * 3] };
        let at = |x: f32, y: f32| sample(&img, x, y)[0];
        assert!((at(2.0, 1.5) - 1.0).abs() < 1e-6, "inside");
        for (x, y) in [(0.0, 1.5), (4.0, 1.5), (2.0, 0.0), (2.0, 3.0)] {
            assert!((at(x, y) - 0.5).abs() < 1e-6, "{x},{y}: half a pixel outside an edge");
        }
        // Not a number stays not a number (never mistaken for a pixel); infinity is far outside.
        assert!(at(f32::NAN, 1.5).is_nan() && at(2.0, f32::NAN).is_nan());
        assert!(at(f32::INFINITY, 1.5).abs() < 1e-6 && at(2.0, f32::NEG_INFINITY).abs() < 1e-6);
        for (x, y) in
            [(-1.5, 1.5), (5.5, 1.5), (2.0, -1.5), (2.0, 4.5), (-1e9, 1.5), (1e9, 1.5), (2.0, -1e9), (2.0, 1e9)]
        {
            assert!(at(x, y).abs() < 1e-6, "{x},{y}: outside is black");
        }
    }
}
