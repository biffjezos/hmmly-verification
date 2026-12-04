//! The detector's two numeric rules: how a count becomes a float, and how a score is compared with its threshold.

/// `n` as an `f32`, rounded to nearest (ties to even) exactly like `n as f32`. Every use is a pixel size, grid size
/// or count far below 2^24, where the conversion is exact. Unsigned only: anything that does not fit a `u32`
/// (a negative number included) saturates to `u32::MAX`.
///
/// The `u32` is split into two `u16` halves: each half and `65536 * high` are exact in `f32`, so the single
/// addition is the only rounding, the same one the cast would make.
pub fn f32_of<T: TryInto<u32>>(n: T) -> f32 {
    let [h0, h1, l0, l1] = n.try_into().unwrap_or(u32::MAX).to_be_bytes();
    f32::from(u16::from_be_bytes([h0, h1])) * 65_536.0 + f32::from(u16::from_be_bytes([l0, l1]))
}

/// `!(x > threshold)`: true when `x` is not above `threshold`, and **true for NaN**, so a NaN score is rejected
/// (fails closed). Never rewrite it as `x <= threshold`: that is false for NaN and would let it pass.
#[expect(clippy::neg_cmp_op_on_partial_ord, reason = "NaN must fail closed: `x <= t` would let NaN pass")]
pub fn not_above(x: f32, threshold: f32) -> bool {
    !(x > threshold)
}

/// `!(x >= threshold)`: true when `x` is below `threshold`, and **true for NaN**, so a NaN score is rejected
/// (fails closed). Never rewrite it as `x < threshold`: that is false for NaN and would let it pass.
#[expect(clippy::neg_cmp_op_on_partial_ord, reason = "NaN must fail closed: `x < t` would let NaN pass")]
pub fn not_at_least(x: f32, threshold: f32) -> bool {
    !(x >= threshold)
}

#[cfg(test)]
mod tests {
    use super::{f32_of, not_above, not_at_least};

    #[test]
    fn nan_and_anything_not_above_the_threshold_is_rejected() {
        let t = 0.5_f32;
        let up = f32::from_bits(t.to_bits() + 1);
        let down = f32::from_bits(t.to_bits() - 1);
        // (x, not_above, not_at_least)
        for (x, above, at_least) in [
            (f32::NAN, true, true),
            (f32::NEG_INFINITY, true, true),
            (down, true, true),
            (t, true, false),
            (up, false, false),
            (f32::INFINITY, false, false),
        ] {
            assert_eq!(not_above(x, t), above, "not_above({x})");
            assert_eq!(not_at_least(x, t), at_least, "not_at_least({x})");
        }
        // A NaN threshold rejects everything too.
        assert!(not_above(1.0, f32::NAN) && not_at_least(1.0, f32::NAN));
    }

    /// Bit pattern, so the checks are exact (no float comparison).
    fn bits(x: f32) -> u32 {
        x.to_bits()
    }

    #[test]
    fn exact_below_2_pow_24_and_rounded_to_nearest_even_above() {
        for n in [0_u32, 1, 255, 2048, 65_535, 65_536, 1_100_000, 16_777_215, 16_777_216] {
            assert_eq!(f32_of(n).to_string(), n.to_string(), "{n} is exact");
        }
        // Above 2^24 the spacing is 2: odd values are ties and go to the even neighbour.
        assert_eq!(bits(f32_of(16_777_217_u32)), bits(16_777_216.0), "tie to even (down)");
        assert_eq!(bits(f32_of(16_777_219_u32)), bits(16_777_220.0), "tie to even (up)");
        assert_eq!(bits(f32_of(u32::MAX)), bits(4_294_967_296.0), "rounds up to 2^32");
        // A gray-thumbnail-sized sum (2.8e8 < 2^29: spacing 32, so 285_212_688 is a tie between ...672 and ...704).
        assert_eq!(bits(f32_of(285_212_688_u32)), bits(285_212_672.0), "tie to even (down)");
        assert_eq!(bits(f32_of(285_212_720_u32)), bits(285_212_736.0), "tie to even (up)");
    }

    #[test]
    fn the_two_halves_are_put_back_in_the_right_places() {
        // Values around the u16 boundary and with both halves set: a swapped, shifted or dropped half changes them.
        for (n, want) in [
            (65_535_u32, 65_535.0),
            (65_536, 65_536.0),
            (65_537, 65_537.0),
            (131_071, 131_071.0),
            (0x0001_0002, 65_538.0),
            (0x0100_0001, 16_777_216.0),
            (0x00AB_CDEF, 11_259_375.0),
            (16_777_218, 16_777_218.0),
        ] {
            assert_eq!(bits(f32_of(n)), bits(want), "{n}");
        }
    }

    #[test]
    fn other_integer_types_convert_and_saturate() {
        assert_eq!(bits(f32_of(7_usize)), bits(7.0));
        assert_eq!(bits(f32_of(7_u64)), bits(7.0));
        assert_eq!(bits(f32_of(u64::MAX)), bits(4_294_967_296.0), "too big for u32 saturates, never wraps");
        assert_eq!(bits(f32_of(usize::MAX)), bits(4_294_967_296.0));
    }
}
