//! The one way the detector turns a count or a size into a float.

/// `n` as an `f32`, rounded to nearest (ties to even) exactly like `n as f32`. Every use is a pixel size, grid size
/// or count far below 2^24, where the conversion is exact; a value that does not fit a `u32` saturates.
///
/// The `u32` is split into two `u16` halves: each half and `65536 * high` are exact in `f32`, so the single
/// addition is the only rounding, the same one the cast would make.
pub fn f32_of<T: TryInto<u32>>(n: T) -> f32 {
    let [h0, h1, l0, l1] = n.try_into().unwrap_or(u32::MAX).to_be_bytes();
    f32::from(u16::from_be_bytes([h0, h1])) * 65_536.0 + f32::from(u16::from_be_bytes([l0, l1]))
}

#[cfg(test)]
mod tests {
    use super::f32_of;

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
