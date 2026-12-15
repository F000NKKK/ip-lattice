//! Shared Internet checksum for IP and transport headers and payloads.
//!
//! The accumulator accepts an existing sum of complete 16-bit words.
//! When calling across slices, intermediate boundaries must be even;
//! pad an odd byte only at the end of the logical checksum region.

/// Adds `data`, read as big-endian 16-bit words (an odd last byte padded
/// with zero), to the unfolded one's-complement accumulator `initial`.
///
/// Summing 32-bit words and folding later is equivalent to summing 16-bit
/// words, because 2^16 is congruent to 1 modulo 2^16 - 1. The accumulator
/// cannot wrap for any slice shorter than 2^34 bytes.
pub fn sum_words(data: &[u8], initial: u64) -> u64 {
    let mut acc = initial;
    let (quads, remainder) = data.as_chunks::<4>();
    for quad in quads {
        acc = acc.wrapping_add(u64::from(u32::from_be_bytes(*quad)));
    }
    let tail = match *remainder {
        [a, b, c] => u64::from(u16::from_be_bytes([a, b])) + u64::from(u16::from_be_bytes([c, 0])),
        [a, b] => u64::from(u16::from_be_bytes([a, b])),
        [a] => u64::from(u16::from_be_bytes([a, 0])),
        _ => 0,
    };
    acc.wrapping_add(tail)
}

/// Folds an accumulator from [`sum_words`] into a 16-bit one's-complement
/// sum (not complemented).
pub fn fold(mut acc: u64) -> u16 {
    while acc > 0xffff {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    u16::try_from(acc).unwrap_or(u16::MAX)
}

/// The Internet checksum of `data` on top of the accumulator `initial`:
/// the complement of the folded sum. Over data that already carries a
/// correct checksum (and its pseudo-header in `initial`) it is zero.
pub fn checksum(data: &[u8], initial: u64) -> u16 {
    !fold(sum_words(data, initial))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_ipv4_header_and_even_segment_boundaries() {
        let mut header = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        assert_eq!(checksum(&header, 0), 0xb861);
        assert_eq!(checksum(&header[12..], sum_words(&header[..12], 0)), 0xb861);
        header[10..12].copy_from_slice(&0xb861u16.to_be_bytes());
        assert_eq!(checksum(&header, 0), 0);
        assert_eq!(checksum(&[0x12, 0x34, 0x56], 0), 0x97cb);
        assert_eq!(checksum(&[], 0), 0xffff);
        assert_eq!(fold(u64::MAX), 0xffff);
    }
}
