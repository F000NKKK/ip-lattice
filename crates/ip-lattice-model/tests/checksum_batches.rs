use ip_lattice_model::checksum::{checksum, sum_words};

fn reference(bytes: &[u8], initial: u64) -> u16 {
    // Fold in base 2^16 independently of the production batching strategy.
    let mut sum = [0, 16, 32, 48]
        .into_iter()
        .map(|shift| (initial >> shift) & 0xffff)
        .sum::<u64>();
    for pair in bytes.chunks(2) {
        sum += u64::from(u16::from_be_bytes([
            pair[0],
            pair.get(1).copied().unwrap_or(0),
        ]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[test]
fn packet_checksum_matches_reference_across_batch_and_slice_boundaries() {
    let mut state = 0xcafe_1234u32;
    let bytes: Vec<_> = (0..4098)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            state.to_be_bytes()[0]
        })
        .collect();
    for offset in 0..4 {
        for length in [
            0, 1, 2, 3, 4, 63, 64, 65, 1022, 1023, 1024, 1025, 1026, 2047, 2048, 2049, 4095,
        ] {
            let input = &bytes[offset..offset + length];
            for initial in [0, 0xffff, u64::MAX - 0xffff, u64::MAX - 1, u64::MAX] {
                let expected = reference(input, initial);
                assert_eq!(
                    checksum(input, initial),
                    expected,
                    "{offset}/{length}/{initial}"
                );
                for split in [0, 2, 62, 1022, 1024, 1026, 2048] {
                    if split <= length {
                        let (prefix, suffix) = input.split_at(split);
                        assert_eq!(checksum(suffix, sum_words(prefix, initial)), expected);
                    }
                }
            }
        }
    }
}
