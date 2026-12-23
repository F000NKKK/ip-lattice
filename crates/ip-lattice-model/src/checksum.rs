//! Shared Internet checksum for IP and transport headers and payloads.
//!
//! The accumulator accepts an existing sum of complete 16-bit words.
//! When calling [`sum_words`] across slices, intermediate boundaries must
//! be even. Use [`Checksum`] for arbitrary segment boundaries.

/// Adds `data`, read as big-endian 16-bit words (an odd last byte padded
/// with zero), to the unfolded one's-complement accumulator `initial`.
///
/// Summing 32-bit words and folding later is equivalent to summing 16-bit
/// words, because 2^16 is congruent to 1 modulo 2^16 - 1. End-around
/// carry preserves the folded result even if the 64-bit accumulator overflows,
/// including when `initial` is close to `u64::MAX`.
pub fn sum_words(data: &[u8], initial: u64) -> u64 {
    sum_words_ordered::<false>(data, initial)
}

fn sum_words_ordered<const NATIVE: bool>(data: &[u8], initial: u64) -> u64 {
    #[inline]
    fn word<const NATIVE: bool>(word: [u8; 4]) -> u64 {
        u64::from(if NATIVE {
            u32::from_ne_bytes(word)
        } else {
            u32::from_be_bytes(word)
        })
    }

    #[inline]
    fn short<const NATIVE: bool>(word: [u8; 2]) -> u64 {
        u64::from(if NATIVE {
            u16::from_ne_bytes(word)
        } else {
            u16::from_be_bytes(word)
        })
    }

    let mut acc = initial;
    // Each batch contains at most 256 u32 words, so its independent
    // accumulator cannot overflow. Carry propagation is needed only
    // when merging a batch into the caller's arbitrary initial sum.
    let (quads, remainder) = data.as_chunks::<4>();
    let (batches, quads) = quads.as_chunks::<256>();
    for batch in batches {
        let partial: u64 = batch.iter().map(|value| word::<NATIVE>(*value)).sum();
        let (sum, carry) = acc.overflowing_add(partial);
        acc = sum + u64::from(carry);
    }
    let partial: u64 = quads.iter().map(|value| word::<NATIVE>(*value)).sum();
    let tail = match *remainder {
        [a, b, c] => short::<NATIVE>([a, b]) + short::<NATIVE>([c, 0]),
        [a, b] => short::<NATIVE>([a, b]),
        [a] => short::<NATIVE>([a, 0]),
        _ => 0,
    };
    // The remaining words and tail together fit in the bounded partial sum.
    let (sum, carry) = acc.overflowing_add(partial + tail);
    sum + u64::from(carry)
}

/// Folds an accumulator from [`sum_words`] into a 16-bit one's-complement
/// sum (not complemented).
#[inline]
pub fn fold(mut acc: u64) -> u16 {
    acc = (acc & 0xffff_ffff) + (acc >> 32);
    // Fold the remaining 33-bit value to 32 bits before the two
    // 16-bit folds. Otherwise a carry of 0x1_0000 can survive.
    acc = (acc & 0xffff_ffff) + (acc >> 32);
    acc = (acc & 0xffff) + (acc >> 16);
    acc = (acc & 0xffff) + (acc >> 16);
    acc as u16
}

/// The Internet checksum of `data` on top of the accumulator `initial`:
/// the complement of the folded sum. Over data that already carries a
/// correct checksum (and its pseudo-header in `initial`) it is zero.
pub fn checksum(data: &[u8], initial: u64) -> u16 {
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    if data.len() >= 256 {
        use hardware::{Candidate, Capability, features, select};
        let kernel = select(
            features(),
            &[
                Candidate::new(
                    Capability::AVX512F,
                    x86::checksum_avx512 as fn(&[u8], u64) -> u16,
                ),
                Candidate::new(
                    Capability::AVX2,
                    x86::checksum_avx2 as fn(&[u8], u64) -> u16,
                ),
            ],
            checksum_scalar,
        );
        return kernel(data, initial);
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
    if data.len() >= 128 && hardware::features().contains(hardware::Capability::NEON) {
        return arm::checksum_neon(data, initial);
    }
    checksum_scalar(data, initial)
}

/// Canonical CPU capabilities and cached native detection from Mem Materia.
pub mod hardware {
    pub use mem_materia_backend_native::hardware::{NativeCapabilities, features};
    pub use mem_materia_platform::hardware::{
        Candidate, Capability, CapabilityProvider, DescribedSet, select,
    };
}

#[cfg(all(target_arch = "x86_64", not(miri)))]
#[allow(unsafe_code)]
mod x86 {
    use super::{fold, sum_words_ordered};
    use core::arch::x86_64::*;

    pub(super) fn checksum_avx2(data: &[u8], initial: u64) -> u16 {
        if !super::hardware::features().contains(super::hardware::Capability::AVX2) {
            return super::checksum_scalar(data, initial);
        }
        // SAFETY: the cached native CPU/OS snapshot confirms the required feature.
        unsafe { calculate(data, initial) }
    }

    #[cfg(test)]
    pub(super) fn checksum_sse2(data: &[u8], initial: u64) -> u16 {
        // SAFETY: SSE2 is guaranteed by the x86-64 target baseline.
        unsafe { calculate_sse2(data, initial) }
    }

    #[cfg(test)]
    #[target_feature(enable = "sse2")]
    unsafe fn calculate_sse2(data: &[u8], initial: u64) -> u16 {
        let mut acc = u64::from(fold(initial).swap_bytes());
        let (blocks, tail) = data.as_chunks::<16>();
        let mask = _mm_set1_epi32(0xffff);
        for batch in blocks.chunks(256) {
            let mut lanes = _mm_setzero_si128();
            for block in batch {
                // SAFETY: block contains 16 readable bytes; alignment is not required.
                let value = unsafe { _mm_loadu_si128(block.as_ptr().cast()) };
                lanes = _mm_add_epi32(lanes, _mm_and_si128(value, mask));
                lanes = _mm_add_epi32(lanes, _mm_srli_epi32::<16>(value));
            }
            let mut sums = [0u32; 4];
            // SAFETY: sums contains 16 writable bytes.
            unsafe { _mm_storeu_si128(sums.as_mut_ptr().cast(), lanes) };
            acc += sums.into_iter().map(u64::from).sum::<u64>();
            acc = u64::from(fold(acc));
        }
        !fold(sum_words_ordered::<true>(tail, acc)).swap_bytes()
    }

    pub(super) fn checksum_avx512(data: &[u8], initial: u64) -> u16 {
        if !super::hardware::features().contains(super::hardware::Capability::AVX512F) {
            return super::checksum_scalar(data, initial);
        }
        // SAFETY: the cached native CPU/OS snapshot confirms the required feature.
        unsafe { calculate_avx512(data, initial) }
    }

    #[target_feature(enable = "avx512f")]
    unsafe fn calculate_avx512(data: &[u8], initial: u64) -> u16 {
        let mut acc = u64::from(fold(initial).swap_bytes());
        let (blocks, tail) = data.as_chunks::<64>();
        let mask = _mm512_set1_epi32(0xffff);
        for batch in blocks.chunks(256) {
            let mut lanes = _mm512_setzero_si512();
            for block in batch {
                // SAFETY: block contains exactly 64 readable bytes.
                let value = unsafe { _mm512_loadu_si512(block.as_ptr().cast()) };
                lanes = _mm512_add_epi32(lanes, _mm512_and_si512(value, mask));
                lanes = _mm512_add_epi32(lanes, _mm512_srli_epi32::<16>(value));
            }
            let mut sums = [0u32; 16];
            // SAFETY: sums contains exactly 64 writable bytes.
            unsafe { _mm512_storeu_si512(sums.as_mut_ptr().cast(), lanes) };
            acc += sums.into_iter().map(u64::from).sum::<u64>();
            acc = u64::from(fold(acc));
        }
        !fold(sum_words_ordered::<true>(tail, acc)).swap_bytes()
    }

    #[target_feature(enable = "avx2")]
    unsafe fn calculate(data: &[u8], initial: u64) -> u16 {
        let mut acc = u64::from(fold(initial).swap_bytes());
        let (blocks, tail) = data.as_chunks::<32>();
        let mask = _mm256_set1_epi32(0xffff);
        // Each batch accumulates at most 512 unsigned 16-bit words per lane.
        for batch in blocks.chunks(256) {
            let mut lanes = _mm256_setzero_si256();
            for block in batch {
                // SAFETY: block contains exactly 32 readable bytes; loadu
                // imposes no alignment requirement.
                let value = unsafe { _mm256_loadu_si256(block.as_ptr().cast()) };
                lanes = _mm256_add_epi32(lanes, _mm256_and_si256(value, mask));
                lanes = _mm256_add_epi32(lanes, _mm256_srli_epi32::<16>(value));
            }
            let mut sums = [0u32; 8];
            // SAFETY: sums provides exactly 32 writable bytes.
            unsafe { _mm256_storeu_si256(sums.as_mut_ptr().cast(), lanes) };
            acc += sums.into_iter().map(u64::from).sum::<u64>();
            acc = u64::from(fold(acc));
        }
        !fold(sum_words_ordered::<true>(tail, acc)).swap_bytes()
    }
}

#[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
#[allow(unsafe_code)]
mod arm {
    use super::{fold, sum_words_ordered};
    use core::arch::aarch64::*;

    pub(super) fn checksum_neon(data: &[u8], initial: u64) -> u16 {
        if !super::hardware::features().contains(super::hardware::Capability::NEON) {
            return super::checksum_scalar(data, initial);
        }
        // SAFETY: the cached native CPU/OS snapshot confirms the required feature.
        unsafe { calculate(data, initial) }
    }

    #[target_feature(enable = "neon")]
    unsafe fn calculate(data: &[u8], initial: u64) -> u16 {
        let mut acc = u64::from(fold(initial).swap_bytes());
        let (blocks, tail) = data.as_chunks::<16>();
        for batch in blocks.chunks(256) {
            let mut lanes = vdupq_n_u32(0);
            for block in batch {
                // SAFETY: block contains 16 readable bytes; no alignment required.
                let bytes = unsafe { vld1q_u8(block.as_ptr()) };
                lanes = vpadalq_u16(lanes, vreinterpretq_u16_u8(bytes));
            }
            acc += u64::from(vaddvq_u32(lanes));
            acc = u64::from(fold(acc));
        }
        !fold(sum_words_ordered::<true>(tail, acc)).swap_bytes()
    }
}

/// Portable checksum reference, independent of runtime SIMD dispatch.
pub fn checksum_scalar(data: &[u8], initial: u64) -> u16 {
    if cfg!(target_endian = "little") && data.len() >= 128 {
        // Swapping each 16-bit word before addition is equivalent to
        // swapping the folded result. Native loads avoid a byte shuffle
        // per word; only the initial folded sum and final result are swapped.
        let initial = u64::from(fold(initial).swap_bytes());
        !fold(sum_words_ordered::<true>(data, initial)).swap_bytes()
    } else {
        !fold(sum_words(data, initial))
    }
}

/// Incremental Internet checksum over arbitrarily split byte slices.
///
/// Retains at most one pending byte between updates. No allocation or
/// concatenation is required, and empty updates preserve the pending byte.
#[derive(Debug, Clone, Copy, Default)]
pub struct Checksum {
    sum: u64,
    pending: Option<u8>,
}

impl Checksum {
    /// Starts with an unfolded sum of complete 16-bit words.
    pub const fn new(initial: u64) -> Self {
        Self {
            sum: initial,
            pending: None,
        }
    }

    /// Adds the next contiguous logical segment.
    ///
    /// Segments must arrive in wire order. An odd trailing byte is retained
    /// until the next nonempty segment; calling `finish` does not discard it.
    pub fn update(&mut self, mut bytes: &[u8]) {
        if let Some(high) = self.pending {
            let Some((&low, rest)) = bytes.split_first() else {
                return;
            };
            let word = u64::from(u16::from_be_bytes([high, low]));
            let (sum, carry) = self.sum.overflowing_add(word);
            self.sum = sum + u64::from(carry);
            self.pending = None;
            bytes = rest;
        }
        let even = bytes.len() & !1;
        if !cfg!(miri)
            && ((cfg!(target_arch = "x86_64") && even >= 256)
                || (cfg!(all(target_arch = "aarch64", target_endian = "little")) && even >= 128))
        {
            self.sum = u64::from(!checksum(&bytes[..even], self.sum));
        } else if even != 0 {
            self.sum = sum_words(&bytes[..even], self.sum);
        }
        self.pending = bytes.get(even).copied();
    }

    /// Adds borrowed segments in logical order without concatenating them.
    ///
    /// ```
    /// use ip_lattice_model::checksum::{Checksum, checksum};
    ///
    /// let header = [1, 2, 3];
    /// let payload = [4, 5, 6, 7];
    /// let mut stream = Checksum::new(0);
    /// stream.update_segments([header.as_slice(), payload.as_slice()]);
    /// assert_eq!(stream.finish(), checksum(&[1, 2, 3, 4, 5, 6, 7], 0));
    /// ```
    pub fn update_segments<'a>(&mut self, segments: impl IntoIterator<Item = &'a [u8]>) {
        for segment in segments {
            self.update(segment);
        }
    }

    /// Returns the checksum without consuming or modifying the accumulator.
    /// A final odd byte is padded with zero only for this calculation.
    pub fn finish(&self) -> u16 {
        match self.pending {
            Some(high) => checksum(&[high], self.sum),
            None => !fold(self.sum),
        }
    }
}

/// Updates a valid Internet checksum after replacing one aligned 16-bit word.
/// Implements RFC 1624 equation 3, including the negative-zero boundary.
/// The caller must supply the original word and a valid original checksum.
#[inline]
pub fn replace_word(checksum: u16, old: u16, new: u16) -> u16 {
    let sum = u32::from(!checksum) + u32::from(!old) + u32::from(new);
    let sum = (sum & 0xffff) + (sum >> 16);
    !((sum & 0xffff) + (sum >> 16)) as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(all(
        not(miri),
        any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_endian = "little")
        )
    ))]
    #[test]
    fn every_supported_kernel_matches_portable_reference() {
        use hardware::{Capability, features};
        let available = features();
        type Kernel = fn(&[u8], u64) -> u16;
        #[cfg(target_arch = "x86_64")]
        let kernels: &[(Capability, Kernel)] = &[
            (Capability::SSE2, x86::checksum_sse2),
            (Capability::AVX2, x86::checksum_avx2),
            (Capability::AVX512F, x86::checksum_avx512),
        ];
        #[cfg(target_arch = "aarch64")]
        let kernels: &[(Capability, Kernel)] = &[(Capability::NEON, arm::checksum_neon)];

        let mut data = vec![0; 65599];
        let mut state = 0x1234_5678u32;
        for pattern in 0..4 {
            for byte in &mut data {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                *byte = match pattern {
                    0 => 0,
                    1 => 0xff,
                    2 => state as u8,
                    _ => 0x80,
                };
            }
            for &(required, kernel) in kernels {
                if !available.contains(required) {
                    continue;
                }
                for offset in [0, 1, 15, 31, 63] {
                    for length in [
                        0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 4095, 4096, 4097,
                        8191, 8192, 8193, 16383, 16384, 16385, 65535,
                    ] {
                        let bytes = &data[offset..offset + length];
                        for initial in [0, 1, 0xffff, u64::MAX - 1, u64::MAX] {
                            assert_eq!(
                                kernel(bytes, initial),
                                checksum_scalar(bytes, initial),
                                "{required:?}, pattern={pattern}, offset={offset}, length={length}, initial={initial}"
                            );
                        }
                    }
                }
            }
        }
    }

    // Run explicitly in release mode with --ignored --nocapture.
    #[cfg(all(
        not(miri),
        any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_endian = "little")
        )
    ))]
    #[test]
    #[ignore = "manual release-mode performance measurement"]
    fn benchmark_checksum_kernels() {
        use hardware::{Capability, features};
        use std::{hint::black_box, time::Instant};

        type Kernel = fn(&[u8], u64) -> u16;
        let mut kernels: Vec<(&str, Kernel)> =
            vec![("portable", checksum_scalar), ("dispatch", checksum)];
        let available = features();
        #[cfg(target_arch = "x86_64")]
        for (required, name, kernel) in [
            (Capability::SSE2, "sse2", x86::checksum_sse2 as Kernel),
            (Capability::AVX2, "avx2", x86::checksum_avx2 as Kernel),
            (
                Capability::AVX512F,
                "avx512f",
                x86::checksum_avx512 as Kernel,
            ),
        ] {
            if available.contains(required) {
                kernels.push((name, kernel));
            }
        }
        #[cfg(target_arch = "aarch64")]
        if available.contains(Capability::NEON) {
            kernels.push(("neon", arm::checksum_neon));
        }

        let data: Vec<u8> = (0..65599).map(|i| (i * 37 + 11) as u8).collect();
        println!("capabilities={available:?}");
        println!("length,offset,kernel,ns_per_packet,gbps");
        for length in [20, 40, 64, 127, 128, 256, 512, 1500, 9000, 65535] {
            for offset in [0, 1, 31] {
                let bytes = &data[offset..offset + length];
                let iterations = (16_777_216 / length).clamp(256, 250_000);
                let mut samples = vec![[0.0; 7]; kernels.len()];
                for &(_, kernel) in &kernels {
                    assert_eq!(kernel(bytes, 0x1234), checksum_scalar(bytes, 0x1234));
                    for _ in 0..1024 {
                        black_box(kernel(black_box(bytes), black_box(0x1234)));
                    }
                }
                for (round, _) in [(); 7].iter().enumerate() {
                    for index in 0..kernels.len() {
                        let index = (index + round) % kernels.len();
                        let (_, kernel) = kernels[index];
                        let start = Instant::now();
                        for _ in 0..iterations {
                            black_box(kernel(black_box(bytes), black_box(0x1234)));
                        }
                        samples[index][round] =
                            start.elapsed().as_secs_f64() * 1e9 / iterations as f64;
                    }
                }
                for ((name, _), timings) in kernels.iter().zip(&mut samples) {
                    timings.sort_by(f64::total_cmp);
                    let ns = timings[3];
                    println!(
                        "{length},{offset},{name},{ns:.3},{:.3}",
                        length as f64 * 8.0 / ns
                    );
                }
            }
        }
    }

    #[cfg(not(miri))]
    #[test]
    #[ignore = "manual release-mode parallel performance measurement"]
    fn benchmark_checksum_parallel() {
        use std::{hint::black_box, sync::Barrier, thread, time::Instant};

        type Kernel = fn(&[u8], u64) -> u16;
        let kernels: [(&str, Kernel); 2] = [("portable", checksum_scalar), ("dispatch", checksum)];
        let available = thread::available_parallelism().map_or(1, |n| n.get());
        println!("available_workers={available}");
        println!("length,workers,kernel,gbps");
        for length in [64, 512, 1500, 9000, 65535] {
            for workers in [1, 2, 4, 8, 16] {
                if workers > available {
                    continue;
                }
                let iterations = (32_000_000usize / length).clamp(512, 250_000);
                let mut samples = [[0.0f64; 7]; 2];
                for (round, _) in [(); 7].iter().enumerate() {
                    for index in 0..2 {
                        let index = (index + round) % 2;
                        let (_, kernel) = kernels[index];
                        let ready = Barrier::new(workers + 1);
                        let start_gate = Barrier::new(workers + 1);
                        let done = Barrier::new(workers + 1);
                        let elapsed = thread::scope(|scope| {
                            for worker in 0..workers {
                                let (ready, start_gate, done) = (&ready, &start_gate, &done);
                                scope.spawn(move || {
                                    let data: Vec<u8> =
                                        (0..length).map(|i| (i * 37 + worker * 11) as u8).collect();
                                    assert_eq!(kernel(&data, 0), checksum_scalar(&data, 0));
                                    for _ in 0..128 {
                                        black_box(kernel(black_box(&data), 0));
                                    }
                                    ready.wait();
                                    start_gate.wait();
                                    for _ in 0..iterations {
                                        black_box(kernel(black_box(&data), black_box(0)));
                                    }
                                    done.wait();
                                });
                            }
                            ready.wait();
                            let start = Instant::now();
                            start_gate.wait();
                            done.wait();
                            start.elapsed().as_secs_f64()
                        });
                        samples[index][round] =
                            (workers * iterations * length) as f64 * 8e-9 / elapsed;
                    }
                }
                for ((name, _), timings) in kernels.iter().zip(&mut samples) {
                    timings.sort_by(f64::total_cmp);
                    println!("{length},{workers},{name},{:.3}", timings[3]);
                }
            }
        }
    }

    #[test]
    fn scalar_reference_matches_dispatch_across_alignment_and_lengths() {
        let mut data = [0; 4128];
        for (index, byte) in data.iter_mut().enumerate() {
            *byte = (index * 37 + 11) as u8;
        }
        for offset in 0..32 {
            for length in [0, 1, 15, 16, 31, 32, 63, 64, 127, 128, 129, 1500, 4096] {
                let bytes = &data[offset..offset + length];
                for initial in [0, 1, 0xffff, u64::MAX - 1, u64::MAX] {
                    assert_eq!(checksum(bytes, initial), checksum_scalar(bytes, initial));
                }
            }
        }
    }

    #[test]
    fn dispatch_matches_scalar_for_saturated_vectors_and_long_packets() {
        let mut data = [0xff; 65568];
        for pattern in [0, 1, 2, 3] {
            for (index, byte) in data.iter_mut().enumerate() {
                *byte = match pattern {
                    0 => 0xff,
                    1 => 0,
                    2 => {
                        if index % 2 == 0 {
                            0xff
                        } else {
                            0
                        }
                    }
                    _ => {
                        if index % 2 == 0 {
                            0
                        } else {
                            0xff
                        }
                    }
                };
            }
            for offset in [0, 1, 15, 31, 63] {
                for length in [127, 128, 129, 255, 256, 257, 4095, 4096, 4097, 65505] {
                    let bytes = &data[offset..offset + length];
                    for initial in [0, 1, 0xffff, u64::MAX - 1, u64::MAX] {
                        assert_eq!(checksum(bytes, initial), checksum_scalar(bytes, initial));
                    }
                }
            }
        }
    }

    #[test]
    fn streaming_checksum_preserves_zero_and_mixed_byte_order() {
        let mut data = [0; 2051];
        for pattern in [0, 1, 2] {
            for (index, byte) in data.iter_mut().enumerate() {
                *byte = match pattern {
                    0 => 0,
                    1 => (index * 37 + 11) as u8,
                    _ => {
                        if index % 2 == 0 {
                            0xff
                        } else {
                            0
                        }
                    }
                };
            }
            for initial in [0, 0xffff, u64::MAX - 1, u64::MAX] {
                for split in [0, 1, 127, 128, 129, 255, 256, 1023, 1024, 2051] {
                    let mut stream = Checksum::new(initial);
                    stream.update(&data[..split]);
                    assert_eq!(stream.finish(), checksum(&data[..split], initial));
                    stream.update(&[]);
                    stream.update(&data[split..]);
                    assert_eq!(stream.finish(), checksum(&data, initial));
                }
            }
        }
    }

    #[test]
    fn streaming_checksum_matches_large_segments() {
        let data = [0xff; 2051];
        for initial in [0, 1, u64::MAX - 1, u64::MAX] {
            for size in [63, 64, 127, 128, 129, 255, 256, 511, 512, 1023, 1024] {
                let mut stream = Checksum::new(initial);
                for chunk in data.chunks(size) {
                    stream.update(chunk);
                }
                assert_eq!(stream.finish(), checksum(&data, initial));
            }
        }
    }

    #[test]
    fn streaming_checksum_accepts_disjoint_storage() {
        let first = [1, 2, 3];
        let second = [4, 5];
        let third = [6, 7, 8, 9];
        let mut stream = Checksum::new(u64::MAX);
        stream.update_segments([first.as_slice(), &[], &second, &third]);
        assert_eq!(
            stream.finish(),
            checksum(&[1, 2, 3, 4, 5, 6, 7, 8, 9], u64::MAX)
        );
    }

    #[test]
    #[ignore = "manual release-mode performance measurement"]
    fn benchmark_scatter_checksum() {
        use std::{hint::black_box, time::Instant};

        let data: Vec<u8> = (0..9000).map(|i| (i * 37 + 11) as u8).collect();
        println!("bytes,segment_bytes,segments,ns_per_packet,gbps");
        for length in [64, 512, 1500, 9000] {
            let bytes = &data[..length];
            for chunk in [7, 32, 63, 128, 256, 512, 1500, 9000] {
                let mut stream = Checksum::new(0);
                stream.update_segments(bytes.chunks(chunk));
                assert_eq!(stream.finish(), checksum_scalar(bytes, 0));
                let iterations = (16_777_216 / length).clamp(256, 250_000);
                let mut samples = [0.0; 5];
                for sample in &mut samples {
                    let start = Instant::now();
                    for _ in 0..iterations {
                        let mut stream = Checksum::new(0);
                        stream.update_segments(black_box(bytes).chunks(chunk));
                        black_box(stream.finish());
                    }
                    *sample = start.elapsed().as_secs_f64() * 1e9 / iterations as f64;
                }
                samples.sort_by(f64::total_cmp);
                let ns = samples[2];
                println!(
                    "{length},{chunk},{},{ns:.3},{:.3}",
                    length.div_ceil(chunk),
                    length as f64 * 8.0 / ns
                );
            }
        }
    }

    #[test]
    fn streaming_checksum_matches_dispatch_boundaries() {
        let data: Vec<u8> = (0..1025).map(|i| (i * 37 + 11) as u8).collect();
        for initial in [0, u64::MAX - 1, u64::MAX] {
            for length in [127, 128, 129, 255, 256, 257, 511, 512, 513, 1025] {
                let bytes = &data[..length];
                for split in [0, 1, 63, 64, 127, 128, 255, 256, length] {
                    if split > length {
                        continue;
                    }
                    let mut stream = Checksum::new(initial);
                    stream.update_segments([&bytes[..split], &[], &bytes[split..]]);
                    assert_eq!(stream.finish(), checksum_scalar(bytes, initial));
                }
            }
        }
    }

    #[test]
    fn streaming_checksum_matches_every_split() {
        let data = [0xff, 1, 0, 0x80, 0x42, 0xff, 0, 7, 9];
        for initial in [0, 1, u64::MAX - 1, u64::MAX] {
            for length in 0..=data.len() {
                let bytes = &data[..length];
                for first in 0..=length {
                    for second in first..=length {
                        let mut stream = Checksum::new(initial);
                        stream.update(&bytes[..first]);
                        assert_eq!(stream.finish(), checksum(&bytes[..first], initial));
                        stream.update(&[]);
                        stream.update(&bytes[first..second]);
                        stream.update(&bytes[second..]);
                        assert_eq!(stream.finish(), checksum(bytes, initial));
                    }
                }
            }
        }
    }

    #[test]
    fn end_around_carry_preserves_checksum_for_large_initial_sums() {
        assert_eq!(checksum(&[0, 1], u64::MAX), 0xfffe);
        assert_eq!(checksum(&[0, 0, 0, 1], u64::MAX), 0xfffe);
        assert_eq!(checksum(&[0xff; 7], u64::MAX), 0x00ff);

        let data = [0xff, 0xfe, 0xff, 0xfd, 0x12, 0x34, 0x56, 0x78];
        for initial in [0, 1, u64::MAX - 0xffff, u64::MAX - 1, u64::MAX] {
            for length in 0..=data.len() {
                let bytes = &data[..length];
                // Independent 16-bit fold after every word; never overflows.
                let mut reference = fold(initial);
                for word in bytes.chunks(2) {
                    let value = u16::from_be_bytes([word[0], *word.get(1).unwrap_or(&0)]);
                    let sum = u32::from(reference) + u32::from(value);
                    reference = ((sum & 0xffff) + (sum >> 16)) as u16;
                }
                assert_eq!(checksum(bytes, initial), !reference);
                for boundary in (0..=length).step_by(2) {
                    let partial = sum_words(&bytes[..boundary], initial);
                    assert_eq!(checksum(&bytes[boundary..], partial), !reference);
                }
            }
        }
    }

    #[test]
    fn fixed_fold_matches_iterative_reference() {
        let mut state = 0x1234_5678_9abc_def0u64;
        for value in [
            0,
            1,
            0xffff,
            0x1_0000,
            0xffff_ffff_0001_0000,
            u64::MAX - 1,
            u64::MAX,
        ]
        .into_iter()
        .chain((0..100_000).map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        })) {
            let mut reference = value;
            while reference > 0xffff {
                reference = (reference & 0xffff) + (reference >> 16);
            }
            assert_eq!(u64::from(fold(value)), reference);
        }
    }

    #[test]
    fn batched_sum_matches_word_reference() {
        let data = [0xff; 4099];
        for length in [
            0, 1, 2, 3, 20, 40, 64, 1023, 1024, 1025, 2047, 2048, 2049, 4099,
        ] {
            for initial in [0, 1, u64::MAX - 1, u64::MAX] {
                let mut reference = u64::from(fold(initial));
                for word in data[..length].chunks(2) {
                    reference +=
                        u64::from(u16::from_be_bytes([word[0], *word.get(1).unwrap_or(&0)]));
                }
                assert_eq!(checksum(&data[..length], initial), !fold(reference));
            }
        }
    }

    #[test]
    fn checksum_matches_reference_at_unaligned_frame_offsets() {
        let mut data = [0u8; 9050];
        let mut state = 0x1234_5678u32;
        for byte in &mut data {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            *byte = state as u8;
        }
        for offset in 0..32 {
            for length in [
                0, 1, 7, 8, 9, 63, 64, 65, 127, 128, 129, 1023, 1024, 1025, 1514, 9000, 9014,
            ] {
                let bytes = &data[offset..offset + length];
                for initial in [0, 1, u64::MAX - 1, u64::MAX] {
                    let mut reference = initial;
                    while reference > 0xffff {
                        reference = (reference & 0xffff) + (reference >> 16);
                    }
                    for word in bytes.chunks(2) {
                        reference +=
                            u64::from(u16::from_be_bytes([word[0], *word.get(1).unwrap_or(&0)]));
                        reference = (reference & 0xffff) + (reference >> 16);
                    }
                    assert_eq!(checksum(bytes, initial), !(reference as u16));
                }
            }
        }
    }

    #[test]
    fn incremental_update_matches_full_checksum() {
        assert_eq!(replace_word(0xdd2f, 0x5555, 0x3285), 0);
        let mut bytes = [0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0];
        let original = checksum(&bytes, 0);
        let old = u16::from_be_bytes([bytes[8], bytes[9]]);
        for new in 0..=u16::MAX {
            bytes[8..10].copy_from_slice(&new.to_be_bytes());
            assert_eq!(replace_word(original, old, new), checksum(&bytes, 0));
        }
    }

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
