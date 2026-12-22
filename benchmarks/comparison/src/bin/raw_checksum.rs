//! Raw Internet checksum comparison, excluding parsing and pseudo-headers.
#![forbid(unsafe_code)]

use ip_lattice_model::checksum::{checksum, checksum_scalar};
use std::{hint::black_box, time::Instant};

type Kernel = fn(&[u8]) -> u16;

fn lattice(data: &[u8]) -> u16 {
    checksum(data, 0)
}

fn portable(data: &[u8]) -> u16 {
    checksum_scalar(data, 0)
}

fn pnet(data: &[u8]) -> u16 {
    // pnet defines an empty input as zero; the Internet checksum is !0.
    if data.is_empty() {
        return u16::MAX;
    }
    pnet_packet::util::checksum(data, data.len() / 2 + 1)
}

const KERNELS: [(&str, Kernel); 3] = [
    ("lattice", lattice),
    ("portable", portable),
    ("pnet", pnet),
];

fn verify(data: &[u8]) {
    let expected = portable(data);
    for (name, kernel) in KERNELS {
        assert_eq!(kernel(data), expected, "{name}, length={}", data.len());
    }
}

fn main() {
    println!("bytes,offset,kernel,ns_per_packet,gbps");
    let data: Vec<u8> = (0..65599).map(|i| (i * 37 + 11) as u8).collect();
    for length in [20, 40, 64, 127, 128, 512, 1500, 9000, 65535] {
        for offset in [0, 1, 31] {
            let bytes = &data[offset..offset + length];
            verify(bytes);
            let iterations = (16_777_216 / length).clamp(256, 250_000);
            let mut samples = [[0.0; 6]; 3];
            for (round, order) in [[0, 1, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0], [1, 0, 2], [0, 2, 1]].into_iter().enumerate() {
                for index in order {
                    let (_, kernel) = KERNELS[index];
                    for _ in 0..1024 {
                        black_box(kernel(black_box(bytes)));
                    }
                    let start = Instant::now();
                    for _ in 0..iterations {
                        black_box(kernel(black_box(bytes)));
                    }
                    samples[index][round] =
                        start.elapsed().as_secs_f64() * 1e9 / iterations as f64;
                }
            }
            for ((name, _), timings) in KERNELS.iter().zip(&mut samples) {
                timings.sort_by(f64::total_cmp);
                let ns = (timings[2] + timings[3]) / 2.0;
                println!("{length},{offset},{name},{ns:.3},{:.3}", length as f64 * 8.0 / ns);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equivalent_checksums_on_even_odd_and_saturated_data() {
        for pattern in [0, 0xff, 0x80, 0x55] {
            let data = vec![pattern; 65599];
            for offset in [0, 1, 31] {
                for length in [0, 1, 2, 3, 63, 64, 65, 127, 128, 129, 1500, 9000, 65535] {
                    verify(&data[offset..offset + length]);
                }
            }
        }
    }
}
