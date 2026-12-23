//! Compares borrowed base-IP decoding on valid packets with and without trailing padding in memory.
//! Base decoding excludes options, extensions, fragmentation and transport decoding.
//! A separate IPv4 checksum benchmark includes options and verification.
//! The adapters return the same fields and bound payloads to their declared lengths.
//! This is not a malformed-input comparison: parser failure contracts differ.
//!
//! Run: cargo run --release --locked --manifest-path benchmarks/comparison/Cargo.toml

#![forbid(unsafe_code)]

use etherparse::{Ipv4HeaderSlice, Ipv6HeaderSlice};
use ip_lattice_ipv4::Ipv4PacketRef;
use ip_lattice_ipv6::Ipv6PacketRef;
use pnet_packet::{ipv4::Ipv4Packet, ipv6::Ipv6Packet};
use std::hint::black_box;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Instant;

type Fields<'a, A> = (A, A, u8, &'a [u8]);
type Parser<A> = for<'a> fn(&'a [u8]) -> Fields<'a, A>;

#[inline]
fn lattice4(bytes: &[u8]) -> Fields<'_, Ipv4Addr> {
    let packet = Ipv4PacketRef::parse(bytes).unwrap();
    (
        packet.source().octets().into(),
        packet.destination().octets().into(),
        packet.protocol(),
        packet.payload(),
    )
}

#[inline]
fn ether4(bytes: &[u8]) -> Fields<'_, Ipv4Addr> {
    let header = Ipv4HeaderSlice::from_slice(bytes).unwrap();
    (
        header.source_addr(),
        header.destination_addr(),
        header.protocol().0,
        &bytes[header.slice().len()..usize::from(header.total_len())],
    )
}

#[inline]
fn pnet4(bytes: &[u8]) -> Fields<'_, Ipv4Addr> {
    let packet = Ipv4Packet::new(bytes).unwrap();
    assert_eq!(packet.get_version(), 4);
    let header_len = usize::from(packet.get_header_length()) * 4;
    assert!(header_len >= 20);
    (
        packet.get_source(),
        packet.get_destination(),
        packet.get_next_level_protocol().0,
        &bytes[header_len..usize::from(packet.get_total_length())],
    )
}

#[inline]
fn lattice6(bytes: &[u8]) -> Fields<'_, Ipv6Addr> {
    let packet = Ipv6PacketRef::parse(bytes).unwrap();
    (
        packet.source().into(),
        packet.destination().into(),
        packet.next_header(),
        packet.payload(),
    )
}

#[inline]
fn ether6(bytes: &[u8]) -> Fields<'_, Ipv6Addr> {
    let header = Ipv6HeaderSlice::from_slice(bytes).unwrap();
    (
        header.source_addr(),
        header.destination_addr(),
        header.next_header().0,
        &bytes[40..40 + usize::from(header.payload_length())],
    )
}

#[inline]
fn pnet6(bytes: &[u8]) -> Fields<'_, Ipv6Addr> {
    let packet = Ipv6Packet::new(bytes).unwrap();
    assert_eq!(packet.get_version(), 6);
    (
        packet.get_source(),
        packet.get_destination(),
        packet.get_next_header().0,
        &bytes[40..40 + usize::from(packet.get_payload_length())],
    )
}

fn smol4(bytes: &[u8]) -> Fields<'_, Ipv4Addr> {
    let packet = smoltcp::wire::Ipv4Packet::new_checked(bytes).unwrap();
    assert_eq!(packet.version(), 4);
    (packet.src_addr(), packet.dst_addr(), packet.next_header().into(), packet.payload())
}

fn smol6(bytes: &[u8]) -> Fields<'_, Ipv6Addr> {
    let packet = smoltcp::wire::Ipv6Packet::new_checked(bytes).unwrap();
    assert_eq!(packet.version(), 6);
    (packet.src_addr(), packet.dst_addr(), packet.next_header().into(), packet.payload())
}

fn corpus(v6: bool, len: usize, count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|index| {
            let mut bytes = vec![0; len];
            // Distinct addresses and payload marker without randomness or network I/O.
            let marker = u16::try_from(index).unwrap().to_be_bytes();
            if v6 {
                bytes[0] = 0x60;
                bytes[4..6].copy_from_slice(&u16::try_from(len - 40).unwrap().to_be_bytes());
                bytes[6] = 253; // Reserved for experimentation; opaque IP payload.
                bytes[7] = 64;
                bytes[8..12].copy_from_slice(&[0x20, 1, 0x0d, 0xb8]);
                bytes[22..24].copy_from_slice(&marker);
                bytes[24..28].copy_from_slice(&[0x20, 1, 0x0d, 0xb8]);
                bytes[38..40].copy_from_slice(&[0xff, 0xff]);
                bytes[40..42].copy_from_slice(&marker);
            } else {
                bytes[0] = 0x45;
                bytes[2..4].copy_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
                bytes[8] = 64;
                bytes[9] = 253;
                bytes[12..16].copy_from_slice(&[192, 0, marker[0], marker[1]]);
                bytes[16..20].copy_from_slice(&[198, 51, 100, 1]);
                bytes[20..22].copy_from_slice(&marker);
                let checksum = pnet_packet::ipv4::checksum(&Ipv4Packet::new(&bytes).unwrap());
                bytes[10..12].copy_from_slice(&checksum.to_be_bytes());
            }
            bytes
        })
        .collect()
}

fn run_batch<A>(
    buffers: &[Vec<u8>],
    iterations: u32,
    parser: impl for<'a> Fn(&'a [u8]) -> Fields<'a, A>,
) {
    for bytes in buffers.iter().cycle().take(iterations as usize) {
        black_box(parser(black_box(bytes.as_slice())));
    }
}

fn measure<A>(
    buffers: &[Vec<u8>],
    iterations: u32,
    parser: impl for<'a> Fn(&'a [u8]) -> Fields<'a, A>,
) -> f64 {
    run_batch(buffers, 100_000, &parser);
    let start = Instant::now();
    run_batch(buffers, iterations, parser);
    start.elapsed().as_secs_f64() * 1e9 / f64::from(iterations)
}

#[cfg(test)]
fn check_corpus<A: std::cmp::PartialEq + std::fmt::Debug>(
    buffers: &[Vec<u8>],
    header_len: usize,
    parsers: [Parser<A>; 4],
) {
    for bytes in buffers {
        let expected = parsers[0](bytes);
        for parse in parsers {
            let fields = parse(bytes);
            assert_eq!(fields, expected);
            assert_eq!(fields.2, 253);
            assert_eq!(fields.3, &bytes[header_len..]);
            assert_eq!(fields.3.as_ptr(), bytes[header_len..].as_ptr());
        }
    }
}

fn summarize<const N: usize>(samples: &mut [f64; N]) -> String {
    samples.sort_by(f64::total_cmp);
    format!(
        "{:.2} [{:.2}–{:.2}]",
        (samples[N / 2 - 1] + samples[N / 2]) / 2.0,
        samples[0],
        samples[N - 1]
    )
}

const ORDERS: [[usize; 4]; 8] = [
    [0, 1, 2, 3], [1, 2, 3, 0], [2, 3, 0, 1], [3, 0, 1, 2],
    [3, 2, 1, 0], [0, 3, 2, 1], [1, 0, 3, 2], [2, 1, 0, 3],
];

fn benchmark(v6: bool, size: usize, count: usize, iterations: u32, padded: bool) {
    let buffers = if padded {
        padded_corpus(v6, size, count)
    } else {
        corpus(v6, size, count)
    };
    if v6 {
        check_padding(&buffers, size, 40, [lattice6, ether6, pnet6, smol6]);
    } else {
        check_padding(&buffers, size, 20, [lattice4, ether4, pnet4, smol4]);
    }

    // Every library runs twice in each position. The match is outside the timed loop
    // and each parser is monomorphized, not called through a function pointer.
    let mut samples = [[0.0; 8]; 4];
    for (round, order) in ORDERS.into_iter()
    .enumerate()
    {
        for library in order {
            samples[library][round] = match (v6, library) {
                (false, 0) => measure(&buffers, iterations, lattice4),
                (false, 1) => measure(&buffers, iterations, ether4),
                (false, 2) => measure(&buffers, iterations, pnet4),
                (false, 3) => measure(&buffers, iterations, smol4),
                (true, 3) => measure(&buffers, iterations, smol6),
                (true, 0) => measure(&buffers, iterations, lattice6),
                (true, 1) => measure(&buffers, iterations, ether6),
                (true, 2) => measure(&buffers, iterations, pnet6),
                _ => unreachable!(),
            };
        }
    }
    let [link, ether, pnet, smol] = samples.each_mut().map(summarize);
    let version = if v6 { 6 } else { 4 };
    println!("IPv{version}\t{size}\t{count}\t{padded}\t{link}\t{ether}\t{pnet}\t{smol}");
}

fn padded_corpus(v6: bool, size: usize, count: usize) -> Vec<Vec<u8>> {
    let mut buffers = corpus(v6, size, count);
    for bytes in &mut buffers {
        bytes.extend_from_slice(&[0xa5; 32]);
    }
    buffers
}

fn check_padding<A: PartialEq + std::fmt::Debug>(
    buffers: &[Vec<u8>],
    size: usize,
    header_len: usize,
    parsers: [Parser<A>; 4],
) {
    for bytes in buffers {
        let expected = parsers[0](&bytes[..size]);
        for parse in parsers {
            let fields = parse(bytes);
            assert_eq!(fields, expected);
            assert_eq!(fields.3, &bytes[header_len..size]);
            assert_eq!(fields.3.as_ptr(), bytes[header_len..].as_ptr());
        }
    }
}

fn checksum_corpus(header_len: usize, count: usize) -> Vec<Vec<u8>> {
    let mut buffers = corpus(false, 64, count);
    for bytes in &mut buffers {
        bytes[0] = 0x40 | (header_len / 4) as u8;
        bytes[20..header_len].fill(1); // NOP options.
        bytes[10..12].fill(0);
        let checksum = pnet_packet::ipv4::checksum(&Ipv4Packet::new(bytes).unwrap());
        bytes[10..12].copy_from_slice(&checksum.to_be_bytes());
    }
    buffers
}

fn lattice_checksum(bytes: &[u8]) -> bool {
    Ipv4PacketRef::parse(bytes).unwrap().verify_header_checksum()
}

fn ether_checksum(bytes: &[u8]) -> bool {
    let header = Ipv4HeaderSlice::from_slice(bytes).unwrap();
    let owned = header.to_header();
    owned.calc_header_checksum() == owned.header_checksum
}

fn pnet_checksum(bytes: &[u8]) -> bool {
    let packet = Ipv4Packet::new(bytes).unwrap();
    pnet_packet::ipv4::checksum(&packet) == packet.get_checksum()
}

fn smol_checksum(bytes: &[u8]) -> bool {
    smoltcp::wire::Ipv4Packet::new_checked(bytes)
        .unwrap()
        .verify_checksum()
}

fn measure_checksum(
    buffers: &[Vec<u8>],
    iterations: u32,
    verify: impl Fn(&[u8]) -> bool,
) -> f64 {
    for bytes in buffers.iter().cycle().take(100_000) {
        black_box(verify(black_box(bytes)));
    }
    let start = Instant::now();
    for bytes in buffers.iter().cycle().take(iterations as usize) {
        black_box(verify(black_box(bytes)));
    }
    start.elapsed().as_secs_f64() * 1e9 / f64::from(iterations)
}

fn benchmark_checksums() {
    println!("IPv4 parse + checksum verification, ns/packet");
    println!("header bytes\tbuffers\tIP Lattice\tetherparse\tpnet_packet\tsmoltcp");
    for header_len in [20, 40, 60] {
        for count in [1, 4096] {
            let buffers = checksum_corpus(header_len, count);
            for bytes in &buffers {
                assert!(lattice_checksum(bytes));
                assert!(ether_checksum(bytes));
                assert!(pnet_checksum(bytes));
                assert!(smol_checksum(bytes));
            }
            let mut samples = [[0.0; 8]; 4];
            for (round, order) in ORDERS.into_iter()
            .enumerate()
            {
                for library in order {
                    samples[library][round] = match library {
                        0 => measure_checksum(&buffers, 2_000_000, lattice_checksum),
                        1 => measure_checksum(&buffers, 2_000_000, ether_checksum),
                        2 => measure_checksum(&buffers, 2_000_000, pnet_checksum),
                        3 => measure_checksum(&buffers, 2_000_000, smol_checksum),
                        _ => unreachable!(),
                    };
                }
            }
            let [lattice, ether, pnet, smol] = samples.each_mut().map(summarize);
            println!("{header_len}\t{count}\t{lattice}\t{ether}\t{pnet}\t{smol}");
        }
    }
}

fn parallel_measure<A: Send>(
    buffers: &[Vec<u8>],
    workers: usize,
    parser: impl for<'a> Fn(&'a [u8]) -> Fields<'a, A> + Sync,
) -> f64 {
    let iterations = 500_000;
    let ready_gate = std::sync::Barrier::new(workers + 1);
    let start_gate = std::sync::Barrier::new(workers + 1);
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        let ready = &ready_gate;
        let gate = &start_gate;
        let parse = &parser;
        for worker in 0..workers {
            handles.push(scope.spawn(move || {
                let input = &buffers[worker * 256..(worker + 1) * 256];
                run_batch(input, 100_000, parse);
                ready.wait();
                gate.wait();
                run_batch(input, iterations, parse);
            }));
        }
        ready_gate.wait();
        let start = Instant::now();
        gate.wait();
        for handle in handles {
            handle.join().unwrap();
        }
        (workers as f64 * f64::from(iterations)) / start.elapsed().as_secs_f64()
    })
}

fn benchmark_parallel() {
    println!("Parallel borrowed decoding, Mpacket/s; median [min–max]");
    println!("IP\tbytes\tworkers\tIP Lattice\tetherparse\tpnet_packet\tsmoltcp");
    for v6 in [false, true] {
        for size in [64, 1500, 9000] {
            let buffers = corpus(v6, size, 4096);
            let mut baseline = [0.0; 4];
            for workers in [1, 2, 4, 8, 16] {
                let mut samples = [[0.0; 8]; 4];
                for (round, order) in ORDERS.into_iter()
                .enumerate()
                {
                    for library in order {
                        samples[library][round] = match (v6, library) {
                            (false, 0) => parallel_measure(&buffers, workers, lattice4),
                            (false, 1) => parallel_measure(&buffers, workers, ether4),
                            (false, 2) => parallel_measure(&buffers, workers, pnet4),
                            (true, 0) => parallel_measure(&buffers, workers, lattice6),
                            (true, 1) => parallel_measure(&buffers, workers, ether6),
                            (true, 2) => parallel_measure(&buffers, workers, pnet6),
                            (false, 3) => parallel_measure(&buffers, workers, smol4),
                            (true, 3) => parallel_measure(&buffers, workers, smol6),
                            _ => unreachable!(),
                        } / 1e6;
                    }
                }
                let [lattice, ether, pnet, smol] = samples.each_mut().map(summarize);
                let medians = samples.map(|row| (row[3] + row[4]) / 2.0);
                if workers == 1 {
                    baseline = medians;
                }
                let speedup = std::array::from_fn::<_, 4, _>(|i| medians[i] / baseline[i]);
                let efficiency = speedup.map(|value| 100.0 * value / workers as f64);
                let version = if v6 { 6 } else { 4 };
                println!("IPv{version}\t{size}\t{workers}\t{lattice}\t{ether}\t{pnet}\t{smol}");
                println!(
                    "Scaling IPv{version} {size} B {workers} workers: speedup {:.2?}, efficiency % {:.2?}",
                    speedup, efficiency
                );
            }
        }
    }
}

fn main() {
    benchmark_parallel();
    benchmark_checksums();
    println!("Median [min–max], ns/packet; eight balanced orders");
    println!("IP\tbytes\tbuffers\tpadded\tIP Lattice\tetherparse\tpnet_packet\tsmoltcp");
    for v6 in [false, true] {
        for size in [64, 1500, 9000] {
            for (count, iterations) in [(1, 2_000_000), (4096, 2_000_000)] {
                for padded in [false, true] {
                    benchmark(v6, size, count, iterations, padded);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_verifiers_agree_on_valid_and_corrupted_headers() {
        for header_len in [20, 40, 60] {
            for mut bytes in checksum_corpus(header_len, 16) {
                for verify in [lattice_checksum, ether_checksum, pnet_checksum, smol_checksum] {
                    assert!(verify(&bytes));
                }
                bytes[8] ^= 1;
                for verify in [lattice_checksum, ether_checksum, pnet_checksum, smol_checksum] {
                    assert!(!verify(&bytes));
                }
            }
        }
    }

    #[test]
    fn parsers_exclude_trailing_frame_padding() {
        for size in [64, 1500, 9000] {
            check_padding(
                &padded_corpus(false, size, 16),
                size,
                20,
                [lattice4, ether4, pnet4, smol4],
            );
            check_padding(
                &padded_corpus(true, size, 16),
                size,
                40,
                [lattice6, ether6, pnet6, smol6],
            );
        }
    }

    #[test]
    fn parsers_agree_on_exact_payload_and_borrow_storage() {
        for len in [64, 1500, 9000] {
            check_corpus(&corpus(false, len, 16), 20, [lattice4, ether4, pnet4, smol4]);
            check_corpus(&corpus(true, len, 16), 40, [lattice6, ether6, pnet6, smol6]);
        }
    }
}
