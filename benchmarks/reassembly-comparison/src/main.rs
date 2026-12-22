//! Valid, non-overlapping fragments only. smoltcp's public Assembler tracks
//! ranges, not IP datagrams; the adapter supplies the payload copy and final size.
#![forbid(unsafe_code)]

use ip_lattice::reassembly::{Assembly, BitmapAssembly, CompactAssembly, FragmentRange};
use smoltcp::storage::Assembler;
use std::{hint::black_box, time::Instant};

const CHUNKS: [usize; 4] = [8, 64, 512, 1024];

fn range_list(buffer: &mut [u8], data: &[u8], order: &[usize], chunk: usize) {
    let mut assembly = Assembly::<32>::new(buffer);
    for &index in order {
        let start = index * chunk;
        let end = start + chunk;
        let range = FragmentRange::new(
            (start / 8) as u16,
            chunk,
            end != data.len(),
            data.len(),
        )
        .unwrap();
        assembly.insert(range, &data[start..end]).unwrap();
    }
    black_box(assembly.complete().unwrap());
}

fn bitmap(buffer: &mut [u8], data: &[u8], order: &[usize], chunk: usize) {
    let mut assembly = BitmapAssembly::new(buffer);
    for &index in order {
        let start = index * chunk;
        let end = start + chunk;
        let range = FragmentRange::new(
            (start / 8) as u16,
            chunk,
            end != data.len(),
            data.len(),
        )
        .unwrap();
        assembly.insert(range, &data[start..end]).unwrap();
    }
    black_box(assembly.complete().unwrap());
}

fn compact_with_capacity<const N: usize>(buffer: &mut [u8], data: &[u8], order: &[usize], chunk: usize) {
    let mut assembly = CompactAssembly::<N>::new(buffer);
    for &index in order {
        let start = index * chunk;
        let end = start + chunk;
        let range = FragmentRange::new(
            (start / 8) as u16,
            chunk,
            end != data.len(),
            data.len(),
        )
        .unwrap();
        assembly.insert(range, &data[start..end]).unwrap();
    }
    black_box(assembly.complete().unwrap());
}

fn compact(buffer: &mut [u8], data: &[u8], order: &[usize], chunk: usize) {
    compact_with_capacity::<32>(buffer, data, order, chunk);
}

fn benchmark_compact_capacity() {
    println!("Compact capacity sweep: ns/datagram; median of eight rounds");
    for chunk in [8, 1024] {
        let count = 8;
        let data: Vec<u8> = (0..count * chunk).map(|i| (i * 37 + i / chunk) as u8).collect();
        for (label, order) in [
            ("forward", (0..count).collect::<Vec<_>>()),
            ("reverse", (0..count).rev().collect()),
            ("interleaved", (0..count).step_by(2).chain((1..count).step_by(2)).collect()),
        ] {
            let mut samples = [[0.0; 8]; 4];
            for round in 0..8 {
                for step in 0..4 {
                    let index = (round + step) % 4;
                    samples[index][round] = match index {
                        0 => measure(&data, &order, chunk, compact_with_capacity::<4>),
                        1 => measure(&data, &order, chunk, compact_with_capacity::<8>),
                        2 => measure(&data, &order, chunk, compact_with_capacity::<16>),
                        3 => measure(&data, &order, chunk, compact_with_capacity::<32>),
                        _ => unreachable!(),
                    };
                }
            }
            let medians = samples.map(|mut row| {
                row.sort_by(f64::total_cmp);
                (row[3] + row[4]) / 2.0
            });
            println!("chunk={chunk} order={label} N=4,8,16,32 ns={medians:.2?}");
        }
    }
}

fn smoltcp_ranges(buffer: &mut [u8], data: &[u8], order: &[usize], chunk: usize) {
    let mut assembly = Assembler::new();
    let mut final_len = None;
    for &index in order {
        let start = index * chunk;
        let end = start + chunk;
        assembly.add(start, chunk).unwrap();
        buffer[start..end].copy_from_slice(&data[start..end]);
        if end == data.len() {
            final_len = Some(end);
        }
    }
    assert_eq!(final_len, Some(assembly.peek_front()));
    black_box(&buffer[..assembly.peek_front()]);
}

fn measure(data: &[u8], order: &[usize], chunk: usize, run: impl Fn(&mut [u8], &[u8], &[usize], usize)) -> f64 {
    let mut buffer = vec![0; data.len()];
    run(&mut buffer, data, order, chunk);
    assert_eq!(buffer, data);
    for _ in 0..1000 {
        run(black_box(&mut buffer), black_box(data), black_box(order), black_box(chunk));
    }
    let start = Instant::now();
    for _ in 0..50_000 {
        run(black_box(&mut buffer), black_box(data), black_box(order), black_box(chunk));
    }
    start.elapsed().as_secs_f64() * 1e9 / 50_000.0
}

fn report_metadata() {
    use std::mem::size_of;

    println!("Inline state bytes (excludes caller payload storage):");
    println!("range-list N=32: {}", size_of::<Assembly<'static, 32>>());
    println!("bitmap: {}", size_of::<BitmapAssembly<'static>>());
    println!("compact N=32: {}", size_of::<CompactAssembly<'static, 32>>());
    println!(
        "smoltcp range tracker + final length: {}",
        size_of::<(Assembler, Option<usize>)>()
    );
    println!("Lattice state includes a borrowed buffer descriptor; smoltcp tracker does not.");
}

fn parallel_measure(
    data: &[u8],
    order: &[usize],
    chunk: usize,
    workers: usize,
    run: impl Fn(&mut [u8], &[u8], &[usize], usize) + Sync,
) -> f64 {
    use std::sync::Barrier;
    let ready = Barrier::new(workers + 1);
    let start_gate = Barrier::new(workers + 1);
    let iterations = 10_000;
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let (ready, start_gate, run) = (&ready, &start_gate, &run);
            handles.push(scope.spawn(move || {
                let mut buffer = vec![0; data.len()];
                for _ in 0..1000 {
                    run(black_box(&mut buffer), black_box(data), black_box(order), chunk);
                }
                ready.wait();
                start_gate.wait();
                for _ in 0..iterations {
                    run(black_box(&mut buffer), black_box(data), black_box(order), chunk);
                }
                buffer
            }));
        }
        let mut buffers = Vec::with_capacity(workers);
        ready.wait();
        let start = Instant::now();
        start_gate.wait();
        for handle in handles {
            buffers.push(handle.join().unwrap());
        }
        let elapsed = start.elapsed().as_secs_f64();
        for buffer in buffers {
            assert_eq!(buffer, data);
        }
        workers as f64 * iterations as f64 / elapsed
    })
}

fn benchmark_parallel() {
    println!("Parallel reassembly: median Mdatagrams/s; independent caller buffers; order: range-list, bitmap, compact, smoltcp");
    for chunk in [8, 1024] {
        let count = 16;
        let data: Vec<u8> = (0..count * chunk).map(|i| (i * 37 + i / chunk) as u8).collect();
        let order: Vec<_> = (0..count).step_by(2).chain((1..count).step_by(2)).collect();
        let mut baseline = [0.0; 4];
        for workers in [1, 2, 4, 8, 16] {
            let mut samples = [[0.0; 8]; 4];
            for (round, permutation) in [
                [0, 1, 2, 3], [1, 2, 3, 0], [2, 3, 0, 1], [3, 0, 1, 2],
                [3, 2, 1, 0], [0, 3, 2, 1], [1, 0, 3, 2], [2, 1, 0, 3],
            ].into_iter().enumerate() {
                for library in permutation {
                    samples[library][round] = match library {
                        0 => parallel_measure(&data, &order, chunk, workers, range_list),
                        1 => parallel_measure(&data, &order, chunk, workers, bitmap),
                        2 => parallel_measure(&data, &order, chunk, workers, compact),
                        3 => parallel_measure(&data, &order, chunk, workers, smoltcp_ranges),
                        _ => unreachable!(),
                    } / 1e6;
                }
            }
            let medians = samples.map(|mut row| {
                row.sort_by(f64::total_cmp);
                (row[3] + row[4]) / 2.0
            });
            if workers == 1 {
                baseline = medians;
            }
            let speedup: [f64; 4] = std::array::from_fn(|i| medians[i] / baseline[i]);
            let efficiency = speedup.map(|s| s * 100.0 / workers as f64);
            let gbps = medians.map(|rate| rate * data.len() as f64 * 8.0 / 1000.0);
            println!("chunk={chunk} workers={workers} rate={medians:.3?} payload_gbps={gbps:.3?} speedup={speedup:.2?} efficiency_pct={efficiency:.2?}");
        }
    }
}

fn main() {
    benchmark_parallel();
    benchmark_compact_capacity();
    report_metadata();
    println!("Valid fragment assembly, ns/datagram; median of eight rounds");
    println!("chunk bytes\tfragments\torder\trange-list\tbitmap\tcompact\tsmoltcp adapter");
    for chunk in CHUNKS {
        for count in [2, 4, 8, 16, 32] {
            let data: Vec<u8> = (0..count * chunk).map(|i| (i * 37 + i / chunk) as u8).collect();
            for (label, order) in [
                ("forward", (0..count).collect::<Vec<_>>()),
                ("reverse", (0..count).rev().collect()),
                ("interleaved", (0..count).step_by(2).chain((1..count).step_by(2)).collect()),
            ] {
                let mut samples = [[0.0; 8]; 4];
                for (round, permutation) in [
                    [0, 1, 2, 3], [1, 2, 3, 0], [2, 3, 0, 1], [3, 0, 1, 2],
                    [3, 2, 1, 0], [0, 3, 2, 1], [1, 0, 3, 2], [2, 1, 0, 3],
                ].into_iter().enumerate() {
                    for library in permutation {
                        samples[library][round] = match library {
                            0 => measure(&data, &order, chunk, range_list),
                            1 => measure(&data, &order, chunk, bitmap),
                            2 => measure(&data, &order, chunk, compact),
                            3 => measure(&data, &order, chunk, smoltcp_ranges),
                            _ => unreachable!(),
                        };
                    }
                }
                let medians = samples.map(|mut row| {
                    row.sort_by(f64::total_cmp);
                    (row[3] + row[4]) / 2.0
                });
                println!("{chunk}\t{count}\t{label}\t{:.2}\t{:.2}\t{:.2}\t{:.2}", medians[0], medians[1], medians[2], medians[3]);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_algorithms_reassemble_identical_payloads() {
        for chunk in CHUNKS {
            for count in [2, 4, 8, 16, 32] {
                let data: Vec<u8> = (0..count * chunk)
                    .map(|i| (i * 37 + i / chunk) as u8)
                    .collect();
                for order in [
                    (0..count).collect::<Vec<_>>(),
                    (0..count).rev().collect(),
                    (0..count).step_by(2).chain((1..count).step_by(2)).collect(),
                ] {
                    for run in [range_list as fn(&mut [u8], &[u8], &[usize], usize), bitmap, compact, smoltcp_ranges] {
                        let mut buffer = vec![0xa5; data.len() + 16];
                        run(&mut buffer, &data, &order, chunk);
                        assert_eq!(&buffer[..data.len()], data.as_slice());
                        assert_eq!(&buffer[data.len()..], &[0xa5; 16]);
                    }
                }
            }
        }
    }

    #[test]
    fn smoltcp_merges_overlaps_but_lattice_rejects_them() {
        let mut reference = Assembler::new();
        reference.add(0, 16).unwrap();
        reference.add(8, 16).unwrap();
        assert_eq!(reference.peek_front(), 24);

        let first = FragmentRange::new(0, 16, true, 32).unwrap();
        let overlap = FragmentRange::new(1, 16, true, 32).unwrap();
        let mut storage = [0; 32];
        let mut list = Assembly::<4>::new(&mut storage);
        list.insert(first, &[1; 16]).unwrap();
        assert!(list.insert(overlap, &[2; 16]).is_err());
        assert!(list.is_discarded());

        let mut storage = [0; 32];
        let mut bits = BitmapAssembly::new(&mut storage);
        bits.insert(first, &[1; 16]).unwrap();
        assert!(bits.insert(overlap, &[2; 16]).is_err());
        assert!(bits.is_discarded());
    }

    #[test]
    fn incomplete_ranges_do_not_report_completion() {
        const CHUNK: usize = 1024;
        let mut buffer = [0; CHUNK * 2];
        let mut assembly = BitmapAssembly::new(&mut buffer);
        let last = FragmentRange::new((CHUNK / 8) as u16, CHUNK, false, CHUNK * 2)
            .unwrap();
        assembly.insert(last, &[1; CHUNK]).unwrap();
        assert!(assembly.complete().is_none());

        let mut ranges = Assembler::new();
        ranges.add(CHUNK, CHUNK).unwrap();
        assert_eq!(ranges.peek_front(), 0);
        ranges.add(0, CHUNK).unwrap();
        assert_eq!(ranges.peek_front(), CHUNK * 2);
    }
}
