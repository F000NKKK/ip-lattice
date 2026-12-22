//! Valid, non-overlapping fragments only. smoltcp's public Assembler tracks
//! ranges, not IP datagrams; the adapter supplies the payload copy and final size.
#![forbid(unsafe_code)]

use ip_lattice::reassembly::{Assembly, BitmapAssembly, FragmentRange};
use smoltcp::storage::Assembler;
use std::{hint::black_box, time::Instant};

const CHUNK: usize = 1024;

fn range_list(buffer: &mut [u8], data: &[u8], order: &[usize]) {
    let mut assembly = Assembly::<32>::new(buffer);
    for &index in order {
        let start = index * CHUNK;
        let end = start + CHUNK;
        let range = FragmentRange::new(
            (start / 8) as u16,
            CHUNK,
            end != data.len(),
            data.len(),
        )
        .unwrap();
        assembly.insert(range, &data[start..end]).unwrap();
    }
    black_box(assembly.complete().unwrap());
}

fn bitmap(buffer: &mut [u8], data: &[u8], order: &[usize]) {
    let mut assembly = BitmapAssembly::new(buffer);
    for &index in order {
        let start = index * CHUNK;
        let end = start + CHUNK;
        let range = FragmentRange::new(
            (start / 8) as u16,
            CHUNK,
            end != data.len(),
            data.len(),
        )
        .unwrap();
        assembly.insert(range, &data[start..end]).unwrap();
    }
    black_box(assembly.complete().unwrap());
}

fn smoltcp_ranges(buffer: &mut [u8], data: &[u8], order: &[usize]) {
    let mut assembly = Assembler::new();
    let mut final_len = None;
    for &index in order {
        let start = index * CHUNK;
        let end = start + CHUNK;
        assembly.add(start, CHUNK).unwrap();
        buffer[start..end].copy_from_slice(&data[start..end]);
        if end == data.len() {
            final_len = Some(end);
        }
    }
    assert_eq!(final_len, Some(assembly.peek_front()));
    black_box(&buffer[..assembly.peek_front()]);
}

fn measure(data: &[u8], order: &[usize], run: impl Fn(&mut [u8], &[u8], &[usize])) -> f64 {
    let mut buffer = vec![0; data.len()];
    run(&mut buffer, data, order);
    assert_eq!(buffer, data);
    for _ in 0..1000 {
        run(black_box(&mut buffer), black_box(data), black_box(order));
    }
    let start = Instant::now();
    for _ in 0..50_000 {
        run(black_box(&mut buffer), black_box(data), black_box(order));
    }
    start.elapsed().as_secs_f64() * 1e9 / 50_000.0
}

fn report_metadata() {
    use std::mem::size_of;

    println!("Inline state bytes (excludes caller payload storage):");
    println!("range-list N=32: {}", size_of::<Assembly<'static, 32>>());
    println!("bitmap: {}", size_of::<BitmapAssembly<'static>>());
    println!(
        "smoltcp range tracker + final length: {}",
        size_of::<(Assembler, Option<usize>)>()
    );
    println!("Lattice state includes a borrowed buffer descriptor; smoltcp tracker does not.");
}

fn main() {
    report_metadata();
    println!("Valid fragment assembly, ns/datagram; median of six rounds");
    println!("fragments\torder\trange-list\tbitmap\tsmoltcp adapter");
    for count in [2, 4, 8, 16, 32] {
        let data: Vec<u8> = (0..count * CHUNK).map(|i| (i * 37 + i / CHUNK) as u8).collect();
        for (label, order) in [
            ("forward", (0..count).collect::<Vec<_>>()),
            ("reverse", (0..count).rev().collect()),
            ("interleaved", (0..count).step_by(2).chain((1..count).step_by(2)).collect()),
        ] {
            let mut samples = [[0.0; 6]; 3];
            for (round, permutation) in [
                [0, 1, 2], [1, 2, 0], [2, 0, 1],
                [2, 1, 0], [1, 0, 2], [0, 2, 1],
            ].into_iter().enumerate() {
                for library in permutation {
                    samples[library][round] = match library {
                        0 => measure(&data, &order, range_list),
                        1 => measure(&data, &order, bitmap),
                        2 => measure(&data, &order, smoltcp_ranges),
                        _ => unreachable!(),
                    };
                }
            }
            let medians = samples.map(|mut row| {
                row.sort_by(f64::total_cmp);
                (row[2] + row[3]) / 2.0
            });
            println!("{count}\t{label}\t{:.2}\t{:.2}\t{:.2}", medians[0], medians[1], medians[2]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_algorithms_reassemble_identical_payloads() {
        for count in [2, 4, 8, 16, 32] {
            let data: Vec<u8> = (0..count * CHUNK)
                .map(|i| (i * 37 + i / CHUNK) as u8)
                .collect();
            for order in [
                (0..count).collect::<Vec<_>>(),
                (0..count).rev().collect(),
                (0..count).step_by(2).chain((1..count).step_by(2)).collect(),
            ] {
                for run in [range_list, bitmap, smoltcp_ranges] {
                    let mut buffer = vec![0xa5; data.len() + 16];
                    run(&mut buffer, &data, &order);
                    assert_eq!(&buffer[..data.len()], data.as_slice());
                    assert_eq!(&buffer[data.len()..], &[0xa5; 16]);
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_fragment_orders_produce_identical_payloads() {
        for count in [2, 4, 8, 16, 32] {
            let data: Vec<u8> = (0..count * CHUNK)
                .map(|i| (i * 37 + i / CHUNK) as u8)
                .collect();
            for order in [
                (0..count).collect::<Vec<_>>(),
                (0..count).rev().collect(),
                (0..count).step_by(2).chain((1..count).step_by(2)).collect(),
            ] {
                for run in [range_list, bitmap, smoltcp_ranges] {
                    let mut buffer = vec![0xa5; data.len() + 16];
                    run(&mut buffer[..data.len()], &data, &order);
                    assert_eq!(&buffer[..data.len()], data.as_slice());
                    assert_eq!(&buffer[data.len()..], &[0xa5; 16]);
                }
            }
        }
    }

    #[test]
    fn incomplete_ranges_do_not_report_completion() {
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
