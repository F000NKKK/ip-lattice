use ip_lattice::reassembly::{Assembly, BitmapAssembly, FragmentRange};
use mem_materia::native::SlabPool;
use std::alloc::Layout;
use std::hint::black_box;
use std::time::Instant;

fn assemble(buffer: &mut [u8], count: usize, source: &[u8; 1024]) {
    let mut assembly = Assembly::<32>::new(buffer);
    for index in (0..count).rev() {
        let range = FragmentRange::new((index * 128) as u16, 1024, index + 1 < count, count * 1024)
            .unwrap();
        assembly.insert(range, black_box(source)).unwrap();
    }
    black_box(assembly.complete().unwrap());
}

fn assemble_bitmap(buffer: &mut [u8], count: usize, source: &[u8; 1024]) {
    let mut assembly = BitmapAssembly::new(buffer);
    for index in (0..count).rev() {
        let range = FragmentRange::new((index * 128) as u16, 1024, index + 1 < count, count * 1024)
            .unwrap();
        assembly.insert(range, black_box(source)).unwrap();
    }
    black_box(assembly.complete().unwrap());
}

fn measure(label: &str, count: usize, mut operation: impl FnMut()) {
    const ITERATIONS: u32 = 50_000;
    for _ in 0..1000 {
        operation();
    }
    let mut samples = [0.0; 7];
    for sample in &mut samples {
        let start = Instant::now();
        for _ in 0..ITERATIONS {
            operation();
        }
        *sample = start.elapsed().as_secs_f64() * 1e9 / f64::from(ITERATIONS);
    }
    samples.sort_by(f64::total_cmp);
    println!(
        "{label:20} {count:2} fragments median {:.2} ns/op min {:.2} max {:.2}",
        samples[3], samples[0], samples[6]
    );
}

fn ethernet_reassembly() {
    use ip_lattice::IpPacketRef;
    use ip_lattice::reassembly::{DatagramFragment, TimedAssembly};
    use link_lattice::ethernet::EthernetFrame;

    let pool = SlabPool::new(Layout::from_size_align(32768, 64).unwrap(), 1).unwrap();
    for count in [2usize, 4, 8, 16, 32] {
        let mut frames = [[0u8; 1094]; 32];
        for (index, frame) in frames[..count].iter_mut().enumerate() {
            frame[12..22].copy_from_slice(&[0x88, 0xa8, 0, 17, 0x81, 0, 0, 42, 0x86, 0xdd]);
            frame[22] = 0x60;
            frame[26..28].copy_from_slice(&1032u16.to_be_bytes());
            frame[28] = 44;
            frame[62] = 17;
            let flags = (index as u16 * 1024) | u16::from(index + 1 < count);
            frame[64..66].copy_from_slice(&flags.to_be_bytes());
            frame[70..].fill(index as u8);
        }
        let first_bytes = frames[0];
        let first = IpPacketRef::parse(&first_bytes[22..]).unwrap();
        let key = DatagramFragment::from_packet(&first, 32768)
            .unwrap()
            .unwrap()
            .key();
        let mut header = [0; 40];
        measure("qinq ipv6 borrowed", count, || {
            let mut lease = pool.try_acquire().unwrap();
            let mut assembly = TimedAssembly::<32>::new(key, 100, lease.as_mut());
            for bytes in frames[..count].iter_mut().rev() {
                let mut frame = EthernetFrame::from_owner(black_box(&mut bytes[..]))
                    .ok()
                    .unwrap();
                let mut view = frame.view_mut().unwrap();
                let inner = view.encapsulated_mut_bounded(2).unwrap();
                let payload = inner.into_payload();
                let packet = IpPacketRef::parse(&payload).unwrap();
                let fragment = DatagramFragment::from_packet(&packet, 32768)
                    .unwrap()
                    .unwrap();
                assembly.insert_fragment(1, fragment).unwrap();
            }
            let packet = assembly.finalize(2, &first, &mut header).unwrap();
            black_box((packet.header, packet.payload));
        });
    }
}


fn ethernet_reassembly_bitmap() {
    use ip_lattice::IpPacketRef;
    use ip_lattice::reassembly::{BitmapTimedAssembly, DatagramFragment};
    use link_lattice::ethernet::EthernetFrame;

    let pool = SlabPool::new(Layout::from_size_align(32768, 64).unwrap(), 1).unwrap();
    for count in [2usize, 4, 8, 16, 32] {
        let mut frames = [[0u8; 1094]; 32];
        for (index, frame) in frames[..count].iter_mut().enumerate() {
            frame[12..22].copy_from_slice(&[0x88, 0xa8, 0, 17, 0x81, 0, 0, 42, 0x86, 0xdd]);
            frame[22] = 0x60;
            frame[26..28].copy_from_slice(&1032u16.to_be_bytes());
            frame[28] = 44;
            frame[62] = 17;
            let flags = (index as u16 * 1024) | u16::from(index + 1 < count);
            frame[64..66].copy_from_slice(&flags.to_be_bytes());
            frame[70..].fill(index as u8);
        }
        let first_bytes = frames[0];
        let first = IpPacketRef::parse(&first_bytes[22..]).unwrap();
        let key = DatagramFragment::from_packet(&first, 32768)
            .unwrap()
            .unwrap()
            .key();
        let mut header = [0; 40];
        measure("qinq ipv6 borrowed bitmap", count, || {
            let mut lease = pool.try_acquire().unwrap();
            let mut assembly = BitmapTimedAssembly::with_assembly(key, 100, BitmapAssembly::new(lease.as_mut()));
            for bytes in frames[..count].iter_mut().rev() {
                let mut frame = EthernetFrame::from_owner(black_box(&mut bytes[..]))
                    .ok()
                    .unwrap();
                let mut view = frame.view_mut().unwrap();
                let inner = view.encapsulated_mut_bounded(2).unwrap();
                let payload = inner.into_payload();
                let packet = IpPacketRef::parse(&payload).unwrap();
                let fragment = DatagramFragment::from_packet(&packet, 32768)
                    .unwrap()
                    .unwrap();
                assembly.insert_fragment(1, fragment).unwrap();
            }
            let packet = assembly.finalize(2, &first, &mut header).unwrap();
            black_box((packet.header, packet.payload));
        });
    }
}

fn ethernet_ipv4_reassembly() {
    use ip_lattice::IpPacketRef;
    use ip_lattice::reassembly::{DatagramFragment, TimedAssembly};
    use link_lattice::ethernet::EthernetFrame;

    let pool = SlabPool::new(Layout::from_size_align(32768, 64).unwrap(), 1).unwrap();
    for count in [2usize, 4, 8, 16, 32] {
        let mut frames = [[0u8; 1058]; 32];
        for (index, frame) in frames[..count].iter_mut().enumerate() {
            frame[12..14].copy_from_slice(&[8, 0]);
            frame[14] = 0x45;
            frame[16..18].copy_from_slice(&1044u16.to_be_bytes());
            let flags = (index as u16 * 128) | if index + 1 < count { 0x2000 } else { 0 };
            frame[20..22].copy_from_slice(&flags.to_be_bytes());
            frame[22] = 64;
            frame[23] = 17;
            let checksum = ip_lattice::model::checksum::checksum(&frame[14..34], 0);
            frame[24..26].copy_from_slice(&checksum.to_be_bytes());
            frame[34..].fill(index as u8);
        }
        let first_bytes = frames[0];
        let first = IpPacketRef::parse(&first_bytes[14..]).unwrap();
        let key = DatagramFragment::from_packet(&first, 32768)
            .unwrap()
            .unwrap()
            .key();
        let mut header = [0; 20];
        measure("ethernet ipv4 borrowed", count, || {
            let mut lease = pool.try_acquire().unwrap();
            let mut assembly = TimedAssembly::<32>::new(key, 100, lease.as_mut());
            for bytes in frames[..count].iter_mut().rev() {
                let mut frame = EthernetFrame::from_owner(black_box(&mut bytes[..]))
                    .ok()
                    .unwrap();
                let mut view = frame.view_mut().unwrap();
                let inner = view.encapsulated_mut_bounded(0).unwrap();
                let payload = inner.into_payload();
                let packet = IpPacketRef::parse(&payload).unwrap();
                let fragment = DatagramFragment::from_packet(&packet, 32768)
                    .unwrap()
                    .unwrap();
                assembly.insert_fragment(1, fragment).unwrap();
            }
            let packet = assembly.finalize(2, &first, &mut header).unwrap();
            black_box((packet.header, packet.payload));
        });
    }
}


fn ethernet_ipv4_reassembly_bitmap() {
    use ip_lattice::IpPacketRef;
    use ip_lattice::reassembly::{BitmapTimedAssembly, DatagramFragment};
    use link_lattice::ethernet::EthernetFrame;

    let pool = SlabPool::new(Layout::from_size_align(32768, 64).unwrap(), 1).unwrap();
    for count in [2usize, 4, 8, 16, 32] {
        let mut frames = [[0u8; 1058]; 32];
        for (index, frame) in frames[..count].iter_mut().enumerate() {
            frame[12..14].copy_from_slice(&[8, 0]);
            frame[14] = 0x45;
            frame[16..18].copy_from_slice(&1044u16.to_be_bytes());
            let flags = (index as u16 * 128) | if index + 1 < count { 0x2000 } else { 0 };
            frame[20..22].copy_from_slice(&flags.to_be_bytes());
            frame[22] = 64;
            frame[23] = 17;
            let checksum = ip_lattice::model::checksum::checksum(&frame[14..34], 0);
            frame[24..26].copy_from_slice(&checksum.to_be_bytes());
            frame[34..].fill(index as u8);
        }
        let first_bytes = frames[0];
        let first = IpPacketRef::parse(&first_bytes[14..]).unwrap();
        let key = DatagramFragment::from_packet(&first, 32768)
            .unwrap()
            .unwrap()
            .key();
        let mut header = [0; 20];
        measure("ethernet ipv4 borrowed bitmap", count, || {
            let mut lease = pool.try_acquire().unwrap();
            let mut assembly = BitmapTimedAssembly::with_assembly(key, 100, BitmapAssembly::new(lease.as_mut()));
            for bytes in frames[..count].iter_mut().rev() {
                let mut frame = EthernetFrame::from_owner(black_box(&mut bytes[..]))
                    .ok()
                    .unwrap();
                let mut view = frame.view_mut().unwrap();
                let inner = view.encapsulated_mut_bounded(0).unwrap();
                let payload = inner.into_payload();
                let packet = IpPacketRef::parse(&payload).unwrap();
                let fragment = DatagramFragment::from_packet(&packet, 32768)
                    .unwrap()
                    .unwrap();
                assembly.insert_fragment(1, fragment).unwrap();
            }
            let packet = assembly.finalize(2, &first, &mut header).unwrap();
            black_box((packet.header, packet.payload));
        });
    }
}

fn parallel_reassembly(label: &str, assemble: impl Fn(&mut [u8], usize, &[u8; 1024]) + Sync) {
    use std::sync::Barrier;
    use std::thread;

    const ITERATIONS: usize = 10_000;
    let mut baseline = 0.0;
    for workers in [1usize, 2, 4, 8, 16] {
        let pool = SlabPool::new(Layout::from_size_align(32768, 64).unwrap(), workers).unwrap();
        let mut samples = [0.0; 7];
        for sample in &mut samples {
            let ready = Barrier::new(workers + 1);
            let elapsed = thread::scope(|scope| {
                let mut handles = Vec::with_capacity(workers);
                for _ in 0..workers {
                    let pool = &pool;
                    let ready = &ready;
                    let assemble = &assemble;
                    handles.push(scope.spawn(move || {
                        let source = [42; 1024];
                        ready.wait();
                        for _ in 0..ITERATIONS {
                            let mut lease = loop {
                                if let Ok(lease) = pool.try_acquire() {
                                    break lease;
                                }
                                std::hint::spin_loop();
                            };
                            assemble(black_box(lease.as_mut()), 16, &source);
                        }
                    }));
                }
                let start = Instant::now();
                ready.wait();
                for handle in handles {
                    handle.join().unwrap();
                }
                start.elapsed()
            });
            *sample = elapsed.as_secs_f64();
        }
        samples.sort_by(f64::total_cmp);
        let packets = (workers * ITERATIONS) as f64;
        let seconds = samples[3];
        let rate = packets / seconds;
        if workers == 1 {
            baseline = rate;
        }
        let speedup = rate / baseline;
        println!(
            "parallel slab {label} {workers:2} threads {:.2} datagrams/s {:.2} GiB/s speedup {:.2} efficiency {:.2}%",
            packets / seconds,
            packets * 16384.0 / seconds / 1073741824.0,
            speedup,
            100.0 * speedup / workers as f64
        );
    }
}

fn parallel_stack_reassembly(label: &str, assemble: impl Fn(&mut [u8], usize, &[u8; 1024]) + Sync) {
    use std::sync::Barrier;
    use std::thread;

    const ITERATIONS: usize = 10_000;
    let mut baseline = 0.0;
    for workers in [1usize, 2, 4, 8, 16] {
        let mut samples = [0.0; 7];
        for sample in &mut samples {
            let ready = Barrier::new(workers + 1);
            let elapsed = thread::scope(|scope| {
                let mut handles = Vec::with_capacity(workers);
                for _ in 0..workers {
                    let ready = &ready;
                    let assemble = &assemble;
                    handles.push(scope.spawn(move || {
                        let source = [42; 1024];
                        let mut buffer = [0; 32768];
                        ready.wait();
                        for _ in 0..ITERATIONS {
                            assemble(black_box(&mut buffer), 16, &source);
                        }
                    }));
                }
                let start = Instant::now();
                ready.wait();
                for handle in handles {
                    handle.join().unwrap();
                }
                start.elapsed()
            });
            *sample = elapsed.as_secs_f64();
        }
        samples.sort_by(f64::total_cmp);
        let packets = (workers * ITERATIONS) as f64;
        let seconds = samples[3];
        let rate = packets / seconds;
        if workers == 1 {
            baseline = rate;
        }
        let speedup = rate / baseline;
        println!(
            "parallel stack {label} {workers:2} threads {:.2} datagrams/s {:.2} GiB/s speedup {:.2} efficiency {:.2}%",
            packets / seconds,
            packets * 16384.0 / seconds / 1073741824.0,
            speedup,
            100.0 * speedup / workers as f64
        );
    }
}

fn main() {
    parallel_stack_reassembly("range", assemble);
    parallel_stack_reassembly("bitmap", assemble_bitmap);
    parallel_reassembly("range", assemble);
    parallel_reassembly("bitmap", assemble_bitmap);
    ethernet_ipv4_reassembly();
    ethernet_ipv4_reassembly_bitmap();
    ethernet_reassembly();
    ethernet_reassembly_bitmap();
    let source = [42; 1024];
    let mut stack = [0; 32768];
    let pool = SlabPool::new(Layout::from_size_align(32768, 64).unwrap(), 1).unwrap();
    for count in [2, 4, 8, 16, 32] {
        measure("stack reuse", count, || {
            assemble(black_box(&mut stack), count, &source);
        });
        {
            let mut lease = pool.try_acquire().unwrap();
            measure("slab reuse", count, || {
                assemble(black_box(lease.as_mut()), count, &source);
            });
        }
        measure("slab checkout", count, || {
            let mut lease = pool.try_acquire().unwrap();
            assemble(black_box(lease.as_mut()), count, &source);
        });
    }
}
