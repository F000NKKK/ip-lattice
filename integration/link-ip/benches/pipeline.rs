use ip_lattice::{ipv4, ipv6, model};
use link_lattice::{ethernet, model::MacAddress};
use mem_materia::{Buffer, native::SlabPool};
use std::{alloc::Layout, hint::black_box, time::Instant};

fn pipeline<B: AsRef<[u8]> + AsMut<[u8]>>(owner: B, version: u8, size: usize, tags: &[ethernet::VlanTag]) {
    let mut owner = Buffer::new(owner);
    owner.retain(0..size).unwrap();
    let v4 = model::Ipv4Address::new(192, 0, 2, 1);
    let v6 = model::Ipv6Address::new([0; 8]);
    let kind = if version == 4 {
        ethernet::EtherType::IPV4
    } else {
        ethernet::EtherType::IPV6
    };
    let payload = ethernet::encode_header(
        owner.as_mut(),
        MacAddress::new([2; 6]),
        MacAddress::new([4; 6]),
        tags,
        kind,
    )
    .unwrap();
    if version == 4 {
        let mut ip = ipv4::Ipv4PacketMut::encode(payload, size - 34 - tags.len() * 4, v4, v4, 1, 64).unwrap();
        assert!(ipv4::icmp::encode_echo(ip.payload_mut(), false, 1, 2));
    } else {
        let mut ip = ipv6::Ipv6PacketMut::encode(payload, size - 54 - tags.len() * 4, v6, v6, 58, 64).unwrap();
        assert!(ipv6::icmp::encode_echo(ip.payload_mut(), false, 1, 2, v6, v6));
    }
    let frame = match ethernet::EthernetFrame::from_owner(owner) {
        Ok(frame) => frame,
        Err(_) => panic!("invalid encoded frame"),
    };
    let view = frame.view().unwrap();
    let inner = view.encapsulated().unwrap();
    assert_eq!(inner.ether_type(), kind);
    assert_eq!(inner.tags().len(), tags.len());
    if version == 4 {
        let ip = ipv4::Ipv4PacketRef::parse(inner.payload()).unwrap();
        assert!(black_box(ip.verify_header_checksum()));
        assert!(black_box(ip.icmp().unwrap().verify_checksum()));
    } else {
        let ip = ipv6::Ipv6PacketRef::parse(inner.payload()).unwrap();
        assert!(black_box(ip.icmp().unwrap().unwrap().verify_checksum(v6, v6)));
    }
    black_box(frame.into_owner());
}

fn measure(label: &str, size: usize, mut run: impl FnMut()) {
    const ITERATIONS: usize = 200_000;
    for _ in 0..10_000 {
        run();
    }
    let mut samples = [0.0; 7];
    for sample in &mut samples {
        let start = Instant::now();
        for _ in 0..ITERATIONS {
            run();
        }
        *sample = start.elapsed().as_secs_f64() * 1e9 / ITERATIONS as f64;
    }
    samples.sort_by(f64::total_cmp);
    let ns = samples[3];
    println!(
        "{label:24} {size:5} B: {ns:9.2} ns/frame | {:8.2} Mpps | {:8.2} Gbit/s | min {:.2} max {:.2}",
        1000.0 / ns,
        size as f64 * 8.0 / ns,
        samples[0],
        samples[6]
    );
}

fn checksum_chains() {
    use mem_materia::{BufferChain, Segment};
    use model::checksum::{Checksum, checksum};

    for size in [1514, 9014] {
        let bytes: Vec<u8> = (0..size).map(|i| (i * 37 + 11) as u8).collect();
        let expected = checksum(&bytes, 0);
        measure("checksum contiguous", size, || {
            black_box(checksum(black_box(&bytes), 0));
        });
        for segment in [63, 64, 255, 256, 1023, 1024] {
            let mut chain = BufferChain::new(size, size.div_ceil(segment));
            for chunk in bytes.chunks(segment) {
                assert!(chain.push(Segment::new(chunk.to_vec())).is_ok());
            }
            let run = || {
                let mut stream = Checksum::new(0);
                stream.update_segments(black_box(&chain).chunks());
                stream.finish()
            };
            assert_eq!(run(), expected);
            measure(&format!("checksum chain {segment}"), size, || {
                black_box(run());
            });

            let count = size.div_ceil(segment);
            let pool = SlabPool::new(Layout::from_size_align(segment, 64).unwrap(), count).unwrap();
            let mut owned = BufferChain::new(size, count);
            for chunk in bytes.chunks(segment) {
                let mut lease = pool.try_acquire().unwrap();
                lease.as_mut()[..chunk.len()].copy_from_slice(chunk);
                let mut buffer = Buffer::new(lease);
                buffer.retain(0..chunk.len()).unwrap();
                assert!(owned.push(Segment::new(buffer)).is_ok());
            }
            let run = || {
                let mut stream = Checksum::new(0);
                stream.update_segments(black_box(&owned).chunks());
                stream.finish()
            };
            assert_eq!(run(), expected);
            measure(&format!("checksum owned {segment}"), size, || {
                black_box(run());
            });
            drop(owned);

            let mut borrowed = BufferChain::new(size, count);
            for chunk in bytes.chunks(segment) {
                let mut lease = pool.try_borrow().unwrap();
                lease.as_mut()[..chunk.len()].copy_from_slice(chunk);
                let mut buffer = Buffer::new(lease);
                buffer.retain(0..chunk.len()).unwrap();
                assert!(borrowed.push(Segment::new(buffer)).is_ok());
            }
            let run = || {
                let mut stream = Checksum::new(0);
                stream.update_segments(black_box(&borrowed).chunks());
                stream.finish()
            };
            assert_eq!(run(), expected);
            measure(&format!("checksum borrowed {segment}"), size, || {
                black_box(run());
            });
        }
    }
}

fn lease_lifecycle() {
    for size in [64, 1514, 9014] {
        let pool = SlabPool::new(Layout::from_size_align(size, 64).unwrap(), 1).unwrap();
        measure("lease owned lifecycle", size, || {
            let lease = black_box(&pool).try_acquire().unwrap();
            drop(black_box(lease));
        });
        measure("lease borrowed lifecycle", size, || {
            let lease = black_box(&pool).try_borrow().unwrap();
            drop(black_box(lease));
        });
        measure("vec alloc zeroed drop", size, || {
            drop(black_box(vec![0u8; black_box(size)]));
        });
    }
}

fn parallel_lifecycle<const OWNED: bool, const FULL: bool>() {
    use std::sync::{Barrier, OnceLock};
    use std::thread;

    const SIZE: usize = 1514;
    let iterations = if FULL { 20_000 } else { 100_000 };
    let layout = Layout::from_size_align(SIZE, 64).unwrap();
    for workers in [1, 2, 4, 8, 16] {
        for shared in [true, false] {
            let pools: Vec<_> = (0..if shared { 1 } else { workers })
                .map(|_| SlabPool::new(layout, if shared { workers } else { 1 }).unwrap())
                .collect();
            let ready = Barrier::new(workers + 1);
            let mut samples = [0.0; 7];
            for sample in &mut samples {
                *sample = thread::scope(|scope| {
                    let start = OnceLock::new();
                    let mut handles = Vec::with_capacity(workers);
                    for worker in 0..workers {
                        let pool = &pools[if shared { 0 } else { worker }];
                        let ready = &ready;
                        let start = &start;
                        handles.push(scope.spawn(move || {
                            for _ in 0..1000 {
                                if OWNED {
                                    let lease = pool.try_acquire().unwrap();
                                    if FULL {
                                        pipeline(lease, 6, SIZE, &[]);
                                    } else {
                                        drop(black_box(lease));
                                    }
                                } else {
                                    let lease = pool.try_borrow().unwrap();
                                    if FULL {
                                        pipeline(lease, 6, SIZE, &[]);
                                    } else {
                                        drop(black_box(lease));
                                    }
                                }
                            }
                            ready.wait();
                            let began: &Instant = start.wait();
                            for _ in 0..iterations {
                                if OWNED {
                                    let lease = pool.try_acquire().unwrap();
                                    if FULL {
                                        pipeline(lease, 6, SIZE, &[]);
                                    } else {
                                        drop(black_box(lease));
                                    }
                                } else {
                                    let lease = pool.try_borrow().unwrap();
                                    if FULL {
                                        pipeline(lease, 6, SIZE, &[]);
                                    } else {
                                        drop(black_box(lease));
                                    }
                                }
                            }
                            began.elapsed().as_secs_f64()
                        }));
                    }
                    ready.wait();
                    start.set(Instant::now()).unwrap();
                    let elapsed = handles
                        .into_iter()
                        .map(|handle| handle.join().unwrap())
                        .fold(0.0_f64, f64::max);
                    elapsed * 1e9 / (workers * iterations) as f64
                });
            }
            samples.sort_by(f64::total_cmp);
            println!(
                "parallel full={FULL} owned={OWNED} shared={shared} workers={workers}: median {:.2} ns/op aggregate | {:.2} Mops/s | min {:.2} max {:.2}",
                samples[3], 1000.0 / samples[3], samples[0], samples[6]
            );
        }
    }
}

fn main() {
    println!("available parallelism: {:?}", std::thread::available_parallelism());
    parallel_lifecycle::<false, false>();
    parallel_lifecycle::<true, false>();
    parallel_lifecycle::<false, true>();
    parallel_lifecycle::<true, true>();
    lease_lifecycle();
    checksum_chains();
    println!("Ethernet frame bytes excluding FCS; software processing, not wire throughput");
    let tags = [
        ethernet::VlanTag::new(ethernet::EtherType::SERVICE_VLAN, 100).unwrap(),
        ethernet::VlanTag::new(ethernet::EtherType::VLAN, 200).unwrap(),
    ];
    for size in [64, 1514, 9014] {
        let pool = SlabPool::new(Layout::from_size_align(size, 64).unwrap(), 1).unwrap();
        for version in [4, 6] {
            for depth in 0..=2 {
                let minimum = 14 + depth * 4 + if version == 4 { 20 } else { 40 } + 8;
                if size < minimum {
                    continue;
                }
                let tags = &tags[2 - depth..];
                measure(&format!("IPv{version} owned tags={depth}"), size, || {
                    pipeline(pool.try_acquire().unwrap(), black_box(version), size, tags);
                });
                measure(&format!("IPv{version} borrowed tags={depth}"), size, || {
                    pipeline(pool.try_borrow().unwrap(), black_box(version), size, tags);
                });
            }
        }
    }
}
