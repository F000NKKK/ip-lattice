//! CPU scaling of an in-memory Ethernet + IP + ICMP verified round trip.
//! No networking, physical line-rate, or payload-copy throughput is measured.

use ip_lattice::{ipv4, ipv6, model};
use link_lattice::{ethernet, model::MacAddress};
use mem_materia::{Buffer, native::SlabPool};
use std::alloc::Layout;
use std::hint::black_box;
use std::sync::{Barrier, OnceLock};
use std::thread;
use std::time::Instant;

#[derive(Clone, Copy)]
enum Mode {
    Reused,
    Local,
    Shared,
}

impl Mode {
    const ALL: [Self; 3] = [Self::Reused, Self::Local, Self::Shared];

    fn name(self) -> &'static str {
        match self {
            Self::Reused => "buffer-reuse",
            Self::Local => "worker-local-slab",
            Self::Shared => "shared-slab",
        }
    }
}

#[derive(Clone, Copy)]
struct Frame {
    size: usize,
    v6: bool,
}

impl Frame {
    fn new_pool(self, slots: usize) -> SlabPool {
        let pool = SlabPool::new(Layout::from_size_align(self.size, 64).unwrap(), slots).unwrap();
        // Keep all leases until every slot has been touched. No pool setup is timed.
        let _initial: Vec<_> = (0..slots)
            .map(|_| {
                let mut lease = pool.try_acquire().unwrap();
                lease.as_mut().fill(0x5a);
                lease
            })
            .collect();
        pool
    }

    #[inline]
    fn run(self, bytes: &mut [u8]) {
        let bytes = black_box(bytes);
        let source = MacAddress::new([2; 6]);
        let destination = MacAddress::new([4; 6]);
        if self.v6 {
            let tags = [
                ethernet::VlanTag::new(ethernet::EtherType::SERVICE_VLAN, 100).unwrap(),
                ethernet::VlanTag::new(ethernet::EtherType::VLAN, 200).unwrap(),
            ];
            let ip_bytes = ethernet::encode_header(
                bytes,
                source,
                destination,
                &tags,
                ethernet::EtherType::IPV6,
            )
            .unwrap();
            let addr = model::Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
            let mut ip =
                ipv6::Ipv6PacketMut::encode(ip_bytes, self.size - 22 - 40, addr, addr, 58, 64)
                    .unwrap();
            assert!(ipv6::icmp::encode_echo(
                ip.payload_mut(),
                false,
                1,
                2,
                addr,
                addr
            ));
            let frame = ethernet::EthernetFrameRef::parse(black_box(bytes)).unwrap();
            let ip = ipv6::Ipv6PacketRef::parse(frame.encapsulated().unwrap().payload()).unwrap();
            let icmp = ip.icmp().unwrap().unwrap();
            assert!(icmp.verify_checksum(ip.source(), ip.destination()));
            black_box(icmp);
        } else {
            let ip_bytes =
                ethernet::encode_header(bytes, source, destination, &[], ethernet::EtherType::IPV4)
                    .unwrap();
            let addr = model::Ipv4Address::new(192, 0, 2, 1);
            let mut ip =
                ipv4::Ipv4PacketMut::encode(ip_bytes, self.size - 14 - 20, addr, addr, 1, 64)
                    .unwrap();
            assert!(ipv4::icmp::encode_echo(ip.payload_mut(), false, 1, 2));
            let frame = ethernet::EthernetFrameRef::parse(black_box(bytes)).unwrap();
            let ip = ipv4::Ipv4PacketRef::parse(frame.encapsulated().unwrap().payload()).unwrap();
            assert!(ip.verify_header_checksum());
            let icmp = ip.icmp().unwrap();
            assert!(icmp.verify_checksum());
            black_box(icmp);
        }
    }
}

enum Storage {
    Reused(Buffer<Vec<u8>>),
    Slab(SlabPool),
}

impl Storage {
    fn run(&mut self, frame: Frame, count: u32) {
        match self {
            Self::Reused(buffer) => {
                for _ in 0..count {
                    frame.run(buffer.as_mut());
                    black_box(&mut *buffer);
                }
            }
            Self::Slab(pool) => {
                for _ in 0..count {
                    let mut buffer = Buffer::new(pool.try_acquire().unwrap());
                    buffer.retain(0..frame.size).unwrap();
                    frame.run(buffer.as_mut());
                    black_box(&mut buffer);
                    // The lease is returned to the pool on scope exit.
                }
            }
        }
    }
}

fn sample(frame: Frame, mode: Mode, workers: usize, iterations: u32) -> f64 {
    let shared = matches!(mode, Mode::Shared).then(|| frame.new_pool(workers));
    let mut storages: Vec<_> = (0..workers)
        .map(|_| match mode {
            Mode::Reused => Storage::Reused(Buffer::new(vec![0x5a; frame.size])),
            Mode::Local => Storage::Slab(frame.new_pool(1)),
            Mode::Shared => Storage::Slab(shared.as_ref().unwrap().clone()),
        })
        .collect();
    // Warm up each storage outside the timed interval, before releasing the workers.
    for storage in &mut storages {
        storage.run(frame, 10_000);
    }
    let barrier = Barrier::new(workers);
    let start = OnceLock::new();
    thread::scope(|scope| {
        let mut jobs = Vec::with_capacity(workers);
        for mut storage in storages {
            let (barrier, start) = (&barrier, &start);
            jobs.push(scope.spawn(move || {
                barrier.wait();
                start.get_or_init(Instant::now);
                storage.run(frame, iterations);
                Instant::now()
            }));
        }
        let end = jobs
            .into_iter()
            .map(|job| job.join().unwrap())
            .max()
            .unwrap();
        let seconds = end.duration_since(*start.get().unwrap()).as_secs_f64();
        workers as f64 * f64::from(iterations) / seconds / 1e6
    })
}

fn main() {
    // Reproducible defaults. Optional arguments are explicit worker counts.
    let mut workers: Vec<usize> = std::env::args()
        .skip(1)
        .map(|arg| arg.parse().expect("expected an integer worker count"))
        .collect();
    if workers.is_empty() {
        workers = vec![1, 2, 4, 8];
    }
    assert!(workers.iter().all(|n| (1..=64).contains(n)));
    workers.sort_unstable();
    workers.dedup();

    let iterations = 100_000;
    println!("ip,tags,frame_bytes,workers,owner,iters_per_worker,mpps_median,mpps_min,mpps_max");
    for frame in [
        Frame {
            size: 64,
            v6: false,
        },
        Frame {
            size: 1514,
            v6: true,
        },
    ] {
        for &count in &workers {
            let mut samples = [[0.0; 6]; 3];
            for (round, order) in [
                [0, 1, 2],
                [1, 2, 0],
                [2, 0, 1],
                [2, 1, 0],
                [1, 0, 2],
                [0, 2, 1],
            ]
            .into_iter()
            .enumerate()
            {
                for index in order {
                    samples[index][round] = sample(frame, Mode::ALL[index], count, iterations);
                }
            }
            for (mode, mut mpps) in Mode::ALL.into_iter().zip(samples) {
                mpps.sort_by(f64::total_cmp);
                let median = (mpps[2] + mpps[3]) / 2.0;
                let (ip, tags) = if frame.v6 { (6, 2) } else { (4, 0) };
                println!(
                    "{ip},{tags},{},{count},{},{iterations},{median:.3},{:.3},{:.3}",
                    frame.size,
                    mode.name(),
                    mpps[0],
                    mpps[5],
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_ownership_modes_process_both_protocols() {
        for mode in Mode::ALL {
            for frame in [
                Frame {
                    size: 64,
                    v6: false,
                },
                Frame {
                    size: 1514,
                    v6: true,
                },
            ] {
                assert!(sample(frame, mode, 2, 100).is_finite());
            }
        }
    }
}
