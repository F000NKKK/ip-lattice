use ip_lattice::{ipv4, ipv6, model};
use link_lattice::{ethernet, model::MacAddress};
use mem_materia::{Buffer, native::SlabPool};
use std::{alloc::Layout, hint::black_box, time::Instant};

fn measure_three(
    mut vec: impl FnMut(),
    mut buffer: impl FnMut(),
    mut slab: impl FnMut(),
) -> [[f64; 7]; 3] {
    fn sample(mut case: impl FnMut()) -> f64 {
        let start = Instant::now();
        for _ in 0..200_000 {
            case();
        }
        start.elapsed().as_secs_f64() * 1e9 / 200_000.0
    }

    for _ in 0..10_000 {
        vec();
        buffer();
        slab();
    }
    let mut rounds = [[0.0; 3]; 7];
    for (round, elapsed) in rounds.iter_mut().enumerate() {
        for offset in 0..3 {
            let index = (round + offset) % 3;
            elapsed[index] = match index {
                0 => sample(&mut vec),
                1 => sample(&mut buffer),
                _ => sample(&mut slab),
            };
        }
    }
    let mut samples = std::array::from_fn(|case| rounds.map(|elapsed| elapsed[case]));
    for case in &mut samples {
        case.sort_by(f64::total_cmp);
    }
    samples
}

fn main() {
    let v4 = model::Ipv4Address::new(192, 0, 2, 1);
    let v6 = model::Ipv6Address::new([0; 8]);
    let tags = [
        ethernet::VlanTag::new(ethernet::EtherType::SERVICE_VLAN, 100).unwrap(),
        ethernet::VlanTag::new(ethernet::EtherType::VLAN, 200).unwrap(),
    ];
    // Frame bytes exclude FCS, preamble and inter-frame gap.
    println!("owner,version,tags,frame_bytes,median_ns,min_ns,max_ns,mpps,gbps");
    for version in [4, 6] {
        for depth in 0..=2 {
            for size in [64usize, 1514, 9014] {
                let header = 14 + depth * 4;
                let ip_header = if version == 4 { 20 } else { 40 };
                if size < header + ip_header + 8 {
                    continue;
                }
                let pool = SlabPool::new(Layout::from_size_align(size, 64).unwrap(), 1).unwrap();
                let kind = if version == 4 {
                    ethernet::EtherType::IPV4
                } else {
                    ethernet::EtherType::IPV6
                };
                let mut initial = pool.try_acquire().unwrap();
                initial.as_mut().fill(0x5a);
                drop(initial);
                let encode = |owner: &mut [u8]| {
                    let payload = ethernet::encode_header(
                        owner,
                        MacAddress::new([2; 6]),
                        MacAddress::new([4; 6]),
                        &tags[..depth],
                        kind,
                    )
                    .unwrap();
                    if version == 4 {
                        let mut ip = ipv4::Ipv4PacketMut::encode(
                            payload,
                            size - header - ip_header,
                            v4,
                            v4,
                            1,
                            64,
                        )
                        .unwrap();
                        assert!(ipv4::icmp::encode_echo(ip.payload_mut(), false, 1, 2));
                    } else {
                        let mut ip = ipv6::Ipv6PacketMut::encode(
                            payload,
                            size - header - ip_header,
                            v6,
                            v6,
                            58,
                            64,
                        )
                        .unwrap();
                        assert!(ipv6::icmp::encode_echo(
                            ip.payload_mut(),
                            false,
                            1,
                            2,
                            v6,
                            v6
                        ));
                    }
                };
                let decode = |owner: &[u8]| {
                    let frame = match ethernet::EthernetFrame::from_owner(owner) {
                        Ok(frame) => frame,
                        Err(_) => panic!("invalid encoded frame"),
                    };
                    let view = frame.view().unwrap();
                    let inner = view.encapsulated().unwrap();
                    let payload = black_box(inner.payload());
                    if version == 4 {
                        let ip = ipv4::Ipv4PacketRef::parse(payload).unwrap();
                        assert!(ip.verify_header_checksum());
                        assert!(ip.icmp().unwrap().verify_checksum());
                    } else {
                        let ip = ipv6::Ipv6PacketRef::parse(payload).unwrap();
                        assert!(ip.icmp().unwrap().unwrap().verify_checksum(v6, v6));
                    }
                    black_box(frame.into_owner());
                };
                let process = |owner: &mut [u8]| {
                    encode(owner);
                    decode(owner);
                };
                let mut bytes = vec![0x5a; size];
                let mut buffer = Buffer::new(vec![0x5a; size]);
                let [vec_samples, buffer_samples, pool_samples] = measure_three(
                    || process(bytes.as_mut_slice()),
                    || process(buffer.as_mut()),
                    || {
                        let lease = pool.try_acquire().unwrap();
                        let mut owner = Buffer::new(lease);
                        owner.retain(0..size).unwrap();
                        process(owner.as_mut());
                        black_box(owner.into_parts());
                    },
                );
                let mut encode_bytes = vec![0x5a; size];
                let mut decode_bytes = vec![0x5a; size];
                encode(&mut decode_bytes);
                let [encode_samples, decode_samples, roundtrip_samples] = measure_three(
                    || encode(black_box(encode_bytes.as_mut_slice())),
                    || decode(black_box(decode_bytes.as_slice())),
                    || process(black_box(bytes.as_mut_slice())),
                );
                for (name, samples) in [
                    ("vec-reuse", vec_samples),
                    ("buffer-reuse", buffer_samples),
                    ("slab-checkout", pool_samples),
                    ("encode-only", encode_samples),
                    ("decode-only", decode_samples),
                    ("roundtrip-control", roundtrip_samples),
                ] {
                    let ns = samples[3];
                    println!(
                        "{name},{version},{depth},{size},{ns:.3},{:.3},{:.3},{:.3},{:.3}",
                        samples[0],
                        samples[6],
                        1000.0 / ns,
                        size as f64 * 8.0 / ns
                    );
                }
            }
        }
    }
}
