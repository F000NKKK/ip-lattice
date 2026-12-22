use ip_lattice::{ipv4, ipv6, model};
use std::hint::black_box;
use std::time::Instant;

fn measure(label: &str, size: usize, mut operation: impl FnMut()) {
    const N: u32 = 1_000_000;
    for _ in 0..10_000 {
        operation();
    }
    let mut samples = [0.0_f64; 7];
    for sample in &mut samples {
        let start = Instant::now();
        for _ in 0..N {
            operation();
        }
        *sample = start.elapsed().as_secs_f64() * 1e9 / f64::from(N);
    }
    samples.sort_by(f64::total_cmp);
    println!(
        "{label:24} {size:5} bytes median {:10.2} ns/op min {:10.2} max {:10.2}",
        samples[3], samples[0], samples[6]
    );
}

fn extension_comparison() {
    for size in [64usize, 1514, 9014] {
        for count in [1usize, 2] {
            let mut bytes = vec![0u8; size];
            bytes[0] = 0x60;
            bytes[4..6].copy_from_slice(&((size - 40) as u16).to_be_bytes());
            bytes[6] = 0;
            bytes[7] = 64;
            bytes[40] = if count == 1 { 17 } else { 60 };
            if count == 2 {
                bytes[48] = 17;
            }
            let expected = &bytes[40 + count * 8..];
            let lattice = ipv6::Ipv6PacketRef::parse(&bytes).unwrap();
            let ether = etherparse::Ipv6Slice::from_slice(&bytes).unwrap();
            assert_eq!(lattice.upper_layer().unwrap().payload(), expected);
            assert_eq!(ether.payload().payload, expected);
            measure(&format!("lattice ipv6 ext {count}"), size, || {
                let packet = ipv6::Ipv6PacketRef::parse(black_box(&bytes)).unwrap();
                let upper = packet.upper_layer().unwrap();
                black_box((packet.hop_limit(), upper.payload()));
            });
            measure(&format!("etherparse ipv6 ext {count}"), size, || {
                let packet = etherparse::Ipv6Slice::from_slice(black_box(&bytes)).unwrap();
                black_box((packet.header().hop_limit(), packet.payload().payload));
            });
        }
    }
}

fn checksum_comparison() {
    for words in [0usize, 1, 5, 10] {
        let mut bytes = vec![0u8; 20 + words * 4];
        bytes[0] = 0x45 + words as u8;
        let length = bytes.len() as u16;
        bytes[2..4].copy_from_slice(&length.to_be_bytes());
        bytes[8] = 64;
        bytes[9] = 17;
        bytes[12..16].copy_from_slice(&[192, 0, 2, 1]);
        bytes[16..20].copy_from_slice(&[192, 0, 2, 2]);
        // Zero-filled options represent end-of-list followed by padding.
        let expected = model::checksum::checksum(&bytes, 0);
        let header = etherparse::Ipv4HeaderSlice::from_slice(&bytes).unwrap();
        assert_eq!(header.to_header().calc_header_checksum(), expected);
        measure("lattice ipv4 checksum", bytes.len(), || {
            black_box(model::checksum::checksum(black_box(&bytes), 0));
        });
        measure("etherparse parse+checksum", bytes.len(), || {
            let header = etherparse::Ipv4HeaderSlice::from_slice(black_box(&bytes)).unwrap();
            black_box(header.to_header().calc_header_checksum());
        });
        let header = header.to_header();
        measure("etherparse owned checksum", bytes.len(), || {
            black_box(black_box(&header).calc_header_checksum());
        });
    }
}

fn incremental_checksum_comparison() {
    for words in [0usize, 1, 5, 10] {
        let mut bytes = vec![0u8; 20 + words * 4];
        bytes[0] = 0x45 + words as u8;
        let length = bytes.len() as u16;
        bytes[2..4].copy_from_slice(&length.to_be_bytes());
        bytes[8] = 64;
        bytes[9] = 17;
        bytes[12..16].copy_from_slice(&[192, 0, 2, 1]);
        bytes[16..20].copy_from_slice(&[192, 0, 2, 2]);
        let original = model::checksum::checksum(&bytes, 0);
        let old = u16::from_be_bytes([64, 17]);
        let new = u16::from_be_bytes([63, 17]);
        bytes[8] = 63;
        let expected = model::checksum::checksum(&bytes, 0);
        assert_eq!(model::checksum::replace_word(original, old, new), expected);
        measure("lattice incremental", bytes.len(), || {
            black_box(model::checksum::replace_word(
                black_box(original),
                black_box(old),
                black_box(new),
            ));
        });
        measure("lattice full recompute", bytes.len(), || {
            black_box(model::checksum::checksum(black_box(&bytes), 0));
        });
        measure("etherparse recompute", bytes.len(), || {
            let header = etherparse::Ipv4HeaderSlice::from_slice(black_box(&bytes)).unwrap();
            black_box(header.to_header().calc_header_checksum());
        });
    }
}

fn encode_comparison() {
    let v4 = model::Ipv4Address::new(192, 0, 2, 1);
    let v6 = model::Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
    let v6_bytes = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    for size in [64usize, 1514, 9014] {
        let mut lattice = vec![0u8; size];
        let mut ether = vec![0u8; size];
        let mut header = etherparse::Ipv4Header::new(
            (size - 20) as u16,
            64,
            etherparse::IpNumber::UDP,
            [192, 0, 2, 1],
            [192, 0, 2, 1],
        )
        .unwrap();
        ipv4::Ipv4PacketMut::encode(&mut lattice, size - 20, v4, v4, 17, 64).unwrap();
        header.dont_fragment = false;
        header.write(&mut &mut ether[..20]).unwrap();
        let parsed = etherparse::Ipv4HeaderSlice::from_slice(&lattice).unwrap();
        assert_eq!(
            parsed.to_header().calc_header_checksum(),
            parsed.header_checksum()
        );
        assert_eq!(&lattice[..20], &ether[..20]);
        measure("lattice ipv4 encode", size, || {
            ipv4::Ipv4PacketMut::encode(
                black_box(&mut lattice),
                black_box(size - 20),
                black_box(v4),
                black_box(v4),
                17,
                black_box(64),
            )
            .unwrap();
            black_box(&lattice);
        });
        measure("etherparse ipv4 write", size, || {
            black_box(&header)
                .write(&mut &mut black_box(&mut ether)[..20])
                .unwrap();
            black_box(&ether);
        });
        measure("etherparse ipv4 new+write", size, || {
            let mut header = etherparse::Ipv4Header::new(
                black_box((size - 20) as u16),
                black_box(64),
                etherparse::IpNumber::UDP,
                black_box([192, 0, 2, 1]),
                black_box([192, 0, 2, 1]),
            )
            .unwrap();
            header.dont_fragment = false;
            header.write(&mut &mut black_box(&mut ether)[..20]).unwrap();
            black_box(&ether);
        });
        let header = etherparse::Ipv6Header {
            traffic_class: 0,
            flow_label: Default::default(),
            payload_length: (size - 40) as u16,
            next_header: etherparse::IpNumber::UDP,
            hop_limit: 64,
            source: v6_bytes,
            destination: v6_bytes,
        };
        ipv6::Ipv6PacketMut::encode(&mut lattice, size - 40, v6, v6, 17, 64).unwrap();
        header.write(&mut &mut ether[..40]).unwrap();
        assert_eq!(&lattice[..40], &ether[..40]);
        measure("etherparse ipv6 new+write", size, || {
            let header = etherparse::Ipv6Header {
                traffic_class: 0,
                flow_label: Default::default(),
                payload_length: black_box((size - 40) as u16),
                next_header: etherparse::IpNumber::UDP,
                hop_limit: black_box(64),
                source: black_box(v6_bytes),
                destination: black_box(v6_bytes),
            };
            header.write(&mut &mut black_box(&mut ether)[..40]).unwrap();
            black_box(&ether);
        });
        measure("lattice ipv6 encode", size, || {
            ipv6::Ipv6PacketMut::encode(
                black_box(&mut lattice),
                black_box(size - 40),
                black_box(v6),
                black_box(v6),
                17,
                black_box(64),
            )
            .unwrap();
            black_box(&lattice);
        });
        measure("etherparse ipv6 write", size, || {
            black_box(&header)
                .write(&mut &mut black_box(&mut ether)[..40])
                .unwrap();
            black_box(&ether);
        });
    }
}

fn main() {
    encode_comparison();
    incremental_checksum_comparison();
    checksum_comparison();
    extension_comparison();
    let v4 = model::Ipv4Address::new(192, 0, 2, 1);
    let v6 = model::Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
    for size in [64, 1514, 9014] {
        let mut bytes = vec![0; size];
        ipv4::Ipv4PacketMut::encode(&mut bytes, size - 20, v4, v4, 17, 64).unwrap();
        measure("lattice ipv4", size, || {
            let packet = ipv4::Ipv4PacketRef::parse(black_box(&bytes)).unwrap();
            black_box((packet.ttl(), packet.payload().len()));
        });
        measure("lattice ipv4 header", size, || {
            let packet = ipv4::Ipv4PacketRef::parse(black_box(&bytes)).unwrap();
            black_box((packet.ttl(), packet.protocol()));
        });
        measure("etherparse ipv4 header", size, || {
            let packet = etherparse::Ipv4Slice::from_slice(black_box(&bytes)).unwrap();
            black_box((packet.header().ttl(), packet.header().protocol()));
        });
        measure("etherparse ipv4", size, || {
            let packet = etherparse::Ipv4Slice::from_slice(black_box(&bytes)).unwrap();
            black_box((packet.header().ttl(), packet.payload().payload.len()));
        });
        ipv6::Ipv6PacketMut::encode(&mut bytes, size - 40, v6, v6, 17, 64).unwrap();
        measure("lattice ipv6", size, || {
            let packet = ipv6::Ipv6PacketRef::parse(black_box(&bytes)).unwrap();
            let upper = packet.upper_layer().unwrap();
            black_box((packet.hop_limit(), upper.payload().len()));
        });
        measure("lattice ipv6 header", size, || {
            let packet = ipv6::Ipv6PacketRef::parse(black_box(&bytes)).unwrap();
            black_box((packet.hop_limit(), packet.payload().len()));
        });
        measure("etherparse ipv6 header", size, || {
            let packet = etherparse::Ipv6Slice::from_slice(black_box(&bytes)).unwrap();
            black_box((packet.header().hop_limit(), packet.payload().payload.len()));
        });
        measure("etherparse ipv6", size, || {
            let packet = etherparse::Ipv6Slice::from_slice(black_box(&bytes)).unwrap();
            black_box((packet.header().hop_limit(), packet.payload().payload.len()));
        });
    }
}
