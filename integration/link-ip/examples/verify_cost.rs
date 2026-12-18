//! Compare the same borrowed decoding path with and without checksum verification.
use ip_lattice::{ipv4, ipv6, model};
use link_lattice::{ethernet, model::MacAddress};
use std::{hint::black_box, time::Instant};

fn setup(bytes: &mut [u8], kind: ethernet::EtherType, v6: model::Ipv6Address) {
    let payload = ethernet::encode_header(
        bytes,
        MacAddress::new([2; 6]),
        MacAddress::new([4; 6]),
        &[],
        kind,
    )
    .unwrap();
    if kind == ethernet::EtherType::IPV4 {
        let v4 = model::Ipv4Address::new(192, 0, 2, 1);
        let mut ip =
            ipv4::Ipv4PacketMut::encode(payload, payload.len() - 20, v4, v4, 1, 64).unwrap();
        assert!(ipv4::icmp::encode_echo(ip.payload_mut(), false, 1, 2));
    } else {
        let mut ip =
            ipv6::Ipv6PacketMut::encode(payload, payload.len() - 40, v6, v6, 58, 64).unwrap();
        assert!(ipv6::icmp::encode_echo(
            ip.payload_mut(),
            false,
            1,
            2,
            v6,
            v6
        ));
    }
}

fn decode<const VERIFY: bool>(bytes: &[u8], addr: model::Ipv6Address) -> (u16, u16, &[u8]) {
    let frame = ethernet::EthernetFrameRef::parse(bytes).unwrap();
    let inner = frame.encapsulated().unwrap();
    match inner.ether_type() {
        ethernet::EtherType::IPV4 => {
            let packet = ipv4::Ipv4PacketRef::parse(inner.payload()).unwrap();
            let message = packet.icmp().unwrap();
            if VERIFY {
                assert!(packet.verify_header_checksum());
                assert!(message.verify_checksum());
            }
            message.echo().unwrap()
        }
        ethernet::EtherType::IPV6 => {
            let packet = ipv6::Ipv6PacketRef::parse(inner.payload()).unwrap();
            let message = packet.icmp().unwrap().unwrap();
            if VERIFY {
                assert!(message.verify_checksum(addr, addr));
            }
            message.echo().unwrap()
        }
        _ => unreachable!("fixture is an IP frame"),
    }
}

fn measure<const VERIFY: bool>(bytes: &[u8], addr: model::Ipv6Address) -> f64 {
    const N: u32 = 200_000;
    for _ in 0..10_000 {
        black_box(decode::<VERIFY>(black_box(bytes), addr));
    }
    let start = Instant::now();
    for _ in 0..N {
        black_box(decode::<VERIFY>(black_box(bytes), addr));
    }
    start.elapsed().as_secs_f64() * 1e9 / f64::from(N)
}

fn main() {
    println!("version,frame_bytes,parse_median_ns,verified_median_ns,paired_delta_median_ns");
    let addr = model::Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
    for (version, kind) in [
        (4, ethernet::EtherType::IPV4),
        (6, ethernet::EtherType::IPV6),
    ] {
        for size in [64, 1514, 9014] {
            let mut bytes = vec![0x5a; size];
            setup(&mut bytes, kind, addr);
            let echo = decode::<true>(&bytes, addr);
            assert_eq!(decode::<false>(&bytes, addr), echo);
            assert_eq!(
                echo.2.as_ptr(),
                bytes
                    .as_ptr()
                    .wrapping_add(if version == 4 { 42 } else { 62 })
            );
            let mut parse = [0.; 8];
            let mut checked = [0.; 8];
            let mut delta = [0.; 8];
            for i in 0..8 {
                if i % 2 == 0 {
                    parse[i] = measure::<false>(&bytes, addr);
                    checked[i] = measure::<true>(&bytes, addr);
                } else {
                    checked[i] = measure::<true>(&bytes, addr);
                    parse[i] = measure::<false>(&bytes, addr);
                }
                delta[i] = checked[i] - parse[i];
            }
            let median = |mut values: [f64; 8]| {
                values.sort_by(f64::total_cmp);
                f64::midpoint(values[3], values[4])
            };
            println!(
                "{version},{size},{:.2},{:.2},{:.2}",
                median(parse),
                median(checked),
                median(delta)
            );
        }
    }
}
