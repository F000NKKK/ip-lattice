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

fn main() {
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
