#![no_main]

#[path = "../../crates/ip-lattice/benches/support/bitmap.rs"]
mod bitmap;

use bitmap::BitmapAssembly;
use ip_lattice::reassembly::{Assembly, CompactAssembly, FragmentRange};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut left = [0u8; 512];
    let mut right = [0u8; 512];
    let mut compact_buffer = [0u8; 512];
    {
        let mut list = Assembly::<64>::new(&mut left);
        let mut bitmap = BitmapAssembly::new(&mut right);
        let mut compact = CompactAssembly::<64>::new(&mut compact_buffer);
        for chunk in data.chunks_exact(4).take(64) {
            let offset = u16::from(chunk[0] % 64);
            let more = chunk[1] & 1 != 0;
            let len = if more {
                8 * (1 + usize::from(chunk[2] % 8))
            } else {
                1 + usize::from(chunk[2] % 64)
            };
            let Ok(range) = FragmentRange::new(offset, len, more, 512) else {
                continue;
            };
            let payload = [chunk[3]; 64];
            let a = list.insert(range, &payload[..len]);
            let b = bitmap.insert(range, &payload[..len]);
            let c = compact.insert(range, &payload[..len]);
            assert_eq!(a.is_ok(), b.is_ok());
            assert_eq!(a.is_ok(), c.is_ok());
            assert_eq!(list.is_discarded(), compact.is_discarded());
            assert_eq!(list.complete(), compact.complete());
            assert_eq!(list.complete(), bitmap.complete());
        }
    }
    assert_eq!(left, right);
    assert_eq!(left, compact_buffer);

    use ip_lattice::IpPacketRef;
    use ip_lattice::reassembly::{DatagramFragment, TimedAssembly};
    use ip_lattice::model::checksum::checksum;

    let tail = &data[..data.len().min(256)];
    if tail.len() < 9 {
        return;
    }
    for version in [4, 6] {
        let header_len = if version == 4 { 20 } else { 48 };
        let mut frames = [[0u8; 304]; 2];
        let parts = [&tail[..8], &tail[8..]];
        for (index, frame) in frames.iter_mut().enumerate() {
            let len = parts[index].len();
            if version == 4 {
                frame[0] = 0x45;
                frame[2..4].copy_from_slice(&((20 + len) as u16).to_be_bytes());
                let flags = if index == 0 { 0x2000u16 } else { 1 };
                frame[6..8].copy_from_slice(&flags.to_be_bytes());
                frame[8] = 64;
                frame[9] = 17;
                let sum = checksum(&frame[..20], 0);
                frame[10..12].copy_from_slice(&sum.to_be_bytes());
            } else {
                frame[0] = 0x60;
                frame[4..6].copy_from_slice(&((8 + len) as u16).to_be_bytes());
                frame[6] = 44;
                frame[7] = 64;
                frame[40] = 17;
                frame[43] = if index == 0 { 1 } else { 8 };
            }
            frame[header_len..header_len + len].copy_from_slice(parts[index]);
        }
        let first = IpPacketRef::parse(&frames[0]).unwrap();
        let second = IpPacketRef::parse(&frames[1]).unwrap();
        let a = DatagramFragment::from_packet(&first, 256).unwrap().unwrap();
        let b = DatagramFragment::from_packet(&second, 256).unwrap().unwrap();
        let mut buffer = [0; 256];
        let mut header = [0; 40];
        let mut assembly = TimedAssembly::<2>::new(a.key(), 10, &mut buffer);
        assembly.insert_fragment(1, b).unwrap();
        assert!(assembly.complete(1).is_none());
        assembly.insert_fragment(2, a).unwrap();
        let packet = assembly.finalize(3, &first, &mut header).unwrap();
        assert_eq!(packet.payload, tail);
        let mut wire = [0; 296];
        let end = packet.header.len();
        wire[..end].copy_from_slice(packet.header);
        wire[end..end + tail.len()].copy_from_slice(packet.payload);
        let decoded = IpPacketRef::parse(&wire[..end + tail.len()]).unwrap();
        let upper = decoded.upper_layer().unwrap();
        assert_eq!(upper.payload(), tail);
        assert_eq!(upper.protocol(), 17);
    }
});
