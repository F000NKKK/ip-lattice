use ip_lattice::{IpPacketMut, IpPacketRef};

#[test]
fn malformed_packets_preserve_borrowed_bounds() {
    let mut state = 0x1234_5678u32;
    let mut bytes = [0u8; 256];
    for len in 0..=bytes.len() {
        for version in [4, 6] {
            for _ in 0..32 {
                for byte in &mut bytes[..len] {
                    state ^= state << 13;
                    state ^= state >> 17;
                    state ^= state << 5;
                    *byte = state as u8;
                }
                if len != 0 {
                    bytes[0] = (version << 4) | (bytes[0] & 15);
                }
                let input = &mut bytes[..len];
                let original = input.to_vec();
                let parsed = IpPacketRef::parse(input);
                let valid = parsed.is_ok();
                if let Ok(packet) = parsed {
                    assert_eq!(packet.bytes().as_ptr(), input.as_ptr());
                    assert!(packet.bytes().len() <= len);
                    assert!(packet.payload().len() <= packet.bytes().len());
                    match packet {
                        IpPacketRef::V4(packet) => {
                            let _ = packet.verify_header_checksum();
                            if let Some(icmp) = packet.icmp() {
                                let _ = icmp.verify_checksum();
                                let _ = icmp.echo();
                                let _ = icmp.quoted_packet();
                            }
                        }
                        IpPacketRef::V6(packet) => {
                            let _ = packet.upper_layer();
                            if let Ok(Some(icmp)) = packet.icmp() {
                                let _ = icmp.verify_checksum(packet.source(), packet.destination());
                                let _ = icmp.echo();
                                let _ = icmp.quoted_packet();
                            }
                        }
                    }
                }
                assert_eq!(IpPacketMut::parse(input).is_ok(), valid);
                assert_eq!(input, original.as_slice());
            }
        }
    }
}
