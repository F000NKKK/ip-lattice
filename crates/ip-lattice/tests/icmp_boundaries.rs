use ip_lattice::{IpPacket, IpPacketRef, ipv4, ipv6, model::Ipv6Address};

#[test]
fn link_padding_cannot_complete_a_short_icmp_header() {
    let v4 = ip_lattice::model::Ipv4Address::new(192, 0, 2, 1);
    let v6 = Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
    for (header, echo_type) in [(20, 8), (40, 128)] {
        for length in 0..=9 {
            let mut bytes = [0xa5; 64];
            if header == 20 {
                ipv4::Ipv4PacketMut::encode(&mut bytes, length, v4, v4, 1, 64).unwrap();
            } else {
                ipv6::Ipv6PacketMut::encode(&mut bytes, length, v6, v6, 58, 64).unwrap();
            }
            // Write a complete-looking Echo header into the scratch buffer.
            // Short declared payloads put part (or all) of it in link padding.
            bytes[header..header + 8].copy_from_slice(&[echo_type, 0, 0, 0, 0, 1, 0, 2]);
            let original = bytes;
            let base = bytes.as_ptr();
            let mut owner = IpPacket::from_owner(&mut bytes[..]).unwrap();
            {
                let view = owner.view().unwrap();
                assert_eq!(view.payload().len(), length);
                match view {
                    IpPacketRef::V4(packet) => {
                        let message = packet.icmp();
                        assert_eq!(message.is_some(), length >= 4);
                        assert_eq!(
                            message
                                .and_then(|m| m.echo())
                                .map(|(_, _, data)| data.len()),
                            length.checked_sub(8)
                        );
                    }
                    IpPacketRef::V6(packet) => {
                        let message = packet.icmp().unwrap();
                        assert_eq!(message.is_some(), length >= 4);
                        assert_eq!(
                            message
                                .and_then(|m| m.echo())
                                .map(|(_, _, data)| data.len()),
                            length.checked_sub(8)
                        );
                    }
                }
            }
            let mut packet = owner.view_mut().unwrap();
            let payload = packet.payload_mut();
            assert_eq!(payload.as_ptr(), base.wrapping_add(header));
            if length < 8 {
                let encoded = if header == 20 {
                    ipv4::icmp::encode_echo(payload, true, 1, 2)
                } else {
                    ipv6::icmp::encode_echo(payload, true, 1, 2, v6, v6)
                };
                assert!(!encoded);
            }
            let returned = owner.into_owner();
            assert_eq!(returned.as_ptr(), base);
            assert_eq!(returned, &original);
        }
    }
}

#[test]
fn mtu_error_encoders_do_not_modify_short_buffers() {
    let v6 = Ipv6Address::new([0; 8]);
    let original = [0xa5; 16];
    for length in 0..8 {
        let mut bytes = original;
        assert!(!ipv4::icmp::encode_packet_too_big(
            &mut bytes[..length],
            1280
        ));
        assert_eq!(bytes, original);
        assert!(!ipv6::icmp::encode_packet_too_big(
            &mut bytes[..length],
            1280,
            v6,
            v6
        ));
        assert_eq!(bytes, original);
    }
}
