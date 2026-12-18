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

#[test]
fn echo_reply_matches_fresh_encoding_in_the_same_buffer() {
    let source = Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
    let destination = Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]);
    for len in [8, 9, 64, 129, 1514, 9015] {
        for (byte, id, seq) in [(0, 0, 0), (0, u16::MAX, 0), (0xbb, 17, 91)] {
            let mut original = vec![byte; len];
            let mut expected = original.clone();
            assert!(ipv4::icmp::encode_echo(&mut original, false, id, seq));
            assert!(ipv4::icmp::encode_echo(&mut expected, true, id, seq));
            let original_ptr = original.as_ptr();
            let mut message = ipv4::icmp::MessageMut::parse(&mut original).unwrap();
            assert!(message.reply_to_echo());
            assert!(!message.reply_to_echo());
            assert_eq!(message.view().bytes().as_ptr(), original_ptr);
            assert!(message.view().verify_checksum());
            assert_eq!(original, expected);

            assert!(ipv6::icmp::encode_echo(
                &mut original,
                false,
                id,
                seq,
                source,
                destination
            ));
            assert!(ipv6::icmp::encode_echo(
                &mut expected,
                true,
                id,
                seq,
                destination,
                source
            ));
            let mut message = ipv6::icmp::MessageMut::parse(&mut original).unwrap();
            assert!(message.reply_to_echo(source, destination));
            assert!(!message.reply_to_echo(destination, source));
            assert_eq!(message.view().bytes().as_ptr(), original_ptr);
            assert!(message.view().verify_checksum(destination, source));
            assert_eq!(original, expected);
        }
    }
}

#[test]
fn echo_reply_rejects_bad_requests_without_editing() {
    let a = Ipv6Address::new([0; 8]);
    let b = Ipv6Address::new([0, 0, 0, 0, 0, 0, 0, 1]);
    for (length, offset, change) in [(7, 0, 0), (9, 8, 1), (9, 1, 1), (9, 0, 1)] {
        let mut bytes = [0; 9];
        ipv4::icmp::encode_echo(&mut bytes, false, 1, 2);
        bytes[offset] ^= change;
        let before = bytes;
        assert!(
            !ipv4::icmp::MessageMut::parse(&mut bytes[..length])
                .unwrap()
                .reply_to_echo()
        );
        assert_eq!(bytes, before);

        ipv6::icmp::encode_echo(&mut bytes, false, 1, 2, a, b);
        bytes[offset] ^= change;
        let before = bytes;
        assert!(
            !ipv6::icmp::MessageMut::parse(&mut bytes[..length])
                .unwrap()
                .reply_to_echo(a, b)
        );
        assert_eq!(bytes, before);
    }
    let mut bytes = [0; 8];
    ipv6::icmp::encode_echo(&mut bytes, false, 1, 2, a, b);
    let before = bytes;
    assert!(
        !ipv6::icmp::MessageMut::parse(&mut bytes)
            .unwrap()
            .reply_to_echo(a, a)
    );
    assert_eq!(bytes, before);
}
