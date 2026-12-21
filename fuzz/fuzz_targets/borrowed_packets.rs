#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/ip-lattice/tests/support/packet_contract.rs"]
mod packet_contract;

fuzz_target!(|input: &[u8]| {
    packet_contract::check_packets(input);

    // Independent 16-bit reference with arbitrary initial sums and
    // even split boundaries, including the native-endian fast path.
    use ip_lattice::model::checksum::{checksum, sum_words, replace_word};
    let mut seed = [0; 8];
    let count = input.len().min(seed.len());
    seed[..count].copy_from_slice(&input[..count]);
    let initial = u64::from_be_bytes(seed);
    let boundary = (initial as usize % (input.len() / 2 + 1)) * 2;
    for initial in [0, initial, u64::MAX - (initial & 0xffff)] {
        let mut sum = initial;
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        for word in input.chunks(2) {
            sum += u64::from(u16::from_be_bytes([word[0], word.get(1).copied().unwrap_or(0)]));
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let expected = !(sum as u16);
        assert_eq!(checksum(input, initial), expected);
        let partial = sum_words(&input[..boundary], initial);
        assert_eq!(checksum(&input[boundary..], partial), expected);
    }

    // Arbitrary (including odd) segment boundaries and empty updates.
    let first = (initial as usize) % (input.len() + 1);
    let second = first + ((initial >> 32) as usize) % (input.len() - first + 1);
    for initial in [0, initial, u64::MAX] {
        let mut stream = ip_lattice::model::checksum::Checksum::new(initial);
        stream.update(&input[..first]);
        assert_eq!(stream.finish(), checksum(&input[..first], initial));
        stream.update(&[]);
        stream.update(&input[first..second]);
        stream.update(&input[second..]);
        assert_eq!(stream.finish(), checksum(input, initial));
    }

    // Keep a nonzero unchanged word so the full checksum and RFC 1624
    // replacement have the same one's-complement zero representation.
    let old = u16::from_be_bytes([seed[0], seed[1]]);
    let new = u16::from_be_bytes([seed[2], seed[3]]);
    let fixed = u16::from_be_bytes([seed[4], seed[5]]) | 1;
    let [a, b] = fixed.to_be_bytes();
    let [c, d] = old.to_be_bytes();
    let [e, f] = new.to_be_bytes();
    let original = checksum(&[a, b, c, d], 0);
    let updated = replace_word(original, old, new);
    let sum = u32::from(fixed) + u32::from(new);
    let expected = !(((sum & 0xffff) + (sum >> 16)) as u16);
    assert_eq!(updated, expected);
    assert_eq!(updated, checksum(&[a, b, e, f], 0));

    // Every successful option must borrow the next contiguous wire region.
    use ip_lattice::ipv6::icmp::ndp;
    let mut offset = 0;
    let mut options = ndp::Options::new(input);
    while let Some(option) = options.next() {
        match option {
            Ok(option) => {
                let bytes = option.bytes();
                assert_eq!(bytes.as_ptr(), input[offset..].as_ptr());
                assert_eq!(bytes.len(), usize::from(bytes[1]) * 8);
                assert!(bytes.len() >= 8);
                assert_eq!(option.data(), &bytes[2..]);
                let _ = option.link_layer_address();
                let _ = option.mtu();
                let _ = option.prefix_information();
                let _ = option.redirected_packet();
                offset += bytes.len();
            }
            Err(_) => {
                assert!(options.next().is_none());
                break;
            }
        }
    }
    assert!(options.next().is_none());

    // Valid fixed headers and checksums let arbitrary option bytes reach
    // envelope validation instead of being rejected at the checksum gate.
    let address = ip_lattice::model::Ipv6Address::new([0xfe80, 0, 0, 0, 0, 0, 0, 1]);
    for (fields, header_len) in [
        (ndp::MessageFields::RouterSolicitation, 8),
        (ndp::MessageFields::RouterAdvertisement(ndp::RouterAdvertisement {
            current_hop_limit: 64,
            managed: true,
            other: false,
            default_router: core::num::NonZeroU16::new(u16::from_be_bytes([seed[0], seed[1]])).map(
                |lifetime| ndp::DefaultRouter {
                    lifetime,
                    preference: match seed[2] % 3 {
                        0 => ndp::RoutePreference::High,
                        1 => ndp::RoutePreference::Medium,
                        _ => ndp::RoutePreference::Low,
                    },
                },
            ),
            reachable_time: 30000,
            retrans_timer: 1000,
        }), 16),
        (ndp::MessageFields::NeighborAdvertisement {
            target: address,
            router: true,
            solicited: false,
            override_flag: true,
        }, 24),
        (ndp::MessageFields::NeighborSolicitation { target: address }, 24),
        (ndp::MessageFields::Redirect { target: address, destination: address }, 40),
    ] {
        let tail = &input[..input.len().min(4096)];
        let mut bytes = vec![0; header_len + tail.len()];
        bytes[header_len..].copy_from_slice(tail);
        assert!(ndp::encode_message(&mut bytes, fields, address, address));
        let message = ndp::MessageRef::parse(&bytes).unwrap();
        assert_eq!(&message.bytes()[header_len..], tail);
        match fields {
            ndp::MessageFields::RouterAdvertisement(ra) => {
                assert_eq!(message.router_advertisement(), Some(ra));
            }
            ndp::MessageFields::NeighborAdvertisement { target, router, solicited, override_flag } => {
                assert_eq!(message.target(), Some(target));
                assert_eq!(message.neighbor_flags(), Some((router, solicited, override_flag)));
            }
            ndp::MessageFields::NeighborSolicitation { target } => {
                assert_eq!(message.target(), Some(target));
            }
            ndp::MessageFields::Redirect { target, destination } => {
                assert_eq!(message.target(), Some(target));
                assert_eq!(message.redirect_destination(), Some(destination));
            }
            ndp::MessageFields::RouterSolicitation => {}
        }
        let expected = ndp::Options::new(tail)
            .try_for_each(|option| option.map(|_| ()))
            .map_err(ndp::ValidationError::Options);
        assert_eq!(message.validate_envelope(address, address, 255, false), expected);
        assert_eq!(
            message.validate_envelope(address, address, 254, false),
            Err(ndp::ValidationError::HopLimit)
        );
        assert_eq!(
            message.validate_envelope(address, address, 255, true),
            Err(ndp::ValidationError::Fragmented)
        );
    }

    // Full IPv6 envelope with arbitrary NDP options and valid checksum.
    {
        use ip_lattice::ipv6::{Ipv6PacketMut, Ipv6PacketRef};
        let destination = ip_lattice::model::Ipv6Address::new([0xff02, 0, 0, 0, 0, 0, 0, 2]);
        let tail = &input[..input.len().min(4096)];
        let mut bytes = vec![0; 48 + tail.len()];
        let mut packet = Ipv6PacketMut::encode(
            &mut bytes, 8 + tail.len(), address, destination, 58, 255,
        ).unwrap();
        let payload = packet.payload_mut();
        payload[8..].copy_from_slice(tail);
        assert!(ndp::encode_message(payload, ndp::MessageFields::RouterSolicitation, address, destination));
        let packet = Ipv6PacketRef::parse(&bytes).unwrap();
        let expected = ndp::Options::new(tail)
            .try_for_each(|option| option.map(|_| ()))
            .map_err(ndp::ValidationError::Options);
        match (ndp::validate_packet(&packet, address, destination), expected) {
            (Ok(Some(message)), Ok(())) => {
                assert_eq!(message.bytes().as_ptr(), bytes[40..].as_ptr());
                assert_eq!(&message.bytes()[8..], tail);
            }
            (Err(ndp::PacketValidationError::Validation(actual)), Err(expected)) => {
                assert_eq!(actual, expected);
            }
            _ => panic!("unexpected NDP packet validation result"),
        }
        bytes[7] = seed[0] % 255;
        let packet = Ipv6PacketRef::parse(&bytes).unwrap();
        assert!(matches!(
            ndp::validate_packet(&packet, address, destination),
            Err(ndp::PacketValidationError::Validation(ndp::ValidationError::HopLimit))
        ));
    }

    // RFC 4884: arbitrary malformed structures and valid in-place roundtrips.
    {
        use ip_lattice::model::icmp_extension::{ExtensionRef, encode_object};
        use ip_lattice::{ipv4, ipv6};

        if let Some(extension) = ExtensionRef::parse(input) {
            let mut offset = 4;
            for object in extension.object_views() {
                assert_eq!(object.bytes().as_ptr(), input[offset..].as_ptr());
                assert_eq!(object.payload(), &object.bytes()[4..]);
                offset += object.bytes().len();
            }
            assert_eq!(offset, input.len());
        }
        let count = input.len().min(1024) / 4;
        let quote_len = 128 + usize::from(seed[0] % 32) * 8;
        let mut bytes = vec![0; 8 + quote_len + 4 + 8 * (count + 1)];
        let quote_end = 8 + quote_len;
        for (index, byte) in bytes[8..quote_end].iter_mut().enumerate() {
            *byte = input.get(index).copied().unwrap_or(seed[1]);
        }
        for (index, object) in bytes[quote_end + 4..].chunks_exact_mut(8).enumerate() {
            let data = input.get(index * 4..index * 4 + 4).unwrap_or(&seed[..4]);
            object[4..].copy_from_slice(data);
            assert!(encode_object(object, seed[2], seed[3]));
        }
        let original = bytes.clone();
        let address = ip_lattice::model::Ipv6Address::new([0; 8]);
        for version in [4, 6] {
            if version == 4 {
                assert!(ipv4::icmp::encode_time_exceeded(&mut bytes, 0));
                assert!(ipv4::icmp::encode_extended_quote(&mut bytes, quote_len));
                let message = ipv4::icmp::MessageRef::parse(&bytes).unwrap();
                assert!(message.verify_checksum());
                let (quote, extension) = message.extended_quote().unwrap();
                assert_eq!(quote, &original[8..quote_end]);
                assert_eq!(extension.object_views().count(), count + 1);
            } else {
                assert!(ipv6::icmp::encode_time_exceeded(&mut bytes, 0, address, address));
                assert!(ipv6::icmp::encode_extended_quote(&mut bytes, quote_len, address, address));
                let message = ipv6::icmp::MessageRef::parse(&bytes).unwrap();
                assert!(message.verify_checksum(address, address));
                let (quote, extension) = message.extended_quote().unwrap();
                assert_eq!(quote, &original[8..quote_end]);
                assert_eq!(extension.object_views().count(), count + 1);
            }
            assert_eq!(&bytes[quote_end + 4..], &original[quote_end + 4..]);
            let before = bytes.clone();
            assert!(!ipv4::icmp::encode_extended_quote(&mut bytes, quote_len + 1));
            assert!(!ipv6::icmp::encode_extended_quote(&mut bytes, quote_len + 1, address, address));
            assert_eq!(bytes, before);
        }
    }

    // Exercise valid checksums and in-place Echo Request -> Reply conversion,
    // including odd lengths and arbitrary payload contents.
    if input.len() >= 8 {
        let mut bytes = input[..input.len().min(usize::from(u16::MAX))].to_vec();
        let address = ip_lattice::model::Ipv6Address::new([0; 8]);
        assert!(ip_lattice::ipv4::icmp::encode_echo(&mut bytes, false, 1, 2));
        let mut message = ip_lattice::ipv4::icmp::MessageMut::parse(&mut bytes).unwrap();
        assert!(message.reply_to_echo());
        assert!(message.view().verify_checksum());
        assert_eq!(message.view().echo().unwrap().2, &input[8..input.len().min(usize::from(u16::MAX))]);

        assert!(ip_lattice::ipv6::icmp::encode_echo(
            &mut bytes, false, 1, 2, address, address,
        ));
        let mut message = ip_lattice::ipv6::icmp::MessageMut::parse(&mut bytes).unwrap();
        assert!(message.reply_to_echo(address, address));
        assert!(message.view().verify_checksum(address, address));
        assert_eq!(message.view().echo().unwrap().2, &input[8..input.len().min(usize::from(u16::MAX))]);
    }

    // Construct valid envelopes before corrupting a single arbitrary ICMP bit.
    {
        use ip_lattice::{ipv4, ipv6, model};
        let tail = &input[..input.len().min(4096)];
        let v4 = model::Ipv4Address::new(192, 0, 2, 1);
        let v6 = model::Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
        let mut bytes = vec![0; 48 + tail.len()];
        for header in [20, 40] {
            let end = header + 8 + tail.len();
            let bytes = &mut bytes[..end];
            bytes[header + 8..].copy_from_slice(tail);
            if header == 20 {
                let mut packet = ipv4::Ipv4PacketMut::encode(
                    bytes, 8 + tail.len(), v4, v4, 1, 64,
                ).unwrap();
                assert!(ipv4::icmp::encode_echo(packet.payload_mut(), false, old, new));
                assert!(packet.view().icmp_verified().is_some());
            } else {
                let mut packet = ipv6::Ipv6PacketMut::encode(
                    bytes, 8 + tail.len(), v6, v6, 58, 64,
                ).unwrap();
                assert!(ipv6::icmp::encode_echo(packet.payload_mut(), false, old, new, v6, v6));
                assert!(packet.view().icmp_verified(v6, v6).unwrap().is_some());
            }
            packet_contract::check_packets(bytes);
            let index = header + (initial as usize % (8 + tail.len()));
            bytes[index] ^= 1u8 << (seed[7] % 8);
            if header == 20 {
                assert!(ipv4::Ipv4PacketRef::parse(bytes).unwrap().icmp_verified().is_none());
            } else {
                assert!(ipv6::Ipv6PacketRef::parse(bytes).unwrap().icmp_verified(v6, v6).unwrap().is_none());
            }
            packet_contract::check_packets(bytes);
        }
    }

    // Keep length fields valid in additional runs so mutations explore
    // both protocol families and the IPv6 extension walker.
    if input.len() >= 20 {
        let mut v4 = input[..input.len().min(usize::from(u16::MAX))].to_vec();
        let length = v4.len() as u16;
        v4[0] = 0x45;
        v4[2..4].copy_from_slice(&length.to_be_bytes());
        packet_contract::check_packets(&v4);
        v4[6..8].fill(0);
        v4[9] = 1; // ICMPv4, unfragmented.
        packet_contract::check_packets(&v4);
        // Exercise all legal IPv4 header lengths without truncating options.
        let ihl = 5 + input[0] % 11;
        if v4.len() >= usize::from(ihl) * 4 {
            v4[0] = 0x40 | ihl;
            packet_contract::check_packets(&v4);
            v4[6] = 0x20; // More Fragments.
            packet_contract::check_packets(&v4);
            v4[6] = 0;
            v4[7] = 1; // Nonzero fragment offset.
            packet_contract::check_packets(&v4);
        }
    }
    if input.len() >= 40 {
        let mut v6 = input[..input.len().min(40 + usize::from(u16::MAX))].to_vec();
        let length = (v6.len() - 40) as u16;
        v6[0] = 0x60;
        v6[4..6].copy_from_slice(&length.to_be_bytes());
        packet_contract::check_packets(&v6);
        v6[6] = 58; // ICMPv6 directly after the base header.
        packet_contract::check_packets(&v6);
        if v6.len() >= 48 {
            for extension in [0, 43, 60] {
                v6[6] = extension;
                v6[40] = 58;
                v6[41] = 0;
                packet_contract::check_packets(&v6);
            }
            // Fragment headers, including atomic fragments.
            v6[6] = 44;
            v6[40] = 58;
            v6[41..44].fill(0);
            packet_contract::check_packets(&v6);
            v6[43] = 1; // More Fragments.
            packet_contract::check_packets(&v6);
            v6[43] = 8; // Nonzero fragment offset.
            packet_contract::check_packets(&v6);
        }
        if v6.len() >= 56 {
            v6[6] = 0;
            v6[40] = 60;
            v6[41] = 0;
            v6[48] = 58;
            v6[49] = 0;
            packet_contract::check_packets(&v6);
        }
    }
});
