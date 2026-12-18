use ip_lattice::{
    ipv6::{self, ExtensionError, Ipv6PacketMut, Ipv6PacketRef, NdpError, icmp::ndp},
    model::{Ipv6Address, Ipv6Network, Ipv6PrefixLength},
};

const LINK_LOCAL: Ipv6Address = Ipv6Address::new([0xfe80, 0, 0, 0, 0, 0, 0, 1]);
const GLOBAL: Ipv6Address = Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
const ALL_NODES: Ipv6Address = Ipv6Address::new([0xff02, 0, 0, 0, 0, 0, 0, 1]);
const UNSPECIFIED: Ipv6Address = Ipv6Address::new([0; 8]);
const SOLICITED_NODE: Ipv6Address = Ipv6Address::new([0xff02, 0, 0, 0, 0, 1, 0xff00, 1]);

fn packet(payload: &[u8], source: Ipv6Address, dest: Ipv6Address, hop_limit: u8) -> Vec<u8> {
    let mut buffer = vec![0; 40 + payload.len()];
    let mut ip =
        Ipv6PacketMut::encode(&mut buffer, payload.len(), source, dest, 58, hop_limit).unwrap();
    ip.payload_mut().copy_from_slice(payload);
    ipv6::icmp::MessageMut::parse(ip.payload_mut())
        .unwrap()
        .update_checksum(source, dest);
    buffer
}

fn ndp(bytes: &[u8]) -> Result<Option<ndp::MessageRef<'_>>, NdpError> {
    Ipv6PacketRef::parse(bytes).unwrap().validated_ndp()
}

#[test]
fn validates_received_router_advertisements_in_place() {
    let header = [134, 0, 0, 0, 64, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut bytes = packet(&header, LINK_LOCAL, ALL_NODES, 255);
    let valid = ndp(&bytes).unwrap().unwrap();
    assert_eq!(valid.kind(), ndp::MessageKind::RouterAdvertisement);
    assert_eq!(valid.bytes().as_ptr(), bytes[40..].as_ptr());

    bytes[7] = 254;
    assert_eq!(ndp(&bytes).unwrap_err(), NdpError::HopLimit);
    bytes[7] = 255;
    bytes[42] ^= 1;
    assert_eq!(ndp(&bytes).unwrap_err(), NdpError::Checksum);
    assert_eq!(
        ndp(&packet(&header, GLOBAL, ALL_NODES, 255)).unwrap_err(),
        NdpError::AddressRules
    );
    let mut with_bad_option = header.to_vec();
    with_bad_option.extend([5, 0]);
    assert_eq!(
        ndp(&packet(&with_bad_option, LINK_LOCAL, ALL_NODES, 255)).unwrap_err(),
        NdpError::Option(ndp::OptionError::ZeroLength)
    );
}

#[test]
fn zero_router_lifetime_does_not_withdraw_a_separate_default_route_option() {
    let mut buffer = [0; 64];
    let mut ip = Ipv6PacketMut::encode(&mut buffer, 24, LINK_LOCAL, ALL_NODES, 58, 255).unwrap();
    let payload = ip.payload_mut();
    let zero_prefix = Ipv6Network::new(UNSPECIFIED, Ipv6PrefixLength::new(0).unwrap());
    let route = ndp::RouteInformation {
        network: zero_prefix,
        preference: ndp::RoutePreference::Low,
        lifetime: 20,
    };
    assert_eq!(
        ndp::encode_route_information(&mut payload[16..], route),
        Some(8)
    );
    let advertisement = ndp::RouterAdvertisement {
        current_hop_limit: 64,
        managed: false,
        other: false,
        default_router: None,
        reachable_time: 0,
        retrans_timer: 0,
    };
    assert!(ndp::encode_message(
        payload,
        ndp::MessageFields::RouterAdvertisement(advertisement),
        LINK_LOCAL,
        ALL_NODES,
    ));
    let parsed = ndp(&buffer).unwrap().unwrap();
    assert_eq!(parsed.router_advertisement(), Some(advertisement));
    let mut options = parsed.options();
    let option = options.next().unwrap().unwrap();
    assert_eq!(option.bytes().as_ptr(), buffer[56..].as_ptr());
    assert_eq!(option.route_information(), Some(route));
    assert!(options.next().is_none());
}

#[test]
fn validates_dad_destination_and_solicited_advertisement_flags() {
    let mut solicitation = [0; 32];
    solicitation[0] = 135;
    solicitation[8..24].copy_from_slice(&std::net::Ipv6Addr::from(GLOBAL).octets());
    assert!(
        ndp(&packet(
            &solicitation[..24],
            UNSPECIFIED,
            SOLICITED_NODE,
            255
        ))
        .unwrap()
        .is_some()
    );
    assert_eq!(
        ndp(&packet(&solicitation[..24], UNSPECIFIED, ALL_NODES, 255)).unwrap_err(),
        NdpError::AddressRules
    );
    solicitation[24..].copy_from_slice(&[1, 1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        ndp(&packet(&solicitation, UNSPECIFIED, SOLICITED_NODE, 255)).unwrap_err(),
        NdpError::AddressRules
    );

    solicitation[0] = 136;
    solicitation[4] = 0x40;
    assert_eq!(
        ndp(&packet(&solicitation[..24], LINK_LOCAL, ALL_NODES, 255)).unwrap_err(),
        NdpError::AddressRules
    );
    solicitation[4] = 0;
    assert!(
        ndp(&packet(&solicitation[..24], LINK_LOCAL, ALL_NODES, 255))
            .unwrap()
            .is_some()
    );
}

#[test]
fn distinguishes_other_icmp_from_fragmented_ndp() {
    assert!(
        ndp(&packet(&[128, 0, 0, 0, 0, 0, 0, 0], LINK_LOCAL, GLOBAL, 64))
            .unwrap()
            .is_none()
    );
    let mut frame = [0; 56];
    let mut packet = Ipv6PacketMut::encode(&mut frame, 16, LINK_LOCAL, ALL_NODES, 44, 255).unwrap();
    packet.payload_mut()[0] = 58;
    packet.payload_mut()[8] = 133;
    assert_eq!(
        ndp(&frame).unwrap_err(),
        NdpError::Extension(ExtensionError::Fragmented)
    );
}

#[test]
fn validates_router_solicitation_and_redirect_addresses() {
    let rs = [133, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0];
    assert!(
        ndp(&packet(&rs[..8], UNSPECIFIED, ALL_NODES, 255))
            .unwrap()
            .is_some()
    );
    assert_eq!(
        ndp(&packet(&rs, UNSPECIFIED, ALL_NODES, 255)).unwrap_err(),
        NdpError::AddressRules
    );

    let mut redirect = [0; 40];
    redirect[0] = 137;
    redirect[8..24].copy_from_slice(&std::net::Ipv6Addr::from(LINK_LOCAL).octets());
    redirect[24..40].copy_from_slice(&std::net::Ipv6Addr::from(GLOBAL).octets());
    assert!(
        ndp(&packet(&redirect, LINK_LOCAL, GLOBAL, 255))
            .unwrap()
            .is_some()
    );
    redirect[24..40].copy_from_slice(&std::net::Ipv6Addr::from(ALL_NODES).octets());
    assert_eq!(
        ndp(&packet(&redirect, LINK_LOCAL, GLOBAL, 255)).unwrap_err(),
        NdpError::AddressRules
    );
}

#[test]
fn envelope_scans_past_source_link_layer_address_before_applying_address_rules() {
    // The first option is a complete Source Link-Layer Address. Following it
    // with an unknown option is fine unless that option's length is invalid.
    let mut rs = [
        133, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 0, 0, 0, 0, 1, 250, 0, 0, 0, 0, 0, 0, 0,
    ];
    let invalid = packet(&rs, UNSPECIFIED, ALL_NODES, 255);
    let parsed = ndp::MessageRef::parse(&invalid[40..]).unwrap();
    assert_eq!(
        parsed.validate_envelope(UNSPECIFIED, ALL_NODES, 255, false),
        Err(ndp::ValidationError::Options(ndp::OptionError::ZeroLength))
    );
    assert_eq!(
        ndp(&invalid).unwrap_err(),
        NdpError::Option(ndp::OptionError::ZeroLength)
    );

    rs[17] = 1;
    let valid = packet(&rs, LINK_LOCAL, ALL_NODES, 255);
    assert!(ndp(&valid).unwrap().is_some());
    let wrong_source = packet(&rs, UNSPECIFIED, ALL_NODES, 255);
    let parsed = ndp::MessageRef::parse(&wrong_source[40..]).unwrap();
    assert_eq!(
        parsed.validate_envelope(UNSPECIFIED, ALL_NODES, 255, false),
        Ok(())
    );
    assert_eq!(ndp(&wrong_source).unwrap_err(), NdpError::AddressRules);
}

#[test]
fn router_advertisement_borrows_ordered_dns_servers() {
    let mut advertisement = [0; 56];
    let [first, second] = [LINK_LOCAL, GLOBAL];
    advertisement[24..40].copy_from_slice(&std::net::Ipv6Addr::from(first).octets());
    advertisement[40..56].copy_from_slice(&std::net::Ipv6Addr::from(second).octets());
    assert!(ndp::encode_recursive_dns_servers(
        &mut advertisement[16..],
        600
    ));
    assert_eq!(&advertisement[16..24], &[25, 5, 0, 0, 0, 0, 2, 88]);
    advertisement[0] = 134;

    let wire = packet(&advertisement, LINK_LOCAL, ALL_NODES, 255);
    let ra = ndp(&wire).unwrap().unwrap();
    let option = ra.options().next().unwrap().unwrap();
    let dns = option.recursive_dns_servers().unwrap();
    assert_eq!(dns.lifetime(), 600);
    assert_eq!(
        dns.address_octets().as_ptr().cast::<u8>(),
        wire[64..].as_ptr()
    );
    let mut addresses = dns.addresses();
    assert_eq!(addresses.len(), 2);
    assert_eq!(addresses.next(), Some(first));
    assert_eq!(addresses.next(), Some(second));
    assert_eq!(addresses.next(), None);
}

#[test]
fn rdnss_rejects_empty_partial_and_out_of_range_address_lists() {
    const MAX_OPTION: usize = 8 + 16 * 127;
    let input = [0xa5; MAX_OPTION + 16];
    for size in [0, 7, 8, 16, 23, 25, MAX_OPTION + 16] {
        let mut bytes = input;
        assert!(!ndp::encode_recursive_dns_servers(&mut bytes[..size], 0));
        assert_eq!(bytes, input);
    }
    for units in [1, 2, 4] {
        let mut bytes = [0; 32];
        bytes[..2].copy_from_slice(&[25, units]);
        assert!(
            ndp::Options::new(&bytes)
                .next()
                .unwrap()
                .unwrap()
                .recursive_dns_servers()
                .is_none()
        );
    }
    let mut bytes = input;
    assert!(ndp::encode_recursive_dns_servers(
        &mut bytes[..MAX_OPTION],
        u32::MAX
    ));
    let option = ndp::Options::new(&bytes[..MAX_OPTION])
        .next()
        .unwrap()
        .unwrap();
    assert_eq!(option.bytes()[1], 255);
    let dns = option.recursive_dns_servers().unwrap();
    assert_eq!(dns.lifetime(), u32::MAX);
    assert_eq!(dns.addresses().len(), 127);
    assert_eq!(&bytes[8..], &input[8..]);
}

#[test]
fn router_advertisement_borrows_ordered_dns_suffixes_without_padding() {
    let mut advertisement = [0; 48];
    let first = b"\x03lab\x07example\0";
    let second = b"\x02io\0";
    let at = 24;
    advertisement[at..at + first.len()].copy_from_slice(first);
    advertisement[at + first.len()..at + first.len() + second.len()].copy_from_slice(second);
    assert!(ndp::encode_dns_search_list(&mut advertisement[16..], 600));
    assert_eq!(&advertisement[16..24], &[31, 4, 0, 0, 0, 0, 2, 88]);
    advertisement[0] = 134;

    let wire = packet(&advertisement, LINK_LOCAL, ALL_NODES, 255);
    let ra = ndp(&wire).unwrap().unwrap();
    let option = ra.options().next().unwrap().unwrap();
    let search = option.dns_search_list().unwrap();
    assert_eq!(search.lifetime(), 600);
    let mut suffixes = search.suffixes();
    let first_borrowed = suffixes.next().unwrap();
    assert_eq!(first_borrowed, first);
    assert_eq!(first_borrowed.as_ptr(), wire[64..].as_ptr());
    assert_eq!(suffixes.next(), Some(second.as_slice()));
    assert_eq!(suffixes.next(), None);
}

#[test]
fn dnssl_rejects_bad_names_and_padding_without_editing() {
    for tail in [
        [0, 0, 0, 0, 0, 0, 0, 0],
        [0xc0, 0, 0, 0, 0, 0, 0, 0],
        [64, 0, 0, 0, 0, 0, 0, 0],
        [7, b'a', b'b', b'c', b'd', b'e', b'f', b'g'],
        [1, b'a', 0, 0, 1, b'b', 0, 0],
    ] {
        let mut bytes = [0xa5; 16];
        bytes[8..].copy_from_slice(&tail);
        let before = bytes;
        assert!(!ndp::encode_dns_search_list(&mut bytes, 0));
        assert_eq!(bytes, before);
        bytes[..2].copy_from_slice(&[31, 2]);
        assert!(
            ndp::Options::new(&bytes)
                .next()
                .unwrap()
                .unwrap()
                .dns_search_list()
                .is_none()
        );
    }
    let mut bytes = [0; 272];
    for at in [8, 72, 136, 200] {
        bytes[at] = 63;
    }
    assert!(!ndp::encode_dns_search_list(&mut bytes, 0));
    // Shorten the last label so the terminating zero completes a 255-byte name.
    bytes[200] = 61;
    assert!(ndp::encode_dns_search_list(&mut bytes[..264], 0));
    let option = ndp::Options::new(&bytes[..264]).next().unwrap().unwrap();
    let search = option.dns_search_list().unwrap();
    assert_eq!(search.lifetime(), 0);
    assert_eq!(search.suffixes().next().unwrap().len(), 255);
}

#[test]
fn route_information_round_trips_every_ipv6_prefix_length() {
    use ip_lattice::model::{Ipv6Network, Ipv6PrefixLength};
    let address = Ipv6Address::new([u16::MAX; 8]);
    for length in 0..=128 {
        let prefix = Ipv6PrefixLength::new(length).unwrap();
        let network = Ipv6Network::new(address, prefix);
        let preference = match length % 3 {
            0 => ndp::RoutePreference::High,
            1 => ndp::RoutePreference::Medium,
            _ => ndp::RoutePreference::Low,
        };
        let route = ndp::RouteInformation {
            network,
            preference,
            lifetime: u32::from(length),
        };
        let expected = match length {
            0 => 8,
            1..=64 => 16,
            _ => 24,
        };
        let mut bytes = [0xa5; 32];
        assert_eq!(
            ndp::encode_route_information(&mut bytes[..expected - 1], route),
            None
        );
        assert_eq!(bytes, [0xa5; 32]);
        assert_eq!(
            ndp::encode_route_information(&mut bytes, route),
            Some(expected)
        );
        assert_eq!(
            bytes[3],
            match preference {
                ndp::RoutePreference::High => 0x08,
                ndp::RoutePreference::Medium => 0,
                ndp::RoutePreference::Low => 0x18,
            }
        );
        assert!(bytes[expected..].iter().all(|&b| b == 0xa5));
        let option = ndp::Options::new(&bytes[..expected])
            .next()
            .unwrap()
            .unwrap();
        let decoded = option.route_information().unwrap();
        assert_eq!(
            decoded,
            ndp::RouteInformation {
                network: Ipv6Network::new(network.network_address(), prefix),
                ..route
            }
        );
    }
}

#[test]
fn route_information_accepts_nonminimal_lengths_and_ignores_unused_prefix_bits() {
    let mut option = [0xff; 24];
    option[..4].copy_from_slice(&[24, 3, 65, 0x18]);
    let decode = |bytes: &[u8]| {
        ndp::Options::new(bytes)
            .next()
            .unwrap()
            .unwrap()
            .route_information()
    };
    let route = decode(&option).unwrap();
    assert_eq!(route.preference, ndp::RoutePreference::Low);
    assert_eq!(route.lifetime, u32::MAX);
    assert_eq!(
        route.network.address(),
        Ipv6Address::new([0xffff, 0xffff, 0xffff, 0xffff, 0x8000, 0, 0, 0])
    );
    option[2] = 0;
    assert_eq!(decode(&option).unwrap().network.address(), UNSPECIFIED);
    option[3] = 0x10;
    assert!(decode(&option).is_none());
    option[..4].copy_from_slice(&[24, 2, 65, 0]);
    assert!(decode(&option[..16]).is_none());
    option[..4].copy_from_slice(&[24, 3, 129, 0]);
    assert!(decode(&option).is_none());
}

#[test]
fn packet_entry_points_agree_on_redirect_and_source_rules() {
    let checked = |bytes: &[u8]| {
        let packet = Ipv6PacketRef::parse(bytes).unwrap();
        ndp::validate_packet(&packet, packet.source(), packet.destination())
            .is_ok_and(|r| r.is_some())
    };
    let mut redirect = [0; 40];
    redirect[0] = 137;
    redirect[8..24].copy_from_slice(&std::net::Ipv6Addr::from(LINK_LOCAL).octets());
    redirect[24..40].copy_from_slice(&std::net::Ipv6Addr::from(GLOBAL).octets());
    let valid = packet(&redirect, LINK_LOCAL, GLOBAL, 255);
    assert!(checked(&valid));
    assert!(ndp(&valid).unwrap().is_some());

    redirect[24..40].copy_from_slice(&std::net::Ipv6Addr::from(ALL_NODES).octets());
    let invalid = packet(&redirect, LINK_LOCAL, GLOBAL, 255);
    assert_eq!(ndp(&invalid).unwrap_err(), NdpError::AddressRules);
    assert!(!checked(&invalid));

    let rs = [133, 0, 0, 0, 0, 0, 0, 0];
    let invalid = packet(&rs, ALL_NODES, GLOBAL, 255);
    assert!(!checked(&invalid));
    assert_eq!(ndp(&invalid).unwrap_err(), NdpError::AddressRules);
}
