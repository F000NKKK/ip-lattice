use ip_lattice::{
    ipv6::{self, ExtensionError, Ipv6PacketMut, Ipv6PacketRef, NdpError, icmp::ndp},
    model::Ipv6Address,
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
