use ip_lattice::{ipv4, ipv6, model};
use link_lattice::{ethernet, model::MacAddress};

#[test]
fn frame_roundtrip() {
    let v4 = model::Ipv4Address::new(192, 0, 2, 1);
    let v6 = model::Ipv6Address::new([0; 8]);
    let tags = [
        ethernet::VlanTag::new(ethernet::EtherType::SERVICE_VLAN, 100).unwrap(),
        ethernet::VlanTag::new(ethernet::EtherType::VLAN, 200).unwrap(),
    ];
    for depth in 0..=2 {
        for version in [4, 6] {
            let start = 14 + depth * 4;
            let mut bytes = vec![0x5a; start + 128 + 16];
            let base = bytes.as_ptr();
            let kind = if version == 4 {
                ethernet::EtherType::IPV4
            } else {
                ethernet::EtherType::IPV6
            };
            let payload = ethernet::encode_header(
                &mut bytes,
                MacAddress::new([2; 6]),
                MacAddress::new([4; 6]),
                &tags[..depth],
                kind,
            )
            .unwrap();
            if version == 4 {
                let mut ip = ipv4::Ipv4PacketMut::encode(payload, 108, v4, v4, 1, 64).unwrap();
                assert!(ipv4::icmp::encode_echo(ip.payload_mut(), false, 1, 2));
            } else {
                let mut ip = ipv6::Ipv6PacketMut::encode(payload, 88, v6, v6, 58, 64).unwrap();
                assert!(ipv6::icmp::encode_echo(ip.payload_mut(), false, 1, 2, v6, v6));
            }
            let mut frame = ethernet::EthernetFrame::from_owner(bytes).unwrap();
            {
                let mut view = frame.view_mut().unwrap();
                let inner = view.encapsulated_mut().unwrap();
                assert_eq!(inner.ether_type(), kind);
                let payload = inner.into_payload();
                assert_eq!(payload.as_ptr(), base.wrapping_add(start));
                if version == 4 {
                    let mut ip = ipv4::Ipv4PacketMut::parse(payload).unwrap();
                    ip.set_ttl_incremental(63);
                    assert!(ip.view().verify_header_checksum());
                    assert!(ip.view().icmp().unwrap().verify_checksum());
                } else {
                    let mut ip = ipv6::Ipv6PacketMut::parse(payload).unwrap();
                    ip.set_hop_limit(63);
                    assert!(ip.view().icmp().unwrap().unwrap().verify_checksum(v6, v6));
                }
            }
            let bytes = frame.into_owner();
            assert_eq!(bytes.as_ptr(), base);
            assert_eq!(&bytes[start + 128..], &[0x5a; 16]);
        }
    }
}
