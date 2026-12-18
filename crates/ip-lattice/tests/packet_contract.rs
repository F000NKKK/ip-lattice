#[path = "support/packet_contract.rs"]
mod packet_contract;

use ip_lattice::{IpPacket, PacketError};
use std::cell::Cell;

#[test]
fn lengths_and_padding_preserve_original_storage() {
    let mut v4 = [0; 31];
    // Six words, one of options, three payload octets and four padding octets.
    v4[0] = 0x46;
    v4[3] = 27;
    v4[9] = 17;
    v4[20..].copy_from_slice(&[1, 0, 0, 0, 7, 8, 9, 0, 0, 0, 0]);
    let mut v6 = [0; 59];
    // One Destination Options header, three payload octets and eight padding octets.
    v6[0] = 0x60;
    v6[5] = 11;
    v6[6] = 60;
    v6[40] = 17;
    v6[48..51].copy_from_slice(&[7, 8, 9]);

    for input in [&v4[..], &v6[..]] {
        for end in 0..=input.len() {
            packet_contract::check_packets(&input[..end]);
        }
    }
}

#[test]
fn view_revalidates_owners_with_a_changeable_range() {
    struct Owner<'a> {
        valid: &'a [u8],
        short: &'a [u8],
        use_short: &'a Cell<bool>,
    }

    impl AsRef<[u8]> for Owner<'_> {
        fn as_ref(&self) -> &[u8] {
            if self.use_short.get() {
                self.short
            } else {
                self.valid
            }
        }
    }

    let mut bytes = [0; 20];
    bytes[0] = 0x45;
    bytes[3] = 20;
    let use_short = Cell::new(false);
    let Ok(packet) = IpPacket::from_owner(Owner {
        valid: &bytes,
        short: &bytes[..1],
        use_short: &use_short,
    }) else {
        panic!("initial packet must be valid");
    };
    let original = packet.view().unwrap();
    use_short.set(true);
    assert!(matches!(packet.view(), Err(PacketError::V4(_))));
    assert_eq!(original.bytes(), &bytes);
    use_short.set(false);
    assert_eq!(packet.into_owner().as_ref().as_ptr(), bytes.as_ptr());
}

#[test]
fn edits_icmp_echo_in_the_original_ip_owner() {
    use ip_lattice::{IpPacketRef, ipv4, ipv6, model::Ipv6Address};

    for header_len in [20, 40] {
        let wire_len = header_len + 11;
        let mut bytes = vec![0; wire_len + 4];
        bytes[wire_len - 3..wire_len].copy_from_slice(&[7, 8, 9]);
        bytes[wire_len..].fill(0xa5);
        let source = Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
        let destination = Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]);
        if header_len == 20 {
            bytes[0] = 0x45;
            bytes[3] = 31;
            bytes[9] = 1;
        } else {
            ipv6::Ipv6PacketMut::encode(&mut bytes, 11, source, destination, 58, 64).unwrap();
        }

        let storage = bytes.as_ptr();
        let data = bytes[header_len + 8..].as_ptr();
        let mut packet = IpPacket::from_owner(bytes).unwrap();
        {
            let mut view = packet.view_mut().unwrap();
            let payload = view.payload_mut();
            if header_len == 20 {
                assert!(ipv4::icmp::encode_echo(payload, false, 1, 2));
                let mut message = ipv4::icmp::MessageMut::parse(payload).unwrap();
                let echo = message.echo_data_mut().unwrap();
                assert_eq!(echo.as_ptr(), data);
                echo[0] = 42;
                message.update_checksum();
            } else {
                assert!(ipv6::icmp::encode_echo(
                    payload,
                    false,
                    1,
                    2,
                    source,
                    destination
                ));
                let mut message = ipv6::icmp::MessageMut::parse(payload).unwrap();
                let echo = message.echo_data_mut().unwrap();
                assert_eq!(echo.as_ptr(), data);
                echo[0] = 42;
                message.update_checksum(source, destination);
            }
        }

        let echo = match packet.view().unwrap() {
            IpPacketRef::V4(view) => {
                let message = view.icmp().unwrap();
                assert!(message.verify_checksum());
                message.echo()
            }
            IpPacketRef::V6(view) => {
                let message = view.icmp().unwrap().unwrap();
                assert!(message.verify_checksum(source, destination));
                message.echo()
            }
        };
        assert_eq!(echo, Some((1, 2, &[42, 8, 9][..])));
        let owner = packet.into_owner();
        assert_eq!(owner.as_ptr(), storage);
        assert_eq!(&owner[wire_len..], &[0xa5; 4]);
    }
}
