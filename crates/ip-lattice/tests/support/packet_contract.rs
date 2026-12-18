use ip_lattice::{IpPacket, IpPacketRef};

/// Exercise the public borrowed views against the supplied storage, whether
/// the input is a valid packet or is rejected by structural validation.
pub fn check_packets(input: &[u8]) {
    let owner = input.to_vec().into_boxed_slice();
    let storage = owner.as_ptr();
    let parsed = IpPacketRef::parse(input);
    let returned = match (parsed, IpPacket::from_owner(owner)) {
        (Ok(borrowed), Ok(owned)) => {
            let bytes = borrowed.bytes();
            let payload = borrowed.payload();
            assert_eq!(bytes.as_ptr(), input.as_ptr());
            assert_eq!(bytes, &input[..bytes.len()]);
            assert_tail(bytes, payload);
            let addresses = match &borrowed {
                IpPacketRef::V4(packet) => {
                    assert_eq!(packet.header().len(), usize::from(input[0] & 15) * 4);
                    assert_eq!(
                        bytes.len(),
                        usize::from(u16::from_be_bytes([input[2], input[3]]))
                    );
                    assert_eq!(packet.header().len() + payload.len(), bytes.len());
                    assert_eq!(
                        packet.is_fragmented(),
                        packet.more_fragments() || packet.fragment_offset() != 0
                    );
                    assert_eq!(packet.protocol(), input[9]);
                    (packet.source().into(), packet.destination().into())
                }
                IpPacketRef::V6(packet) => {
                    assert_eq!(packet.header().len(), 40);
                    assert_eq!(
                        payload.len(),
                        usize::from(u16::from_be_bytes([input[4], input[5]]))
                    );
                    assert_eq!(packet.hop_limit(), input[7]);
                    if let Ok(upper) = packet.upper_layer() {
                        if upper.protocol() == 59 {
                            assert!(upper.payload().is_empty());
                        } else {
                            assert_tail(payload, upper.payload());
                        }
                    }
                    (packet.source().into(), packet.destination().into())
                }
            };
            assert_eq!(addresses, (borrowed.source(), borrowed.destination()));
            let view = owned.view().expect("same bytes must still parse");
            assert_eq!(view.bytes().as_ptr(), storage);
            assert_eq!(view.bytes(), bytes);
            assert_eq!(view.payload(), payload);
            assert_eq!(view.source(), borrowed.source());
            assert_eq!(view.destination(), borrowed.destination());
            owned.into_owner()
        }
        (Err(borrowed_error), Err((owned_error, returned))) => {
            assert_eq!(borrowed_error, owned_error);
            returned
        }
        _ => panic!("owned and borrowed parsing must agree"),
    };
    assert_eq!(returned.as_ptr(), storage);
    assert_eq!(returned.as_ref(), input);
}

fn assert_tail(bytes: &[u8], tail: &[u8]) {
    let expected = &bytes[bytes.len() - tail.len()..];
    assert_eq!(tail.as_ptr(), expected.as_ptr());
    assert_eq!(tail, expected);
}
