//! ICMPv6 common header and in-place echo codec.

pub mod ndp;

use ip_lattice_model::Ipv6Address;
use ip_lattice_model::checksum::{checksum, replace_word, sum_words};

/// Computes the ICMPv6 checksum with explicit effective pseudo-header addresses.
/// Returns None if the message length cannot be represented in the pseudo-header.
pub fn message_checksum(
    bytes: &[u8],
    source: Ipv6Address,
    destination: Ipv6Address,
) -> Option<u16> {
    let length = u32::try_from(bytes.len()).ok()?;
    let sum = sum_words(&std::net::Ipv6Addr::from(source).octets(), 0);
    let sum = sum_words(&std::net::Ipv6Addr::from(destination).octets(), sum);
    let sum = sum_words(&length.to_be_bytes(), sum);
    let sum = sum_words(&[0, 0, 0, 58], sum);
    Some(checksum(bytes, sum))
}

/// Borrowed common ICMPv6 header.
#[derive(Debug, Clone, Copy)]
pub struct MessageRef<'a> {
    bytes: &'a [u8],
}

impl<'a> MessageRef<'a> {
    /// Validates the common four-byte header.
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        (bytes.len() >= 4).then_some(Self { bytes })
    }

    /// Parses the common header and verifies the checksum with effective
    /// source and final destination addresses from the IPv6 pseudo-header.
    ///
    /// Type-specific validation remains the responsibility of the accessors.
    pub fn parse_verified(
        bytes: &'a [u8],
        source: Ipv6Address,
        destination: Ipv6Address,
    ) -> Option<Self> {
        let message = Self::parse(bytes)?;
        message
            .verify_checksum(source, destination)
            .then_some(message)
    }

    /// Original message bytes.
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Message type.
    pub fn message_type(&self) -> u8 {
        self.bytes[0]
    }

    /// Message code.
    pub fn code(&self) -> u8 {
        self.bytes[1]
    }

    /// Verifies the checksum using effective source and final destination addresses.
    pub fn verify_checksum(&self, source: Ipv6Address, destination: Ipv6Address) -> bool {
        message_checksum(self.bytes, source, destination) == Some(0)
    }

    /// Borrows the quoted original packet from a supported error message.
    /// The quote may be truncated and is not validated as a complete IP packet.
    /// RFC 4884 extensions, when present, are included in this raw tail.
    pub fn quoted_packet(&self) -> Option<&'a [u8]> {
        if !matches!(self.message_type(), 1..=4) {
            return None;
        }
        self.bytes.get(8..)
    }

    /// Separates an explicitly length-delimited RFC 4884 quote and extension.
    ///
    /// The quote includes any alignment padding. Returns None for legacy
    /// zero-length fields, unsupported types, or malformed extensions.
    /// The outer ICMPv6 checksum must be verified separately.
    pub fn extended_quote(
        &self,
    ) -> Option<(&'a [u8], ip_lattice_model::icmp_extension::ExtensionRef<'a>)> {
        if !matches!(self.message_type(), 1 | 3) {
            return None;
        }
        let length = usize::from(*self.bytes.get(4)?) * 8;
        if length < 128 {
            return None;
        }
        let (quote, extension) = self.bytes.get(8..)?.split_at_checked(length)?;
        Some((
            quote,
            ip_lattice_model::icmp_extension::ExtensionRef::parse(extension)?,
        ))
    }

    /// Returns the Parameter Problem pointer for supported codes.
    pub fn parameter_pointer(&self) -> Option<u32> {
        if self.message_type() != 4 || self.code() > 2 {
            return None;
        }
        let header = self.bytes.get(..8)?;
        Some(u32::from_be_bytes([
            header[4], header[5], header[6], header[7],
        ]))
    }

    /// Returns the advertised next-hop MTU for Packet Too Big.
    ///
    /// RFC 4443 section 3.2 requires receivers to ignore the Code field.
    /// This accessor does not verify the checksum or the quoted packet.
    pub fn next_hop_mtu(&self) -> Option<u32> {
        if self.message_type() != 2 {
            return None;
        }
        let header = self.bytes.get(..8)?;
        Some(u32::from_be_bytes([
            header[4], header[5], header[6], header[7],
        ]))
    }

    /// Returns echo identifier, sequence and borrowed data.
    pub fn echo(&self) -> Option<(u16, u16, &'a [u8])> {
        if !matches!(self.message_type(), 128 | 129) || self.code() != 0 {
            return None;
        }
        let header = self.bytes.get(..8)?;
        Some((
            u16::from_be_bytes([header[4], header[5]]),
            u16::from_be_bytes([header[6], header[7]]),
            &self.bytes[8..],
        ))
    }
}

/// Initializes an echo header in place, preserving existing data.
/// Invalid lengths leave the buffer unchanged.
pub fn encode_echo(
    bytes: &mut [u8],
    reply: bool,
    identifier: u16,
    sequence: u16,
    source: Ipv6Address,
    destination: Ipv6Address,
) -> bool {
    let [a, b] = identifier.to_be_bytes();
    let [c, d] = sequence.to_be_bytes();
    encode_header(
        bytes,
        if reply { 129 } else { 128 },
        0,
        [a, b, c, d],
        source,
        destination,
    )
}

/// Encodes Packet Too Big in place, preserving the existing quoted packet.
/// Returns false without editing when the message length is invalid.
pub fn encode_packet_too_big(
    bytes: &mut [u8],
    mtu: u32,
    source: Ipv6Address,
    destination: Ipv6Address,
) -> bool {
    encode_header(bytes, 2, 0, mtu.to_be_bytes(), source, destination)
}

/// Encodes Time Exceeded in place, preserving the existing quoted packet.
/// Code 0 denotes hop limit expiration; code 1 denotes reassembly timeout.
/// Invalid codes or lengths leave the message unchanged.
pub fn encode_time_exceeded(
    bytes: &mut [u8],
    code: u8,
    source: Ipv6Address,
    destination: Ipv6Address,
) -> bool {
    code <= 1 && encode_header(bytes, 3, code, [0; 4], source, destination)
}

/// Encodes Destination Unreachable in place, preserving the existing quote.
/// Supports the codes 0 through 6 defined by RFC 4443.
/// Invalid codes or lengths leave the message unchanged.
pub fn encode_destination_unreachable(
    bytes: &mut [u8],
    code: u8,
    source: Ipv6Address,
    destination: Ipv6Address,
) -> bool {
    code <= 6 && encode_header(bytes, 1, code, [0; 4], source, destination)
}

/// Encodes Parameter Problem in place, preserving the existing quote.
/// Supports base codes 0 through 2. Invalid inputs leave the buffer unchanged.
pub fn encode_parameter_problem(
    bytes: &mut [u8],
    code: u8,
    pointer: u32,
    source: Ipv6Address,
    destination: Ipv6Address,
) -> bool {
    code <= 2 && encode_header(bytes, 4, code, pointer.to_be_bytes(), source, destination)
}

/// Finalizes an RFC 4884 error message with pre-encoded extension objects.
///
/// Supports Destination Unreachable and Time Exceeded. The quote length
/// includes padding and must be a multiple of eight. Effective pseudo-header
/// addresses are supplied explicitly. Invalid inputs leave the buffer unchanged.
pub fn encode_extended_quote(
    bytes: &mut [u8],
    quote_len: usize,
    source: Ipv6Address,
    destination: Ipv6Address,
) -> bool {
    if quote_len < 128 || !quote_len.is_multiple_of(8) || u32::try_from(bytes.len()).is_err() {
        return false;
    }
    let Ok(units) = u8::try_from(quote_len / 8) else {
        return false;
    };
    if !matches!(bytes.first(), Some(1 | 3)) {
        return false;
    }
    let Some(extension) = bytes.get_mut(8 + quote_len..) else {
        return false;
    };
    if !ip_lattice_model::icmp_extension::encode_extension(extension) {
        return false;
    }
    bytes[4] = units;
    update_checksum(bytes, source, destination);
    true
}

fn encode_header(
    bytes: &mut [u8],
    message_type: u8,
    code: u8,
    word: [u8; 4],
    source: Ipv6Address,
    destination: Ipv6Address,
) -> bool {
    if u32::try_from(bytes.len()).is_err() {
        return false;
    }
    let Some(header) = bytes.first_chunk_mut::<8>() else {
        return false;
    };
    header[0] = message_type;
    header[1] = code;
    header[4..8].copy_from_slice(&word);
    update_checksum(bytes, source, destination);
    true
}

fn update_checksum(bytes: &mut [u8], source: Ipv6Address, destination: Ipv6Address) {
    bytes[2..4].fill(0);
    let value = message_checksum(bytes, source, destination).expect("validated message length");
    bytes[2..4].copy_from_slice(&value.to_be_bytes());
}

/// Mutable common ICMP header borrowing caller-owned storage.
pub struct MessageMut<'a> {
    bytes: &'a mut [u8],
}

impl<'a> MessageMut<'a> {
    /// Validates the common header length.
    pub fn parse(bytes: &'a mut [u8]) -> Option<Self> {
        if bytes.len() < 4 || u32::try_from(bytes.len()).is_err() {
            return None;
        }
        Some(Self { bytes })
    }

    /// Borrows the message without copying.
    pub fn view(&self) -> MessageRef<'_> {
        MessageRef { bytes: self.bytes }
    }

    /// Borrows echo data only for a valid echo header.
    /// The caller must repair the checksum after editing.
    pub fn echo_data_mut(&mut self) -> Option<&mut [u8]> {
        self.view().echo()?;
        Some(&mut self.bytes[8..])
    }

    /// Converts a valid Echo Request into an Echo Reply in the same buffer.
    ///
    /// Uses the request's effective IPv6 addresses to validate its checksum.
    /// The reply checksum is valid with the same two addresses swapped.
    /// If selecting a different reply source (e.g. for a multicast request),
    /// use [`encode_echo`] with the chosen addresses instead.
    /// Returns false without editing on a malformed or non-request message.
    /// The caller is responsible for constructing the enclosing IP header.
    pub fn reply_to_echo(&mut self, source: Ipv6Address, destination: Ipv6Address) -> bool {
        let request = self.view();
        if request.message_type() != 128
            || request.echo().is_none()
            || !request.verify_checksum(source, destination)
        {
            return false;
        }
        let old = u16::from_be_bytes([self.bytes[2], self.bytes[3]]);
        let reply = replace_word(old, 0x8000, 0x8100);
        self.bytes[0] = 129;
        self.bytes[2..4].copy_from_slice(&reply.to_be_bytes());
        true
    }

    /// Recomputes the checksum after editing the message.
    pub fn update_checksum(&mut self, source: Ipv6Address, destination: Ipv6Address) {
        update_checksum(self.bytes, source, destination);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pseudo_header_checksum_matches_independent_wire_reference() {
        let addresses = [
            Ipv6Address::new([0; 8]),
            Ipv6Address::new([u16::MAX; 8]),
            Ipv6Address::new([0x2001, 0xdb8, 1, 2, 3, 4, 5, 6]),
        ];
        let data: Vec<u8> = (0..65537).map(|i| (i * 37 + 11) as u8).collect();
        for length in [0, 1, 8, 9, 127, 128, 129, 65535, 65536, 65537] {
            for source in addresses {
                for destination in addresses {
                    let mut sum = 0u64;
                    let wire = std::net::Ipv6Addr::from(source)
                        .octets()
                        .into_iter()
                        .chain(std::net::Ipv6Addr::from(destination).octets())
                        .chain((length as u32).to_be_bytes())
                        .chain([0, 0, 0, 58])
                        .chain(data[..length].iter().copied());
                    for (index, byte) in wire.enumerate() {
                        sum += if index % 2 == 0 {
                            u64::from(byte) << 8
                        } else {
                            u64::from(byte)
                        };
                    }
                    while sum > 0xffff {
                        sum = (sum & 0xffff) + (sum >> 16);
                    }
                    assert_eq!(
                        message_checksum(&data[..length], source, destination),
                        Some(!(sum as u16))
                    );
                }
            }
        }
    }

    #[test]
    fn verified_parse_checks_message_and_pseudo_header() {
        let source = Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
        let destination = Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]);
        let mut bytes = [42; 33];
        assert!(encode_echo(&mut bytes, false, 1, 2, source, destination));
        let message = MessageRef::parse_verified(&bytes, source, destination).unwrap();
        assert_eq!(message.bytes().as_ptr(), bytes.as_ptr());
        assert!(MessageRef::parse_verified(&bytes, destination, destination).is_none());
        assert!(MessageRef::parse_verified(&bytes, source, source).is_none());
        for index in 0..bytes.len() {
            bytes[index] ^= 1;
            assert!(MessageRef::parse_verified(&bytes, source, destination).is_none());
            bytes[index] ^= 1;
        }
        for length in 0..4 {
            assert!(MessageRef::parse_verified(&bytes[..length], source, destination).is_none());
        }
    }

    #[test]
    fn encode_extended_quote_roundtrip() {
        let source = Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
        let destination = Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]);
        let mut bytes = [0x5a; 148];
        assert!(encode_time_exceeded(&mut bytes, 1, source, destination));
        assert!(ip_lattice_model::icmp_extension::encode_object(
            &mut bytes[140..],
            1,
            1
        ));
        assert!(encode_extended_quote(&mut bytes, 128, source, destination));
        let message = MessageRef::parse(&bytes).unwrap();
        assert!(message.verify_checksum(source, destination));
        assert_eq!(message.code(), 1);
        let (quote, extension) = message.extended_quote().unwrap();
        assert_eq!(quote, &[0x5a; 128]);
        assert_eq!(extension.object_views().count(), 1);
        let before = bytes;
        for len in [0, 120, 129, 136, 2048, usize::MAX] {
            assert!(!encode_extended_quote(&mut bytes, len, source, destination));
            assert_eq!(bytes, before);
        }
        bytes[141] = 3;
        let before = bytes;
        assert!(!encode_extended_quote(&mut bytes, 128, source, destination));
        assert_eq!(bytes, before);
    }

    #[test]
    fn extended_quote_preserves_original_storage() {
        let mut bytes = [0; 144];
        bytes[4] = 16;
        bytes[136..].copy_from_slice(&[0x20, 0, 0, 0, 0, 4, 1, 1]);
        for kind in [1, 3] {
            bytes[0] = kind;
            let message = MessageRef::parse(&bytes).unwrap();
            let (quote, extension) = message.extended_quote().unwrap();
            assert_eq!(quote.len(), 128);
            assert_eq!(quote.as_ptr(), bytes[8..].as_ptr());
            assert_eq!(extension.bytes().as_ptr(), bytes[136..].as_ptr());
            for len in 4..144 {
                assert!(
                    MessageRef::parse(&bytes[..len])
                        .unwrap()
                        .extended_quote()
                        .is_none()
                );
            }
        }
        for kind in [2, 4, 128, 129] {
            bytes[0] = kind;
            assert!(
                MessageRef::parse(&bytes)
                    .unwrap()
                    .extended_quote()
                    .is_none()
            );
        }
        bytes[0] = 1;
        for length in [0, 15, 17, 255] {
            bytes[4] = length;
            assert!(
                MessageRef::parse(&bytes)
                    .unwrap()
                    .extended_quote()
                    .is_none()
            );
        }
    }

    #[test]
    fn parameter_problem_roundtrip() {
        let mut bytes = [42; 49];
        let address = Ipv6Address::new([0; 8]);
        for code in 0..=u8::MAX {
            bytes.fill(42);
            for pointer in [0, 1, u32::MAX] {
                let valid = code <= 2;
                assert_eq!(
                    encode_parameter_problem(&mut bytes, code, pointer, address, address),
                    valid
                );
                if valid {
                    let message = MessageRef::parse(&bytes).unwrap();
                    assert_eq!(message.parameter_pointer(), Some(pointer));
                    assert_eq!(message.code(), code);
                    assert!(message.verify_checksum(address, address));
                    assert_eq!(message.quoted_packet().unwrap(), &[42; 41]);
                } else {
                    assert_eq!(bytes, [42; 49]);
                }
            }
        }
        assert!(!encode_parameter_problem(
            &mut bytes[..7],
            0,
            0,
            address,
            address
        ));
        assert_eq!(bytes, [42; 49]);
    }

    #[test]
    fn destination_unreachable_preserves_quote() {
        let mut bytes = [42; 49];
        let address = Ipv6Address::new([0; 8]);
        for code in 0..=u8::MAX {
            bytes.fill(42);
            let valid = code <= 6;
            assert_eq!(
                encode_destination_unreachable(&mut bytes, code, address, address),
                valid
            );
            if valid {
                let message = MessageRef::parse(&bytes).unwrap();
                assert_eq!(message.message_type(), 1);
                assert_eq!(message.code(), code);
                assert!(message.verify_checksum(address, address));
                assert_eq!(message.quoted_packet().unwrap(), &[42; 41]);
                assert_eq!(
                    message.quoted_packet().unwrap().as_ptr(),
                    bytes[8..].as_ptr()
                );
            } else {
                assert_eq!(bytes, [42; 49]);
            }
        }
        assert!(!encode_destination_unreachable(
            &mut bytes[..7],
            0,
            address,
            address
        ));
        assert_eq!(bytes, [42; 49]);
    }

    #[test]
    fn time_exceeded_preserves_quote_and_rejects_invalid_input() {
        let mut bytes = [42; 49];
        let source = Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
        let destination = Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]);
        assert!(!encode_time_exceeded(&mut bytes, 2, source, destination));
        assert!(!encode_time_exceeded(
            &mut bytes[..7],
            0,
            source,
            destination
        ));
        assert_eq!(bytes, [42; 49]);
        for code in 0..=1 {
            assert!(encode_time_exceeded(&mut bytes, code, source, destination));
            let message = MessageRef::parse(&bytes).unwrap();
            assert_eq!(message.message_type(), 3);
            assert_eq!(message.code(), code);
            assert!(message.verify_checksum(source, destination));
            assert!(!message.verify_checksum(source, source));
            assert_eq!(message.quoted_packet().unwrap(), &[42; 41]);
            assert_eq!(
                message.quoted_packet().unwrap().as_ptr(),
                bytes[8..].as_ptr()
            );
            assert_eq!(&bytes[4..8], &[0; 4]);
        }
    }

    #[test]
    fn encodes_mtu_error_without_moving_quote() {
        let mut bytes = [42; 48];
        let address = Ipv6Address::new([0; 8]);
        assert!(!encode_packet_too_big(
            &mut bytes[..7],
            1280,
            address,
            address
        ));
        assert_eq!(bytes, [42; 48]);
        assert!(encode_packet_too_big(&mut bytes, 1280, address, address));
        let message = MessageRef::parse(&bytes).unwrap();
        assert_eq!(message.next_hop_mtu(), Some(1280));
        assert!(message.verify_checksum(address, address));
        assert_eq!(message.quoted_packet().unwrap(), &[42; 40]);
        assert_eq!(
            message.quoted_packet().unwrap().as_ptr(),
            bytes[8..].as_ptr()
        );
    }

    #[test]
    fn mutable_echo_repairs_checksum_without_copying() {
        let mut bytes = [0; 11];
        let address = Ipv6Address::new([0; 8]);
        assert!(encode_echo(&mut bytes, false, 1, 2, address, address));
        let ptr = bytes.as_ptr();
        let mut message = MessageMut::parse(&mut bytes).unwrap();
        message.echo_data_mut().unwrap().fill(42);
        message.update_checksum(address, address);
        assert!(message.view().verify_checksum(address, address));
        assert_eq!(message.view().bytes().as_ptr(), ptr);
        assert_eq!(message.view().echo().unwrap().2, &[42; 3]);
    }

    #[test]
    fn packet_too_big_receivers_ignore_code_but_require_the_mtu_field() {
        let source = Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
        let destination = Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]);
        let mut bytes = [0; 11];
        bytes[8..].copy_from_slice(&[0x60, 0, 1]);
        for code in 0..=u8::MAX {
            assert!(encode_packet_too_big(&mut bytes, 1280, source, destination));
            assert_eq!(bytes[1], 0);
            bytes[1] = code;
            MessageMut::parse(&mut bytes)
                .unwrap()
                .update_checksum(source, destination);
            let message = MessageRef::parse(&bytes).unwrap();
            assert!(message.verify_checksum(source, destination));
            assert_eq!(message.next_hop_mtu(), Some(1280), "code {code}");
            assert_eq!(
                message.quoted_packet().unwrap().as_ptr(),
                bytes[8..].as_ptr()
            );
            assert!(
                MessageRef::parse(&bytes[..7])
                    .unwrap()
                    .next_hop_mtu()
                    .is_none()
            );
        }
    }

    #[test]
    fn error_quote_borrows_truncated_original_packet() {
        let bytes = [2, 0, 0, 0, 0, 0, 5, 0, 0x60, 0, 0];
        let message = MessageRef::parse(&bytes).unwrap();
        assert_eq!(message.next_hop_mtu(), Some(1280));
        let quote = message.quoted_packet().unwrap();
        assert_eq!(quote, &bytes[8..]);
        assert_eq!(quote.as_ptr(), bytes[8..].as_ptr());
        let short = MessageRef::parse(&bytes[..7]).unwrap();
        assert!(short.quoted_packet().is_none());
        assert!(short.next_hop_mtu().is_none());
    }
    use crate::Ipv6PacketMut;

    #[test]
    fn echo_uses_original_ip_storage_and_pseudo_header() {
        let mut bytes = [42; 56];
        let source = Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
        let destination = Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]);
        let mut ip = Ipv6PacketMut::encode(&mut bytes, 11, source, destination, 58, 64).unwrap();
        assert!(encode_echo(
            ip.payload_mut(),
            false,
            1,
            2,
            source,
            destination
        ));
        let view = ip.view();
        let message = view.icmp().unwrap().unwrap();
        assert!(message.verify_checksum(source, destination));
        assert!(!message.verify_checksum(source, source));
        let (id, seq, data) = message.echo().unwrap();
        assert_eq!((id, seq), (1, 2));
        assert_eq!(data, &[42; 3]);
        assert_eq!(data.as_ptr(), view.payload()[8..].as_ptr());
    }
}
