//! Borrowed ICMPv4 common header and echo message codec.

use ip_lattice_model::checksum::{checksum, replace_word};

/// Structurally validated common ICMPv4 header.
#[derive(Debug, Clone, Copy)]
pub struct MessageRef<'a> {
    bytes: &'a [u8],
}

impl<'a> MessageRef<'a> {
    /// Requires the four-byte common header; type-specific validation is separate.
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        (bytes.len() >= 4).then_some(Self { bytes })
    }

    /// Parses the common header and verifies the entire message checksum.
    ///
    /// Type-specific validation remains the responsibility of the accessors.
    pub fn parse_verified(bytes: &'a [u8]) -> Option<Self> {
        let message = Self::parse(bytes)?;
        message.verify_checksum().then_some(message)
    }

    /// Complete message in the original buffer.
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// ICMP type number.
    pub fn message_type(&self) -> u8 {
        self.bytes[0]
    }

    /// ICMP code.
    pub fn code(&self) -> u8 {
        self.bytes[1]
    }

    /// Verifies the checksum across the entire message.
    pub fn verify_checksum(&self) -> bool {
        checksum(self.bytes, 0) == 0
    }

    /// Borrows the quoted original packet from a supported error message.
    /// The quote may be truncated and is not validated as a complete IP packet.
    /// This is the raw message tail: RFC 4884 extension objects, when present,
    /// are not separated from the original datagram.
    pub fn quoted_packet(&self) -> Option<&'a [u8]> {
        if !matches!(self.message_type(), 3 | 5 | 11 | 12) {
            return None;
        }
        self.bytes.get(8..)
    }

    /// Separates an explicitly length-delimited RFC 4884 quote and extension.
    ///
    /// The quote includes any alignment padding. Returns None for legacy
    /// zero-length fields, unsupported types, or malformed extensions.
    /// The outer ICMP checksum must be verified separately.
    pub fn extended_quote(
        &self,
    ) -> Option<(&'a [u8], ip_lattice_model::icmp_extension::ExtensionRef<'a>)> {
        if !matches!(self.message_type(), 3 | 11 | 12) {
            return None;
        }
        let length = usize::from(*self.bytes.get(5)?) * 4;
        if length < 128 {
            return None;
        }
        let (quote, extension) = self.bytes.get(8..)?.split_at_checked(length)?;
        Some((
            quote,
            ip_lattice_model::icmp_extension::ExtensionRef::parse(extension)?,
        ))
    }

    /// Returns the gateway address in a structurally valid Redirect message.
    pub fn redirect_gateway(&self) -> Option<ip_lattice_model::Ipv4Address> {
        if self.message_type() != 5 || self.code() > 3 {
            return None;
        }
        let header = self.bytes.get(..8)?;
        Some(ip_lattice_model::Ipv4Address::new(
            header[4], header[5], header[6], header[7],
        ))
    }

    /// Returns the raw Parameter Problem pointer field for supported codes.
    /// Its interpretation depends on the code; a missing required option
    /// (code 1) does not identify an erroneous octet.
    pub fn parameter_pointer(&self) -> Option<u8> {
        if self.message_type() != 12 || self.code() > 2 {
            return None;
        }
        let header = self.bytes.get(..8)?;
        Some(header[4])
    }

    /// Returns the advertised next-hop MTU for Fragmentation Needed.
    pub fn next_hop_mtu(&self) -> Option<u32> {
        if self.message_type() != 3 || self.code() != 4 {
            return None;
        }
        let header = self.bytes.get(..8)?;
        Some(u32::from(u16::from_be_bytes([header[6], header[7]])))
    }

    /// Echo identifier, sequence number and borrowed data for valid echo headers.
    pub fn echo(&self) -> Option<(u16, u16, &'a [u8])> {
        if !matches!(self.message_type(), 0 | 8) || self.code() != 0 {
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

/// Initializes an echo header in place, leaving existing echo data untouched.
/// Returns false without editing if the buffer is shorter than eight bytes.
pub fn encode_echo(bytes: &mut [u8], reply: bool, identifier: u16, sequence: u16) -> bool {
    let [a, b] = identifier.to_be_bytes();
    let [c, d] = sequence.to_be_bytes();
    encode_header(bytes, if reply { 0 } else { 8 }, 0, [a, b, c, d])
}

/// Encodes Fragmentation Needed in place, preserving the existing quoted packet.
/// Returns false without editing when the message length is invalid.
pub fn encode_packet_too_big(bytes: &mut [u8], mtu: u16) -> bool {
    let [high, low] = mtu.to_be_bytes();
    encode_header(bytes, 3, 4, [0, 0, high, low])
}

/// Encodes Time Exceeded in place, preserving the existing quoted packet.
/// Code 0 denotes TTL expiration; code 1 denotes reassembly timeout.
/// Invalid codes or short buffers leave the message unchanged.
pub fn encode_time_exceeded(bytes: &mut [u8], code: u8) -> bool {
    code <= 1 && encode_header(bytes, 11, code, [0; 4])
}

/// Encodes Destination Unreachable in place, preserving the existing quote.
/// Code 4 must use [`encode_packet_too_big`] to supply the next-hop MTU.
/// Invalid codes or lengths leave the message unchanged.
pub fn encode_destination_unreachable(bytes: &mut [u8], code: u8) -> bool {
    code <= 15 && code != 4 && encode_header(bytes, 3, code, [0; 4])
}

/// Encodes Parameter Problem in place, preserving the existing quote.
/// Supports base codes 0 through 2. Invalid inputs leave the buffer unchanged.
pub fn encode_parameter_problem(bytes: &mut [u8], code: u8, pointer: u8) -> bool {
    code <= 2 && encode_header(bytes, 12, code, [pointer, 0, 0, 0])
}

/// Encodes Redirect in place, preserving the existing quoted packet.
/// Supports codes 0 through 3. Routing policy is the caller's responsibility.
pub fn encode_redirect(bytes: &mut [u8], code: u8, gateway: ip_lattice_model::Ipv4Address) -> bool {
    code <= 3 && encode_header(bytes, 5, code, gateway.octets())
}

/// Finalizes an RFC 4884 error message with pre-encoded extension objects.
///
/// The existing ICMP type, code, pointer or MTU and quoted bytes are preserved.
/// The quote length includes padding and must be a multiple of four.
/// Invalid inputs leave the entire message unchanged.
pub fn encode_extended_quote(bytes: &mut [u8], quote_len: usize) -> bool {
    if quote_len < 128 || !quote_len.is_multiple_of(4) {
        return false;
    }
    let Ok(units) = u8::try_from(quote_len / 4) else {
        return false;
    };
    if !matches!(bytes.first(), Some(3 | 11 | 12)) {
        return false;
    }
    let Some(extension) = bytes.get_mut(8 + quote_len..) else {
        return false;
    };
    if !ip_lattice_model::icmp_extension::encode_extension(extension) {
        return false;
    }
    bytes[5] = units;
    update_checksum(bytes);
    true
}

fn encode_header(bytes: &mut [u8], message_type: u8, code: u8, word: [u8; 4]) -> bool {
    let Some(header) = bytes.first_chunk_mut::<8>() else {
        return false;
    };
    header[0] = message_type;
    header[1] = code;
    header[4..8].copy_from_slice(&word);
    update_checksum(bytes);
    true
}

fn update_checksum(bytes: &mut [u8]) {
    bytes[2..4].fill(0);
    let value = checksum(bytes, 0);
    bytes[2..4].copy_from_slice(&value.to_be_bytes());
}

/// Mutable common ICMP header borrowing caller-owned storage.
pub struct MessageMut<'a> {
    bytes: &'a mut [u8],
}

impl<'a> MessageMut<'a> {
    /// Validates the common header length.
    pub fn parse(bytes: &'a mut [u8]) -> Option<Self> {
        if bytes.len() < 4 {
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
    /// Checks the original checksum once, then updates it without a second
    /// checksum pass. The identifier, sequence, and payload stay unchanged.
    /// Returns false without editing on a malformed or non-request message.
    /// The caller is responsible for constructing the enclosing IP header.
    pub fn reply_to_echo(&mut self) -> bool {
        let request = self.view();
        if request.message_type() != 8 || request.echo().is_none() || !request.verify_checksum() {
            return false;
        }
        let old = u16::from_be_bytes([self.bytes[2], self.bytes[3]]);
        let mut reply = replace_word(old, 0x0800, 0);
        // RFC 1624 assumes at least one nonzero word remains. A type-zero
        // reply can have an entirely zero body, which complements to 0xffff.
        if reply == 0 && self.bytes[4..].iter().all(|&byte| byte == 0) {
            reply = u16::MAX;
        }
        self.bytes[0] = 0;
        self.bytes[2..4].copy_from_slice(&reply.to_be_bytes());
        true
    }

    /// Recomputes the checksum after editing the message.
    pub fn update_checksum(&mut self) {
        update_checksum(self.bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verified_parse_rejects_corruption_without_copying() {
        let mut bytes = [42; 33];
        assert!(encode_echo(&mut bytes, false, 1, 2));
        let message = MessageRef::parse_verified(&bytes).unwrap();
        assert_eq!(message.bytes().as_ptr(), bytes.as_ptr());
        for index in 0..bytes.len() {
            bytes[index] ^= 1;
            assert!(MessageRef::parse_verified(&bytes).is_none());
            bytes[index] ^= 1;
        }
        for length in 0..4 {
            assert!(MessageRef::parse_verified(&bytes[..length]).is_none());
        }
    }

    #[test]
    fn encode_extended_quote_roundtrip() {
        let mut bytes = [0x5a; 148];
        assert!(encode_packet_too_big(&mut bytes, 1500));
        assert!(ip_lattice_model::icmp_extension::encode_object(
            &mut bytes[140..],
            1,
            1
        ));
        assert!(encode_extended_quote(&mut bytes, 128));
        let message = MessageRef::parse(&bytes).unwrap();
        assert!(message.verify_checksum());
        assert_eq!(message.next_hop_mtu(), Some(1500));
        let (quote, extension) = message.extended_quote().unwrap();
        assert_eq!(quote, &[0x5a; 128]);
        assert_eq!(extension.object_views().count(), 1);
        let before = bytes;
        for len in [0, 124, 129, 132, 1024, usize::MAX] {
            assert!(!encode_extended_quote(&mut bytes, len));
            assert_eq!(bytes, before);
        }
        bytes[141] = 3;
        let before = bytes;
        assert!(!encode_extended_quote(&mut bytes, 128));
        assert_eq!(bytes, before);
    }

    #[test]
    fn extended_quote_preserves_original_storage() {
        let mut bytes = [0; 144];
        bytes[0] = 3;
        bytes[5] = 32;
        bytes[136..].copy_from_slice(&[0x20, 0, 0, 0, 0, 4, 1, 1]);
        for kind in [3, 11, 12] {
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
        for length in [0, 31, 33, 255] {
            bytes[5] = length;
            assert!(
                MessageRef::parse(&bytes)
                    .unwrap()
                    .extended_quote()
                    .is_none()
            );
        }
    }

    #[test]
    fn redirect_roundtrip() {
        let gateway = Ipv4Address::new(192, 0, 2, 1);
        let mut bytes = [42; 31];
        assert!(!encode_redirect(&mut bytes, 4, gateway));
        assert!(!encode_redirect(&mut bytes[..7], 0, gateway));
        assert_eq!(bytes, [42; 31]);
        for code in 0..=3 {
            assert!(encode_redirect(&mut bytes, code, gateway));
            let message = MessageRef::parse(&bytes).unwrap();
            assert_eq!(message.redirect_gateway(), Some(gateway));
            assert_eq!(message.code(), code);
            assert!(message.verify_checksum());
            assert_eq!(message.quoted_packet().unwrap(), &[42; 23]);
        }
    }

    #[test]
    fn parameter_problem_roundtrip() {
        let mut bytes = [42; 49];
        for code in 0..=u8::MAX {
            bytes.fill(42);
            for pointer in [0, 1, u8::MAX] {
                let valid = code <= 2;
                assert_eq!(encode_parameter_problem(&mut bytes, code, pointer), valid);
                if valid {
                    let message = MessageRef::parse(&bytes).unwrap();
                    assert_eq!(message.parameter_pointer(), Some(pointer));
                    assert_eq!(message.code(), code);
                    assert!(message.verify_checksum());
                    assert_eq!(message.quoted_packet().unwrap(), &[42; 41]);
                } else {
                    assert_eq!(bytes, [42; 49]);
                }
            }
        }
        assert!(!encode_parameter_problem(&mut bytes[..7], 0, 0));
        assert_eq!(bytes, [42; 49]);
    }

    #[test]
    fn destination_unreachable_preserves_quote() {
        let mut bytes = [42; 49];
        for code in 0..=u8::MAX {
            bytes.fill(42);
            let valid = code <= 15 && code != 4;
            assert_eq!(encode_destination_unreachable(&mut bytes, code), valid);
            if valid {
                let message = MessageRef::parse(&bytes).unwrap();
                assert_eq!(message.message_type(), 3);
                assert_eq!(message.code(), code);
                assert!(message.verify_checksum());
                assert_eq!(message.quoted_packet().unwrap(), &[42; 41]);
                assert_eq!(
                    message.quoted_packet().unwrap().as_ptr(),
                    bytes[8..].as_ptr()
                );
            } else {
                assert_eq!(bytes, [42; 49]);
            }
        }
        assert!(!encode_destination_unreachable(&mut bytes[..7], 0));
        assert_eq!(bytes, [42; 49]);
    }

    #[test]
    fn time_exceeded_preserves_quote_and_rejects_invalid_input() {
        let mut bytes = [42; 31];
        assert!(!encode_time_exceeded(&mut bytes, 2));
        assert!(!encode_time_exceeded(&mut bytes[..7], 0));
        assert_eq!(bytes, [42; 31]);
        for code in 0..=1 {
            assert!(encode_time_exceeded(&mut bytes, code));
            let message = MessageRef::parse(&bytes).unwrap();
            assert_eq!(message.message_type(), 11);
            assert_eq!(message.code(), code);
            assert!(message.verify_checksum());
            assert_eq!(message.quoted_packet().unwrap(), &[42; 23]);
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
        assert!(!encode_packet_too_big(&mut bytes[..7], 1280));
        assert_eq!(bytes, [42; 48]);
        assert!(encode_packet_too_big(&mut bytes, 1280));
        let message = MessageRef::parse(&bytes).unwrap();
        assert_eq!(message.next_hop_mtu(), Some(1280));
        assert!(message.verify_checksum());
        assert_eq!(message.quoted_packet().unwrap(), &[42; 40]);
        assert_eq!(
            message.quoted_packet().unwrap().as_ptr(),
            bytes[8..].as_ptr()
        );
    }

    #[test]
    fn mutable_echo_repairs_checksum_without_copying() {
        let mut bytes = [0; 11];
        assert!(encode_echo(&mut bytes, false, 1, 2));
        let ptr = bytes.as_ptr();
        let mut message = MessageMut::parse(&mut bytes).unwrap();
        message.echo_data_mut().unwrap().fill(42);
        message.update_checksum();
        assert!(message.view().verify_checksum());
        assert_eq!(message.view().bytes().as_ptr(), ptr);
        assert_eq!(message.view().echo().unwrap().2, &[42; 3]);
    }

    #[test]
    fn error_quote_borrows_truncated_original_packet() {
        let bytes = [3, 4, 0, 0, 0, 0, 5, 0, 0x45, 0, 0];
        let message = MessageRef::parse(&bytes).unwrap();
        assert_eq!(message.next_hop_mtu(), Some(1280));
        let quote = message.quoted_packet().unwrap();
        assert_eq!(quote, &bytes[8..]);
        assert_eq!(quote.as_ptr(), bytes[8..].as_ptr());
        let short = MessageRef::parse(&bytes[..7]).unwrap();
        assert!(short.quoted_packet().is_none());
        assert!(short.next_hop_mtu().is_none());
    }
    use crate::{Ipv4PacketMut, Ipv4PacketRef};
    use ip_lattice_model::Ipv4Address;

    #[test]
    fn echo_in_ip_storage_without_copying() {
        let mut bytes = [42; 40];
        let address = Ipv4Address::new(192, 0, 2, 1);
        let mut ip = Ipv4PacketMut::encode(&mut bytes, 11, address, address, 1, 64).unwrap();
        assert!(encode_echo(ip.payload_mut(), false, 1, 2));
        let view = ip.view();
        let message = view.icmp().unwrap();
        assert!(message.verify_checksum());
        let (id, seq, data) = message.echo().unwrap();
        assert_eq!((id, seq), (1, 2));
        assert_eq!(data, &[42; 3]);
        assert_eq!(data.as_ptr(), view.payload()[8..].as_ptr());
        bytes[30] ^= 1;
        assert!(
            !Ipv4PacketRef::parse(&bytes)
                .unwrap()
                .icmp()
                .unwrap()
                .verify_checksum()
        );
    }

    #[test]
    fn rejects_short_echo_and_preserves_short_output() {
        let mut bytes = [8; 7];
        assert!(!encode_echo(&mut bytes, false, 1, 2));
        assert_eq!(bytes, [8; 7]);
        bytes[1] = 0;
        assert!(MessageRef::parse(&bytes).unwrap().echo().is_none());
    }
}
