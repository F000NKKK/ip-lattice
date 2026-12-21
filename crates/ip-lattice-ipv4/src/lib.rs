//! Validated borrowed IPv4 packet views. No socket or executor dependency.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use ip_lattice_model::Ipv4Address;

pub mod icmp;

/// Minimum IPv4 header size.
pub const MIN_HEADER_LEN: usize = 20;

/// Structural packet validation error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketError {
    /// Not an IPv4 packet.
    Version,
    /// Header length is smaller than the fixed header.
    HeaderLength,
    /// Total length is smaller than the header length.
    TotalLength,
    /// The buffer is shorter than the declared packet.
    Truncated,
}

impl core::fmt::Display for PacketError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Version => "not an IPv4 packet",
            Self::HeaderLength => "invalid IPv4 header length",
            Self::TotalLength => "invalid IPv4 total length",
            Self::Truncated => "truncated IPv4 packet",
        })
    }
}

impl std::error::Error for PacketError {}

/// Borrowed structurally validated packet. Does not verify the checksum,
/// parse options, or reassemble fragments.
#[derive(Debug)]
pub struct Ipv4PacketRef<'a> {
    bytes: &'a [u8],
    header_len: usize,
}

impl<'a> Ipv4PacketRef<'a> {
    /// Validates version and all length fields; ignores trailing link padding.
    #[inline]
    pub fn parse(bytes: &'a [u8]) -> Result<Self, PacketError> {
        if bytes.len() < MIN_HEADER_LEN {
            return Err(PacketError::Truncated);
        }
        if bytes[0] >> 4 != 4 {
            return Err(PacketError::Version);
        }
        let header_len = usize::from(bytes[0] & 15) * 4;
        if header_len < MIN_HEADER_LEN {
            return Err(PacketError::HeaderLength);
        }
        let total_len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
        if total_len < header_len {
            return Err(PacketError::TotalLength);
        }
        let bytes = bytes.get(..total_len).ok_or(PacketError::Truncated)?;
        Ok(Self { bytes, header_len })
    }

    /// The exact IP packet without trailing padding.
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Header including options.
    pub fn header(&self) -> &'a [u8] {
        &self.bytes[..self.header_len]
    }

    /// Stored IPv4 header checksum.
    pub fn header_checksum(&self) -> u16 {
        u16::from_be_bytes([self.bytes[10], self.bytes[11]])
    }

    /// Checks the entire header, including options, without copying.
    /// Structural parsing does not perform this check implicitly.
    pub fn verify_header_checksum(&self) -> bool {
        ip_lattice_model::checksum::checksum(self.header(), 0) == 0
    }

    /// Packet payload, possibly just one fragment.
    #[inline]
    pub fn payload(&self) -> &'a [u8] {
        &self.bytes[self.header_len..]
    }

    /// Source IPv4 address.
    #[inline]
    pub fn source(&self) -> Ipv4Address {
        Ipv4Address::new(
            self.bytes[12],
            self.bytes[13],
            self.bytes[14],
            self.bytes[15],
        )
    }

    /// Destination IPv4 address.
    #[inline]
    pub fn destination(&self) -> Ipv4Address {
        Ipv4Address::new(
            self.bytes[16],
            self.bytes[17],
            self.bytes[18],
            self.bytes[19],
        )
    }

    /// Time to live.
    pub fn ttl(&self) -> u8 {
        self.bytes[8]
    }

    /// Identification shared by fragments of a datagram.
    pub fn identification(&self) -> u16 {
        u16::from_be_bytes([self.bytes[4], self.bytes[5]])
    }

    /// Differentiated Services Code Point (six bits).
    pub fn dscp(&self) -> u8 {
        self.bytes[1] >> 2
    }

    /// Explicit Congestion Notification (two bits).
    pub fn ecn(&self) -> u8 {
        self.bytes[1] & 3
    }

    /// Whether fragmentation is prohibited.
    pub fn dont_fragment(&self) -> bool {
        self.bytes[6] & 0x40 != 0
    }

    /// Borrows an ICMPv4 message from a complete, unfragmented IP packet.
    pub fn icmp(&self) -> Option<icmp::MessageRef<'a>> {
        if self.protocol() != 1 || self.is_fragmented() {
            return None;
        }
        icmp::MessageRef::parse(self.payload())
    }

    /// Borrows ICMPv4 after verifying both the IPv4 header and ICMP checksum.
    ///
    /// Non-ICMP packets, fragments and invalid checksums return None.
    /// Type-specific ICMP validation is separate.
    pub fn icmp_verified(&self) -> Option<icmp::MessageRef<'a>> {
        let message = self.icmp()?;
        (self.verify_header_checksum() && message.verify_checksum()).then_some(message)
    }

    /// IP protocol number.
    #[inline]
    pub fn protocol(&self) -> u8 {
        self.bytes[9]
    }

    /// Fragment offset in units of eight bytes.
    pub fn fragment_offset(&self) -> u16 {
        u16::from_be_bytes([self.bytes[6], self.bytes[7]]) & 0x1fff
    }

    /// Whether more fragments follow.
    pub fn more_fragments(&self) -> bool {
        self.bytes[6] & 0x20 != 0
    }

    /// True if this packet needs reassembly before transport parsing.
    pub fn is_fragmented(&self) -> bool {
        self.more_fragments() || self.fragment_offset() != 0
    }
}

/// Mutable IPv4 packet with a validated, fixed header and payload range.
///
/// Header edits recompute the checksum; payload edits do not affect it.
pub struct Ipv4PacketMut<'a> {
    bytes: &'a mut [u8],
    header_len: usize,
}

impl<'a> Ipv4PacketMut<'a> {
    /// Initializes a fixed IPv4 header in caller-owned storage.
    ///
    /// The payload is left untouched. Length errors leave the buffer unchanged.
    pub fn encode(
        bytes: &'a mut [u8],
        payload_len: usize,
        source: Ipv4Address,
        destination: Ipv4Address,
        protocol: u8,
        ttl: u8,
    ) -> Result<Self, PacketError> {
        let total = MIN_HEADER_LEN
            .checked_add(payload_len)
            .and_then(|len| u16::try_from(len).ok())
            .ok_or(PacketError::TotalLength)?;
        let bytes = bytes
            .get_mut(..usize::from(total))
            .ok_or(PacketError::Truncated)?;
        bytes[..MIN_HEADER_LEN].fill(0);
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&total.to_be_bytes());
        bytes[8] = ttl;
        bytes[9] = protocol;
        bytes[12..16].copy_from_slice(&source.octets());
        bytes[16..20].copy_from_slice(&destination.octets());
        let mut packet = Self {
            bytes,
            header_len: MIN_HEADER_LEN,
        };
        packet.update_header_checksum();
        Ok(packet)
    }

    /// Validates the packet and excludes trailing padding.
    pub fn parse(bytes: &'a mut [u8]) -> Result<Self, PacketError> {
        let packet = Ipv4PacketRef::parse(bytes)?;
        let header_len = packet.header_len;
        let len = packet.bytes().len();
        Ok(Self {
            bytes: &mut bytes[..len],
            header_len,
        })
    }

    /// Borrows the validated packet without reparsing.
    pub fn view(&self) -> Ipv4PacketRef<'_> {
        Ipv4PacketRef {
            bytes: self.bytes,
            header_len: self.header_len,
        }
    }

    /// Borrows the payload without exposing structural header fields.
    pub fn payload_mut(&mut self) -> &mut [u8] {
        &mut self.bytes[self.header_len..]
    }

    /// Updates the time to live and repairs the header checksum.
    pub fn set_ttl(&mut self, ttl: u8) {
        self.bytes[8] = ttl;
        self.update_header_checksum();
    }

    /// Updates TTL in constant time using RFC 1624.
    ///
    /// The caller must have verified the existing header checksum or created
    /// the packet with `encode`. Unlike `set_ttl`, this does not repair an
    /// invalid incoming checksum.
    #[inline]
    pub fn set_ttl_incremental(&mut self, ttl: u8) {
        let protocol = self.bytes[9];
        let old = u16::from_be_bytes([self.bytes[8], protocol]);
        let new = u16::from_be_bytes([ttl, protocol]);
        let checksum =
            ip_lattice_model::checksum::replace_word(self.view().header_checksum(), old, new);
        self.bytes[8] = ttl;
        self.bytes[10..12].copy_from_slice(&checksum.to_be_bytes());
    }

    /// Updates the source address and repairs the header checksum.
    pub fn set_source(&mut self, address: Ipv4Address) {
        self.bytes[12..16].copy_from_slice(&address.octets());
        self.update_header_checksum();
    }

    /// Updates the destination address and repairs the header checksum.
    pub fn set_destination(&mut self, address: Ipv4Address) {
        self.bytes[16..20].copy_from_slice(&address.octets());
        self.update_header_checksum();
    }

    /// Updates the source address using a valid existing header checksum.
    /// Does not update transport-layer checksums.
    #[inline]
    pub fn set_source_incremental(&mut self, address: Ipv4Address) {
        self.replace_address(12, address);
    }

    /// Updates the destination address using a valid existing header checksum.
    /// Does not update transport-layer checksums.
    #[inline]
    pub fn set_destination_incremental(&mut self, address: Ipv4Address) {
        self.replace_address(16, address);
    }

    #[inline]
    fn replace_address(&mut self, offset: usize, address: Ipv4Address) {
        let new = address.octets();
        let mut checksum = self.view().header_checksum();
        for index in [0, 2] {
            let old =
                u16::from_be_bytes([self.bytes[offset + index], self.bytes[offset + index + 1]]);
            let word = u16::from_be_bytes([new[index], new[index + 1]]);
            checksum = ip_lattice_model::checksum::replace_word(checksum, old, word);
        }
        self.bytes[offset..offset + 4].copy_from_slice(&new);
        self.bytes[10..12].copy_from_slice(&checksum.to_be_bytes());
    }

    /// Recomputes the checksum over the complete header, including options.
    pub fn update_header_checksum(&mut self) {
        self.bytes[10..12].fill(0);
        let checksum = ip_lattice_model::checksum::checksum(&self.bytes[..self.header_len], 0);
        self.bytes[10..12].copy_from_slice(&checksum.to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verified_icmp_checks_header_options_and_fragmentation() {
        let address = Ipv4Address::new(192, 0, 2, 1);
        for ihl in 5..=15 {
            let header_len = usize::from(ihl) * 4;
            let total = header_len + 9;
            let mut bytes = [42; 80];
            Ipv4PacketMut::encode(&mut bytes, total - 20, address, address, 1, 64)
                .unwrap();
            bytes[0] = 0x40 | ihl;
            let mut packet = Ipv4PacketMut::parse(&mut bytes).unwrap();
            packet.update_header_checksum();
            assert!(icmp::encode_echo(packet.payload_mut(), false, 1, 2));
            let view = packet.view();
            assert_eq!(view.icmp_verified().unwrap().bytes().len(), 9);
            assert_eq!(
                view.icmp_verified().unwrap().bytes().as_ptr(),
                bytes[header_len..].as_ptr()
            );
            bytes[8] ^= 1;
            let view = Ipv4PacketRef::parse(&bytes).unwrap();
            assert!(view.icmp().unwrap().verify_checksum());
            assert!(view.icmp_verified().is_none());
            bytes[8] ^= 1;
            if ihl > 5 {
                bytes[20] ^= 1;
                assert!(
                    Ipv4PacketRef::parse(&bytes)
                        .unwrap()
                        .icmp_verified()
                        .is_none()
                );
                bytes[20] ^= 1;
            }
            for flags in [0x2000u16, 1, 0x2001] {
                bytes[6..8].copy_from_slice(&flags.to_be_bytes());
                let mut packet = Ipv4PacketMut::parse(&mut bytes).unwrap();
                packet.update_header_checksum();
                assert!(packet.view().verify_header_checksum());
                assert!(packet.view().icmp_verified().is_none());
            }
            assert_eq!(&bytes[total..], &[42; 80][total..]);
        }
    }

    #[test]
    fn encodes_fixed_header_without_touching_payload_or_padding() {
        let mut bytes = [42; 32];
        let source = Ipv4Address::new(192, 0, 2, 1);
        let destination = Ipv4Address::new(192, 0, 2, 2);
        for length in [13, 65516, usize::MAX] {
            assert!(
                Ipv4PacketMut::encode(&mut bytes, length, source, destination, 17, 64).is_err()
            );
            assert_eq!(bytes, [42; 32]);
        }
        let packet = Ipv4PacketMut::encode(&mut bytes, 4, source, destination, 17, 64).unwrap();
        let view = packet.view();
        assert_eq!(view.bytes().len(), 24);
        assert_eq!(view.source(), source);
        assert_eq!(view.destination(), destination);
        assert_eq!(view.protocol(), 17);
        assert_eq!(view.ttl(), 64);
        assert!(view.verify_header_checksum());
        assert_eq!(view.payload(), &[42; 4]);
        assert_eq!(&bytes[24..], &[42; 8]);
    }

    #[test]
    fn incremental_addresses_match_full_repair() {
        let mut bytes = [42; 64];
        bytes[0] = 0x4f;
        bytes[2..4].copy_from_slice(&64u16.to_be_bytes());
        let mut packet = Ipv4PacketMut::parse(&mut bytes).unwrap();
        packet.update_header_checksum();
        for address in [
            Ipv4Address::new(0, 0, 0, 0),
            Ipv4Address::new(255, 255, 255, 255),
            Ipv4Address::new(192, 0, 2, 1),
        ] {
            packet.set_source_incremental(address);
            assert_eq!(packet.view().source(), address);
            assert!(packet.view().verify_header_checksum());
            packet.set_destination_incremental(address);
            assert_eq!(packet.view().destination(), address);
            let incremental = packet.view().header_checksum();
            packet.update_header_checksum();
            assert_eq!(packet.view().header_checksum(), incremental);
            assert_eq!(packet.view().payload(), &[42; 4]);
        }
    }

    #[test]
    fn incremental_ttl_matches_repair_with_options() {
        for ihl in 5..=15 {
            let mut bytes = [42; 64];
            bytes[0] = 0x40 | ihl;
            bytes[2..4].copy_from_slice(&64u16.to_be_bytes());
            let mut packet = Ipv4PacketMut::parse(&mut bytes).unwrap();
            packet.update_header_checksum();
            for ttl in 0..=u8::MAX {
                packet.set_ttl_incremental(ttl);
                assert!(packet.view().verify_header_checksum());
                let incremental = packet.view().header_checksum();
                packet.update_header_checksum();
                assert_eq!(packet.view().header_checksum(), incremental);
            }
        }
    }

    #[test]
    fn mutable_view_preserves_options_and_padding() {
        let mut bytes = [0; 32];
        bytes[0] = 0x46;
        bytes[3] = 28;
        bytes[20] = 1;
        bytes[31] = 99;
        {
            let mut packet = Ipv4PacketMut::parse(&mut bytes).unwrap();
            packet.set_ttl(63);
            packet.set_source(Ipv4Address::new(192, 0, 2, 1));
            packet.set_destination(Ipv4Address::new(192, 0, 2, 2));
            packet.payload_mut().fill(42);
            let view = packet.view();
            assert_eq!(view.ttl(), 63);
            assert_eq!(view.source(), Ipv4Address::new(192, 0, 2, 1));
            assert_eq!(view.destination(), Ipv4Address::new(192, 0, 2, 2));
            assert!(view.verify_header_checksum());
            assert_eq!(view.header()[20], 1);
            assert_eq!(view.payload(), &[42; 4]);
        }
        assert_eq!(bytes[31], 99);
    }

    #[test]
    fn trims_padding_and_options_without_copying() {
        let mut bytes = [0; 32];
        bytes[0] = 0x46;
        bytes[2..4].copy_from_slice(&28u16.to_be_bytes());
        bytes[9] = 17;
        let packet = Ipv4PacketRef::parse(&bytes).unwrap();
        assert_eq!(packet.header().len(), 24);
        assert_eq!(packet.payload().len(), 4);
        assert_eq!(packet.payload().as_ptr(), bytes[24..].as_ptr());
        assert_eq!(packet.protocol(), 17);
    }

    #[test]
    fn rejects_lengths_and_version() {
        let mut bytes = [0; 20];
        assert!(matches!(
            Ipv4PacketRef::parse(&bytes),
            Err(PacketError::Version)
        ));
        bytes[0] = 0x44;
        assert!(matches!(
            Ipv4PacketRef::parse(&bytes),
            Err(PacketError::HeaderLength)
        ));
        bytes[0] = 0x45;
        assert!(matches!(
            Ipv4PacketRef::parse(&bytes),
            Err(PacketError::TotalLength)
        ));
        bytes[2..4].copy_from_slice(&21u16.to_be_bytes());
        assert!(matches!(
            Ipv4PacketRef::parse(&bytes),
            Err(PacketError::Truncated)
        ));
    }

    #[test]
    fn checksum_covers_options_but_not_payload_or_padding() {
        let mut bytes = [0; 32];
        bytes[0] = 0x46;
        bytes[3] = 28;
        bytes[8] = 64;
        bytes[20] = 1;
        let checksum = ip_lattice_model::checksum::checksum(&bytes[..24], 0);
        bytes[10..12].copy_from_slice(&checksum.to_be_bytes());
        let packet = Ipv4PacketRef::parse(&bytes).unwrap();
        assert_eq!(packet.header_checksum(), checksum);
        assert!(packet.verify_header_checksum());
        bytes[24] ^= 1;
        bytes[31] ^= 1;
        assert!(
            Ipv4PacketRef::parse(&bytes)
                .unwrap()
                .verify_header_checksum()
        );
        bytes[20] ^= 1;
        assert!(
            !Ipv4PacketRef::parse(&bytes)
                .unwrap()
                .verify_header_checksum()
        );
    }

    #[test]
    fn reads_header_fields_in_network_order() {
        let mut bytes = [0; 20];
        bytes[0] = 0x45;
        bytes[1] = 0xab;
        bytes[3] = 20;
        bytes[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        bytes[6] = 0x40;
        bytes[8] = 64;
        let packet = Ipv4PacketRef::parse(&bytes).unwrap();
        assert_eq!(packet.dscp(), 42);
        assert_eq!(packet.ecn(), 3);
        assert_eq!(packet.identification(), 0x1234);
        assert_eq!(packet.ttl(), 64);
        assert!(packet.dont_fragment());
        assert!(!packet.is_fragmented());
    }

    #[test]
    fn identifies_fragments() {
        let mut bytes = [0; 20];
        bytes[0] = 0x45;
        bytes[3] = 20;
        bytes[6] = 0x20;
        let packet = Ipv4PacketRef::parse(&bytes).unwrap();
        assert!(packet.is_fragmented());
        assert_eq!(packet.fragment_offset(), 0);
        bytes[6] = 0;
        bytes[7] = 1;
        assert_eq!(Ipv4PacketRef::parse(&bytes).unwrap().fragment_offset(), 1);
    }
}
