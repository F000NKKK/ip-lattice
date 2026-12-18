//! Validated borrowed IPv4 packet views. No socket or executor dependency.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use ip_lattice_model::Ipv4Address;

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
    pub fn payload(&self) -> &'a [u8] {
        &self.bytes[self.header_len..]
    }

    /// Source IPv4 address.
    pub fn source(&self) -> Ipv4Address {
        Ipv4Address::new(
            self.bytes[12],
            self.bytes[13],
            self.bytes[14],
            self.bytes[15],
        )
    }

    /// Destination IPv4 address.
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

    /// IP protocol number.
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

#[cfg(test)]
mod tests {
    use super::*;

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
