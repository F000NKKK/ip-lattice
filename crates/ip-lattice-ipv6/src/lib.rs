//! Validated borrowed IPv6 base packet views.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use ip_lattice_model::Ipv6Address;

/// IPv6 fixed header size.
pub const HEADER_LEN: usize = 40;

/// Structural packet validation error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketError {
    /// Not an IPv6 packet.
    Version,
    /// Buffer does not contain the declared payload.
    Truncated,
    /// Zero payload length with Hop-by-Hop next header needs jumbo parsing.
    UnsupportedJumbo,
}

impl core::fmt::Display for PacketError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Version => "not an IPv6 packet",
            Self::Truncated => "truncated IPv6 packet",
            Self::UnsupportedJumbo => "IPv6 jumbograms are not supported",
        })
    }
}

impl std::error::Error for PacketError {}

/// Borrowed IPv6 packet; extension headers remain in its payload.
#[derive(Debug)]
pub struct Ipv6PacketRef<'a> {
    bytes: &'a [u8],
}

impl<'a> Ipv6PacketRef<'a> {
    /// Validates the fixed header and declared payload length.
    /// Trailing link padding is excluded; jumbograms are not supported.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, PacketError> {
        if bytes.len() < HEADER_LEN {
            return Err(PacketError::Truncated);
        }
        if bytes[0] >> 4 != 6 {
            return Err(PacketError::Version);
        }
        let length = usize::from(u16::from_be_bytes([bytes[4], bytes[5]]));
        if length == 0 && bytes[6] == 0 {
            return Err(PacketError::UnsupportedJumbo);
        }
        let bytes = bytes
            .get(..HEADER_LEN + length)
            .ok_or(PacketError::Truncated)?;
        Ok(Self { bytes })
    }

    /// Exact packet without trailing padding.
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Fixed IPv6 header.
    pub fn header(&self) -> &'a [u8] {
        &self.bytes[..HEADER_LEN]
    }

    /// Payload, including any extension headers.
    pub fn payload(&self) -> &'a [u8] {
        &self.bytes[HEADER_LEN..]
    }

    /// Next-header number (not necessarily the transport protocol).
    pub fn next_header(&self) -> u8 {
        self.bytes[6]
    }

    /// Hop limit.
    pub fn hop_limit(&self) -> u8 {
        self.bytes[7]
    }

    /// Source address.
    pub fn source(&self) -> Ipv6Address {
        std::net::Ipv6Addr::from(
            <[u8; 16]>::try_from(&self.bytes[8..24]).expect("validated header"),
        )
        .into()
    }

    /// Destination address.
    pub fn destination(&self) -> Ipv6Address {
        std::net::Ipv6Addr::from(
            <[u8; 16]>::try_from(&self.bytes[24..40]).expect("validated header"),
        )
        .into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trims_padding_and_borrows_payload() {
        let mut bytes = [0; 48];
        bytes[0] = 0x60;
        bytes[5] = 4;
        bytes[6] = 17;
        bytes[7] = 64;
        let packet = Ipv6PacketRef::parse(&bytes).unwrap();
        assert_eq!(packet.bytes().len(), 44);
        assert_eq!(packet.payload().as_ptr(), bytes[40..].as_ptr());
        assert_eq!(packet.next_header(), 17);
        assert_eq!(packet.hop_limit(), 64);
    }

    #[test]
    fn rejects_truncated_and_jumbo_packets() {
        let mut bytes = [0; 40];
        bytes[0] = 0x60;
        assert!(matches!(
            Ipv6PacketRef::parse(&bytes),
            Err(PacketError::UnsupportedJumbo)
        ));
        bytes[6] = 59;
        assert!(Ipv6PacketRef::parse(&bytes).unwrap().payload().is_empty());
        bytes[5] = 1;
        assert!(matches!(
            Ipv6PacketRef::parse(&bytes),
            Err(PacketError::Truncated)
        ));
    }
}
