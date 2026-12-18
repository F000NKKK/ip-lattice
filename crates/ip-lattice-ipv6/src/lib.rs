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

/// Failure to locate an upper-layer payload in an IPv6 packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtensionError {
    /// An extension header exceeds the validated IP payload.
    Truncated,
    /// A Fragment header is present; this decoder does not reassemble.
    Fragmented,
    /// Hop-by-Hop Options appeared after another extension header.
    MisplacedHopByHop,
}

impl core::fmt::Display for ExtensionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Truncated => "truncated IPv6 extension header",
            Self::Fragmented => "IPv6 fragment header requires separate handling",
            Self::MisplacedHopByHop => "misplaced IPv6 Hop-by-Hop Options header",
        })
    }
}

impl std::error::Error for ExtensionError {}

/// Upper-layer protocol and borrowed bytes after supported IPv6 extensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpperLayerRef<'a> {
    protocol: u8,
    payload: &'a [u8],
}

impl<'a> UpperLayerRef<'a> {
    /// Next-header number after the supported extensions.
    pub fn protocol(&self) -> u8 {
        self.protocol
    }

    /// Remaining bytes in the original packet. Empty for No Next Header.
    pub fn payload(&self) -> &'a [u8] {
        self.payload
    }
}

/// Borrowed IPv6 packet; extension headers remain in its base payload.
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

    /// Locates the upper-layer header without allocating or copying.
    ///
    /// Traverses Hop-by-Hop Options (0), Routing (43) and Destination
    /// Options (60) using their eight-octet length units. Options and
    /// routing semantics are not interpreted. Fragment headers (including
    /// atomic fragments) are rejected; AH, ESP and other unhandled headers
    /// are returned as terminal protocol numbers, not decrypted or skipped.
    /// No Next Header (59) yields an empty payload.
    pub fn upper_layer(&self) -> Result<UpperLayerRef<'a>, ExtensionError> {
        let mut protocol = self.next_header();
        let mut payload = self.payload();
        let mut first = true;

        loop {
            match protocol {
                0 | 43 | 60 => {
                    if protocol == 0 && !first {
                        return Err(ExtensionError::MisplacedHopByHop);
                    }
                    let prefix = payload.get(..2).ok_or(ExtensionError::Truncated)?;
                    let len = (usize::from(prefix[1]) + 1) * 8;
                    protocol = prefix[0];
                    payload = payload.get(len..).ok_or(ExtensionError::Truncated)?;
                    first = false;
                }
                44 => {
                    if payload.len() < 8 {
                        return Err(ExtensionError::Truncated);
                    }
                    return Err(ExtensionError::Fragmented);
                }
                59 => {
                    return Ok(UpperLayerRef {
                        protocol,
                        payload: &payload[..0],
                    });
                }
                _ => return Ok(UpperLayerRef { protocol, payload }),
            }
        }
    }

    /// Eight-bit traffic class.
    pub fn traffic_class(&self) -> u8 {
        (self.bytes[0] << 4) | (self.bytes[1] >> 4)
    }

    /// Differentiated Services Code Point (six bits).
    pub fn dscp(&self) -> u8 {
        self.traffic_class() >> 2
    }

    /// Explicit Congestion Notification (two bits).
    pub fn ecn(&self) -> u8 {
        self.traffic_class() & 3
    }

    /// Twenty-bit flow label.
    pub fn flow_label(&self) -> u32 {
        u32::from_be_bytes([0, self.bytes[1] & 15, self.bytes[2], self.bytes[3]])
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
    fn reads_traffic_class_and_flow_label_without_version_bits() {
        let mut bytes = [0; 40];
        bytes[..4].copy_from_slice(&[0x6a, 0xbc, 0xde, 0xf0]);
        bytes[6] = 59;
        let packet = Ipv6PacketRef::parse(&bytes).unwrap();
        assert_eq!(packet.traffic_class(), 0xab);
        assert_eq!(packet.dscp(), 42);
        assert_eq!(packet.ecn(), 3);
        assert_eq!(packet.flow_label(), 0xcdef0);
    }

    #[test]
    fn traverses_extensions_without_copying() {
        let mut bytes = [0; 80];
        bytes[0] = 0x60;
        bytes[5] = 36;
        bytes[6] = 0;
        bytes[40] = 43;
        bytes[48] = 60;
        bytes[49] = 1;
        bytes[64] = 17;
        let packet = Ipv6PacketRef::parse(&bytes).unwrap();
        let upper = packet.upper_layer().unwrap();
        assert_eq!(upper.protocol(), 17);
        assert_eq!(upper.payload().len(), 4);
        assert_eq!(upper.payload().as_ptr(), bytes[72..].as_ptr());
    }

    #[test]
    fn rejects_truncated_misplaced_and_fragment_headers() {
        let mut bytes = [0; 56];
        bytes[0] = 0x60;
        bytes[5] = 8;
        bytes[6] = 60;
        bytes[40] = 17;
        bytes[41] = 1;
        assert_eq!(
            Ipv6PacketRef::parse(&bytes).unwrap().upper_layer(),
            Err(ExtensionError::Truncated)
        );

        bytes[41] = 0;
        bytes[40] = 0;
        assert_eq!(
            Ipv6PacketRef::parse(&bytes).unwrap().upper_layer(),
            Err(ExtensionError::MisplacedHopByHop)
        );

        bytes[6] = 44;
        assert_eq!(
            Ipv6PacketRef::parse(&bytes).unwrap().upper_layer(),
            Err(ExtensionError::Fragmented)
        );
        bytes[5] = 7;
        assert_eq!(
            Ipv6PacketRef::parse(&bytes).unwrap().upper_layer(),
            Err(ExtensionError::Truncated)
        );
    }

    #[test]
    fn leaves_opaque_protocols_and_no_next_header_distinct() {
        let mut bytes = [0; 48];
        bytes[0] = 0x60;
        bytes[5] = 8;
        for protocol in [50, 51, 59] {
            bytes[6] = protocol;
            let upper = Ipv6PacketRef::parse(&bytes).unwrap().upper_layer().unwrap();
            assert_eq!(upper.protocol(), protocol);
            assert_eq!(upper.payload().len(), if protocol == 59 { 0 } else { 8 });
        }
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
