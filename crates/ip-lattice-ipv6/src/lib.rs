//! Validated borrowed IPv6 base packet views.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use ip_lattice_model::Ipv6Address;

pub mod icmp;
mod ndp_validation;

pub use ndp_validation::NdpError;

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
    #[inline]
    pub fn payload(&self) -> &'a [u8] {
        self.payload
    }
}

/// Borrowed IPv6 fragment metadata and fragmentable bytes.
#[derive(Debug, Clone, Copy)]
pub struct FragmentRef<'a> {
    header: &'a [u8],
    payload: &'a [u8],
}

impl<'a> FragmentRef<'a> {
    /// Protocol immediately following the Fragment header.
    pub fn next_header(&self) -> u8 {
        self.header[0]
    }

    /// Fragment offset in eight-byte units.
    pub fn offset(&self) -> u16 {
        u16::from_be_bytes([self.header[2], self.header[3]]) >> 3
    }

    /// Whether more fragments follow.
    pub fn more_fragments(&self) -> bool {
        self.header[3] & 1 != 0
    }

    /// Identification shared by fragments of the same packet.
    pub fn identification(&self) -> u32 {
        u32::from_be_bytes([
            self.header[4],
            self.header[5],
            self.header[6],
            self.header[7],
        ])
    }

    /// Fragmentable bytes in the original storage.
    pub fn payload(&self) -> &'a [u8] {
        self.payload
    }
}

/// Borrowed IPv6 packet; extension headers remain in its base payload.
#[derive(Debug)]
pub struct Ipv6PacketRef<'a> {
    bytes: &'a [u8],
    header: &'a [u8; HEADER_LEN],
}

impl<'a> Ipv6PacketRef<'a> {
    /// Validates the fixed header and declared payload length.
    /// Trailing link padding is excluded; jumbograms are not supported.
    #[inline]
    pub fn parse(bytes: &'a [u8]) -> Result<Self, PacketError> {
        let (header, _) = bytes
            .split_first_chunk::<HEADER_LEN>()
            .ok_or(PacketError::Truncated)?;
        if header[0] >> 4 != 6 {
            return Err(PacketError::Version);
        }
        let length = usize::from(u16::from_be_bytes([header[4], header[5]]));
        if length == 0 && header[6] == 0 {
            return Err(PacketError::UnsupportedJumbo);
        }
        let bytes = bytes
            .get(..HEADER_LEN + length)
            .ok_or(PacketError::Truncated)?;
        Ok(Self { bytes, header })
    }

    /// Locates an ICMPv6 message after supported extension headers.
    /// Checksum verification requires the effective pseudo-header addresses.
    pub fn icmp(&self) -> Result<Option<icmp::MessageRef<'a>>, ExtensionError> {
        let upper = self.upper_layer()?;
        Ok(if upper.protocol() == 58 {
            icmp::MessageRef::parse(upper.payload())
        } else {
            None
        })
    }

    /// Borrows ICMPv6 after verifying its checksum with effective addresses.
    ///
    /// Extension traversal errors are preserved. Non-ICMP packets and
    /// invalid checksums return None. Type-specific validation is separate.
    pub fn icmp_verified(
        &self,
        source: Ipv6Address,
        destination: Ipv6Address,
    ) -> Result<Option<icmp::MessageRef<'a>>, ExtensionError> {
        Ok(self
            .icmp()?
            .filter(|message| message.verify_checksum(source, destination)))
    }

    /// Exact packet without trailing padding.
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Fixed IPv6 header.
    pub fn header(&self) -> &'a [u8] {
        self.header
    }

    /// Payload, including any extension headers.
    #[inline]
    pub fn payload(&self) -> &'a [u8] {
        &self.bytes[HEADER_LEN..]
    }

    /// Next-header number (not necessarily the transport protocol).
    #[inline]
    pub fn next_header(&self) -> u8 {
        self.header[6]
    }

    /// Locates the upper-layer header without allocating or copying.
    ///
    /// Traverses Hop-by-Hop Options (0), Routing (43) and Destination
    /// Options (60) using their eight-octet length units. Options and
    /// routing semantics are not interpreted. Fragment headers (including
    /// atomic fragments) are rejected; AH, ESP and other unhandled headers
    /// are returned as terminal protocol numbers, not decrypted or skipped.
    /// No Next Header (59) yields an empty payload.
    #[inline]
    pub fn upper_layer(&self) -> Result<UpperLayerRef<'a>, ExtensionError> {
        let protocol = self.next_header();
        let payload = self.payload();
        match protocol {
            0 | 43 | 44 | 60 => Self::walk_extensions(protocol, payload),
            59 => Ok(UpperLayerRef {
                protocol,
                payload: &payload[..0],
            }),
            _ => Ok(UpperLayerRef { protocol, payload }),
        }
    }

    fn walk_extensions(
        protocol: u8,
        payload: &'a [u8],
    ) -> Result<UpperLayerRef<'a>, ExtensionError> {
        let (protocol, payload) = Self::extension_terminal(protocol, payload)?;
        match protocol {
            44 => {
                if payload.len() < 8 {
                    return Err(ExtensionError::Truncated);
                }
                Err(ExtensionError::Fragmented)
            }
            59 => Ok(UpperLayerRef {
                protocol,
                payload: &payload[..0],
            }),
            _ => Ok(UpperLayerRef { protocol, payload }),
        }
    }

    fn extension_terminal(
        mut protocol: u8,
        mut payload: &'a [u8],
    ) -> Result<(u8, &'a [u8]), ExtensionError> {
        let mut first = true;
        while matches!(protocol, 0 | 43 | 60) {
            if protocol == 0 && !first {
                return Err(ExtensionError::MisplacedHopByHop);
            }
            let prefix = payload.get(..2).ok_or(ExtensionError::Truncated)?;
            let len = (usize::from(prefix[1]) + 1) * 8;
            protocol = prefix[0];
            payload = payload.get(len..).ok_or(ExtensionError::Truncated)?;
            first = false;
        }
        Ok((protocol, payload))
    }

    /// Locates a Fragment header after supported extension headers.
    ///
    /// Does not reassemble or validate fragment ranges. Opaque protocols
    /// terminate traversal, and trailing link padding is excluded.
    pub fn fragment(&self) -> Result<Option<FragmentRef<'a>>, ExtensionError> {
        let (protocol, payload) = Self::extension_terminal(self.next_header(), self.payload())?;
        if protocol != 44 {
            return Ok(None);
        }
        let header = payload.get(..8).ok_or(ExtensionError::Truncated)?;
        Ok(Some(FragmentRef {
            header,
            payload: &payload[8..],
        }))
    }

    /// Eight-bit traffic class.
    pub fn traffic_class(&self) -> u8 {
        (self.header[0] << 4) | (self.header[1] >> 4)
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
        u32::from_be_bytes([0, self.header[1] & 15, self.header[2], self.header[3]])
    }

    /// Hop limit.
    pub fn hop_limit(&self) -> u8 {
        self.header[7]
    }

    /// Source address.
    #[inline]
    pub fn source(&self) -> Ipv6Address {
        std::net::Ipv6Addr::from(
            <[u8; 16]>::try_from(&self.header[8..24]).expect("validated header"),
        )
        .into()
    }

    /// Destination address.
    #[inline]
    pub fn destination(&self) -> Ipv6Address {
        std::net::Ipv6Addr::from(
            <[u8; 16]>::try_from(&self.header[24..40]).expect("validated header"),
        )
        .into()
    }
}

/// Mutable IPv6 packet with a validated base header and fixed payload range.
///
/// Extension headers and upper-layer checksums are not validated or repaired
/// by address or payload edits.
pub struct Ipv6PacketMut<'a> {
    bytes: &'a mut [u8],
}

impl<'a> Ipv6PacketMut<'a> {
    /// Initializes a fixed IPv6 header in caller-owned storage.
    ///
    /// The payload is left untouched. Errors leave the buffer unchanged.
    /// Jumbograms are not supported.
    pub fn encode(
        bytes: &'a mut [u8],
        payload_len: usize,
        source: Ipv6Address,
        destination: Ipv6Address,
        next_header: u8,
        hop_limit: u8,
    ) -> Result<Self, PacketError> {
        let length = u16::try_from(payload_len).map_err(|_| PacketError::UnsupportedJumbo)?;
        if length == 0 && next_header == 0 {
            return Err(PacketError::UnsupportedJumbo);
        }
        let bytes = bytes
            .get_mut(..HEADER_LEN + usize::from(length))
            .ok_or(PacketError::Truncated)?;
        bytes[..HEADER_LEN].fill(0);
        bytes[0] = 0x60;
        bytes[4..6].copy_from_slice(&length.to_be_bytes());
        bytes[6] = next_header;
        bytes[7] = hop_limit;
        let mut packet = Self { bytes };
        packet.set_source(source);
        packet.set_destination(destination);
        Ok(packet)
    }

    /// Validates the base packet and excludes trailing padding.
    pub fn parse(bytes: &'a mut [u8]) -> Result<Self, PacketError> {
        let len = Ipv6PacketRef::parse(bytes)?.bytes().len();
        Ok(Self {
            bytes: &mut bytes[..len],
        })
    }

    /// Borrows the validated base packet without reparsing.
    pub fn view(&self) -> Ipv6PacketRef<'_> {
        Ipv6PacketRef {
            bytes: self.bytes,
            header: self
                .bytes
                .first_chunk::<HEADER_LEN>()
                .expect("validated header"),
        }
    }

    /// Borrows the base payload, including any extension headers.
    /// Extension traversal must be checked again after editing.
    pub fn payload_mut(&mut self) -> &mut [u8] {
        &mut self.bytes[HEADER_LEN..]
    }

    /// Updates the hop limit.
    pub fn set_hop_limit(&mut self, hop_limit: u8) {
        self.bytes[7] = hop_limit;
    }

    /// Updates the source address.
    pub fn set_source(&mut self, address: Ipv6Address) {
        self.bytes[8..24].copy_from_slice(&std::net::Ipv6Addr::from(address).octets());
    }

    /// Updates the destination address.
    pub fn set_destination(&mut self, address: Ipv6Address) {
        self.bytes[24..40].copy_from_slice(&std::net::Ipv6Addr::from(address).octets());
    }

    /// Updates the traffic class without changing version or flow label.
    pub fn set_traffic_class(&mut self, traffic_class: u8) {
        self.bytes[0] = (self.bytes[0] & 0xf0) | (traffic_class >> 4);
        self.bytes[1] = (self.bytes[1] & 0x0f) | (traffic_class << 4);
    }

    /// Updates the flow label, returning false without editing if it exceeds 20 bits.
    pub fn set_flow_label(&mut self, flow_label: u32) -> bool {
        if flow_label > 0xfffff {
            return false;
        }
        let bytes = flow_label.to_be_bytes();
        self.bytes[1] = (self.bytes[1] & 0xf0) | bytes[1];
        self.bytes[2..4].copy_from_slice(&bytes[2..4]);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_header_view_preserves_validation_and_storage() {
        let mut bytes = [0u8; 56];
        bytes[0] = 0x6a;
        bytes[1] = 0xb1;
        bytes[2] = 0x23;
        bytes[3] = 0x45;
        bytes[5] = 8;
        bytes[6] = 17;
        bytes[7] = 64;
        bytes[8..24].fill(1);
        bytes[24..40].fill(2);
        for len in 0..48 {
            assert_eq!(
                Ipv6PacketRef::parse(&bytes[..len]).unwrap_err(),
                PacketError::Truncated
            );
        }
        let packet = Ipv6PacketRef::parse(&bytes).unwrap();
        assert_eq!(packet.header().as_ptr(), bytes.as_ptr());
        assert_eq!(packet.payload().as_ptr(), bytes[40..].as_ptr());
        assert_eq!(packet.bytes().len(), 48);
        assert_eq!(packet.traffic_class(), 0xab);
        assert_eq!(packet.flow_label(), 0x12345);
        assert_eq!(packet.hop_limit(), 64);
        assert_eq!(packet.next_header(), 17);
        assert_eq!(packet.source(), Ipv6Address::new([0x0101; 8]));
        assert_eq!(packet.destination(), Ipv6Address::new([0x0202; 8]));

        let mut packet = Ipv6PacketMut::parse(&mut bytes).unwrap();
        packet.set_hop_limit(63);
        assert_eq!(packet.view().hop_limit(), 63);
        assert_eq!(packet.view().payload().len(), 8);
    }

    #[test]
    fn fragment_and_upper_layer_agree_on_extension_errors() {
        for (next, len, error) in [
            (60, 1, ExtensionError::Truncated),
            (44, 7, ExtensionError::Truncated),
            (60, 8, ExtensionError::MisplacedHopByHop),
        ] {
            let mut bytes = [0u8; 56];
            bytes[0] = 0x60;
            bytes[5] = len;
            bytes[6] = next;
            let packet = Ipv6PacketRef::parse(&bytes).unwrap();
            assert_eq!(packet.fragment().unwrap_err(), error);
            assert_eq!(packet.upper_layer().unwrap_err(), error);
        }
    }

    #[test]
    fn fragment_metadata_borrows_declared_payload() {
        let mut bytes = [0u8; 68];
        bytes[0] = 0x60;
        bytes[5] = 24;
        bytes[6] = 0;
        bytes[40] = 44;
        bytes[48..56].copy_from_slice(&[17, 0, 0, 9, 1, 2, 3, 4]);
        let packet = Ipv6PacketRef::parse(&bytes).unwrap();
        let fragment = packet.fragment().unwrap().unwrap();
        assert_eq!(fragment.next_header(), 17);
        assert_eq!(fragment.offset(), 1);
        assert!(fragment.more_fragments());
        assert_eq!(fragment.identification(), 0x01020304);
        assert_eq!(fragment.payload().len(), 8);
        assert_eq!(fragment.payload().as_ptr(), bytes[56..].as_ptr());
        bytes[5] = 15;
        assert!(matches!(
            Ipv6PacketRef::parse(&bytes).unwrap().fragment(),
            Err(ExtensionError::Truncated)
        ));
    }

    #[test]
    fn verified_icmp_preserves_extension_errors_and_effective_addresses() {
        let source = Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
        let destination = Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]);
        let final_destination = Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 3]);
        let mut bytes = [0; 80];
        Ipv6PacketMut::encode(&mut bytes, 33, source, destination, 0, 64).unwrap();
        bytes[40] = 43;
        bytes[48] = 60;
        bytes[56] = 58;
        assert!(icmp::encode_echo(
            &mut bytes[64..73],
            false,
            1,
            2,
            source,
            final_destination,
        ));
        bytes[73..].fill(42);
        let packet = Ipv6PacketRef::parse(&bytes).unwrap();
        let message = packet
            .icmp_verified(source, final_destination)
            .unwrap()
            .unwrap();
        assert_eq!(message.bytes().as_ptr(), bytes[64..].as_ptr());
        assert_eq!(message.bytes().len(), 9);
        assert!(packet.icmp_verified(source, destination).unwrap().is_none());

        for (next, length, error) in [
            (60, 4, ExtensionError::Truncated),
            (0, 0, ExtensionError::MisplacedHopByHop),
            (44, 0, ExtensionError::Fragmented),
        ] {
            bytes[40] = next;
            bytes[49] = length;
            let packet = Ipv6PacketRef::parse(&bytes).unwrap();
            assert!(matches!(
                packet.icmp_verified(source, final_destination),
                Err(actual) if actual == error
            ));
        }
        // An atomic fragment (offset zero, M=0) is also rejected.
        bytes[48..56].fill(0);
        bytes[48] = 58;
        let packet = Ipv6PacketRef::parse(&bytes).unwrap();
        assert!(matches!(
            packet.icmp_verified(source, final_destination),
            Err(ExtensionError::Fragmented)
        ));
        assert_eq!(&bytes[73..], &[42; 7]);
    }

    #[test]
    fn encodes_base_header_without_touching_payload_or_padding() {
        let mut bytes = [42; 48];
        let source = Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
        let destination = Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]);
        for (length, protocol) in [(9, 17), (65536, 17), (usize::MAX, 17), (0, 0)] {
            assert!(
                Ipv6PacketMut::encode(&mut bytes, length, source, destination, protocol, 64)
                    .is_err()
            );
            assert_eq!(bytes, [42; 48]);
        }
        let packet = Ipv6PacketMut::encode(&mut bytes, 4, source, destination, 17, 64).unwrap();
        let view = packet.view();
        assert_eq!(view.bytes().len(), 44);
        assert_eq!(view.source(), source);
        assert_eq!(view.destination(), destination);
        assert_eq!(view.next_header(), 17);
        assert_eq!(view.hop_limit(), 64);
        assert_eq!(view.payload(), &[42; 4]);
        assert_eq!(&bytes[44..], &[42; 4]);
        assert!(Ipv6PacketRef::parse(&bytes).is_ok());
    }

    #[test]
    fn mutable_view_preserves_base_structure_and_padding() {
        let mut bytes = [0; 48];
        bytes[0] = 0x60;
        bytes[5] = 4;
        bytes[6] = 17;
        bytes[47] = 99;
        let source = Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
        let destination = Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]);
        {
            let mut packet = Ipv6PacketMut::parse(&mut bytes).unwrap();
            packet.set_source(source);
            packet.set_destination(destination);
            packet.set_hop_limit(63);
            assert!(packet.set_flow_label(0xabcde));
            packet.set_traffic_class(0xf3);
            assert!(!packet.set_flow_label(0x100000));
            packet.payload_mut().fill(42);
            let view = packet.view();
            assert_eq!(view.source(), source);
            assert_eq!(view.destination(), destination);
            assert_eq!(view.hop_limit(), 63);
            assert_eq!(view.traffic_class(), 0xf3);
            assert_eq!(view.flow_label(), 0xabcde);
            assert_eq!(view.payload(), &[42; 4]);
            assert_eq!(view.bytes()[0] >> 4, 6);
            assert_eq!(view.next_header(), 17);
        }
        assert_eq!(bytes[47], 99);
        assert!(Ipv6PacketRef::parse(&bytes).is_ok());
    }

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
    fn traverses_all_extension_lengths_without_consuming_link_padding() {
        #[repr(align(8))]
        struct Storage([u8; 1 + HEADER_LEN + 2048 + 4]);
        let mut storage = Storage([0; 1 + HEADER_LEN + 2048 + 4]);
        let bytes = &mut storage.0[1..];
        bytes[0] = 0x60;
        bytes[HEADER_LEN] = 17;
        for extension in [0, 43, 60] {
            bytes[6] = extension;
            for units in 0..=u8::MAX {
                let header_len = (u16::from(units) + 1) * 8;
                let upper_offset = HEADER_LEN + usize::from(header_len);
                bytes[HEADER_LEN + 1] = units;
                bytes[4..6].copy_from_slice(&(header_len + 1).to_be_bytes());
                let packet = Ipv6PacketRef::parse(bytes).unwrap();
                let upper = packet.upper_layer().unwrap();
                assert_eq!(upper.protocol(), 17);
                assert_eq!(upper.payload().len(), 1);
                assert_eq!(upper.payload().as_ptr(), bytes[upper_offset..].as_ptr());

                // Keep the backing storage but declare one byte too few.
                bytes[4..6].copy_from_slice(&(header_len - 1).to_be_bytes());
                let packet = Ipv6PacketRef::parse(bytes).unwrap();
                assert_eq!(packet.upper_layer(), Err(ExtensionError::Truncated));
            }
        }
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
