//! Borrowed Neighbor Discovery options (RFC 4861).

use core::num::NonZeroU16;

/// Structural option errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptionError {
    /// An option has no complete header or exceeds the remaining bytes.
    Truncated,
    /// An option declares zero eight-byte units.
    ZeroLength,
}

/// Prefix Information fields in wire units.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrefixInformation {
    /// Number of significant bits in the advertised prefix.
    pub prefix_length: u8,
    /// The prefix can be used to determine on-link destinations.
    pub on_link: bool,
    /// The prefix can be used for autonomous address configuration.
    pub autonomous: bool,
    /// Lifetime of the prefix in seconds.
    pub valid_lifetime: u32,
    /// Preferred lifetime in seconds.
    pub preferred_lifetime: u32,
    /// Advertised IPv6 prefix.
    pub prefix: ip_lattice_model::Ipv6Address,
}

const ROUTE_INFORMATION_OPTION: u8 = 24;

/// Preference among default routers or equally specific routes (RFC 4191).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoutePreference {
    /// Prefer ahead of medium and low.
    High,
    /// Default preference.
    Medium,
    /// Prefer behind high and medium.
    Low,
}

impl RoutePreference {
    fn from_wire(flags: u8) -> Option<Self> {
        match (flags >> 3) & 3 {
            0 => Some(Self::Medium),
            1 => Some(Self::High),
            3 => Some(Self::Low),
            _ => None,
        }
    }

    fn wire_bits(self) -> u8 {
        match self {
            Self::Medium => 0,
            Self::High => 0x08,
            Self::Low => 0x18,
        }
    }
}

/// Decoded Route Information. Applying it to a route table is left to the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteInformation {
    /// Advertised network. The decoder clears bits beyond the prefix.
    pub network: ip_lattice_model::Ipv6Network,
    /// Preference among identical prefixes.
    pub preference: RoutePreference,
    /// Validity in seconds; zero withdraws the route, `u32::MAX` is infinite.
    pub lifetime: u32,
}

fn route_option_len(prefix: ip_lattice_model::Ipv6PrefixLength) -> usize {
    match prefix.value() {
        0 => 8,
        1..=64 => 16,
        _ => 24,
    }
}

const RDNSS_OPTION: u8 = 25;
const DNSSL_OPTION: u8 = 31;
const DNS_OPTION_HEADER_LEN: usize = 8;
const IPV6_ADDRESS_LEN: usize = 16;

fn rdnss_server_bytes(bytes: &[u8]) -> Option<&[[u8; IPV6_ADDRESS_LEN]]> {
    let (addresses, remainder) = bytes
        .get(DNS_OPTION_HEADER_LEN..)?
        .as_chunks::<IPV6_ADDRESS_LEN>();
    (!addresses.is_empty() && remainder.is_empty()).then_some(addresses)
}

/// Borrowed Recursive DNS Server (RDNSS) option from RFC 8106.
#[derive(Debug, Clone, Copy)]
pub struct RecursiveDnsServers<'a> {
    lifetime: u32,
    addresses: &'a [[u8; IPV6_ADDRESS_LEN]],
}

impl<'a> RecursiveDnsServers<'a> {
    /// Lifetime in seconds. Zero withdraws the servers; `u32::MAX` is infinite.
    pub fn lifetime(&self) -> u32 {
        self.lifetime
    }

    /// The original server addresses as network-order octets, in wire order.
    pub fn address_octets(&self) -> &'a [[u8; IPV6_ADDRESS_LEN]] {
        self.addresses
    }

    /// Iterates over decoded addresses without allocating.
    pub fn addresses(&self) -> impl ExactSizeIterator<Item = ip_lattice_model::Ipv6Address> + 'a {
        self.addresses
            .iter()
            .map(|&octets| std::net::Ipv6Addr::from(octets).into())
    }
}

/// Borrowed DNS Search List (DNSSL) option from RFC 8106.
#[derive(Debug, Clone, Copy)]
pub struct DnsSearchList<'a> {
    lifetime: u32,
    names: &'a [u8],
}

impl<'a> DnsSearchList<'a> {
    /// Lifetime in seconds. Zero withdraws the suffixes; `u32::MAX` is infinite.
    pub fn lifetime(&self) -> u32 {
        self.lifetime
    }

    /// Borrows each uncompressed DNS name with its root terminator.
    /// Alignment padding is not included.
    pub fn suffixes(&self) -> impl Iterator<Item = &'a [u8]> {
        let mut remaining = self.names;
        core::iter::from_fn(move || {
            let (name, rest) = split_dns_name(remaining)?;
            remaining = rest;
            Some(name)
        })
    }
}

/// Splits one non-root, uncompressed wire name. Name length includes the
/// terminal root label and may not exceed the DNS 255-octet limit.
fn split_dns_name(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    if *bytes.first()? == 0 {
        return None;
    }
    let mut offset = 0;
    loop {
        let length = usize::from(*bytes.get(offset)?);
        if length > 63 {
            return None;
        }
        offset += 1 + length;
        if offset > 255 {
            return None;
        }
        if length == 0 {
            return bytes.split_at_checked(offset);
        }
    }
}

fn dnssl_names(bytes: &[u8]) -> Option<&[u8]> {
    let names = bytes.get(DNS_OPTION_HEADER_LEN..)?;
    let (_, mut remaining) = split_dns_name(names)?;
    while remaining.first().is_some_and(|&label| label != 0) {
        (_, remaining) = split_dns_name(remaining)?;
    }
    if remaining.len() >= 8 || remaining.iter().any(|&byte| byte != 0) {
        return None;
    }
    Some(&names[..names.len() - remaining.len()])
}

/// A borrowed NDP option, including its type and length fields.
#[derive(Debug, Clone, Copy)]
pub struct OptionRef<'a> {
    bytes: &'a [u8],
}

impl<'a> OptionRef<'a> {
    /// Option type number.
    pub fn option_type(&self) -> u8 {
        self.bytes[0]
    }

    /// Source or target link-layer address region, including wire padding.
    pub fn link_layer_address(&self) -> Option<&'a [u8]> {
        matches!(self.option_type(), 1 | 2).then(|| self.data())
    }

    /// Advertised MTU from an exactly eight-byte MTU option.
    pub fn mtu(&self) -> Option<u32> {
        if self.option_type() != 5 || self.bytes.len() != 8 {
            return None;
        }
        Some(u32::from_be_bytes(self.bytes[4..8].try_into().ok()?))
    }

    /// Borrowed redirected packet region, potentially truncated or padded.
    pub fn redirected_packet(&self) -> Option<&'a [u8]> {
        if self.option_type() != 4 {
            return None;
        }
        self.bytes.get(8..)
    }

    /// Reads an exactly 32-byte Prefix Information option.
    /// Lifetime policy is separate from structural decoding.
    pub fn prefix_information(&self) -> Option<PrefixInformation> {
        let bytes = self.bytes;
        if self.option_type() != 3 || bytes.len() != 32 || bytes[2] > 128 {
            return None;
        }
        let octets: [u8; 16] = bytes[16..32].try_into().ok()?;
        Some(PrefixInformation {
            prefix_length: bytes[2],
            on_link: bytes[3] & 0x80 != 0,
            autonomous: bytes[3] & 0x40 != 0,
            valid_lifetime: u32::from_be_bytes(bytes[4..8].try_into().ok()?),
            preferred_lifetime: u32::from_be_bytes(bytes[8..12].try_into().ok()?),
            prefix: std::net::Ipv6Addr::from(octets).into(),
        })
    }

    /// Decodes RFC 4191 Route Information from this option's storage.
    /// Discards the reserved preference and rejects inconsistent lengths.
    pub fn route_information(&self) -> Option<RouteInformation> {
        let bytes = self.bytes;
        if self.option_type() != ROUTE_INFORMATION_OPTION || !matches!(bytes.len(), 8 | 16 | 24) {
            return None;
        }
        let length = ip_lattice_model::Ipv6PrefixLength::new(bytes[2])?;
        if bytes.len() < route_option_len(length) {
            return None;
        }
        let preference = RoutePreference::from_wire(bytes[3])?;
        let lifetime = u32::from_be_bytes(bytes[4..8].try_into().ok()?);
        let mut octets = [0; 16];
        octets[..bytes.len() - 8].copy_from_slice(&bytes[8..]);
        let address = std::net::Ipv6Addr::from(octets).into();
        let network = ip_lattice_model::Ipv6Network::new(address, length);
        let network = ip_lattice_model::Ipv6Network::new(network.network_address(), length);
        Some(RouteInformation {
            network,
            preference,
            lifetime,
        })
    }

    /// Borrows a correctly sized RDNSS option with at least one address.
    /// This does not install resolver configuration or validate address scope.
    pub fn recursive_dns_servers(&self) -> Option<RecursiveDnsServers<'a>> {
        if self.option_type() != RDNSS_OPTION {
            return None;
        }
        let addresses = rdnss_server_bytes(self.bytes)?;
        let lifetime = u32::from_be_bytes(self.bytes[4..8].try_into().ok()?);
        Some(RecursiveDnsServers {
            lifetime,
            addresses,
        })
    }

    /// Borrows a DNSSL option containing non-root suffixes and zero padding.
    /// Invalid labels, compression pointers and incomplete names are rejected.
    pub fn dns_search_list(&self) -> Option<DnsSearchList<'a>> {
        if self.option_type() != DNSSL_OPTION {
            return None;
        }
        let names = dnssl_names(self.bytes)?;
        let lifetime = u32::from_be_bytes(self.bytes[4..8].try_into().ok()?);
        Some(DnsSearchList { lifetime, names })
    }

    /// Complete option bytes.
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Option data, excluding type and length.
    pub fn data(&self) -> &'a [u8] {
        &self.bytes[2..]
    }
}

fn option_units(length: usize) -> Option<u8> {
    if length < 8 || !length.is_multiple_of(8) {
        return None;
    }
    u8::try_from(length / 8).ok()
}

/// Initializes a link-layer address option around existing address bytes.
/// The supplied slice must include the complete option and any padding.
/// Only the type and length fields are written.
pub fn encode_link_layer_address(bytes: &mut [u8], target: bool) -> bool {
    let Some(units) = option_units(bytes.len()) else {
        return false;
    };
    bytes[0] = if target { 2 } else { 1 };
    bytes[1] = units;
    true
}

/// Initializes a Redirected Header option around an existing packet region.
/// The supplied slice includes the eight-byte header and any wire padding.
/// The packet region is not modified.
pub fn encode_redirected_header(bytes: &mut [u8]) -> bool {
    let Some(units) = option_units(bytes.len()) else {
        return false;
    };
    bytes[..8].fill(0);
    bytes[0] = 4;
    bytes[1] = units;
    true
}

/// Encodes an MTU option into the first eight bytes, preserving the tail.
pub fn encode_mtu(bytes: &mut [u8], mtu: u32) -> bool {
    let Some(option) = bytes.get_mut(..8) else {
        return false;
    };
    option.fill(0);
    option[0] = 5;
    option[1] = 1;
    option[4..8].copy_from_slice(&mtu.to_be_bytes());
    true
}

/// Encodes Prefix Information into the first 32 bytes, preserving the tail.
/// Invalid prefix lengths leave the buffer unchanged.
pub fn encode_prefix_information(bytes: &mut [u8], prefix: PrefixInformation) -> bool {
    if prefix.prefix_length > 128 {
        return false;
    }
    let Some(option) = bytes.get_mut(..32) else {
        return false;
    };
    option.fill(0);
    option[0] = 3;
    option[1] = 4;
    option[2] = prefix.prefix_length;
    option[3] = (u8::from(prefix.on_link) << 7) | (u8::from(prefix.autonomous) << 6);
    option[4..8].copy_from_slice(&prefix.valid_lifetime.to_be_bytes());
    option[8..12].copy_from_slice(&prefix.preferred_lifetime.to_be_bytes());
    option[16..32].copy_from_slice(&std::net::Ipv6Addr::from(prefix.prefix).octets());
    true
}

/// Encodes RFC 4191 Route Information using the shortest allowed wire size.
///
/// Returns the encoded length (8, 16 or 24 bytes). A short destination
/// returns `None` without changes. Bytes after the option are untouched.
pub fn encode_route_information(bytes: &mut [u8], route: RouteInformation) -> Option<usize> {
    let prefix = route.network.prefix();
    let len = route_option_len(prefix);
    let units = option_units(len)?;
    let output = bytes.get_mut(..len)?;
    output[0] = ROUTE_INFORMATION_OPTION;
    output[1] = units;
    output[2] = prefix.value();
    output[3] = route.preference.wire_bits();
    output[4..8].copy_from_slice(&route.lifetime.to_be_bytes());
    let octets = std::net::Ipv6Addr::from(route.network.network_address()).octets();
    output[8..].copy_from_slice(&octets[..len - 8]);
    Some(len)
}

/// Writes an RDNSS header around one or more already encoded IPv6 addresses.
///
/// The buffer must be exactly eight header bytes followed by a nonempty
/// sequence of 16-byte addresses (at most 127). Addresses are not copied;
/// invalid lengths leave the entire buffer unchanged.
pub fn encode_recursive_dns_servers(bytes: &mut [u8], lifetime: u32) -> bool {
    let Some(units) = option_units(bytes.len()) else {
        return false;
    };
    if rdnss_server_bytes(bytes).is_none() {
        return false;
    }
    encode_dns_option_header(bytes, RDNSS_OPTION, units, lifetime);
    true
}

/// Writes a DNSSL header around pre-encoded, uncompressed DNS suffixes.
///
/// Include at least one non-root name, with each name terminated by zero.
/// Pad only to the next eight-byte boundary. Invalid input leaves the
/// entire buffer unchanged; the encoded names and padding are never copied.
pub fn encode_dns_search_list(bytes: &mut [u8], lifetime: u32) -> bool {
    let Some(units) = option_units(bytes.len()) else {
        return false;
    };
    if dnssl_names(bytes).is_none() {
        return false;
    }
    encode_dns_option_header(bytes, DNSSL_OPTION, units, lifetime);
    true
}

fn encode_dns_option_header(bytes: &mut [u8], option: u8, units: u8, lifetime: u32) {
    bytes[0] = option;
    bytes[1] = units;
    bytes[2..4].fill(0);
    bytes[4..8].copy_from_slice(&lifetime.to_be_bytes());
}

/// Iterates over options without allocating or copying.
/// Stops permanently after the first malformed option.
pub struct Options<'a> {
    remaining: &'a [u8],
}

impl<'a> Options<'a> {
    /// Borrows an option region.
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { remaining: bytes }
    }
}

impl<'a> Iterator for Options<'a> {
    type Item = Result<OptionRef<'a>, OptionError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining.is_empty() {
            return None;
        }
        let bytes = core::mem::take(&mut self.remaining);
        match split_option(bytes) {
            Ok((option, remaining)) => {
                self.remaining = remaining;
                Some(Ok(OptionRef { bytes: option }))
            }
            Err(error) => Some(Err(error)),
        }
    }
}

impl core::iter::FusedIterator for Options<'_> {}

#[inline]
fn split_option(bytes: &[u8]) -> Result<(&[u8], &[u8]), OptionError> {
    let units = *bytes.get(1).ok_or(OptionError::Truncated)?;
    if units == 0 {
        return Err(OptionError::ZeroLength);
    }
    bytes
        .split_at_checked(usize::from(units) * 8)
        .ok_or(OptionError::Truncated)
}

/// Neighbor Discovery message kinds and fixed header sizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageKind {
    /// A host requests a Router Advertisement.
    RouterSolicitation,
    /// A router announces link parameters and prefixes.
    RouterAdvertisement,
    /// A node requests address resolution or checks reachability.
    NeighborSolicitation,
    /// A node announces its link-layer address or answers a solicitation.
    NeighborAdvertisement,
    /// A router informs a host of a better first hop.
    Redirect,
}

/// The default-router service advertised in the Router Advertisement header.
///
/// Route Information options, including an explicit `::/0` route, are separate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DefaultRouter {
    /// Nonzero advertisement lifetime in seconds.
    pub lifetime: NonZeroU16,
    /// Relative preference among default routers.
    pub preference: RoutePreference,
}

/// Fixed Router Advertisement fields in wire units.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterAdvertisement {
    /// Suggested default hop limit (zero means unspecified).
    pub current_hop_limit: u8,
    /// Managed address configuration flag.
    pub managed: bool,
    /// Other configuration flag.
    pub other: bool,
    /// Default-router lifetime and preference, absent when the lifetime is zero.
    pub default_router: Option<DefaultRouter>,
    /// Reachable time in milliseconds.
    pub reachable_time: u32,
    /// Retransmission timer in milliseconds.
    pub retrans_timer: u32,
}

/// Fixed fields for encoding a Neighbor Discovery message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageFields {
    /// Asks routers to send their advertisements.
    RouterSolicitation,
    /// Advertises router parameters and associated options.
    RouterAdvertisement(RouterAdvertisement),
    /// Asks about a target or checks whether its address is already in use.
    NeighborSolicitation {
        /// Address being resolved or checked.
        target: ip_lattice_model::Ipv6Address,
    },
    /// Announces a neighbor's address and flags.
    NeighborAdvertisement {
        /// Address being advertised.
        target: ip_lattice_model::Ipv6Address,
        /// Indicates that the sender is a router.
        router: bool,
        /// Indicates that this is a response to a solicitation.
        solicited: bool,
        /// Allows the advertised link-layer address to replace a cached one.
        override_flag: bool,
    },
    /// Informs a host of a better first hop for a destination.
    Redirect {
        /// Address of the better first hop or the on-link destination.
        target: ip_lattice_model::Ipv6Address,
        /// Destination address from the packet that prompted the redirect.
        destination: ip_lattice_model::Ipv6Address,
    },
}

/// Encodes the fixed header and checksum, preserving pre-encoded options.
/// Invalid lengths leave the entire buffer unchanged.
pub fn encode_message(
    bytes: &mut [u8],
    fields: MessageFields,
    source: ip_lattice_model::Ipv6Address,
    destination: ip_lattice_model::Ipv6Address,
) -> bool {
    let (ty, len) = match fields {
        MessageFields::RouterSolicitation => (133, 8),
        MessageFields::RouterAdvertisement(_) => (134, 16),
        MessageFields::NeighborSolicitation { .. } => (135, 24),
        MessageFields::NeighborAdvertisement { .. } => (136, 24),
        MessageFields::Redirect { .. } => (137, 40),
    };
    if u32::try_from(bytes.len()).is_err() || bytes.len() < len {
        return false;
    }
    let header = &mut bytes[..len];
    header.fill(0);
    header[0] = ty;
    match fields {
        MessageFields::RouterSolicitation => {}
        MessageFields::RouterAdvertisement(ra) => {
            header[4] = ra.current_hop_limit;
            header[5] = (u8::from(ra.managed) << 7) | (u8::from(ra.other) << 6);
            if let Some(router) = ra.default_router {
                header[5] |= router.preference.wire_bits();
                header[6..8].copy_from_slice(&router.lifetime.get().to_be_bytes());
            }
            header[8..12].copy_from_slice(&ra.reachable_time.to_be_bytes());
            header[12..16].copy_from_slice(&ra.retrans_timer.to_be_bytes());
        }
        MessageFields::NeighborSolicitation { target } => {
            header[8..24].copy_from_slice(&std::net::Ipv6Addr::from(target).octets());
        }
        MessageFields::NeighborAdvertisement {
            target,
            router,
            solicited,
            override_flag,
        } => {
            header[4] = (u8::from(router) << 7)
                | (u8::from(solicited) << 6)
                | (u8::from(override_flag) << 5);
            header[8..24].copy_from_slice(&std::net::Ipv6Addr::from(target).octets());
        }
        MessageFields::Redirect {
            target,
            destination,
        } => {
            header[8..24].copy_from_slice(&std::net::Ipv6Addr::from(target).octets());
            header[24..40].copy_from_slice(&std::net::Ipv6Addr::from(destination).octets());
        }
    }
    let value =
        super::message_checksum(bytes, source, destination).expect("validated message length");
    bytes[2..4].copy_from_slice(&value.to_be_bytes());
    true
}

/// Errors when validating NDP directly from an IPv6 packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketValidationError {
    /// IPv6 extension traversal failed.
    Extension(crate::ExtensionError),
    /// An NDP type has a malformed fixed header.
    Header,
    /// NDP receive validation failed.
    Validation(ValidationError),
}

/// Validates NDP directly from the enclosing IPv6 packet.
/// Returns None for other upper-layer protocols or ICMPv6 types.
/// Effective checksum addresses are explicit for packets with routing headers.
/// Redirect acceptance also requires the caller to confirm the source is
/// the current first-hop router; no interface or routing state is consulted.
pub fn validate_packet<'a>(
    packet: &crate::Ipv6PacketRef<'a>,
    checksum_source: ip_lattice_model::Ipv6Address,
    checksum_destination: ip_lattice_model::Ipv6Address,
) -> Result<Option<MessageRef<'a>>, PacketValidationError> {
    let upper = packet
        .upper_layer()
        .map_err(PacketValidationError::Extension)?;
    if upper.protocol() != 58 || !matches!(upper.payload().first(), Some(133..=137)) {
        return Ok(None);
    }
    let message = MessageRef::parse(upper.payload()).ok_or(PacketValidationError::Header)?;
    let source_link_layer = message
        .check_envelope(
            checksum_source,
            checksum_destination,
            packet.hop_limit(),
            false,
        )
        .map_err(PacketValidationError::Validation)?;
    let source = packet.source();
    let destination = packet.destination();
    message
        .validate_addresses(source, destination)
        .map_err(PacketValidationError::Validation)?;
    message
        .check_dad(source, destination, || Ok(source_link_layer))
        .map_err(PacketValidationError::Validation)?;
    Ok(Some(message))
}

/// Errors in the common NDP receive envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationError {
    /// The enclosing IPv6 packet did not have Hop Limit 255.
    HopLimit,
    /// The packet carried an IPv6 Fragment header.
    Fragmented,
    /// The ICMPv6 checksum is invalid for the supplied pseudo-header.
    Checksum,
    /// A structurally invalid option was encountered.
    Options(OptionError),
    /// A source address violates a message-specific rule.
    SourceAddress,
    /// A target address is multicast or is invalid for this Redirect.
    TargetAddress,
    /// The destination reported in a Redirect is multicast.
    RedirectDestination,
    /// A solicited advertisement was sent to a multicast destination.
    SolicitedMulticast,
    /// An unspecified-source solicitation includes a source link-layer option.
    UnspecifiedSourceOption,
    /// A DAD solicitation has an incorrect solicited-node destination.
    DadDestination,
}

/// Borrowed NDP message with a validated fixed header.
/// Checksum, IPv6 hop limit, address rules and option semantics are separate.
#[derive(Debug, Clone, Copy)]
pub struct MessageRef<'a> {
    bytes: &'a [u8],
    kind: MessageKind,
    header_len: usize,
}

impl<'a> MessageRef<'a> {
    /// Validates message type, code and minimum fixed header length.
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        let (kind, header_len) = match *bytes.first()? {
            133 => (MessageKind::RouterSolicitation, 8),
            134 => (MessageKind::RouterAdvertisement, 16),
            135 => (MessageKind::NeighborSolicitation, 24),
            136 => (MessageKind::NeighborAdvertisement, 24),
            137 => (MessageKind::Redirect, 40),
            _ => return None,
        };
        if bytes.len() < header_len || bytes[1] != 0 {
            return None;
        }
        Some(Self {
            bytes,
            kind,
            header_len,
        })
    }

    /// Checks common receive requirements without allocating.
    /// The caller supplies the original IPv6 hop limit and whether a Fragment
    /// header was present (including atomic fragments). Address and
    /// message-specific option rules require separate validation.
    pub fn validate_envelope(
        &self,
        source: ip_lattice_model::Ipv6Address,
        destination: ip_lattice_model::Ipv6Address,
        hop_limit: u8,
        fragmented: bool,
    ) -> Result<(), ValidationError> {
        self.check_envelope(source, destination, hop_limit, fragmented)
            .map(|_| ())
    }

    // The packet-level address checks also need to know about the source
    // link-layer option. Return its presence from the same structural scan.
    fn check_envelope(
        &self,
        source: ip_lattice_model::Ipv6Address,
        destination: ip_lattice_model::Ipv6Address,
        hop_limit: u8,
        fragmented: bool,
    ) -> Result<bool, ValidationError> {
        if hop_limit != 255 {
            return Err(ValidationError::HopLimit);
        }
        if fragmented {
            return Err(ValidationError::Fragmented);
        }
        if super::message_checksum(self.bytes, source, destination) != Some(0) {
            return Err(ValidationError::Checksum);
        }
        self.source_link_layer_present()
    }

    fn source_link_layer_present(&self) -> Result<bool, ValidationError> {
        let mut source_link_layer = false;
        let mut remaining = self.options().remaining;
        while !remaining.is_empty() {
            let (option, tail) = split_option(remaining).map_err(ValidationError::Options)?;
            source_link_layer |= option[0] == 1;
            remaining = tail;
        }
        Ok(source_link_layer)
    }

    /// Checks basic address rules independent of local routing state.
    /// DAD destination and option rules require additional validation.
    pub fn validate_addresses(
        &self,
        source: ip_lattice_model::Ipv6Address,
        destination: ip_lattice_model::Ipv6Address,
    ) -> Result<(), ValidationError> {
        let source = std::net::Ipv6Addr::from(source);
        let destination = std::net::Ipv6Addr::from(destination);
        if source.is_multicast()
            || (matches!(
                self.kind,
                MessageKind::RouterAdvertisement | MessageKind::Redirect
            ) && !source.is_unicast_link_local())
            || (self.kind == MessageKind::NeighborAdvertisement && source.is_unspecified())
        {
            return Err(ValidationError::SourceAddress);
        }
        if let Some(target) = self.target().map(std::net::Ipv6Addr::from) {
            if target.is_multicast() {
                return Err(ValidationError::TargetAddress);
            }
            if let Some(redirected) = self.redirect_destination().map(std::net::Ipv6Addr::from) {
                if redirected.is_multicast() {
                    return Err(ValidationError::RedirectDestination);
                }
                if !target.is_unicast_link_local() && target != redirected {
                    return Err(ValidationError::TargetAddress);
                }
            }
        }
        if destination.is_multicast()
            && self
                .neighbor_flags()
                .is_some_and(|(_, solicited, _)| solicited)
        {
            return Err(ValidationError::SolicitedMulticast);
        }
        Ok(())
    }

    /// Checks unspecified-source solicitation rules (including DAD).
    /// Call alongside envelope and basic address validation.
    pub fn validate_dad(
        &self,
        source: ip_lattice_model::Ipv6Address,
        destination: ip_lattice_model::Ipv6Address,
    ) -> Result<(), ValidationError> {
        self.check_dad(source, destination, || self.source_link_layer_present())
    }

    fn check_dad(
        &self,
        source: ip_lattice_model::Ipv6Address,
        destination: ip_lattice_model::Ipv6Address,
        source_link_layer: impl FnOnce() -> Result<bool, ValidationError>,
    ) -> Result<(), ValidationError> {
        if !std::net::Ipv6Addr::from(source).is_unspecified() {
            return Ok(());
        }
        if self.kind == MessageKind::NeighborSolicitation {
            let target = std::net::Ipv6Addr::from(self.target().expect("validated target"));
            let octets = target.octets();
            let expected = std::net::Ipv6Addr::new(
                0xff02,
                0,
                0,
                0,
                0,
                1,
                0xff00 | u16::from(octets[13]),
                u16::from_be_bytes([octets[14], octets[15]]),
            );
            if std::net::Ipv6Addr::from(destination) != expected {
                return Err(ValidationError::DadDestination);
            }
        } else if self.kind != MessageKind::RouterSolicitation {
            return Err(ValidationError::SourceAddress);
        }
        if source_link_layer()? {
            return Err(ValidationError::UnspecifiedSourceOption);
        }
        Ok(())
    }

    /// Message kind.
    pub fn kind(&self) -> MessageKind {
        self.kind
    }

    /// Complete original message.
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Reads the fixed Router Advertisement fields.
    pub fn router_advertisement(&self) -> Option<RouterAdvertisement> {
        if self.kind != MessageKind::RouterAdvertisement {
            return None;
        }
        let bytes = self.bytes;
        Some(RouterAdvertisement {
            current_hop_limit: bytes[4],
            managed: bytes[5] & 0x80 != 0,
            other: bytes[5] & 0x40 != 0,
            default_router: NonZeroU16::new(u16::from_be_bytes([bytes[6], bytes[7]])).map(
                |lifetime| DefaultRouter {
                    lifetime,
                    // Unlike Route Information, the RA header treats reserved 10 as Medium.
                    preference: RoutePreference::from_wire(bytes[5])
                        .unwrap_or(RoutePreference::Medium),
                },
            ),
            reachable_time: u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            retrans_timer: u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
        })
    }

    /// Target address of Neighbor Solicitation, Advertisement or Redirect.
    pub fn target(&self) -> Option<ip_lattice_model::Ipv6Address> {
        if !matches!(
            self.kind,
            MessageKind::NeighborSolicitation
                | MessageKind::NeighborAdvertisement
                | MessageKind::Redirect
        ) {
            return None;
        }
        let octets: [u8; 16] = self.bytes[8..24].try_into().ok()?;
        Some(std::net::Ipv6Addr::from(octets).into())
    }

    /// Destination address of a Redirect message.
    pub fn redirect_destination(&self) -> Option<ip_lattice_model::Ipv6Address> {
        if self.kind != MessageKind::Redirect {
            return None;
        }
        let octets: [u8; 16] = self.bytes[24..40].try_into().ok()?;
        Some(std::net::Ipv6Addr::from(octets).into())
    }

    /// Router, Solicited and Override flags of a Neighbor Advertisement.
    pub fn neighbor_flags(&self) -> Option<(bool, bool, bool)> {
        if self.kind != MessageKind::NeighborAdvertisement {
            return None;
        }
        let flags = self.bytes[4];
        Some((flags & 0x80 != 0, flags & 0x40 != 0, flags & 0x20 != 0))
    }

    /// Iterates over the original option region.
    pub fn options(&self) -> Options<'a> {
        Options::new(&self.bytes[self.header_len..])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_validation_borrows_original_storage() {
        let source = ip_lattice_model::Ipv6Address::new([0xfe80, 0, 0, 0, 0, 0, 0, 1]);
        let destination = ip_lattice_model::Ipv6Address::new([0xff02, 0, 0, 0, 0, 0, 0, 2]);
        let mut frame = [0x5a; 86];
        let bytes = &mut frame[14..];
        crate::Ipv6PacketMut::encode(bytes, 16, source, destination, 58, 255).unwrap();
        assert!(encode_link_layer_address(&mut bytes[48..56], false));
        assert!(encode_message(
            &mut bytes[40..56],
            MessageFields::RouterSolicitation,
            source,
            destination,
        ));
        let packet = crate::Ipv6PacketRef::parse(bytes).unwrap();
        let message = validate_packet(&packet, source, destination)
            .unwrap()
            .unwrap();
        assert_eq!(message.bytes().as_ptr(), bytes[40..].as_ptr());
        assert_eq!(
            message.options().next().unwrap().unwrap().bytes().as_ptr(),
            bytes[48..].as_ptr()
        );
        bytes[7] = 254;
        let packet = crate::Ipv6PacketRef::parse(bytes).unwrap();
        assert!(matches!(
            validate_packet(&packet, source, destination),
            Err(PacketValidationError::Validation(ValidationError::HopLimit))
        ));
        bytes[7] = 255;
        bytes[6] = 44;
        let packet = crate::Ipv6PacketRef::parse(bytes).unwrap();
        assert!(matches!(
            validate_packet(&packet, source, destination),
            Err(PacketValidationError::Extension(
                crate::ExtensionError::Fragmented
            ))
        ));
        assert_eq!(&frame[..14], &[0x5a; 14]);
        assert_eq!(&frame[70..], &[0x5a; 16]);
    }

    #[test]
    fn dad_requires_solicited_node_destination_and_no_source_option() {
        let source = ip_lattice_model::Ipv6Address::new([0; 8]);
        let target =
            ip_lattice_model::Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0x1234, 0x5678]);
        let destination =
            ip_lattice_model::Ipv6Address::new([0xff02, 0, 0, 0, 0, 1, 0xff34, 0x5678]);
        let mut bytes = [0; 32];
        assert!(encode_message(
            &mut bytes[..24],
            MessageFields::NeighborSolicitation { target },
            source,
            destination
        ));
        let message = MessageRef::parse(&bytes[..24]).unwrap();
        assert_eq!(message.validate_dad(source, destination), Ok(()));
        assert_eq!(
            message.validate_dad(source, target),
            Err(ValidationError::DadDestination)
        );
        assert!(encode_link_layer_address(&mut bytes[24..], false));
        let message = MessageRef::parse(&bytes).unwrap();
        assert_eq!(
            message.validate_dad(source, destination),
            Err(ValidationError::UnspecifiedSourceOption)
        );
    }

    #[test]
    fn validates_basic_address_rules() {
        let local = ip_lattice_model::Ipv6Address::new([0xfe80, 0, 0, 0, 0, 0, 0, 1]);
        let global = ip_lattice_model::Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
        let multicast = ip_lattice_model::Ipv6Address::new([0xff02, 0, 0, 0, 0, 0, 0, 1]);
        let mut bytes = [0; 24];
        bytes[0] = 134;
        let message = MessageRef::parse(&bytes[..16]).unwrap();
        assert_eq!(message.validate_addresses(local, multicast), Ok(()));
        assert_eq!(
            message.validate_addresses(global, multicast),
            Err(ValidationError::SourceAddress)
        );
        bytes[0] = 136;
        bytes[4] = 0x40;
        let message = MessageRef::parse(&bytes).unwrap();
        assert_eq!(
            message.validate_addresses(local, multicast),
            Err(ValidationError::SolicitedMulticast)
        );
        bytes[4] = 0;
        bytes[8] = 0xff;
        let message = MessageRef::parse(&bytes).unwrap();
        assert_eq!(
            message.validate_addresses(local, multicast),
            Err(ValidationError::TargetAddress)
        );
    }

    #[test]
    fn validates_common_receive_envelope() {
        let address = ip_lattice_model::Ipv6Address::new([0xfe80, 0, 0, 0, 0, 0, 0, 1]);
        let mut bytes = [0; 16];
        assert!(encode_mtu(&mut bytes[8..], 1280));
        assert!(encode_message(
            &mut bytes,
            MessageFields::RouterSolicitation,
            address,
            address
        ));
        let message = MessageRef::parse(&bytes).unwrap();
        assert_eq!(
            message.validate_envelope(address, address, 255, false),
            Ok(())
        );
        assert_eq!(
            message.validate_envelope(address, address, 254, false),
            Err(ValidationError::HopLimit)
        );
        assert_eq!(
            message.validate_envelope(address, address, 255, true),
            Err(ValidationError::Fragmented)
        );
        bytes[15] ^= 1;
        let message = MessageRef::parse(&bytes).unwrap();
        assert_eq!(
            message.validate_envelope(address, address, 255, false),
            Err(ValidationError::Checksum)
        );
        bytes[9] = 0;
        assert!(encode_message(
            &mut bytes,
            MessageFields::RouterSolicitation,
            address,
            address
        ));
        let message = MessageRef::parse(&bytes).unwrap();
        assert_eq!(
            message.validate_envelope(address, address, 255, false),
            Err(ValidationError::Options(OptionError::ZeroLength))
        );
    }

    #[test]
    fn all_messages_roundtrip() {
        let source = ip_lattice_model::Ipv6Address::new([0xfe80, 0, 0, 0, 0, 0, 0, 1]);
        let destination = ip_lattice_model::Ipv6Address::new([0xfe80, 0, 0, 0, 0, 0, 0, 2]);
        let ra = RouterAdvertisement {
            current_hop_limit: 64,
            managed: true,
            other: false,
            default_router: Some(DefaultRouter {
                lifetime: NonZeroU16::new(1800).unwrap(),
                preference: RoutePreference::Medium,
            }),
            reachable_time: 30000,
            retrans_timer: 1000,
        };
        for (fields, kind, len) in [
            (
                MessageFields::RouterSolicitation,
                MessageKind::RouterSolicitation,
                8,
            ),
            (
                MessageFields::RouterAdvertisement(ra),
                MessageKind::RouterAdvertisement,
                16,
            ),
            (
                MessageFields::NeighborSolicitation { target: source },
                MessageKind::NeighborSolicitation,
                24,
            ),
            (
                MessageFields::NeighborAdvertisement {
                    target: source,
                    router: true,
                    solicited: false,
                    override_flag: true,
                },
                MessageKind::NeighborAdvertisement,
                24,
            ),
            (
                MessageFields::Redirect {
                    target: source,
                    destination,
                },
                MessageKind::Redirect,
                40,
            ),
        ] {
            let mut bytes = [42; 56];
            for short in 0..len {
                assert!(!encode_message(
                    &mut bytes[..short],
                    fields,
                    source,
                    destination
                ));
                assert_eq!(bytes, [42; 56]);
            }
            assert!(encode_mtu(&mut bytes[len..], 1280));
            let ptr = bytes.as_ptr();
            assert!(encode_message(
                &mut bytes[..len + 8],
                fields,
                source,
                destination
            ));
            let message = MessageRef::parse(&bytes[..len + 8]).unwrap();
            assert_eq!(message.kind(), kind);
            assert_eq!(message.bytes().as_ptr(), ptr);
            assert_eq!(
                super::super::message_checksum(message.bytes(), source, destination),
                Some(0)
            );
            let option = message.options().next().unwrap().unwrap();
            assert_eq!(option.mtu(), Some(1280));
            assert_eq!(option.bytes().as_ptr(), bytes[len..].as_ptr());
            match fields {
                MessageFields::RouterSolicitation => {}
                MessageFields::RouterAdvertisement(_) => {
                    assert_eq!(message.router_advertisement(), Some(ra))
                }
                MessageFields::NeighborSolicitation { target } => {
                    assert_eq!(message.target(), Some(target))
                }
                MessageFields::NeighborAdvertisement { target, .. } => {
                    assert_eq!(message.target(), Some(target));
                    assert_eq!(message.neighbor_flags(), Some((true, false, true)));
                }
                MessageFields::Redirect {
                    target,
                    destination,
                } => {
                    assert_eq!(message.target(), Some(target));
                    assert_eq!(message.redirect_destination(), Some(destination));
                }
            }
            assert!(bytes[len + 8..].iter().all(|&byte| byte == 42));
        }
    }

    #[test]
    fn variable_options_preserve_existing_data() {
        let mut bytes = [42; 2048];
        for len in [0, 7, 9, 2048] {
            assert!(!encode_link_layer_address(&mut bytes[..len], false));
            assert!(!encode_redirected_header(&mut bytes[..len]));
        }
        assert_eq!(bytes, [42; 2048]);
        for target in [false, true] {
            assert!(encode_link_layer_address(&mut bytes[..8], target));
            let option = Options::new(&bytes[..8]).next().unwrap().unwrap();
            assert_eq!(option.option_type(), if target { 2 } else { 1 });
            assert_eq!(option.link_layer_address().unwrap(), &[42; 6]);
        }
        assert!(encode_redirected_header(&mut bytes[8..2048]));
        let option = Options::new(&bytes[8..]).next().unwrap().unwrap();
        assert_eq!(option.bytes()[1], 255);
        assert_eq!(&option.bytes()[2..8], &[0; 6]);
        let quote = option.redirected_packet().unwrap();
        assert_eq!(quote, &[42; 2032]);
        assert_eq!(quote.as_ptr(), bytes[16..].as_ptr());
    }

    #[test]
    fn encode_fixed_options_preserves_tail() {
        let mut bytes = [42; 48];
        let mut prefix = PrefixInformation {
            prefix_length: 129,
            on_link: true,
            autonomous: false,
            valid_lifetime: 60,
            preferred_lifetime: 30,
            prefix: ip_lattice_model::Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0]),
        };
        assert!(!encode_prefix_information(&mut bytes, prefix));
        prefix.prefix_length = 64;
        assert!(!encode_prefix_information(&mut bytes[..31], prefix));
        assert!(!encode_mtu(&mut bytes[..7], 1280));
        assert_eq!(bytes, [42; 48]);
        assert!(encode_prefix_information(&mut bytes, prefix));
        assert!(encode_mtu(&mut bytes[32..], 1280));
        let mut options = Options::new(&bytes[..40]);
        assert_eq!(
            options.next().unwrap().unwrap().prefix_information(),
            Some(prefix)
        );
        assert_eq!(options.next().unwrap().unwrap().mtu(), Some(1280));
        assert!(options.next().is_none());
        assert_eq!(&bytes[40..], &[42; 8]);
    }

    #[test]
    fn prefix_information_fields_and_length() {
        let mut bytes = [0; 32];
        bytes[..12].copy_from_slice(&[3, 4, 64, 0xc0, 0, 0, 0, 60, 0, 0, 0, 30]);
        bytes[16..20].copy_from_slice(&[0x20, 1, 0x0d, 0xb8]);
        let option = Options::new(&bytes).next().unwrap().unwrap();
        let prefix = option.prefix_information().unwrap();
        assert_eq!(prefix.prefix_length, 64);
        assert!(prefix.on_link && prefix.autonomous);
        assert_eq!(prefix.valid_lifetime, 60);
        assert_eq!(prefix.preferred_lifetime, 30);
        assert_eq!(
            prefix.prefix,
            ip_lattice_model::Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0])
        );
        bytes[2] = 129;
        let option = Options::new(&bytes).next().unwrap().unwrap();
        assert!(option.prefix_information().is_none());
        bytes[2] = 128;
        bytes[1] = 3;
        let option = Options::new(&bytes).next().unwrap().unwrap();
        assert!(option.prefix_information().is_none());
    }

    #[test]
    fn router_advertisement_preference_ignores_zero_lifetime_and_normalizes_reserved_bits() {
        let address = ip_lattice_model::Ipv6Address::new([0xfe80, 0, 0, 0, 0, 0, 0, 1]);
        for lifetime in [0u16, 1, u16::MAX] {
            for (wire, expected) in [
                (0x00, RoutePreference::Medium),
                (0x08, RoutePreference::High),
                (0x10, RoutePreference::Medium),
                (0x18, RoutePreference::Low),
            ] {
                let mut bytes = [0; 16];
                bytes[0] = 134;
                bytes[5] = 0xc0 | wire;
                bytes[6..8].copy_from_slice(&lifetime.to_be_bytes());
                let message = MessageRef::parse(&bytes).unwrap();
                let ra = message.router_advertisement().unwrap();
                assert!(ra.managed && ra.other);
                assert_eq!(
                    ra.default_router,
                    NonZeroU16::new(lifetime).map(|lifetime| DefaultRouter {
                        lifetime,
                        preference: expected,
                    }),
                );

                // Starting with all flag bits set ensures absent preferences are cleared.
                let mut encoded = [0xff; 16];
                assert!(encode_message(
                    &mut encoded,
                    MessageFields::RouterAdvertisement(ra),
                    address,
                    address,
                ));
                let canonical = if lifetime == 0 || wire == 0x10 {
                    0
                } else {
                    wire
                };
                assert_eq!(encoded[5], 0xc0 | canonical);
                assert_eq!(&encoded[6..8], &lifetime.to_be_bytes());
                let roundtrip = MessageRef::parse(&encoded).unwrap();
                assert_eq!(
                    super::super::message_checksum(roundtrip.bytes(), address, address),
                    Some(0)
                );
                assert_eq!(roundtrip.router_advertisement(), Some(ra));
            }
        }
    }

    #[test]
    fn router_advertisement_fields() {
        let bytes = [
            134, 0, 0, 0, 64, 0xc0, 0x07, 0x08, 0, 0, 0x75, 0x30, 0, 0, 3, 0xe8,
        ];
        let message = MessageRef::parse(&bytes).unwrap();
        assert_eq!(
            message.router_advertisement(),
            Some(RouterAdvertisement {
                current_hop_limit: 64,
                managed: true,
                other: true,
                default_router: Some(DefaultRouter {
                    lifetime: NonZeroU16::new(1800).unwrap(),
                    preference: RoutePreference::Medium
                }),
                reachable_time: 30000,
                retrans_timer: 1000,
            })
        );
        let solicitation = [133, 0, 0, 0, 0, 0, 0, 0];
        assert!(
            MessageRef::parse(&solicitation)
                .unwrap()
                .router_advertisement()
                .is_none()
        );
    }

    #[test]
    fn neighbor_and_redirect_fields() {
        let mut bytes = [0; 40];
        bytes[0] = 136;
        bytes[4] = 0xa0;
        bytes[23] = 1;
        bytes[39] = 2;
        let message = MessageRef::parse(&bytes[..24]).unwrap();
        assert_eq!(message.neighbor_flags(), Some((true, false, true)));
        assert_eq!(
            message.target(),
            Some(ip_lattice_model::Ipv6Address::new([0, 0, 0, 0, 0, 0, 0, 1]))
        );
        assert!(message.redirect_destination().is_none());
        bytes[0] = 137;
        let message = MessageRef::parse(&bytes).unwrap();
        assert!(message.neighbor_flags().is_none());
        assert_eq!(
            message.redirect_destination(),
            Some(ip_lattice_model::Ipv6Address::new([0, 0, 0, 0, 0, 0, 0, 2]))
        );
    }

    #[test]
    fn message_fixed_headers_and_options() {
        for (ty, len, kind) in [
            (133, 8, MessageKind::RouterSolicitation),
            (134, 16, MessageKind::RouterAdvertisement),
            (135, 24, MessageKind::NeighborSolicitation),
            (136, 24, MessageKind::NeighborAdvertisement),
            (137, 40, MessageKind::Redirect),
        ] {
            let mut bytes = [0; 48];
            bytes[0] = ty;
            bytes[len..len + 2].copy_from_slice(&[99, 1]);
            for short in 0..len {
                assert!(MessageRef::parse(&bytes[..short]).is_none());
            }
            let message = MessageRef::parse(&bytes[..len + 8]).unwrap();
            assert_eq!(message.kind(), kind);
            assert_eq!(message.bytes().as_ptr(), bytes.as_ptr());
            let option = message.options().next().unwrap().unwrap();
            assert_eq!(option.bytes().as_ptr(), bytes[len..].as_ptr());
            bytes[1] = 1;
            assert!(MessageRef::parse(&bytes).is_none());
        }
    }

    #[test]
    fn envelope_scan_finds_source_option_at_every_position() {
        let address = ip_lattice_model::Ipv6Address::new([0xfe80, 0, 0, 0, 0, 0, 0, 1]);
        let mut bytes = [0; 8 + 64 * 8];
        for position in 0..64 {
            let (options, remainder) = bytes[8..].as_chunks_mut::<8>();
            assert!(remainder.is_empty());
            for (index, option) in options.iter_mut().enumerate() {
                option[0] = if index == position { 1 } else { 250 };
                option[1] = 1;
            }
            assert!(encode_message(
                &mut bytes,
                MessageFields::RouterSolicitation,
                address,
                address,
            ));
            let message = MessageRef::parse(&bytes).unwrap();
            assert_eq!(
                message.check_envelope(address, address, 255, false),
                Ok(true)
            );
        }
    }

    #[test]
    fn envelope_scan_matches_iterator_at_every_truncation() {
        let address = ip_lattice_model::Ipv6Address::new([0xfe80, 0, 0, 0, 0, 0, 0, 1]);
        let mut bytes = [0; 8 + 2040 + 8];
        bytes[8] = 99;
        bytes[9] = 255;
        bytes[2048] = 1;
        bytes[2049] = 1;
        for len in 8..=bytes.len() {
            let wire = &mut bytes[..len];
            assert!(encode_message(
                wire,
                MessageFields::RouterSolicitation,
                address,
                address,
            ));
            let message = MessageRef::parse(wire).unwrap();
            let expected = message.options().try_fold(false, |found, option| {
                option.map(|option| found | (option.option_type() == 1))
            });
            assert_eq!(
                message.check_envelope(address, address, 255, false),
                expected.map_err(ValidationError::Options)
            );
        }
        // Finding a source address must not hide a later malformed option.
        let mut bytes = [0; 24];
        bytes[8..10].copy_from_slice(&[1, 1]);
        bytes[16..18].copy_from_slice(&[99, 0]);
        assert!(encode_message(
            &mut bytes,
            MessageFields::RouterSolicitation,
            address,
            address,
        ));
        let message = MessageRef::parse(&bytes).unwrap();
        assert_eq!(
            message.check_envelope(address, address, 255, false),
            Err(ValidationError::Options(OptionError::ZeroLength))
        );
    }

    #[test]
    fn options_borrow_and_stop_on_error() {
        let bytes = [1, 1, 2, 3, 4, 5, 6, 7, 99, 1, 0, 0, 0, 0, 0, 0, 5, 0];
        let mut options = Options::new(&bytes);
        let first = options.next().unwrap().unwrap();
        assert_eq!(first.option_type(), 1);
        assert_eq!(first.data(), &bytes[2..8]);
        assert_eq!(first.bytes().as_ptr(), bytes.as_ptr());
        let second = options.next().unwrap().unwrap();
        assert_eq!(second.option_type(), 99);
        assert_eq!(second.bytes().as_ptr(), bytes[8..].as_ptr());
        assert_eq!(
            options.next().unwrap().unwrap_err(),
            OptionError::ZeroLength
        );
        assert!(options.next().is_none());
        for input in [&[1][..], &[1, 2, 0, 0][..]] {
            let mut options = Options::new(input);
            assert_eq!(options.next().unwrap().unwrap_err(), OptionError::Truncated);
            assert!(options.next().is_none());
        }
    }
}
