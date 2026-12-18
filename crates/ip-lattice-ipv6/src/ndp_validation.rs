use crate::{ExtensionError, Ipv6PacketRef, icmp::ndp};
use core::fmt;
use ip_lattice_model::Ipv6Address;
use ndp::MessageKind;
use std::net::Ipv6Addr;

/// Failure to validate an incoming Neighbor Discovery message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NdpError {
    /// The IPv6 extension chain is invalid, unsupported or contains a fragment.
    Extension(ExtensionError),
    /// The recognized NDP message's fixed header is incomplete or invalid.
    Header,
    /// IPv6 Hop Limit is not 255.
    HopLimit,
    /// The ICMPv6 checksum does not match the incoming packet.
    Checksum,
    /// An option has an invalid structural length.
    Option(ndp::OptionError),
    /// Source, destination, target, flags or options violate receive rules.
    AddressRules,
}

impl fmt::Display for NdpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Extension(error) => write!(f, "invalid IPv6 extension chain for NDP: {error}"),
            Self::Header => f.write_str("invalid NDP header"),
            Self::HopLimit => f.write_str("NDP requires IPv6 Hop Limit 255"),
            Self::Checksum => f.write_str("invalid NDP checksum"),
            Self::Option(error) => write!(f, "invalid NDP option: {error:?}"),
            Self::AddressRules => f.write_str("invalid NDP address, flag or option combination"),
        }
    }
}

impl std::error::Error for NdpError {}

impl<'a> Ipv6PacketRef<'a> {
    /// Validates and borrows an incoming RFC 4861 Neighbor Discovery message.
    ///
    /// Call this at the receiving IPv6 endpoint, after any routing-header
    /// processing, so the base destination is the effective final destination.
    /// This checks the on-wire receive rules without consulting interface,
    /// neighbor or route state. In particular, accepting a Redirect also
    /// requires the caller to confirm its source is the current first hop.
    /// Non-NDP upper-layer payloads return `Ok(None)`; a Fragment header is
    /// rejected by the upper-layer walker, including for atomic fragments.
    pub fn validated_ndp(&self) -> Result<Option<ndp::MessageRef<'a>>, NdpError> {
        let upper = self.upper_layer().map_err(NdpError::Extension)?;
        let bytes = upper.payload();
        if upper.protocol() != 58 || !matches!(bytes.first(), Some(133..=137)) {
            return Ok(None);
        }
        let message = ndp::MessageRef::parse(bytes).ok_or(NdpError::Header)?;
        let source = self.source();
        let destination = self.destination();
        // upper_layer already rejects both active and atomic Fragment headers.
        let source_link_layer = message
            .check_envelope(source, destination, self.hop_limit(), false)
            .map_err(|error| match error {
                ndp::ValidationError::HopLimit => NdpError::HopLimit,
                ndp::ValidationError::Fragmented => NdpError::Extension(ExtensionError::Fragmented),
                ndp::ValidationError::Checksum => NdpError::Checksum,
                ndp::ValidationError::Options(error) => NdpError::Option(error),
                ndp::ValidationError::SourceAddress
                | ndp::ValidationError::TargetAddress
                | ndp::ValidationError::SolicitedMulticast
                | ndp::ValidationError::UnspecifiedSourceOption
                | ndp::ValidationError::DadDestination => NdpError::AddressRules,
            })?;
        validate_addresses(&message, source, destination, source_link_layer)?;
        Ok(Some(message))
    }
}

fn solicited_node(target: Ipv6Address) -> Ipv6Addr {
    let segments = target.segments();
    Ipv6Addr::new(
        0xff02,
        0,
        0,
        0,
        0,
        1,
        0xff00 | (segments[6] & 0x00ff),
        segments[7],
    )
}

fn validate_addresses(
    message: &ndp::MessageRef<'_>,
    source: Ipv6Address,
    destination: Ipv6Address,
    source_link_layer: bool,
) -> Result<(), NdpError> {
    let source = Ipv6Addr::from(source);
    let destination = Ipv6Addr::from(destination);
    let valid = match message.kind() {
        MessageKind::RouterSolicitation => !source.is_unspecified() || !source_link_layer,
        MessageKind::RouterAdvertisement => source.is_unicast_link_local(),
        MessageKind::NeighborSolicitation => {
            let target = message.target().ok_or(NdpError::Header)?;
            !Ipv6Addr::from(target).is_multicast()
                && (!source.is_unspecified()
                    || (!source_link_layer && destination == solicited_node(target)))
        }
        MessageKind::NeighborAdvertisement => {
            let target = message.target().ok_or(NdpError::Header)?;
            let (_, solicited, _) = message.neighbor_flags().ok_or(NdpError::Header)?;
            !Ipv6Addr::from(target).is_multicast() && (!destination.is_multicast() || !solicited)
        }
        MessageKind::Redirect => {
            let target = Ipv6Addr::from(message.target().ok_or(NdpError::Header)?);
            let redirected =
                Ipv6Addr::from(message.redirect_destination().ok_or(NdpError::Header)?);
            source.is_unicast_link_local()
                && !redirected.is_multicast()
                && (target.is_unicast_link_local() || target == redirected)
        }
    };
    if valid {
        Ok(())
    } else {
        Err(NdpError::AddressRules)
    }
}
