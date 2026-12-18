use crate::{ExtensionError, Ipv6PacketRef, icmp::ndp};
use core::fmt;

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
        ndp::validate_packet(self, self.source(), self.destination()).map_err(|error| match error {
            ndp::PacketValidationError::Extension(error) => NdpError::Extension(error),
            ndp::PacketValidationError::Header => NdpError::Header,
            ndp::PacketValidationError::Validation(error) => match error {
                ndp::ValidationError::HopLimit => NdpError::HopLimit,
                ndp::ValidationError::Fragmented => NdpError::Extension(ExtensionError::Fragmented),
                ndp::ValidationError::Checksum => NdpError::Checksum,
                ndp::ValidationError::Options(error) => NdpError::Option(error),
                ndp::ValidationError::SourceAddress
                | ndp::ValidationError::TargetAddress
                | ndp::ValidationError::RedirectDestination
                | ndp::ValidationError::SolicitedMulticast
                | ndp::ValidationError::UnspecifiedSourceOption
                | ndp::ValidationError::DadDestination => NdpError::AddressRules,
            },
        })
    }
}
