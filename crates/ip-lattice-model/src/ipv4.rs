use std::fmt;
use std::net::Ipv4Addr;

use crate::Ipv4PrefixLength;

/// A typed IPv4 address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv4Address(Ipv4Addr);

impl Ipv4Address {
    /// Creates an address from its four octets in network order.
    #[inline]
    pub const fn new(a: u8, b: u8, c: u8, d: u8) -> Self {
        Self(Ipv4Addr::new(a, b, c, d))
    }

    /// Returns the four octets in network order.
    #[inline]
    pub const fn octets(&self) -> [u8; 4] {
        self.0.octets()
    }
}

impl From<Ipv4Addr> for Ipv4Address {
    #[inline]
    fn from(value: Ipv4Addr) -> Self {
        Self(value)
    }
}

impl From<Ipv4Address> for Ipv4Addr {
    #[inline]
    fn from(value: Ipv4Address) -> Self {
        value.0
    }
}

impl fmt::Display for Ipv4Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// An IPv4 network: an address paired with a prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv4Network {
    address: Ipv4Address,
    prefix: Ipv4PrefixLength,
}

impl Ipv4Network {
    /// Creates a network from an address and prefix length.
    pub const fn new(address: Ipv4Address, prefix: Ipv4PrefixLength) -> Self {
        Self { address, prefix }
    }

    /// Returns the canonical network address with host bits cleared.
    pub fn network_address(&self) -> Ipv4Address {
        let mask = u32::MAX
            .checked_shl(u32::from(32 - self.prefix.value()))
            .unwrap_or(0);
        Ipv4Addr::from(u32::from(self.address.0) & mask).into()
    }

    /// Tests membership using only the prefix bits.
    pub fn contains(&self, address: Ipv4Address) -> bool {
        let mask = u32::MAX
            .checked_shl(u32::from(32 - self.prefix.value()))
            .unwrap_or(0);
        (u32::from(self.address.0) & mask) == (u32::from(address.0) & mask)
    }

    /// Returns the original address, including any host bits.
    pub const fn address(&self) -> Ipv4Address {
        self.address
    }

    /// Returns the network's prefix length.
    pub const fn prefix(&self) -> Ipv4PrefixLength {
        self.prefix
    }
}

impl fmt::Display for Ipv4Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn membership_matches_prefix_bits_at_every_length() {
        let address = Ipv4Address::from(Ipv4Addr::from(u32::MAX));
        for length in 0..=32 {
            let network = Ipv4Network::new(address, Ipv4PrefixLength::new(length).unwrap());
            let expected = if length == 0 {
                0
            } else {
                u32::MAX << (32 - length)
            };
            assert_eq!(
                u32::from(Ipv4Addr::from(network.network_address())),
                expected
            );
            assert!(network.contains(address));
            assert!(network.contains(network.network_address()));
            if length > 0 {
                let outside = Ipv4Address::from(Ipv4Addr::from(expected ^ (1 << (32 - length))));
                assert!(!network.contains(outside));
            }
        }
    }
    use std::net::Ipv4Addr;

    #[test]
    fn displays_in_dotted_decimal() {
        assert_eq!(
            Ipv4Address::new(192, 168, 1, 10).to_string(),
            "192.168.1.10"
        );
    }

    #[test]
    fn address_octets_and_std_conversions_round_trip() {
        let address = Ipv4Address::new(192, 0, 2, 1);
        assert_eq!(address.octets(), [192, 0, 2, 1]);
        assert_eq!(Ipv4Address::from(Ipv4Addr::from(address)), address);
    }

    #[test]
    fn network_displays_with_prefix() {
        let network = Ipv4Network::new(
            Ipv4Address::new(10, 0, 0, 0),
            Ipv4PrefixLength::new(24).unwrap(),
        );
        assert_eq!(network.to_string(), "10.0.0.0/24");
        assert_eq!(network.address(), Ipv4Address::new(10, 0, 0, 0));
        assert_eq!(network.prefix().value(), 24);
    }
}
