//! Canonical IP address, network and prefix types.
#![deny(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

mod address;
pub mod checksum;
pub mod icmp_extension;
mod ipv4;
mod ipv6;
mod prefix;

pub use address::{IpAddress, Network};
pub use ipv4::{Ipv4Address, Ipv4Network};
pub use ipv6::{Ipv6Address, Ipv6Network};
pub use prefix::{Ipv4PrefixLength, Ipv6PrefixLength};
