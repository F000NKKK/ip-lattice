# `ip-lattice`

[![crates.io](https://img.shields.io/crates/v/ip-lattice.svg)](https://crates.io/crates/ip-lattice)
[![docs.rs](https://docs.rs/ip-lattice/badge.svg)](https://docs.rs/ip-lattice)
[![Downloads](https://img.shields.io/crates/d/ip-lattice.svg)](https://crates.io/crates/ip-lattice)

Portable facade for inspecting IPv4 and IPv6 packets without copying their bytes.

`IpPacketRef` dispatches by the IP version nibble; `IpPacket<B>` keeps the supplied byte owner and returns it on validation failure. Packet parsing validates structure, not the IPv4 header checksum. Payload starts after the IP header; for IPv6 upper-layer bytes after extension headers use `ipv6::Ipv6PacketRef::upper_layer()`.

## Example

```rust
use ip_lattice::{IpPacket, IpPacketRef, model::{IpAddress, Ipv4Address}};

fn main() {
    let bytes = [
        0x45, 0, 0, 24, 0, 0, 0, 0, 64, 253, 0x8d, 0xb2,
        192, 0, 2, 1, 198, 51, 100, 2, 1, 2, 3, 4,
    ];
    let packet = IpPacketRef::parse(&bytes).unwrap();
    assert_eq!(packet.source(), IpAddress::V4(Ipv4Address::new(192, 0, 2, 1)));
    assert_eq!(packet.payload(), &[1, 2, 3, 4]);

    let owned = IpPacket::from_owner(bytes).unwrap();
    assert_eq!(owned.view().unwrap().payload(), &[1, 2, 3, 4]);
    assert_eq!(owned.into_owner(), bytes);
}
```

Requires Rust 1.100 or later. Registry badges populate after publication.
[Repository](https://github.com/F000NKKK/ip-lattice) · [Architecture](https://github.com/F000NKKK/ip-lattice/blob/main/ARCHITECTURE.md) · [License: MPL-2.0](https://github.com/F000NKKK/ip-lattice/blob/main/LICENSE)
