# `ip-lattice`

[![crates.io](https://img.shields.io/crates/v/ip-lattice.svg)](https://crates.io/crates/ip-lattice)
[![docs.rs](https://docs.rs/ip-lattice/badge.svg)](https://docs.rs/ip-lattice)
[![Downloads](https://img.shields.io/crates/d/ip-lattice.svg)](https://crates.io/crates/ip-lattice)

Portable facade for inspecting IPv4 and IPv6 packets without copying their bytes.

`IpPacketRef` dispatches by the IP version nibble; `IpPacket<B>` keeps the supplied byte owner and returns it on validation failure. Packet parsing validates structure, not the IPv4 header checksum. Payload starts after the IP header; for IPv6 upper-layer bytes after extension headers use `ipv6::Ipv6PacketRef::upper_layer()`.

The caller-owned `path_mtu::PathMtu` state reduces an IPv4 or IPv6 estimate after
validated ICMP feedback matches a recent TCP/UDP transmission record. It borrows
both packets. Alternatively, `TrackedPathMtu<N>` stores only the prefix of
recent successful transmissions. Call `record_sent` after a successful send
and `observe` on ingress. The send buffer can be reused before feedback arrives.
Replace the tracker on a route change; packetization and routing remain with the caller.

Caller-owned Neighbor Discovery leases receive trusted-interface Router
Advertisements and solicited neighbor replies through `observe_interface`.
`select_route` chooses among live learned routes using caller-supplied gateway
reachability, longest matching prefix, and router preference. Ingress policy,
probe scheduling and operating-system integration remain with the caller.

## Packet processing

- `IpPacketRef::parse_v4` and `parse_v6` enforce the expected address family.
- `IpPacketMut` provides mutable borrowed views; the original owner remains with the caller.
- Family-specific `icmp_verified` accessors verify checksums explicitly without copying payloads. IPv6 requires effective pseudo-header addresses.
- Integration tests exercise Link Lattice and Mem Materia owned and borrowed pool leases, including VLAN/QinQ, padding and allocation checks.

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
