# `ip-lattice-ipv6`

[![crates.io](https://img.shields.io/crates/v/ip-lattice-ipv6.svg)](https://crates.io/crates/ip-lattice-ipv6)
[![docs.rs](https://docs.rs/ip-lattice-ipv6/badge.svg)](https://docs.rs/ip-lattice-ipv6)
[![Downloads](https://img.shields.io/crates/d/ip-lattice-ipv6.svg)](https://crates.io/crates/ip-lattice-ipv6)

Borrowed IPv6 packet views and checked extension-header traversal.

`payload()` includes the extension headers; `upper_layer()` handles supported extension headers and borrows the remaining bytes. Fragment headers require separate handling, and jumbograms are not supported. The codec does not implement socket or routing policy.

## In-place processing

`Ipv6PacketMut` encodes and edits headers in caller-owned storage. `icmp_verified(source, destination)` traverses supported extension headers and verifies the ICMPv6 checksum using explicit effective addresses. The `icmp` module supports echo, error messages and Neighbor Discovery codecs. The pseudo-header checksum sums address segments directly without assembling a temporary header. Fragment reassembly, jumbograms and ingress policy remain outside this codec.

## Example

```rust
use ip_lattice_ipv6::Ipv6PacketRef;

fn main() {
    let mut bytes = [0; 44];
    bytes[0] = 0x60; // Version.
    bytes[4..6].copy_from_slice(&4_u16.to_be_bytes());
    bytes[6] = 253; // Experimental protocol number, treated as opaque.
    bytes[7] = 64;
    bytes[40..].copy_from_slice(&[1, 2, 3, 4]);

    let packet = Ipv6PacketRef::parse(&bytes).unwrap();
    let upper = packet.upper_layer().unwrap();
    assert_eq!(upper.protocol(), 253);
    assert_eq!(upper.payload(), &[1, 2, 3, 4]);
}
```

Requires Rust 1.100 or later. Registry badges populate after publication.
[Repository](https://github.com/F000NKKK/ip-lattice) · [Architecture](https://github.com/F000NKKK/ip-lattice/blob/main/ARCHITECTURE.md) · [License: MPL-2.0](https://github.com/F000NKKK/ip-lattice/blob/main/LICENSE)
