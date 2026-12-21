# `ip-lattice-ipv4`

[![crates.io](https://img.shields.io/crates/v/ip-lattice-ipv4.svg)](https://crates.io/crates/ip-lattice-ipv4)
[![docs.rs](https://docs.rs/ip-lattice-ipv4/badge.svg)](https://docs.rs/ip-lattice-ipv4)
[![Downloads](https://img.shields.io/crates/d/ip-lattice-ipv4.svg)](https://crates.io/crates/ip-lattice-ipv4)

Borrowed, zero-copy access to an IPv4 packet.

The parser checks version, header length and declared packet length, and excludes trailing bytes outside the packet. It exposes protocol and fragment metadata; it does not verify the IPv4 header checksum, interpret options or reassemble fragments.

## In-place processing

`Ipv4PacketMut` encodes and edits headers in caller-owned storage. `verify_header_checksum` explicitly checks the header; `icmp_verified` additionally verifies the ICMP checksum and rejects fragmented packets. The `icmp` module supports echo and common error messages, including quoted packets and extended quotes. Structural parsing alone does not establish checksum validity. No fragment reassembly is performed.

## Example

```rust
use ip_lattice_ipv4::Ipv4PacketRef;

fn main() {
    let bytes = [
        0x45, 0, 0, 24, 0, 0, 0, 0, 64, 253, 0x8d, 0xb2,
        192, 0, 2, 1, 198, 51, 100, 2, 1, 2, 3, 4,
    ];
    let packet = Ipv4PacketRef::parse(&bytes).unwrap();
    assert_eq!(packet.destination().octets(), [198, 51, 100, 2]);
    assert_eq!(packet.protocol(), 253);
    assert_eq!(packet.payload(), &[1, 2, 3, 4]);
}
```

Requires Rust 1.100 or later. Registry badges populate after publication.
[Repository](https://github.com/F000NKKK/ip-lattice) · [Architecture](https://github.com/F000NKKK/ip-lattice/blob/main/ARCHITECTURE.md) · [License: MPL-2.0](https://github.com/F000NKKK/ip-lattice/blob/main/LICENSE)
