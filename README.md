<div align="center">

# IP Lattice

Portable, zero-copy IPv4 and IPv6 packet codecs

[![crates.io](https://img.shields.io/crates/v/ip-lattice.svg)](https://crates.io/crates/ip-lattice)
[![docs.rs](https://docs.rs/ip-lattice/badge.svg)](https://docs.rs/ip-lattice)
[![Downloads](https://img.shields.io/crates/d/ip-lattice.svg)](https://crates.io/crates/ip-lattice)
[![CI](https://github.com/F000NKKK/ip-lattice/actions/workflows/ci.yml/badge.svg)](https://github.com/F000NKKK/ip-lattice/actions/workflows/ci.yml)
[![Rust 1.100+](https://img.shields.io/badge/Rust-1.100%2B-orange.svg)](Cargo.toml)
[![License: MPL-2.0](https://img.shields.io/badge/license-MPL--2.0-blue.svg)](LICENSE)

**English** · [Русский](README.ru.md)

</div>

## Overview

IP Lattice owns the Internet layer's address and packet types. Feed it an IP
packet already stripped of the Ethernet or tunnel framing. No sockets,
native packet providers, or async runtime are pulled in.

| Crate | Responsibility |
| --- | --- |
| [`ip-lattice`](crates/ip-lattice/) | Family dispatch and generic ownership |
| [`ip-lattice-model`](crates/ip-lattice-model/) | Addresses, prefixes, address/prefix pairs, Internet checksum primitives |
| [`ip-lattice-ipv4`](crates/ip-lattice-ipv4/) | Borrowed IPv4 packet view and fragment metadata |
| [`ip-lattice-ipv6`](crates/ip-lattice-ipv6/) | Borrowed IPv6 packet view and checked extension traversal |

ICMPv4 and ICMPv6 provide borrowed message views and in-place Echo encoding.

The optional caller-owned `path_mtu::PathMtu` state reduces an IPv4 or IPv6
estimate after checksum-verified ICMP feedback matches a recent TCP/UDP
transmission record. This receive path currently requires base headers and
does not send probes, subscribe to sockets or alter operating-system state.
Use `TrackedPathMtu<N>` to retain recent transmission prefixes in fixed inline
storage and reuse the send buffer immediately.

The development branch adds bounded caller-owned IPv4/IPv6 fragment reassembly.
Accepted payloads are copied once into their final positions; reconstructed
headers and payloads are returned as separate borrowed slices. IPv6 jumbograms
and network policy remain outside this scope.

Three interchangeable coverage representations are available: `Assembly<N>`
tracks fragment ranges, `CompactAssembly<N>` coalesces adjacent ranges, and
`BitmapAssembly` uses caller-provided bitmap storage. Timed assemblies and
bounded tables retain datagram identity and enforce fixed deadlines.
A successful IP parse is structural validation, not automatic checksum
verification. IPv6 extension traversal does not interpret opaque upper layers.

The optional userspace Neighbor Discovery leases refresh or withdraw authorized
IPv6 routes from Router Advertisements and learn Ethernet neighbors from matched
solicited replies. The caller owns ingress authorization, probe scheduling and
the state per interface. This is not a native OS routing table or a full NUD
engine.

## Quick Start

Rust 1.100 or later (edition 2024). To try the development branch:

```sh
cargo add ip-lattice --git https://github.com/F000NKKK/ip-lattice.git
```

For the 0.1.0 release, use `cargo add ip-lattice@0.1.0` instead.

Put this example in `src/main.rs` and run `cargo run`:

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

The example uses documentation-only IPv4 addresses and does not send anything.
`IpPacketRef` borrows the bytes; `IpPacket` moves in the owner and can return it
without copying. No OS-specific code runs on Linux, macOS or Windows: the
facade's `linux`, `macos` and `windows` features are empty SDK selectors.

## Buffer ownership and verification

The Link/IP integration tests exercise Mem Materia 0.5.0 owned and borrowed
pool leases with Link Lattice 0.3.0, VLAN/QinQ, IPv4/IPv6 and ICMP. They
check storage identity, padding, checksum rejection and allocation counts.
These guarantees apply to the tested paths, not arbitrary application code.

Use `icmp_verified()` on IPv4 and `icmp_verified(source, destination)` on
IPv6 for checksum-verified ICMP views. IPv6 requires effective pseudo-header
addresses; structural parsing alone is not checksum verification.

Reproduce the integration tests and software-only throughput measurements:

```sh
cargo test --release --locked --manifest-path integration/link-ip/Cargo.toml
cargo test --release --locked --manifest-path integration/link-materia/Cargo.toml
cargo bench --manifest-path integration/link-materia/Cargo.toml --bench reassembly
cargo run --release --locked --manifest-path benchmarks/reassembly-comparison/Cargo.toml
cargo bench -p ip-lattice --bench packet_throughput
cargo bench --manifest-path integration/link-ip/Cargo.toml --bench pipeline
```

Throughput is measured in memory, not on a physical network interface.
Compare algorithms within the same runner and benchmark configuration.

## Development

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo doc --workspace --no-deps
python3 scripts/check_architecture.py
```

[Architecture](ARCHITECTURE.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md)
