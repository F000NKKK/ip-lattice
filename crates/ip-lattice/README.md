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

## Fragment reassembly

`IpPacketRef::upper_layer()` exposes the protocol number and borrowed payload
for unfragmented packets. Fragmented datagrams require explicit reassembly.

The `reassembly` module provides caller-owned payload storage and fixed-capacity
range tracking. Accepted fragments are copied once into their final positions;
no heap allocation is required by the assembly itself. Overlapping ranges and
conflicting final lengths invalidate the datagram.

```rust
use ip_lattice::reassembly::{Assembly, FragmentRange};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut storage = [0; 11];
    let mut assembly = Assembly::<2>::new(&mut storage);
    assembly.insert(FragmentRange::new(1, 3, false, 11)?, b"end")?;
    assembly.insert(FragmentRange::new(0, 8, true, 11)?, b"12345678")?;
    assert_eq!(assembly.complete(), Some(&b"12345678end"[..]));
    Ok(())
}
```

Choose the payload coverage representation according to the workload:

| Assembly | Capacity and storage |
| --- | --- |
| `Assembly<N>` | Fixed array of fragment ranges |
| `CompactAssembly<N>` | Fixed array of coalesced disjoint runs; adjacent fragments reuse a slot |
| `BitmapAssembly` | Inline bitmap covering non-jumbo datagrams |

All three implement `PayloadAssembly`. The compact and bitmap variants also
have dedicated timed assembly and reassembly table aliases. A capacity failure
leaves the assembly unchanged; callers must handle it explicitly. Compact
capacity counts disjoint runs, not fragments: a contiguous datagram can be
assembled with one slot even when fragments arrive in reverse order. A gap
may require another slot. Compact supports payload lengths up to 65,535 bytes.

```rust
use ip_lattice::reassembly::{CompactAssembly, FragmentRange};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut storage = [0; 19];
    let mut assembly = CompactAssembly::<1>::new(&mut storage);
    assembly.insert(FragmentRange::new(2, 3, false, 19)?, b"end")?;
    assembly.insert(FragmentRange::new(1, 8, true, 19)?, b"abcdefgh")?;
    assembly.insert(FragmentRange::new(0, 8, true, 19)?, b"12345678")?;
    assert_eq!(assembly.complete(), Some(&b"12345678abcdefghend"[..]));
    Ok(())
}
```

Use `CompactTimedAssembly<N>` and `CompactReassemblyTable<S, N>` for
identity-aware compact reassembly, or `BitmapTimedAssembly` and
`BitmapReassemblyTable<S>` for bitmap-backed reassembly. The caller owns the
payload buffer in every case.

For decoded packets, use `DatagramFragment::from_packet` and
`TimedAssembly::insert_fragment` to retain datagram identity, ECN and the
first fragment's protocol. Retain the original offset-zero packet for
`TimedAssembly::finalize`, which returns separate borrowed header and payload
slices. Raw range insertion does not supply enough metadata for finalization.

`ReassemblyTable` bounds concurrent assemblies and discarded identities.
The caller supplies monotonic timestamps, storage, routing-context isolation,
expiry cleanup and admission quotas. IPv6 atomic fragments bypass the assembly
table; this does not imply support for all IPv6 extension headers or jumbograms.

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
