# `ip-lattice-model`

[![crates.io](https://img.shields.io/crates/v/ip-lattice-model.svg)](https://crates.io/crates/ip-lattice-model)
[![docs.rs](https://docs.rs/ip-lattice-model/badge.svg)](https://docs.rs/ip-lattice-model)
[![Downloads](https://img.shields.io/crates/d/ip-lattice-model.svg)](https://crates.io/crates/ip-lattice-model)

Canonical IPv4/IPv6 addresses, network prefixes, and Internet checksum primitives.

Prefix lengths validate their address family’s bounds, and network constructors retain the supplied address, including host bits. The model has no dependencies or runtime. The checksum helper calculates the one’s-complement Internet checksum when a caller explicitly requests it.

## Streaming checksums

`checksum::Checksum` accepts disjoint byte slices in wire order, preserving odd-byte boundaries without concatenation or allocation. `finish` does not consume the state.

```rust
use ip_lattice_model::checksum::{Checksum, checksum};

let mut state = Checksum::new(0);
state.update_segments([&[1, 2, 3][..], &[4, 5][..]]);
assert_eq!(state.finish(), checksum(&[1, 2, 3, 4, 5], 0));
```

## Example

```rust
use ip_lattice_model::{Ipv4Address, Ipv4Network, Ipv4PrefixLength};

fn main() {
    let prefix = Ipv4PrefixLength::new(24).unwrap();
    let network = Ipv4Network::new(Ipv4Address::new(192, 0, 2, 42), prefix);
    assert_eq!(network.address().octets(), [192, 0, 2, 42]);
    assert_eq!(network.prefix().value(), 24);
    assert!(Ipv4PrefixLength::new(33).is_none());
}
```

Requires Rust 1.100 or later. Registry badges populate after publication.
[Repository](https://github.com/F000NKKK/ip-lattice) · [Architecture](https://github.com/F000NKKK/ip-lattice/blob/main/ARCHITECTURE.md) · [License: MPL-2.0](https://github.com/F000NKKK/ip-lattice/blob/main/LICENSE)
