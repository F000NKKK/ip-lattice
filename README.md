<div align="center">

<a id="top"></a>

# 🌍 IP Lattice

### Canonical IP models and zero-copy packet views

[![CI](https://github.com/F000NKKK/ip-lattice/actions/workflows/ci.yml/badge.svg)](https://github.com/F000NKKK/ip-lattice/actions/workflows/ci.yml)
[![License: MPL 2.0](https://img.shields.io/badge/license-MPL--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2024-orange.svg)](Cargo.toml)

🇺🇸 **English** | 🇷🇺 [Русский](README.ru.md)

[Architecture](ARCHITECTURE.md) • [Source](crates/) • [Development](#-development)

</div>

---

## 📖 Overview

Canonical IPv4/IPv6 address and network types and independent borrowed packet codecs.

| Capability | Current scope |
|---|---|
| IPv4 / IPv6 | Addresses, prefixes, networks, structural validation |
| Unified dispatch | `IpPacketRef` selects the address family |
| IPv6 extensions | Bounded traversal of supported extension headers |
| Ownership | Payload slices borrow the original allocation |

Shared Internet checksum primitives are available in `model::checksum`;
automatic checksum verification, fragment reassembly, ICMP and native packet providers are not implemented. Fragmented IPv6 transport decoding is rejected; opaque upper-layer protocols remain opaque.

## 🧩 Architecture

Shared IP model, independent IPv4 and IPv6 codecs and a thin facade. No runtime is required.

## 🎓 Usage

`ip_lattice::IpPacketRef::parse(&bytes)` returns a borrowed packet with source, destination and payload accessors.
`IpPacket::from_owner(owner)` retains arbitrary packet storage, provides the
same borrowed view and returns the original owner even on validation failure.

## 🛠️ Development

```sh
cargo check --workspace
cargo test --workspace
```

See the architecture and repository CI for the supported feature matrix.
