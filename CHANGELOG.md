# Changelog

## [Unreleased]

First release draft (0.1.0).

### Added

- Borrowed ICMPv4 and ICMPv6 messages with checksum verification and in-place Echo encoding.
- Standalone packet-parse comparison against etherparse and pnet_packet.
- IPv4/IPv6 addresses, network pairs, prefix lengths and Internet checksum primitives.
- Borrowed IPv4 and IPv6 packet codecs, including IPv4 fragment metadata and
  checked traversal of supported IPv6 extension headers.
- Family dispatch and caller-owned packet storage through the facade.
- Standalone crate READMEs and a runnable Quick Start, with no socket or runtime setup.

[Unreleased]: https://github.com/F000NKKK/ip-lattice/commits/main/
