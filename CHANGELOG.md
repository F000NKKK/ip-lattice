# Changelog

## [Unreleased]

## [0.3.0]

### Added

- Runtime-dispatched Internet checksum kernels for AVX2 and AVX-512F, with a portable fallback and SSE2/AArch64 NEON comparison kernels.
- Differential checksum tests covering supported kernels, long inputs and unaligned buffers.
- Checksum latency, parallel scaling and external comparison benchmarks.

### Changed

- Use canonical Mem Materia hardware capability contracts and runtime detection for checksum dispatch.
- Guard SIMD entry points against unsupported CPU instructions.
- Prefer the portable checksum on AArch64 based on native runner measurements; retain NEON for differential tests and benchmarks.
- Run Miri suites in independent parallel CI jobs.

## [0.2.0]

### Added

- Family-independent borrowed upper-layer views and IPv6 fragment metadata.
- Bounded caller-buffer IPv4/IPv6 fragment assembly, fixed deadlines, identity tracking and discarded-datagram retention.
- ECN reconciliation and scatter-gather header reconstruction without recopying assembled payloads.
- Standard error traits and nested causes for reassembly and upper-layer decoding.
- Interchangeable range-list, bitmap and compact coalesced-run payload assemblies, including timed assemblies and bounded reassembly tables.
- Compact assembly capacity counts disjoint coverage runs rather than individual fragments; contiguous fragments reuse one slot.
- Differential reassembly fuzzing and exhaustive six-fragment arrival-order regression tests.
- Reassembly comparisons against smoltcp Assembler, including ordered, reverse, interleaved, parallel and compact-capacity scenarios.

### Changed

- Update both Link/IP integration workspaces to published Link Lattice 0.3.0, including the canonical Link Core dependency.
- Preserve zero-copy packet ownership and pool-slot reclamation across the updated Link/IP boundary.

### Validation

- Both locked integration suites pass with Link Lattice 0.3.0.
- Compact reassembly integration coverage checks original Mem Materia slot ownership across Ethernet IPv4 and QinQ IPv6 paths.
- Benchmark comparisons measure in-memory datagram assembly, not network throughput; smoltcp Assembler does not implement all of the strict validation performed by IP Lattice.

## [0.1.0]

Initial release.

### Added

- Borrowed ICMPv4 and ICMPv6 messages with checksum verification and in-place Echo encoding.
- Caller-owned IPv4/IPv6 Path MTU decrease on checksum-valid ICMP feedback
  matched to a recent, unfragmented TCP/UDP transmission with base IP headers.
- Fixed-capacity Path MTU transmission history with expiry, retaining only
  header prefixes so sent packet buffers can return to the pool immediately.
- Userspace IPv6 route and neighbor leases for authorized advertisements,
  including route expiry/withdrawal and solicited neighbor reachability aging.
- Typed IPv6 default-router lifetime and preference, including RFC 4191
  normalization of the reserved Router Advertisement preference.
- Standalone packet-parse comparison against etherparse and pnet_packet.
- IPv4/IPv6 addresses, network pairs, prefix lengths and Internet checksum primitives.
- Borrowed IPv4 and IPv6 packet codecs, including IPv4 fragment metadata and
  checked traversal of supported IPv6 extension headers.
- Family dispatch and caller-owned packet storage through the facade.
- Standalone crate READMEs and a runnable Quick Start, with no socket or runtime setup.

### Changed

- Batched Internet checksum calculation and in-place incremental IPv4
  checksum updates for TTL and address edits with a valid original checksum.
- Streaming checksums across disjoint buffers, preserving odd-byte boundaries.
- Direct ICMPv6 pseudo-header word summation and explicit verified ICMP accessors.
- Explicit IPv4/IPv6 parsing entry points for callers with a known envelope
  family, while retaining structural validation.

### Validation

- Independent checksum reference, Miri ownership tests and a bounded fuzz smoke target.
- Separate integration tests with published Link Lattice 0.2.0 and
  Mem Materia 0.5.0 verify that the same slot is returned without allocating,
  including when parsing rejects a frame or packet.
- Locked release preflight builds all four crate archives and runs the
  Rust examples from all four packaged crate READMEs and both root READMEs.
- Benchmarks distinguish borrowed parsing, checksum verification and the
  complete in-memory Link/IP/ICMP path.

[0.3.0]: https://github.com/F000NKKK/ip-lattice/releases/tag/v.0.3.0
[0.2.0]: https://github.com/F000NKKK/ip-lattice/releases/tag/v.0.2.0
[0.1.0]: https://github.com/F000NKKK/ip-lattice/releases/tag/v.0.1.0
[Unreleased]: https://github.com/F000NKKK/ip-lattice/commits/main/
