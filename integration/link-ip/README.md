# Cross-layer integration

This unpublished standalone workspace exercises Link Lattice 0.2.0,
IP Lattice from the checkout, and Mem Materia 0.5.0 without adding
production dependencies to IP.

```sh
cargo test --release --manifest-path integration/link-ip/Cargo.toml
cargo run --release --manifest-path integration/link-ip/Cargo.toml --example throughput
```

The regression checks allocation, owner identity, padding, checksums and
single-slot pool exhaustion/reuse. The benchmark includes acquisition,
encoding, decoding, checksum verification and release. Pool construction
and initial payload fill are outside timing. It uses 10,000 warmup
operations and seven samples of 200,000 operations per scenario.

Frame sizes exclude FCS, preamble and inter-frame gap. IPv6 with VLAN
or QinQ cannot fit a 64-byte frame with an ICMP Echo header and is skipped.
Mpps and Gbit/s are computed from median ns/op, not measured NIC rates.

Compare results on the same runner, toolchain and CPU configuration.
The single-slot hot-cache workload does not establish multi-threaded
scaling or physical network throughput.
