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

## Initial measured baseline

[Performance run 50356645297](https://github.com/F000NKKK/ip-lattice/actions/runs/50356645297),
revision `030796995ae1a27c4bb25aa35a00776f409df161`, Rust 1.100,
Ubuntu hosted runner. Median ns per complete cycle:

| IP | Frame bytes | Untagged | VLAN | QinQ |
| --- | ---: | ---: | ---: | ---: |
| IPv4 | 64 | 69.974 | 69.035 | 66.920 |
| IPv4 | 1514 | 258.529 | 258.207 | 257.020 |
| IPv4 | 9014 | 1217.922 | 1217.995 | 1218.821 |
| IPv6 | 64 | 69.207 | - | - |
| IPv6 | 1514 | 254.165 | 254.229 | 256.178 |
| IPv6 | 9014 | 1208.384 | 1221.245 | 1217.474 |

These results predate the explicit visible-range constraint in
`ce800a1`. Fixed frame sizes imply shorter ICMP payloads with VLAN tags;
this table does not isolate VLAN parsing cost. This is a historical
baseline, not a performance guarantee or a physical link rate.
