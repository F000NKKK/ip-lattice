# IP packet parsing benchmark

The standalone comparison workspace keeps etherparse and pnet_packet out
of production dependency graphs. It compares validated or length-bounded
base header reads: source/destination, protocol/next-header and borrowed
payload. Fixtures contain no IP options, extensions or fragments. Checksum
calculation is outside the measurement. It does not measure network I/O.

```sh
cargo run --release --locked --manifest-path benchmarks/comparison/Cargo.toml
```

Baseline `4dd6362`, Linux x86-64, Rust 1.100.0, AMD EPYC 9V74, one pinned
logical CPU. Six library orders, two million iterations per sample and
100,000 warm-up iterations. All figures below are sample medians, in
ns/packet. Shared-host outliers were observed; these are not CI thresholds.

| Family | Working set | Size (B) | IP Lattice | etherparse | pnet_packet |
| --- | ---: | ---: | ---: | ---: | ---: |
| IPv4 | 1 | 64 | 10.30 | 3.37 | 2.77 |
| IPv4 | 1 | 1500 | 12.07 | 4.10 | 3.03 |
| IPv4 | 1 | 9000 | 10.98 | 3.07 | 2.63 |
| IPv4 | 4096 | 64 | 10.85 | 2.94 | 3.07 |
| IPv4 | 4096 | 1500 | 12.14 | 4.10 | 3.76 |
| IPv4 | 4096 | 9000 | 10.43 | 6.24 | 5.48 |
| IPv6 | 1 | 64 | 6.21 | 1.99 | 7.74 |
| IPv6 | 1 | 1500 | 7.59 | 2.56 | 8.49 |
| IPv6 | 1 | 9000 | 7.10 | 2.37 | 8.20 |
| IPv6 | 4096 | 64 | 6.71 | 2.36 | 8.57 |
| IPv6 | 4096 | 1500 | 8.50 | 2.97 | 9.36 |
| IPv6 | 4096 | 9000 | 9.73 | 5.51 | 8.68 |

The competitors' acceptance rules are not assumed to be equivalent on
malformed packets. All three are checked against the same valid fixture
fields and original payload pointers before timing.
