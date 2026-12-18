# Link → IP → ICMP in a Materia pool slot

This standalone test workspace keeps Link and Materia out of the IP
workspace and published IP dependency graphs.

```sh
cargo test --release --locked --manifest-path integration/link-materia/Cargo.toml
```

With Link Lattice 0.2.0 and Mem Materia 0.5.0, the test converts an Echo
Request to an Echo Reply inside Ethernet/IPv4 and QinQ/IPv6. It swaps
Ethernet and IP endpoints, verifies the ICMP and IPv4 header checksums,
checks the original pointers and padding, and recovers the same pool
slot. The allocation counter covers borrowing, decoding, editing and
returning the owner. Pool creation and initial packet construction are
outside the counted region. This is a local buffer test; it uses no
network interface.
