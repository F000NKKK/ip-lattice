# IP parser fuzz smoke test

This workspace is isolated from the published IP crates. It exercises
borrowed and owned packet parsing and verifies that successful views
refer to the original bytes. It also checks that parsing failures
return the original owner. The harness runs against synthetic bytes
in memory, without opening network interfaces.

On Linux with a Rust nightly and cargo-fuzz 0.13.2:

```sh
cargo +nightly fetch --locked --manifest-path fuzz/Cargo.toml
cargo +nightly fuzz run borrowed_packets -- -max_total_time=30 -max_len=4096
```

The generated corpus, artifacts and build output are not tracked.
A bounded smoke run is not exhaustive.
