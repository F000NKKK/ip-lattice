#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

case "${1:-}" in
  --publish) ;;
  *) echo "Usage: bash scripts/publish.sh --publish" >&2; exit 2 ;;
esac

cargo +1.100 test --workspace --all-features
cargo +1.100 check --workspace --no-default-features
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
python3 scripts/check_architecture.py --self-test
python3 scripts/check_architecture.py

# Publish dependencies before their consumers. Cargo verifies each package.
# If a release is interrupted, inspect the registry and resume manually.
for crate in ip-lattice-model ip-lattice-ipv4 ip-lattice-ipv6 ip-lattice; do
  cargo +1.100 publish -p "$crate"
done
