# Contributing to ip-lattice

Read [AGENTS.md](AGENTS.md), [RULES.md](RULES.md) and
[ARCHITECTURE.md](ARCHITECTURE.md) before proposing a change.

## Development

- Keep domain contracts independent of platform and runtime. Preserve canonical
  types, explicit capabilities, ownership and compatibility.
- Prefer borrowing and small changes. Explain unavoidable allocations and
  copies; benchmark performance claims with a reproducible baseline.
- Include regression tests, public rustdoc and synchronized English/Russian
  documentation. Check manifest features and crate-local package contents.
- Run the applicable format, clippy, test, rustdoc and package checks from CI.
  Verify native platforms separately; privileged tests must be isolated and
  restore original state. Do not claim unrun checks succeeded.

Open a focused pull request with the rationale, affected contracts,
verification commands and remaining limitations. Do not publish releases or
change public API compatibility without authorization.

Contributions are licensed under [MPL-2.0](LICENSE).

## Release preflight

Use Rust 1.100 or later with rustfmt and Clippy, and Python 3.11 or later.
From the repository root, `bash scripts/publish.sh --check` checks the
locked workspace, builds all four crate archives and runs the facade
Quick Start against the unpacked archives. It does not publish or tag.

Publication is a separate, explicit action:
`bash scripts/publish.sh --publish --expect <full-main-commit-SHA>`.
It requires a clean checkout at the current `origin/main`, a finalized
version section in the changelog, credentials for crates.io and GitHub CLI.
Crates are published in dependency order. A retry skips an already published
crate only if its archive records the same commit. The Git tag and GitHub
Release are created only after all crate archives are verified.
