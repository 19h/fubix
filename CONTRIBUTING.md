# Contributing to fubix

Thank you for contributing to `fubix`. Because this repository implements a cryptographic storage protocol and networked service, all contributions must preserve strict safety, determinism, and verification invariants.

## Development Prerequisites

- Rust toolchain pinned by `rust-toolchain.toml` (`1.90.0` with `clippy`, `rustfmt`, and `wasm32-unknown-unknown` target)
- Python 3.11+ (for release/model verification scripts)
- Node.js 20+ and Chromium/Chrome (for `scripts/browser-test.mjs`)
- Optional: `cargo-audit`, `cargo-deny`, `wasm-opt`, Java 17+ (TLC), OCaml/Docker (ProVerif)

## Code Standards

- **Zero `unsafe` outside `crates/fubix-web`**: the workspace enforces `unsafe_code = "forbid"`. Only explicit FFI boundary items in `fubix-web` may use `#[expect(unsafe_code)]` with documented `// SAFETY:` proofs.
- **No panics in production paths**: keep `clippy::panic`, `clippy::unwrap_used`, and `clippy::expect_used` clean in all non-test code.
- **Zero PII / secret logging**: never log locators, capability links, keys, passphrases, client IP addresses, or decrypted content.
- **Canonical wire formats**: every wire type must strictly reject non-canonical encodings, unknown fields, and unbounded allocations before allocating.
- **Zeroization**: wrap cryptographic keys, shares, passphrases, and secret intermediates in `Secret` / `Zeroizing`.

## Required Local Checks Before Opening a PR

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo clippy --locked --target wasm32-unknown-unknown -p fubix-web -p fubix-client -p fubix-proto --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --all-features --no-deps
cargo test --locked --workspace --all-targets --all-features
./scripts/verify-executable-model.sh
./scripts/test-release-verification.py
./scripts/test-source-export.py
./scripts/build-web.sh
node --check web/*.js
```

## Licensing

By contributing to this repository, you agree that your contributions will be licensed under `AGPL-3.0-or-later` (see `LICENSE`).
