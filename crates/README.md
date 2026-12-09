# Workspace Crates

> Back to [fubix README](../README.md).

All Rust code in `fubix` lives in a single Cargo workspace (`edition = "2024"`, pinned to Rust `1.90.0` via [`rust-toolchain.toml`](../rust-toolchain.toml)) with `unsafe_code = "forbid"` enforced across every crate.

## Crate Map

| Crate | Type | Role |
|---|---|---|
| [`fubix-proto`](fubix-proto/) | Library | Protocol v10.2 wire types, canonical CBOR codec, key-committing XChaCha20-Poly1305 (`UtC`) envelopes, capability links, Grants, recovery, signed local shard receipts, RFC 9162 witness proofs, and shared authorization policy verifier. |
| [`fubix-store`](fubix-store/) | Library | Sharded transactional `redb` storage engine (schema 3), current-anchor authorization checks, durable per-shard Ed25519 receipt keys, whole-Drop deletion & atomic compaction state machines, tombstones, disk-headroom guardrails, repair, and background collection. |
| [`fubix-server`](fubix-server/) | Binary (`fubixd`) + Lib | HTTP/1.1 & HTTP/2 Drop service: generic padded `/v10/*` endpoints, uniform pre-authorization failures, one-use BLAKE3 proof-of-work admission, global egress token bucket, native `rustls` TLS / proxy TLS / Tor `.onion` modes, loopback `/livez` `/readyz` `/metrics`, and hardened static browser shell server. |
| [`fubix-client`](fubix-client/) | Library | Client state machine shared by the CLI and browser WASM engine: Drop create/open/edit/merge/rotate/compact/remove, history & authorization replay, conflict reconciliation, local checkpoints, transactional `redb` Shelf, and strict `rustls` / `socks5h://` HTTP transport. |
| [`fubix-cli`](fubix-cli/) | Binary (`fubix`) | Native command-line client with Argon2id-wrapped Recovery Key custody, OS writer leases (`O_NOFOLLOW`, `0700`/`0600`), JSON output (`--json`), binary extraction, countersigned Grant delegation, Shelf backup/recovery, and `fubix witness` commands. |
| [`fubix-web`](fubix-web/) | `cdylib` (`wasm32`) | Compiles `fubix-client` + `fubix-proto` to WebAssembly (`web/fubix_web.wasm`) behind a minimal message ABI consumed by [`web/worker.js`](../web/worker.js). |
| [`fubix-witness`](fubix-witness/) | Binary (`fubix-witnessd`) + Lib | Standalone append-only `redb`-backed Merkle consistency witness daemon implementing RFC 9162 inclusion and consistency proofs for independent deployment. |

## Dependency Graph

```text
fubix-cli      -> fubix-client -> fubix-proto
fubix-web      -> fubix-client -> fubix-proto
fubix-server   -> fubix-store  -> fubix-proto
fubix-witness  -> fubix-proto
```

`fubix-proto` is the single shared source of truth for canonical encoding, cryptographic envelopes, and authorization verification. Both `fubix-store` (server) and `fubix-client` (CLI + browser) run the same policy verifier.

## Building & Testing

```sh
# Build all native binaries (fubix, fubixd, fubix-witnessd)
cargo build --locked --release

# Run the full workspace test suite
cargo test --locked --workspace --all-targets --all-features

# Lint native + wasm32 targets
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
RUSTFLAGS='--cfg getrandom_backend="custom"' \
  cargo clippy --locked --target wasm32-unknown-unknown \
  -p fubix-web -p fubix-client -p fubix-proto --all-features -- -D warnings
```

For protocol invariants and the full implementation map, see [`docs/PROTOCOL-v10.md`](../docs/PROTOCOL-v10.md) and [`docs/IMPLEMENTATION.md`](../docs/IMPLEMENTATION.md).
