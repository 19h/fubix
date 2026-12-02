# Changelog

All notable changes to `fubix` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
- Enabled `zeroize` features across core cryptographic dependencies (`argon2`, `blake3`, `chacha20poly1305`, `hmac`, `sha2`, `ed25519-dalek`) and wrapped secret intermediates across `fubix-proto` and `fubix-web`.
- Redacted `Debug` output for `CatalogAuthority`, `CatalogDescriptor`, `CatalogSlot`, and `Locator`.
- Closed `ArrayReader::collect` CBOR preallocation DoS bomb, `reseal_head` out-of-bounds panic and multi-head bypass, `WitnessPolicy::decode` canonical-decoding violation, `WitnessPolicy::verify` duplicate-receipt shadowing, `padding::pad_with_floor` overflow, and `compress::decompress` `RAW` limit / trailing-byte acceptance.
- Eliminated unauthenticated 24-hour redb disk-fill DoS on `/cas`, `/purge`, and invalid `/create` requests; added one-use PoW tracking, global storage byte/object caps, filesystem free-space waterlines (preventing CoW `redb` ENOSPC deadlock), and global egress rate budgets.
- Added HTTP/1 header-read & idle timeouts, connection caps, HTTP/2 limits, `LoadShedLayer`, decoupled failure-floor timing from concurrency permits, outer middleware security headers covering error responses, native `rustls` TLS / proxy-TLS HSTS & conditional `upgrade-insecure-requests`, and `shell.rs` symlink-escape protection.
- Fixed client unbounded HTTP response OOM, URL loopback/`.onion` parsing bypasses, strict `socks5h://` enforcement, cross-writer/NTP clock-skew Drop bricking, `LocalStore` `0600`/`0700` permissions & `O_NOFOLLOW`, `keyfile.rs` macOS/symlinked-ancestor compatibility, and `argv` secret exposure via `--passphrase-fd`/`--passphrase-file`/`--link-file`.
- Moved WebAssembly execution and PoW mining to a dedicated Trusted-Types-compliant Web Worker (`web/worker.js`), cleared live DOM secrets on sheet close, prevented silent Shelf overwrite on `[ generate ]`, eliminated legacy `localStorage` mutation resurrection, fixed `formatInstant` crash & O(N²) Markdown ReDoS, hardened multi-tab IndexedDB fencing, and added Private Browsing read-only fallback.
- Hardened release-verification scripts (`verify-trusted-release.py`, `verify-release.py`, `stage-release.sh`, `build-web.sh`) with `$CARGO_HOME` path remapping, extra-file rejection, root-only manifest/signature exclusion, snapshot export, and Ed25519 key-type enforcement.

### Added
- Canonical `LICENSE` (GNU AGPL-3.0-or-later), `SECURITY.md`, `CONTRIBUTING.md`, and AGPL-3.0 §13 Corresponding Source notice in the web shell and `fubixd`.
- Dedicated internal ops listener (`/livez`, `/readyz`, `/metrics` Prometheus exposition), JSON structured logging, and `fubixd` operational subcommands (`validate`, `compact`, `backup`, `restore`, `stats`).
- `fubix-witness` crate (`fubix-witnessd` append-only redb-backed Merkle consistency witness daemon + HTTP API) and CLI/client witness verification/pinning support.
- Production CLI enhancements: `fubix init --import`, `fubix key rewrap`, `fubix shelf show`/`export`/`import`/`discard-corrupt`/`journal discard`, `fubix open --output`/`--raw`/`--revision`, `fubix repair`, `fubix historical-import`, `--suite hybrid`, `--json`, distinct exit codes, `~/.config/fubix/config.toml`, and comprehensive `fubix-cli` + real-HTTP integration test suites.
- Browser binary file upload/download (`<input type="file">`), live split Markdown preview, attribution mode selector, Shelf import, content-hashed/ETag static shell serving with gzip/br compression, WCAG AA contrast & keyboard/ARIA accessibility fixes, and CI-integrated `scripts/browser-test.mjs`.
- Property-based test suite (`proptest`), `fuzz/` `cargo-fuzz` harness targets, and production deployment manifests (`deploy/Containerfile`, `deploy/fubixd.service`, `deploy/fubixd.prod.toml.example`, Caddy/nginx/Tor configs, Prometheus alerts, and operational runbooks).

### Fixed
- Fixed `.github/workflows/security.yml` push branch (`master`), missing env vars during SBOM manifest rewrite, cross-host `$CARGO_HOME` reproducibility, `rustfmt`, `wasm32` clippy, and browser E2E testing.
- Fixed `fubixd check` silently repairing without `--repair`, omitting 10 of 16 report fields, and exiting `0` on corruption; eliminated redundant 3× full-DB startup scans and idle collector fsyncs; fixed shard batch error poisoning & pre-commit counter overcounting; fixed accepted ~4 MiB objects silently becoming unfetchable; pinned shard count in a store manifest.
- Fixed `fubix revoke` (`GrantId` full 26-char display + prefix matching), recovered Shelf entry opening, binary corruption & ANSI escape injection in `fubix open`, nested delegation (`DELEGATE` right + `countersign --parent`), `grant offer` sigil display, `Shelf::recover` single-Drop abort, 257–512 B `--title` Shelf poisoning, `Drop::merge` validation, `fubix purge` pre-guard side effects, `Style::detect()` TTY check, and `fubix status` Ephemeral witness reporting.
- Removed `mockup/` prototype directory, case-insensitive filename collision in `docs/`, and redundant historical review dumps from source exports.

## [0.10.0] - 2026-09-03

- Initial Protocol v10 / v10.1 release with proof-carrying `HeadAuthorization`, inventory-driven whole-Drop Delete, fail-closed retained-Drop Purge guard, bounded collector cursors, sharded `redb` store, native CLI, and WebAssembly browser shell.
