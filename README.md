# fubix

fubix is a capability-addressed encrypted Drop service implementing protocol
v10.2 (`0.10.1`). Protocol v10 integrates the v9/v10 adversarial reviews and is
wire, link, ciphertext, cryptographic-domain, endpoint, local-state, and
populated-store incompatible with every pre-v10 version.

Do not rely on this repository for high-consequence secrets until protocol v10
has received an independent external audit, the formal models have been
independently verified, and the intended release/witness deployment has been
reviewed. Passing automated tests is not a substitute for an independent
security assessment.

A Drop contains client-encrypted text, code, Markdown, or binary attachments
(up to 4 MiB). The service is never given decryption keys, but it still observes
connection timing and padded object sizes, and the browser origin can serve
hostile code. There is no account or server-mediated reset. Recovery is possible
only with the Recovery Key; losing it is permanent.

## Security boundaries

| Property | Current status |
|---|---|
| Content encryption | Key-committing XChaCha20-Poly1305 (`UtC`) with a fresh random nonce per seal (`zeroize` across all crypto crates); pre-v10 envelopes are rejected. |
| Authorization | Every post-genesis Head mutation carries a persisted proof binding exact signed predecessor/successor manifests, both complete authority vectors, typed Grant/revocation evidence, the required right, semantic transition, and monotonic epochs. Store and client share one policy verifier and replay to the capability-pinned genesis key. |
| Read sharing | A copied current-state Read Link carries one epoch key. An authenticated full-snapshot cutover opens live state without prior keys and receives no future epoch automatically. |
| History | Public authenticated child semantics are the single topology authority; encrypted bodies cannot contradict them, and non-repair child relations must match the Head state observed at permit issue. Each semantic CAS consumes exact child/certificate permits, with one active transition reservation per child. |
| Concurrent edits | A stale sequential writer rebases on the current tips; a genuine race preserves the losing revision as a reachable branch. All 32 reachable tips can be merged or rotated. |
| Rollback & witnesses | Every retained checkpoint must match the exact manifest and policy at its generation in the served authorization ancestry; a merely newer alternate fork fails. Rollback-safe repair requires local and independently witnessed ancestors before signing. A standalone append-only Merkle witness daemon (`fubix-witnessd`) and `fubix witness` CLI subcommands ship for independent deployment. |
| History compaction | `CompactHistory` atomically selects a parentless snapshot, records the complete server inventory and exact signed command, and freezes mutation before removal. Native, CLI, and browser paths journal the expected successor before transmission and anchor it with the terminal receipt. Authorization proofs survive for clean-client verification. New selective `Purge` stays disabled; legacy replay remains available. |
| Deletion | Whole-Drop Delete atomically freezes the Head and records the service inventory before removing persisted and pending children. Per-target dispositions make retries exact; the Head is buried only with complete terminal accounting. |
| Node receipts | Distinct durable shard keys sign batch authorization, committed dispositions, terminal receipts, and acknowledgments. Every recipient verifies pinned membership and exact bindings before progress. Storage schema 3 prevents reopening under older unsigned-boundary code. These are local shards in one service; signatures do not establish independent operators or erasure of undisclosed copies. |
| Recovery | Recoverable Shelf scans are complete-or-error (skipping individual expired/deleted Drops while failing closed on tampering) and remain groupable by the service. |
| Native client | One operating-system writer lease spans each command (`O_NOFOLLOW` + `0700`/`0600` permissions), with lazy read-only opens and a monotonic transactional Shelf revision rejecting stale saves. Deterministic manifest v2 binds clean source commit/tree/repository, workflow hash, toolchain, and every asset, verified via offline M-of-N Ed25519 threshold signatures. |
| Browser client | Runs the Rust/WASM engine off the main thread in a dedicated Web Worker (`web/worker.js`) under strict CSP + Trusted Types (`require-trusted-types-for 'script'`, `worker-src 'self'`), with binary upload/download, DOM secret clearing on modal close, Web Locks + monotonic IndexedDB fencing, and transaction-complete acknowledgements. It still trusts the origin on every load; no browser setting removes that trust. |
| Transport & TLS | `fubixd` supports native `rustls` (`ring`) TLS, reverse-proxy TLS with HSTS, and Tor v3 `.onion` mode (`onion_service = true`), plus loopback-only `/livez`, `/readyz`, and Prometheus `/metrics`. Direct clearnet connections still expose client IP addresses; use Tor (`socks5h://`) for source-address privacy. |
| Attribution | Audit signs content with a Persona; Group Content Ambiguous is forgeable by any read-key holder; Content Unattributed makes no content-authorship claim. The service still sees the scoped Grant/API publisher in every mode. |
| Admission & budgets | Size-weighted, object-bound, one-use BLAKE3 proof-of-work admission, global storage/object/free-disk-headroom caps, global egress token bucket, Slowloris header timeouts, and connection limits. Public listeners require explicit admission, storage, egress, and TLS/onion configuration. |

The service also sees the clear control-anchor that groups a Drop's immutable
children with its Head. This is an intentional v10 tradeoff: it removes stale
per-child ACL copies and lets the service enforce current create, expiry, and
destructive authority, but it does not provide within-Drop unlinkability. It also
sees public semantic topology, current selected revision digests and their count,
plus the parent/depth shape of the authority graph; it does not receive the keys
that map revision digests to storage locators.

## Quick start

```sh
cargo build --locked --release
./scripts/build-web.sh

cat > fubixd.toml <<'EOF'
listen = "127.0.0.1:8788"
[storage]
path = "./fubix-data"
[shell]
directory = "./web"
[ops]
listen = "127.0.0.1:9091"
EOF

./target/release/fubixd --config fubixd.toml run
```

In another shell:

```sh
export FUBIX_ORIGIN=http://127.0.0.1:8788
fubix init
echo 'hello' | fubix new --ttl 7d
fubix open <control-link>
fubix status <control-link>
fubix share <control-link> --tier read
fubix purge <control-link> --yes
fubix shelf recover
fubix remove <control-link> --yes
```

`fubix init` wraps the Recovery Key with an Argon2id passphrase by default
(refusing empty passphrases unless explicitly overridden; `--unsafe-plaintext` is
an explicit escape hatch). Editor authority is created by the countersigned
Grant workflow (`invite` -> `grant offer` -> `countersign` -> `grant install`),
never by relabelling a Control Link.

## Components

| Path | Role |
|---|---|
| `crates/fubix-proto` | Canonical CBOR wire model, key-committing AEAD envelopes, capabilities, objects, Grants, recovery, node receipts, witness verification, and property tests. |
| `crates/fubix-client` | Drop operations, history validation, conflict reconciliation, Shelf, local checkpoints, `redb` journaled store, and strict `rustls` / `socks5h://` HTTP transport. |
| `crates/fubix-store` | Sharded transactional `redb` store (schema 3), current-anchor authorization, signed local node receipts, tombstones, disk-headroom guardrails, repair, and collection. |
| `crates/fubix-server` | Generic padded endpoints, uniform pre-authorization failures, one-use PoW admission, global egress budget, native TLS / onion mode, loopback ops (`/livez`, `/readyz`, `/metrics`), and hardened shell headers. |
| `crates/fubix-witness` | Standalone append-only `redb`-backed Merkle consistency witness daemon (`fubix-witnessd`) implementing RFC 9162 inclusion and consistency proofs. |
| `crates/fubix-cli` | Native CLI client (`fubix`) with config file, `--json`, binary extract/output, nested delegation, Shelf backup/recovery, and `fubix witness` commands. |
| `crates/fubix-web`, `web/` | The same Rust client compiled to WebAssembly (`fubix_web.wasm`), hosted off-thread in `web/worker.js` with a zero-dependency same-origin browser shell. |
| `extension/` | Installed Firefox and Chrome clients with locally configured service and witness origins. The release manifest covers each browser ZIP. |
| `fuzz/` | Standalone `cargo-fuzz` harness package (`wire_decode`, `object_decode`, `crypto_envelopes`). |
| `deploy/` | Rootless `Containerfile`, hardened systemd units (`fubixd.service`, `fubix-witnessd.service`), production config, Caddy/nginx/Tor examples, and Prometheus alert rules. |
| `docs/operations/` | Day-2 operations [RUNBOOK.md](docs/operations/RUNBOOK.md), [RELEASE-CEREMONY.md](docs/operations/RELEASE-CEREMONY.md), and [PROTOCOL-v11-ROADMAP.md](docs/PROTOCOL-v11-ROADMAP.md). |

## Verification

```sh
cargo fmt --all -- --check
cargo test --locked --workspace --all-targets --all-features
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
RUSTFLAGS='--cfg getrandom_backend="custom"' \
  cargo clippy --locked --target wasm32-unknown-unknown -p fubix-web -p fubix-client -p fubix-proto --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --all-features --no-deps
./scripts/verify-executable-model.sh
./scripts/verify-tla-model.sh
./scripts/verify-proverif-model.sh
cargo audit --deny warnings
cargo deny --locked check
./scripts/test-release-verification.py
./scripts/test-source-export.py
python3 scripts/test-macho-normalization.py
python3 scripts/test-cli-compaction.py
./scripts/verify-web-build.sh
./scripts/test-browser.py # Set FUBIX_CHROME if Chromium is not on PATH.
SOURCE_DATE_EPOCH="$(git log -1 --pretty=%ct)" \
FUBIX_SOURCE_REVISION="$(git rev-parse HEAD)" \
FUBIX_SOURCE_REPOSITORY="$(git config --get remote.origin.url)" \
./scripts/reproducible-build.sh dist
```

The WebAssembly verifier compares two fresh locked builds with the checked-in
engine using a digest-pinned Linux/amd64 Rust builder in Docker at a fixed source
path. After an intentional browser engine change, `./scripts/verify-web-build.sh --update`
replaces the checked-in bytes only after the two builds agree. `build-web.sh`
remains a local development build; its bytes may differ across hosts. The browser
runner starts a loopback service with temporary databases and a temporary Chromium
profile. The SHA-pinned CI workflow generates CycloneDX SBOMs, attests the
canonical release manifest, rebuilds on two isolated runners, verifies executable,
TLA+, and ProVerif models, and exercises offline release-policy regressions.

## What remains outside the code

- independent third-party protocol and implementation security audit;
- independently published matching rebuild evidence and offline multi-operator release-key custody;
- two independently operated `fubix-witnessd` deployments and out-of-band distribution of their trust pins;
- independently published TLC and ProVerif runs over the supplied models (bounded local runs are included);
- browser-store signing, publisher identity verification, and comparison of the delivered packages with the signed release;
- deployment-specific capacity measurements, TLS and onion ingress, no-backup configuration, monitoring and incident drills;
- live Tor/onion/OHTTP or separated-operator hosting infrastructure;
- privacy-preserving paid admission (e.g., Privacy Pass), if required for public clearnet deployments.

## License

Licensed under the GNU Affero General Public License v3.0 or later
([LICENSE](LICENSE), `AGPL-3.0-or-later`). See [`docs/IMPLEMENTATION.md`](docs/IMPLEMENTATION.md)
for the implementation map and [`SECURITY.md`](SECURITY.md) for vulnerability reporting.
