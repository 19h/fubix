<p align="center">
  <img width="64" height="64" src="./web/favicon.svg" alt="fubix" /><br>
  <strong>fubix</strong><br>
  <em>Capability-addressed, client-encrypted Drops—with no accounts and no server-held keys.</em>
</p>

<p align="center">
  <code>Protocol v10.2</code> &middot; <code>Rust 2024</code> &middot; <code>XChaCha20-Poly1305 (UtC)</code> &middot; <code>CLI + WASM + Extension</code> &middot; <code>AGPL-3.0-or-later</code>
</p>

---

**fubix** lets you create, edit, and share encrypted **Drops**—documents containing text, code, Markdown, or binary attachments up to 4 MiB—without creating an account or giving the server decryption keys.

Every Drop is encrypted on your device before it ever touches the network. Access is controlled by cryptographic capability links and countersigned Grants rather than usernames and passwords. You can use fubix from a native CLI (`fubix`), a zero-dependency browser shell powered by the same Rust client compiled to WebAssembly, or an installed Firefox/Chrome extension, backed by a sharded `redb` server (`fubixd`) and optional independent Merkle witnesses (`fubix-witnessd`).

> **Audit status:** fubix implements protocol v10.2 (`0.10.1`) and is backed by workspace tests, fuzzing, and bounded executable, TLA+, and ProVerif models. It has **not** yet received an independent third-party security audit. Do not rely on it for high-consequence secrets until the protocol, implementation, and deployment have been independently audited.

---

## How a Drop works

If you are new to fubix, four concepts explain the whole system:

1. **Drops & capability links** — Creating a Drop gives you a **Control Link** that stays in your client (in URL fragments for the browser, never sent to the server). From it you can:
   - share a read-only **Read Link** carrying a single key epoch (rotating keys cuts off future revisions cleanly);
   - delegate scoped editor access via a countersigned **Grant** (`invite` → `grant offer` → `countersign` → `grant install`), never by handing out your Control Link;
   - merge concurrent edits, compact history (`purge`), or remove the Drop from the service (`remove`).
2. **No accounts—Recovery Key & Shelf** — There is no login and no server-mediated password reset. Your client keeps an encrypted local **Shelf** of your Drops and checkpoints. Your **Recovery Key** (Argon2id-wrapped on disk by default) lets you recover your Shelf on another device. **Losing the Recovery Key is permanent.**
3. **Verifiable authorization** — Every mutation carries a signed authorization proof replayed back to the Drop's capability-pinned genesis key. Both `fubixd` and every client run the exact same policy verifier (`fubix-proto`).
4. **Independent witnesses (optional)** — Standalone append-only Merkle logs (`fubix-witnessd`), operated separately from `fubixd`, let clients detect server rollback or equivocation using RFC 9162 inclusion and consistency proofs.

---

## Quick start

### 1. Build and run a local server

Requires the pinned Rust toolchain ([`rust-toolchain.toml`](rust-toolchain.toml), installed automatically by `rustup`).

```sh
cargo build --locked --release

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

Open `http://127.0.0.1:8788/` in a browser to use the checked-in WebAssembly shell, or keep going with the native CLI below.

> **Deploying to production?** See [`deploy/README.md`](deploy/README.md) and [`docs/operations/RUNBOOK.md`](docs/operations/RUNBOOK.md) for Docker (`Containerfile`), systemd units, reverse-proxy rules, Tor v3 `.onion`, and AGPL `/source.zip` packaging.

### 2. Create, share, and remove a Drop from the CLI

In a second terminal:

```sh
export PATH="$PWD/target/release:$PATH"
export FUBIX_ORIGIN=http://127.0.0.1:8788

# Generate an Argon2id-wrapped Recovery Key on this device
fubix init

# Create a Drop that expires in 7 days (prints your Control Link)
echo 'hello from fubix' | fubix new --ttl 7d

# Read, inspect security status, and derive a read-only link
fubix open <control-link>
fubix status <control-link>
fubix share <control-link> --tier read

# Compact history to the current snapshot, recover Shelf, or remove from the service
fubix purge <control-link> --yes
fubix shelf recover
fubix remove <control-link> --yes
```

Pass `--socks socks5h://127.0.0.1:9050` to route CLI traffic over Tor without leaking DNS locally.

---

## What's in the box

| Component | Path | What it is | Trust note |
|---|---|---|---|
| **Native CLI (`fubix`)** | [`crates/fubix-cli`](crates/fubix-cli/) | Command-line client with local `redb` Shelf, Argon2id key custody, OS writer leases, Grant delegation, and witness commands. | Does not fetch client code from the server; verify releases offline via signed manifests. |
| **Browser shell** | [`web/`](web/) | Zero-dependency UI running `fubix_web.wasm` off the main thread in a Web Worker under strict CSP + Trusted Types, with DOM-only Markdown preview. | Convenient, but trusts the server origin on every page load. |
| **Browser extensions** | [`extension/`](extension/) | Installable Firefox & Chrome packages bundling the local shell with explicit service and witness pins. | Avoids trusting a remote web server on every load. |
| **Drop server (`fubixd`)** | [`crates/fubix-server`](crates/fubix-server/) | Sharded `redb` service with padded `/v10/*` endpoints, one-use BLAKE3 PoW admission, global storage/egress caps, native/proxy TLS, Tor `.onion` mode, and loopback `/livez` `/readyz` `/metrics`. | Sees ciphertext, padded sizes, and coarse metadata—never plaintext or content keys. |
| **Witness (`fubix-witnessd`)** | [`crates/fubix-witness`](crates/fubix-witness/) | Standalone RFC 9162 Merkle consistency log daemon. | Must be run by an independent operator on a separate host from `fubixd`. |

---

## Security model at a glance

**What fubix protects:**
- **Content confidentiality & integrity:** Key-committing XChaCha20-Poly1305 (`UtC`) with fresh random nonces and `zeroize` across all crypto crates; pre-v10 formats are rejected outright.
- **Authorization & delegation:** Every post-genesis Head change requires a persisted proof verified against the capability-pinned root key; editor access uses countersigned Grants with scoped quotas and revocable authority.
- **Crash-safe client & server state:** Transactional write journals, monotonic Shelf/IndexedDB writer fencing, inventory-driven whole-Drop deletion, atomic history compaction, and signed local shard receipts (store schema 3).
- **Abuse resistance without IP tracking:** Size-weighted, one-use BLAKE3 proof-of-work admission, global storage/object/free-disk-headroom caps, global egress budgets, and uniform failure latency floors.

**What the server still sees (and what remains outside the code):**
- **Metadata & topology:** The service sees a Drop's control anchor, padded object sizes, public revision topology, scoped authority graph shape, and connection timing. Direct clearnet connections expose client IPs—use Tor (`socks5h://` or `.onion`) for source-address privacy.
- **Deletion limits:** Removing a Drop deletes it from the honest active service and returns a terminal receipt, but cannot prove erasure of undisclosed copies, backups, or copies already saved by recipients.
- **Browser origin trust:** A hosted web shell trusts its origin on every load; use the verified CLI or installed extension when that matters.
- **Outside this repo:** Independent third-party audit, multi-operator release-key custody, independently operated `fubix-witnessd` deployments, and operator infrastructure (no-backup storage, no-access-log proxies, Tor/onion ingress).

For the full threat model and normative specification, see [`docs/PROTOCOL-v10.md`](docs/PROTOCOL-v10.md) and [`docs/IMPLEMENTATION.md`](docs/IMPLEMENTATION.md).

---

## Documentation

This root `README.md` is the main documentation entrypoint. Dive deeper into any area via its dedicated guide:

### Architecture & protocol
- [`crates/README.md`](crates/README.md) — Rust workspace layout, crate dependency graph, and build/lint commands.
- [`docs/PROTOCOL-v10.md`](docs/PROTOCOL-v10.md) — Normative protocol v10 specification (wire format, crypto envelopes, capabilities, Grants, recovery, witnesses).
- [`docs/IMPLEMENTATION.md`](docs/IMPLEMENTATION.md) — Load-bearing implementation invariants and deployment truth table.
- [`docs/PROTOCOL-v11-ROADMAP.md`](docs/PROTOCOL-v11-ROADMAP.md) — Planned protocol v11 direction.

### Clients
- [`web/README.md`](web/README.md) — Browser shell architecture, Web Worker + WASM engine, IndexedDB fencing, Markdown renderer, and browser tests.
- [`extension/README.md`](extension/README.md) — Firefox and Chrome extension packaging, witness pinning, and verification.

### Deployment & operations
- [`deploy/README.md`](deploy/README.md) — Containerfile, hardened systemd units, Caddy/nginx/Tor configs, Prometheus alerts, and operator invariants.
- [`docs/operations/RUNBOOK.md`](docs/operations/RUNBOOK.md) — Day-2 operations: preflight checks, monitoring, disk/abuse incidents, graceful upgrades, Tor `.onion`, and running a witness.
- [`docs/operations/RELEASE-CEREMONY.md`](docs/operations/RELEASE-CEREMONY.md) — Reproducible builds, manifest v2 attestation, and offline M-of-N threshold release signing.

### Verification & security evidence
- [`formal/README.md`](formal/README.md) — Executable Python models, TLA+/TLC, ProVerif, and `cargo-fuzz` targets.
- [`scripts/README.md`](scripts/README.md) — Index of build, test, benchmark, source-export, SBOM, and release scripts.
- [`docs/security-review/README.md`](docs/security-review/README.md) — Historical adversarial reviews, security dispositions, and checked-in formal model outputs.

---

## Verification

Common local checks:

```sh
cargo fmt --all -- --check
cargo test --locked --workspace --all-targets --all-features
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
./scripts/verify-executable-model.sh
```

See [`formal/README.md`](formal/README.md) for TLA+ (`verify-tla-model.sh`), ProVerif (`verify-proverif-model.sh`), and fuzzing, [`web/README.md`](web/README.md) for reproducible WASM and headless Chromium tests, and [`scripts/README.md`](scripts/README.md) for release verification and capacity benchmarking.

---

## License

Licensed under the **GNU Affero General Public License v3.0 or later** ([`LICENSE`](LICENSE), `AGPL-3.0-or-later`).
See [`CONTRIBUTING.md`](CONTRIBUTING.md) to contribute, [`CHANGELOG.md`](CHANGELOG.md) for release history, and [`SECURITY.md`](SECURITY.md) for vulnerability reporting.
