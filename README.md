# fubix

fubix is an experimental, capability-addressed encrypted Drop service. Protocol
v6 integrates the v5 adversarial review and is wire, link, ciphertext,
cryptographic-domain, endpoint, and populated-store incompatible with v5.

Do not use this repository for real secrets until protocol v6 has received an
independent audit, the formal models have been independently executed, and the
intended release/witness deployment has been reviewed. Passing local tests is
not an independent security assessment.

A Drop contains client-encrypted text or small files. The service is not given
decryption keys, but it still observes traffic and metadata, and the browser
origin can serve hostile code. There is no account or server-mediated reset.
Recovery is possible only with the Recovery Key; losing it is permanent.

## Security boundaries

| Property | Current status |
|---|---|
| Content encryption | XChaCha20-Poly1305 with a fresh random nonce per seal; pre-v6 envelopes are rejected. |
| Authorization | Signed v6 requests and one signed aggregate Head manifest bind exact predecessor/cells/scope/epochs/expiry/authorizer and the canonical clear ACL; every delegated authority requires a complete persisted countersigned Grant envelope. |
| Read sharing | A copied current-state Read Link carries one epoch key. An authenticated full-snapshot cutover opens live state without prior keys and receives no future epoch automatically. |
| History | Immutable hash-addressed revisions plus a content-addressed Head-transition chain; each semantic CAS consumes exact persisted child and certificate permits. Missing links and invalid relations fail closed. |
| Concurrent edits | A stale sequential writer rebases on the current tips; a genuine race preserves the losing revision as a reachable branch. All 32 reachable tips can be merged or rotated. |
| Rollback | Exact signed-manifest checkpoints are checked before history opens. Multi-witness quorum, pin rotation, and gossip verification exist; no independent operators ship here. |
| Deletion | Signed bounded multi-part manifests and durable exact authorization records account for every anchor-bound target before deleting the Head. Copies and backups outside this service are unaffected. |
| Recovery | Recoverable Shelf scans are complete-or-error and are groupable by the service. |
| Native client | Deterministic all-asset manifests, multi-operator offline Ed25519 policy verification, monotonic state, and two-runner rebuild comparison ship; a local binary remains unverified until checked through an independently distributed trust policy. |
| Browser client | Trusts the origin on every load. No browser setting in fubix removes that trust. |
| Source address | Visible on direct connections. The repository does not deploy Tor, onion, OHTTP, relay, or operator separation. |
| Admission | Size-weighted, object-bound BLAKE3 proof of work with one fixed-cost verification. Public listeners are disabled until global storage/egress budgets and one-use admission exist; PoW alone is not claimed as equitable abuse resistance. |

The service also sees the clear control-anchor that groups a Drop's immutable
children with its Head. This is an intentional v6 tradeoff: it removes stale
per-child ACL copies and lets the service enforce current create, expiry, and
purge authority, but it does not provide within-Drop unlinkability. It also sees current selected revision
digests and their count, plus the parent/depth shape of the authority graph; it
does not receive the keys that map revision digests to storage locators.

## Quick start

```sh
cargo build --release
./scripts/build-web.sh

cat > fubixd.toml <<'EOF'
listen = "127.0.0.1:8788"
[storage]
path = "./fubix-data"
[shell]
directory = "./web"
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
fubix shelf recover
fubix remove <control-link> --yes
```

`fubix init` wraps the Recovery Key with a passphrase by default. The
`--unsafe-plaintext` escape hatch is explicit. Editor authority is created by the
countersigned Grant workflow; it is never produced by relabelling a Control Link.

## Components

| Path | Role |
|---|---|
| `crates/fubix-proto` | Canonical wire model, crypto envelopes, capabilities, objects, Grants, recovery, and witness verification. |
| `crates/fubix-client` | Drop operations, history validation, conflict reconciliation, Shelf, local checkpoints, and recovery. |
| `crates/fubix-store` | Sharded transactional redb store, current-anchor authorization, tombstones, repair, and collection. |
| `crates/fubix-server` | Generic padded endpoints, uniform pre-authorization failures, proof-of-work admission, and hardened shell headers. |
| `crates/fubix-cli` | Native client with explicitly unverified release provenance. |
| `crates/fubix-web`, `web/` | The same Rust client in WebAssembly plus a static same-origin shell. |

## Verification

```sh
cargo test --workspace
cargo clippy --workspace --all-targets --all-features -- -D warnings
./formal/fubix-v6-executable-model.py
./scripts/verify-tla-model.sh
cargo audit --deny warnings
cargo deny --locked check
./scripts/build-web.sh
SOURCE_DATE_EPOCH="$(git log -1 --pretty=%ct)" \
FUBIX_SOURCE_REVISION="$(git rev-parse HEAD)" \
./scripts/reproducible-build.sh dist
node scripts/browser-test.mjs http://127.0.0.1:8788
```

The WebAssembly build verifies its host import surface. The browser test needs a
Chromium-compatible browser. The SHA-pinned CI workflow generates CycloneDX
SBOMs, attests the canonical release manifest, rebuilds on two isolated runners,
and rejects any byte mismatch. It also output-compares the executable v6 model,
exhausts the checksum-pinned bounded TLA+ configuration, and exercises offline
release-policy regressions. Local verification cannot produce that hosted
identity or independent offline signatures. The v5 findings and exact residual
release gates are reported in
[`docs/FUBIX-v6-SECURITY-DISPOSITION.md`](docs/FUBIX-v6-SECURITY-DISPOSITION.md).

## What remains outside the code

- independent protocol and implementation audit;
- independently published matching rebuild evidence and offline release-key custody;
- two independently operated witnesses and separately distributed trust pins;
- independently published TLC and ProVerif/Tamarin runs over the supplied
  models (a bounded local TLC result is included);
- reviewed TLS/reverse-proxy, logging, backup, retention, and incident policy;
- any Tor/onion/OHTTP or separated-operator deployment;
- privacy-preserving paid admission, if ever required.

See [`docs/IMPLEMENTATION.md`](docs/IMPLEMENTATION.md) for the implementation map.
