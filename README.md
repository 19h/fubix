# fubix

fubix is an experimental, capability-addressed encrypted Drop service. Protocol
v10 integrates the v9 adversarial review (and its v8 predecessor) and is wire, link, ciphertext,
cryptographic-domain, endpoint, local-state, and populated-store incompatible
with every pre-v10 version.

Do not use this repository for real secrets until protocol v10 has received an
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
| Content encryption | XChaCha20-Poly1305 with a fresh random nonce per seal; pre-v10 envelopes are rejected. |
| Authorization | Every post-genesis Head mutation carries a persisted proof binding exact signed predecessor/successor manifests, both complete authority vectors, typed Grant/revocation evidence, the required right, semantic transition, and monotonic epochs. Store and client use one policy verifier and replay to the capability-pinned genesis key. |
| Read sharing | A copied current-state Read Link carries one epoch key. An authenticated full-snapshot cutover opens live state without prior keys and receives no future epoch automatically. |
| History | Public authenticated child semantics are the single topology authority; encrypted bodies cannot contradict them, and non-repair child relations must match the Head state observed at permit issue. Each semantic CAS consumes exact child/certificate permits, with one active transition reservation per child. |
| Concurrent edits | A stale sequential writer rebases on the current tips; a genuine race preserves the losing revision as a reachable branch. All 32 reachable tips can be merged or rotated. |
| Rollback | Every retained checkpoint must match the exact manifest and policy at its generation in the served authorization ancestry; a merely newer alternate fork fails. Rollback-safe repair requires local and independently witnessed ancestors before signing, and readers recheck committed evidence. The no-anchor API is explicitly destructive recovery. |
| History compaction | `CompactHistory` atomically selects a parentless snapshot, records the complete server inventory and exact signed command, and freezes mutation before removal. Native, CLI and browser paths journal the expected successor before transmission and anchor it with the terminal receipt. Authorization proofs survive for clean-client verification. New selective `Purge` stays disabled; legacy replay remains available. |
| Deletion | Whole-Drop Delete atomically freezes the Head and records the service inventory before removing persisted and pending children. Per-target dispositions make retries exact; the Head is buried only with complete terminal accounting. |
| Node receipts | Distinct durable shard keys sign batch authorization, committed dispositions, terminal receipts and acknowledgments. Every recipient verifies pinned membership and exact bindings before progress. Storage schema 3 prevents reopening under older unsigned-boundary code. These are local shards in one service; signatures do not establish independent operators or erasure of undisclosed copies. |
| Recovery | Recoverable Shelf scans are complete-or-error and are groupable by the service. |
| Native client | One operating-system writer lease spans each command, and a monotonic transactional Shelf revision rejects stale read-modify-write saves. Deterministic manifest v2 binds the clean source commit/tree/repository, workflow hash, toolchain, and every asset. Multi-operator offline Ed25519 verification and two isolated CI-runner rebuild comparisons ship; same-administration CI is not independent. |
| Browser client | Web Locks serializes participating tabs where available; an authoritative monotonic IndexedDB lease/fence protects every durable mutation in all cases, and acknowledgement waits for transaction completion. It still trusts the origin on every load. No browser setting in fubix removes that trust. |
| Source address | Visible on direct connections. The repository does not deploy Tor, onion, OHTTP, relay, or operator separation. |
| Attribution | Audit signs content with a Persona; Group Content Ambiguous is forgeable by any read-key holder; Content Unattributed makes no content-authorship claim. The service still sees the scoped Grant/API publisher in every mode. |
| Admission | Size-weighted, object-bound BLAKE3 proof of work with one fixed-cost verification. Public listeners are disabled until global storage/egress budgets and one-use admission exist; PoW alone is not claimed as equitable abuse resistance. |

The service also sees the clear control-anchor that groups a Drop's immutable
children with its Head. This is an intentional v10 tradeoff: it removes stale
per-child ACL copies and lets the service enforce current create, expiry, and
destructive authority, but it does not provide within-Drop unlinkability. It also sees
public semantic topology, current selected revision digests and their count,
plus the parent/depth shape of the authority graph; it does not receive the keys
that map revision digests to storage locators.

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
cargo fmt --all -- --check
cargo test --locked --workspace --all-targets --all-features
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --all-features --no-deps
./scripts/verify-executable-model.sh
./scripts/verify-tla-model.sh
./scripts/verify-proverif-model.sh
cargo audit --deny warnings
cargo deny --locked check
./scripts/test-release-verification.py
./scripts/test-source-export.py
python3 scripts/test-macho-normalization.py
./scripts/verify-web-build.sh
./scripts/test-browser.py # Set FUBIX_CHROME if Chromium is not on PATH.
SOURCE_DATE_EPOCH="$(git log -1 --pretty=%ct)" \
FUBIX_SOURCE_REVISION="$(git rev-parse HEAD)" \
FUBIX_SOURCE_REPOSITORY="$(git config --get remote.origin.url)" \
./scripts/reproducible-build.sh dist
```

The WebAssembly verifier compares two fresh locked builds with the checked-in
engine using a digest-pinned Linux/amd64 Rust builder in Docker at a fixed source
path. Python 3 is used for artifact checks; network access fetches the pinned
Rust target and locked dependencies. After an intentional browser
engine change, `./scripts/verify-web-build.sh --update` replaces the checked-in
bytes only after the two builds agree. `build-web.sh --locked` remains a local
development build; its bytes may differ across hosts. The browser runner starts a loopback
service with temporary databases and a temporary Chromium profile. The SHA-pinned CI workflow generates CycloneDX
SBOMs, attests the canonical release manifest, rebuilds on two isolated runners,
and rejects any byte mismatch. It also output-compares the executable v10 model,
exhausts the checksum-pinned bounded TLA+ configuration, builds checksum-pinned
ProVerif 2.05 and compares its proof results, and exercises offline release-policy
regressions. Local verification cannot produce that hosted
identity or independent offline signatures. The latest addressed-2 collector and destructive-state review is reported in
[`docs/FUBIX-v10.1-ADDRESSED-2-SECURITY-DISPOSITION.md`](docs/FUBIX-v10.1-ADDRESSED-2-SECURITY-DISPOSITION.md).
The Archive(2) integration fixes, native fault-injection coverage, and portable
source-export verification are recorded in
[`docs/fubix-archive2-remediation.md`](docs/fubix-archive2-remediation.md).
Earlier v9/v10 findings remain in
[`docs/FUBIX-v10-SECURITY-DISPOSITION.md`](docs/FUBIX-v10-SECURITY-DISPOSITION.md).

## What remains outside the code

- independent protocol and implementation audit;
- independently published matching rebuild evidence and offline release-key custody;
- two independently operated witnesses and separately distributed trust pins;
- independently published TLC and ProVerif/Tamarin runs over the supplied
  models (bounded local TLC and ProVerif results are included);
- reviewed TLS/reverse-proxy, logging, backup, retention, and incident policy;
- any Tor/onion/OHTTP or separated-operator deployment;
- privacy-preserving paid admission, if ever required.

See [`docs/IMPLEMENTATION.md`](docs/IMPLEMENTATION.md) for the implementation map.
