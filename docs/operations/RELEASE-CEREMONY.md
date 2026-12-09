# fubix Release & Signing Ceremony

Protocol v10 treats client binary provenance as a load-bearing security boundary
(`§5.1.3`, `R-CLIENT-01`). Releases use deterministic staging, canonical
manifest v2 (`release-manifest.json`), multi-operator offline Ed25519 threshold
signatures, and monotonic anti-downgrade state verification.

## 1. Prerequisites

- Clean, committed `git` working tree on the exact release tag/commit.
- Pinned Rust toolchain (`rust-toolchain.toml` — `1.90.0` + `wasm32-unknown-unknown`).
- Docker (for Linux/amd64 digest-pinned deterministic WASM verification via
  `./scripts/verify-web-build.sh`).
- Install `cargo-cyclonedx` version `0.5.9` using `cargo install cargo-cyclonedx --version 0.5.9 --locked`.
- At least `M` independent release signers holding offline Ed25519 private keys
  registered in an independently distributed operator policy JSON (recommended: `2`-of-`3` or `3`-of-`5`
  across distinct operators and air-gapped hardware).

## 2. Pre-Release Verification Gate

Every check below must pass on the release commit before staging:

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
RUSTFLAGS='--cfg getrandom_backend="custom"' \
  cargo clippy --locked --target wasm32-unknown-unknown -p fubix-web -p fubix-client -p fubix-proto --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --all-features --no-deps
cargo test --locked --workspace --all-targets --all-features
cargo deny --locked check
cargo audit --deny warnings
./scripts/verify-executable-model.sh
./scripts/verify-tla-model.sh
./scripts/verify-proverif-model.sh
./scripts/test-release-verification.py
./scripts/test-source-export.py
python3 scripts/test-macho-normalization.py
python3 scripts/test-cli-compaction.py
./scripts/test-browser.py
```

## 3. Reproducible Build & Staging

1. Update and double-check the checked-in WebAssembly engine inside the pinned
   Linux/amd64 container:
   ```sh
   ./scripts/verify-web-build.sh --update
   # Commit web/fubix_web.wasm if it changed so HEAD matches the staged tree.
   ```
2. Export deterministic release identity variables and run two independent
   clean rebuilds (`reproducible-build.sh` compares every staged binary and
   asset byte-for-byte and fails closed on any discrepancy):
   ```sh
   export SOURCE_DATE_EPOCH="$(git log -1 --pretty=%ct)"
   export FUBIX_SOURCE_REVISION="$(git rev-parse HEAD)"
   export FUBIX_SOURCE_REPOSITORY="$(git config --get remote.origin.url)"
   ./scripts/reproducible-build.sh dist
   ```
3. Verify the staged directory contains:
   - `fubix`, `fubixd`, `fubix-witnessd`
   - `web/app.css`, `web/app.js`, `web/favicon.svg`, `web/fubix_web.wasm`,
     `web/index.html`, `web/storage.js`, `web/worker.js`, `web/security-headers.txt`
   - `web/source.zip`, `fubix-firefox.zip`, `fubix-chrome.zip`, and the CLI, server, witness and web CycloneDX reports
   - `release-manifest.json` (canonical sorted ASCII JSON, `manifest_version: 2`,
     `protocol_version: 10`, binding `source_revision`, `source_tree`,
     `source_repository`, `build_workflow_sha256`, `rustc`, `linker`,
     `source_date_epoch`, `package_version`, and SHA-256 + exact byte length of
     every staged asset).
4. Export the portable clean source archive (AGPL-3.0 §13 corresponding source):
   ```sh
   ./scripts/export-source.sh --zip dist-source.zip
   ```

## 4. Multi-Operator Offline Signing

Each independent builder reproduces `dist/release-manifest.json` from the same
commit and verifies its SHA-256 hash matches out of band before signing on an
offline machine:

```sh
# On Operator 1's offline machine:
./scripts/sign-release.sh sign /path/to/operator-1.private.pem dist operator-1
./scripts/sign-release.sh verify /path/to/operator-1.public.pem dist operator-1

# On Operator 2's offline machine:
./scripts/sign-release.sh sign /path/to/operator-2.private.pem dist operator-2
./scripts/sign-release.sh verify /path/to/operator-2.public.pem dist operator-2
```

Each invocation emits `dist/release-manifest.<operator-id>.sig` (strictly
64-byte raw Ed25519 signature verified immediately against the manifest).

## 5. Verifying a Signed Release (Client / Downstream Operator)

Verify threshold signatures, canonical asset hashes, zero unmanifested extra
files, and monotonic SemVer anti-downgrade state:

```sh
./scripts/verify-trusted-release.py \
  dist \
  /path/to/trusted-policy.json \
  ~/.config/fubix/release-state.json
```

`verify-trusted-release.py` fails closed if:
- fewer than `threshold` distinct valid operator signatures exist;
- any policy key is duplicated or malformed;
- any staged asset hash, size, symlink, or extra unmanifested file diverges;
- `package_version` is older than the previously verified release stored in
  `release-state.json`.


## 6. Browser extension distribution

Submit the staged Firefox and Chrome ZIPs through independently controlled
publisher accounts. Record the platform extension IDs, publisher accounts and
signed package hashes with the release. Obtain the actual XPI or CRX3 delivered
by the store. Have the browser verify its vendor signature and expected ID,
then compare its payload with the corresponding ZIP from the verified release
snapshot before announcing the version.

```sh
python3 scripts/verify-extension.py verified/fubix-firefox.zip downloaded.xpi
python3 scripts/verify-extension.py verified/fubix-chrome.zip downloaded.crx
```

Repeat for each update. Review store-added metadata differences before adapting
the comparison. Publish the exact deployed source from `web/source.zip`.

For Firefox, review the content transmission disclosure against the submitted
build. The extension sends encrypted user-provided documents to the chosen
service and commitments to the witnesses. See the [Mozilla consent taxonomy](https://extensionworkshop.com/documentation/develop/firefox-builtin-data-consent/).
