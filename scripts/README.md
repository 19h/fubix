# Tooling & Verification Scripts (`scripts/`)

> Back to [fubix README](../README.md).

`scripts/` contains the build, test, formal verification, capacity measurement, and reproducible release-engineering scripts used locally and in CI ([`.github/workflows/security.yml`](../.github/workflows/security.yml)).

## Web & Browser

| Script | Purpose |
|---|---|
| [`build-web.sh`](build-web.sh) | Local development build of `web/fubix_web.wasm`. |
| [`verify-web-build.sh`](verify-web-build.sh) | Reproducible digest-pinned Docker build verifying `web/fubix_web.wasm` (`--update` replaces the checked-in binary only after two fresh builds agree). |
| [`test-browser.py`](test-browser.py) & [`browser-test.mjs`](browser-test.mjs) | Launches a temporary loopback `fubixd` and runs headless Chromium E2E tests (Web Worker, IndexedDB fencing, CSP/Trusted Types, binary attachments, Drop flows). |
| [`package-extensions.py`](package-extensions.py) | Builds `fubix-firefox.zip` and `fubix-chrome.zip` from a staged release directory. |
| [`verify-extension.py`](verify-extension.py) | Verifies packaged extension manifests, CSP, and asset parity. |

## Formal & Behavioral Verification

| Script | Purpose |
|---|---|
| [`verify-executable-model.sh`](verify-executable-model.sh) | Runs all Python executable state-machine models and compares against [`docs/security-review/model-output/`](../docs/security-review/model-output/). |
| [`verify-tla-model.sh`](verify-tla-model.sh) | Runs checksum-pinned TLC 1.7.4 over [`formal/FubixV10.tla`](../formal/FubixV10.tla). |
| [`verify-proverif-model.sh`](verify-proverif-model.sh) | Runs checksum-pinned ProVerif 2.05 over [`formal/fubix-v10-auth.pv`](../formal/fubix-v10-auth.pv). |
| [`test-cli-compaction.py`](test-cli-compaction.py) | End-to-end CLI history compaction regression test. |
| [`adversarial_tests/`](adversarial_tests/) | Targeted adversarial model tests (e.g. terminal purge cleanup isolation). |

## Release Engineering & Supply Chain

| Script | Purpose |
|---|---|
| [`export-source.sh`](export-source.sh) | Cleanly exports allowlisted committed `HEAD` source (`--zip` produces `source.zip` with CRC validation and prohibited-file checks). |
| [`test-source-export.py`](test-source-export.py) | Regression tests for `export-source.sh` (rejects dirty trees, `.DS_Store`, `__MACOSX`, `.redb`, case collisions). |
| [`reproducible-build.sh`](reproducible-build.sh) | Deterministic release build producing binaries, manifest, and assets under a target directory. |
| [`stage-release.sh`](stage-release.sh) | Stages binaries, `web/`, `source.zip`, extensions, and SBOMs into a release bundle. |
| [`write-release-manifest.py`](write-release-manifest.py) | Writes canonical release `manifest-v2.json` binding commit, tree, workflow, toolchain, and asset digests. |
| [`sign-release.sh`](sign-release.sh) | Signs a release manifest with an offline Ed25519 operator key. |
| [`verify-release.py`](verify-release.py) & [`verify-trusted-release.py`](verify-trusted-release.py) | Offline M-of-N Ed25519 threshold verification with monotonic downgrade protection. |
| [`test-release-verification.py`](test-release-verification.py) | Offline release-policy and downgrade-protection regression suite. |
| [`release-sboms.py`](release-sboms.py) | Generates CycloneDX SBOMs for release artifacts. |
| [`normalize-macho.py`](normalize-macho.py) & [`test-macho-normalization.py`](test-macho-normalization.py) | Deterministic Mach-O normalization for macOS reproducible builds. |

## Operations

| Script | Purpose |
|---|---|
| [`measure-capacity.py`](measure-capacity.py) | Benchmarks p50/p95/p99 create, edit, open, and delete latency, RSS, and disk growth against a private `fubixd` instance on a target filesystem. |
