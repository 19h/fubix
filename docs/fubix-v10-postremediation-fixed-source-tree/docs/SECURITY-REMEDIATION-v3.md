# Security review remediation — protocol v3

This is the disposition record for
[`fubix-v2-security-review.md`](fubix-v2-security-review.md). “Implemented” means
the local source and tests contain the named control; it does not mean the result
has received an independent audit.

## Critical and high findings

| Finding | Disposition in v3 | Primary evidence |
|---|---|---|
| C-01 fixed AEAD nonce | Implemented: explicit v3 envelope, fresh serialized nonce, key commitment, hard legacy rejection | AEAD uniqueness, bit-flip, replay-generation, and legacy-version tests |
| C-02 monolithic opaque Head rights | Implemented by topology: independently authenticated generation/selection/visibility/epoch/expiry/Grant/witness/immutable cells; the store derives the manifest from actual ciphertext and permits only generation plus the named semantic-cell delta | independent-cell, two-cell forgery, operation-label, and rights regressions |
| C-03 rollback/witness non-functional | Implemented in clients: prior checkpoint is loaded before `Drop::open_checked`; complete Head digest and Grant hash are pinned. Witness receipts bind the Head and verify inclusion/signature/consistency | rollback integration test and Merkle proof suite |
| C-04 stale child ACL purge | Implemented: immutable children carry no replicated ACL, only `control_anchor`; every destructive request is authorized against the current exact Head generation | stale-authority and foreign-target store tests |
| H-01 Read Link retains root | Implemented: Read Links carry explicit scoped epoch keys and no content root | scoped capability test |
| H-02 losing concurrent revision orphaned | Implemented: preserve the exact immutable hash, refresh, union, and retry durable CAS | racing-client test asserts both original hashes remain reachable |
| H-03 replacement ACL unsigned | Implemented: signed canonical authority-set hash and fetch-time reconciliation | substitution regression |
| H-04 missing history accepted | Implemented: referenced absence and traversal exhaustion are hard integrity errors | client history paths and tests |
| H-05 attestations informational | Implemented: audit signatures and keyed group tags are acceptance criteria for revisions and visibility events | attribution and group-tag tests |
| H-06 child ACL clustering | Full ACL replication removed. The replacement anchor still reveals within-Drop membership; all documentation now states this tradeoff | store record shape and server/README disclosure |
| H-07 catalog expiry gap | Implemented: catalog slots live for maximum Drop lifetime plus one epoch; exhaustive creation-offset test | `one_extra_epoch_covers_every_drop_creation_offset` |
| H-08 Shelf metadata/dirty loss | Implemented: record preserves annotations/creation epoch and sealed exports retain exact dirty-slot work | Shelf reopen/export regression |
| H-09 partial recovery reported as success | Implemented: failed probes are retained and completeness is required | `RecoveryReport::into_complete` |
| H-10 unauthenticated Shamir shares | Implemented: split ID, threshold, total, and root commitment; mixed/insufficient shares reject | recovery share suite |
| H-11 Edit share returns Control | Removed: direct sharing exposes only Read or Control; Editor authority uses countersigned Grants | CLI tier tests and command tree |
| H-12 browser stores plaintext root | Implemented: only sealed Shelf state persists; legacy plaintext v2 key is removed | browser storage code and Shelf sealing tests |
| H-13 signed-native claim unsupported | Corrected: CLI reports `NativeUnverified`; UI/docs require independently verified provenance | status tests and user-facing copy |
| H-14 schema-only Shelf/nested delegation | Unsupported Shelf target variants removed; nested Drop delegation has parent-bound offer, countersign, install, depth, signer, expiry, and revocation checks. The server-visible authority graph independently enforces attenuation and ancestor revocation | nested client-flow, amplification, subtree-revocation, and Grant-chain tests |
| H-15 256-target purge cap | Implemented: signed durable multi-part manifests, complete target-set hash, final marker, retry tombstones, and abandoned-progress GC | >256-history integration test |

## Medium findings

| Finding | Disposition in v3 |
|---|---|
| M-01 repair reopens locator | Repair buries corrupt metadata under the original maximum boundary; tested. |
| M-02 clear/header mismatch | Create/CAS cross-check kind, mutability, generation discriminator, epoch, signed metadata, and Head-manifest presence. |
| M-03 plaintext CLI root default | Passphrase wrapping is the default; plaintext requires `--unsafe-plaintext`. |
| M-04 blind tokens incomplete | Unsupported token wire/storage/dependency paths removed; only proof of work is claimed. |
| M-05 anonymity placeholders | Unused deployment-posture flags removed; docs explicitly list missing external components. |
| M-06 overstated documentation | README, implementation map, status text, crate descriptions, protocol labels, and browser copy were corrected. |
| M-07 contradictory recovery wording | Recovery is described as Recovery-Key-only, with no server-mediated reset. |
| M-08 supply-chain unknown | Lockfile plus `deny.toml` enforce advisory/license/source/wildcard policy. The SHA-pinned CI workflow generates per-artifact CycloneDX JSON and GitHub/Sigstore SBOM attestations on push; local audit/build results are recorded below. Independent release-channel verification remains required. |

## Residual requirements

The code cannot establish the honesty of its host, infrastructure, or release
channel. Before real-secret use, commission an independent v3 audit and supply:

- independently reproducible native artifacts and verified updates;
- retention and external verification of CI-published SBOM attestations;
- source-to-WASM reproducibility evidence;
- an independently operated witness and pin distribution if clean-device rollback
  detection is claimed;
- actual onion/OHTTP/operator separation if source anonymity is claimed;
- an audited logging, backup, retention, takedown, and incident-response posture.

## Completed-tree verification

These commands were rerun on 2026-08-28 after the final source changes:

| Check | Result |
|---|---|
| Minimum supported compiler | Rust 1.90.0 installed and used explicitly |
| `cargo +1.90.0 test --locked --workspace` | 420 passed; 0 failed; 0 ignored |
| `cargo +1.90.0 clippy --locked --workspace --all-targets --all-features -- -D warnings` | Passed |
| `RUSTUP_TOOLCHAIN=1.90.0 ./scripts/build-web.sh --locked` | Passed; 927,534-byte WASM; sole host import `fubix::host_random` |
| Release native/workspace build | Passed with the locked dependency graph |
| Real Chromium release-service test | Passed create, read-back, capability open, immediate fragment scrubbing, Trusted Types/CSP, and zero console errors |
| `cargo audit --deny warnings` | 291 locked dependencies scanned; no advisory denied the build |
| `cargo deny --locked check` | Advisories, bans, licenses, and sources passed; only reported the duplicate transitive versions configured as warnings |
| CycloneDX 1.5 generation probe | Passed; native-client SBOM contained 204 components |

No GitHub-hosted attestation was fabricated locally. The committed workflow is
configured to produce attestations only in the push context where GitHub can
issue the required short-lived identity; published attestations must still be
retained and independently verified.
