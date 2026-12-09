# Fubix Archive(2).zip — revision and remediation verification

## Conclusion

The uploaded ZIP does not incorporate the preceding Step 1 remediation. It contains the same implementation as the original `archive.tar.xz`, at Git commit `c2c16e53937e0cea3345ea0857f25c30449b8bb8`. This is a comparison of the actual file bytes, not an inference from the commit name.

All **361 non-Git files common to the two input archives are byte-identical**. The comparison found **zero modified common files**. The ZIP adds eight `fubix-data/*.redb` files and omits one tracked review document. All **148 files** in `crates/`, `scripts/`, `formal/`, `web/`, `.cargo/`, and the three root build manifests (`Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`) are identical.

No uploaded repository source was changed. The previous patch was applied only to a disposable verification copy; every one of its six resulting files matched the previous remediation manifest exactly. No new patch, source commit, signed receipt protocol, or atomic retained-purge transition is claimed here.

## 1. Artifact identity

| Artifact | SHA-256 |
|---|---|
| Uploaded `Archive(2).zip` | `a4376fe1c2fe44dc30c68819589cd6cf5cecd4c87f653dbc2d9f45d7ca17655b` |
| Original `archive.tar.xz` | `22148a91dfa1b6aff8ec4e162bb453ba51ceea29f985d9a23dfe146457f05175` |
| Previously remediated repository | `8a2d34898d2824a5ee960a994ac363c845f23b75eb76a02481fc1ecc059f1ab6` |
| Previous cleanup-isolation patch | `d3e62fa9c68c6dbcfc4b9f1d641b80ca89069f0eab06ad978f6e1b72a79cadd8` |

The ZIP has 1678 entries and 42,210,781 uncompressed bytes. All archive members passed CRC checking. Input extraction rejected absolute paths, parent traversal, duplicate member names, and archive symlinks; none was encountered.

Git object integrity checking completed successfully. The extracted worktree is **not clean**: it is missing `docs/fubix-v10-postremediation-security-review.md`. Consequently, the actual `scripts/export-source.sh` invocation against this uploaded tree returns exit status 2 with `source export requires a clean, committed source tree`.

## 2. Previous remediation integration status

`original` means the uploaded SHA-256 equals the manifest's pre-patch SHA-256, not its patched SHA-256.

| Path | Uploaded status |
|---|---|
| `crates/fubix-store/src/engine.rs` | original |
| `crates/fubix-store/src/store.rs` | original |
| `docs/FUBIX-v10.1-ADDRESSED-2-SECURITY-DISPOSITION.md` | original |
| `docs/security-review/model-output/terminal_purge_cleanup_isolation_adversarial_model.txt` | missing |
| `scripts/adversarial_tests/test_terminal_purge_decoupling.py` | missing |
| `scripts/verify-executable-model.sh` | original |

Forward `git apply --check` succeeds. Reverse `git apply --reverse --check` fails, as expected for an unapplied patch. Actual application in a disposable copy reproduced all six patched SHA-256 values. The previous corrected source archive was also re-read, and these six files independently matched the manifest.

## 3. Confirmed source-level residual

The poisoned-row transaction-isolation defect remains in the uploaded source:

- `crates/fubix-store/src/engine.rs:4826–4865`: cleanup eligibility validates the operation/evidence and can return `StoreError::Corrupt`.
- `crates/fubix-store/src/engine.rs:4897–4913`: `purge_cleanup_ready(txn, &key)?` propagates that error before the bounded scan's cursor state is persisted.
- `crates/fubix-store/src/engine.rs:5271–5272`: collection propagates the selection error.
- `crates/fubix-store/src/shard.rs:751–762`: an engine error causes the shared write transaction to abort.

Therefore, under the stated logical-corruption precondition, independent cleanup in that **same shard transaction** is not committed, and the scan cursor cannot commit advancement past the offending row. This is a storage robustness/cleanup-isolation defect. This review does not establish a remote method for creating such corruption.

The scope must not be overstated: `crates/fubix-store/src/store.rs:642–650` catches a failed shard collection and continues to later shards. This is not evidence that the old coarse global `PURGE_PENDING` gate has returned or that every other shard necessarily stops collecting.

The existing terminal-cleanup coupling model represents terminal/nonterminal state and local evidence, but not the poisoned-row rollback path. Its successful execution does not cover the missing regression. The previous patch's separate model covered 96 cursor/budget schedules when rerun against the disposable patched copy.

## 4. Current source versus the older handover

The source already has per-operation terminal evidence (`engine.rs:4835–4865`) and destructive-state checking through `check_purge_state` (`engine.rs:5409`, called at `5792`). Startup calls repair, checks consistency again, and commits only if that check accepts (`shard.rs:288–299`). Derived work/index and cursor repairs are present (`engine.rs:5662–5697`). Those mechanisms must not be described as wholly absent just because the older handover proposes adding them. Their complete correctness was not re-audited in this intake check.

New retained-Drop purge remains disabled by `NEW_RETAINED_DROP_PURGE_ALLOWED = false` (`crates/fubix-proto/src/wire.rs:86`). The receipt documentation explicitly describes a request-bound `DestructiveReceipt`, not a server-signed third-party erasure attestation (`wire.rs:983–992`). Neither point changed between the two submissions.

## 5. Verification actually performed

| Check | Result and scope |
|---|---|
| ZIP CRC/integrity | PASS for all members |
| Complete common non-Git file comparison | PASS: 361/361 identical |
| Implementation/build/script/model/web comparison | PASS: 148/148 identical |
| Git object integrity | PASS |
| Git whitespace diff check | PASS; does not imply a clean worktree |
| Forward patch applicability | PASS |
| Reverse patch applicability | Rejected, confirming the patch is not present |
| Actual patch application and reproduction | PASS: six exact manifest hashes, disposable copy only |
| Uploaded-tree executable model suite | PASS; outputs match committed evidence |
| Source-export regression tests | PASS: 4/4 fixture tests |
| Release-verifier regression tests | PASS: 8/8 fixture tests |
| JavaScript parse checks | PASS for `web/app.js` and `web/storage.js` |
| Actual source export of uploaded tree | BLOCKED by missing tracked document; exit 2 |
| Prior patched poisoned-row model | PASS: 96 schedules |
| Prior patched integrated executable model suite | PASS |
| Previously corrected archive file hashes | PASS for all six remediation files |

Fixture tests passing does not mean the supplied worktree itself passes the export gate. JavaScript parsing is not browser execution. Python models are not Rust tests or proofs of the native implementation.

`cargo`, `rustc`, `rustfmt`, `clippy-driver`, and `wasm-tools` were not available on PATH; standard Rust installation locations checked during intake also contained no toolchain. Native compilation, Rust tests, formatting, Clippy, Miri, browser E2E, and deterministic source-to-WASM rebuilding were **not performed**. Their status is **unknown**. No inference of WASM/source correspondence is made from the unchanged WASM bytes.

## 6. Assumption register and falsification probes

| Assumption | Dependent conclusion | Falsification probe / result |
|---|---|---|
| The original attached TAR is the intended comparison base. | No source changes since the original submission. | Compare every common file's bytes and the implementation path sets; passed. A different intended base requires a different comparison. |
| The prior manifest correctly identifies the preceding patch output. | The six remediation files are not integrated and are exactly reproducible. | Compare actual uploaded, freshly patched, and previously packaged file hashes; all agree with their expected original/patched state. |
| A malformed due record can be encountered during collection. | The same-shard rollback path is relevant. | Source tracing and the previous abstract model establish conditional behavior; native fault-injection was not executed. No claim is made that this database currently contains such corruption. |
| The ZIP is being supplied as source, not intentionally as a data-inclusive operational backup. | Including runtime databases is a packaging concern. | Explicit backup intent would change that interpretation, not the observed presence of the files. Their logical contents and sensitivity were not inspected. |

## 7. Bounded additional observations

**High impact — missing integration.** The immediately actionable issue is the absent source remediation, not a newly discovered protocol redesign. Use the already-produced corrected source tree or apply the already-produced patch; its byte-for-byte compatibility has been verified here. Native release gates remain outstanding.

**Medium impact — runtime state included in the ZIP.** Eight shard database files, totaling 2,482,176 bytes, are present under `fubix-data/`. They were not present in the original TAR and are excluded by the repository's source exporter. Database filenames and bytes do not establish that plaintext, secrets, or personal data are present; the contents were not opened as databases.

**Low impact — case-colliding tracked documentation.** Git tracks both `docs/FUBIX-v10-POSTREMEDIATION-SECURITY-REVIEW.md` and `docs/fubix-v10-postremediation-security-review.md`; the ZIP contains only the former. A case-insensitive checkout/archive path is one possible explanation, but the cause is unknown. The missing path is verified, and it is sufficient to block the current source-export gate.

## 8. Provenance and scope boundary

Primary evidence is the attached ZIP, original TAR, prior remediation patch/manifest, and prior corrected archive, with hashes above. Precise source locations are reproduced in `fubix-archive2-source-evidence.txt`. `fubix-archive2-comparison.json` contains the complete non-Git per-file comparison, prior-patch status, package inventories, and command exit statuses. `fubix-archive2-verification.txt` contains the completed verification run's exact commands and combined stdout/stderr.

No external sources, copied code, or new implementation dependencies were used. Repository license metadata remains `AGPL-3.0-or-later`. Review activity did not alter repository source or database files.

This is a source-identity/integration review with targeted control-flow verification, not a renewed exhaustive security audit or production approval.
