# Fubix latest-upload verification review

## Disposition

`fubix.zip` integrates the preceding terminal-cleanup remediation and adds a material cursor-lifecycle correction. The earlier objection that the patch was not integrated no longer applies. No additional collector-correctness defect was established in the inspected changes. This is a delta review and bounded verification, not a complete re-audit of unchanged protocol code or production certification.

One low-impact packaging failure remains in an ordinary extraction of this ZIP: 13 untracked `__MACOSX/` AppleDouble files prevent the clean-worktree export gate from passing. A copy excluding only that metadata passes the actual exporter. A separate low-impact documentation correction concerns the export validator's complexity claim.

No implementation files were changed during this review. The accompanying source archive is the repository export of the uploaded commit, not a new remediation revision.

## 1. Identity and comparison

| Property | Independently measured result |
|---|---|
| Uploaded ZIP SHA-256 | `b06c966cad27ef21bb728a2ac91985bf97808c2b6bab213d425fb826641fb25c` |
| Uploaded HEAD | `f100aa127682199e7fdd9df5d1860ff7dfe008e9` |
| Uploaded Git tree | `751c5fc5a3de26c7cf722b9305616bbbe1e47c5d` |
| Implementation revision identified by supplied evidence | `ddd154dcf764932d9b2bf10f5c8b009f02f3b815` |
| Tracked files checked against HEAD | 375/375 byte-identical |
| Declared implementation/evidence hashes | 31/31 match |
| Retained original review inputs | 4/4 match their earlier attached bytes |
| Actual source export | 374/374 files match HEAD |
| Deliberately excluded tracked top-level file | `fubixd.toml`, outside the exporter's allowlist |

The final commit changes only three documentation/evidence files relative to the implementation revision. Consequently, the manifest identifies the implementation actually present in this upload, rather than a different source snapshot.

Relative to `Archive(2).zip`, excluding `.git/` and ZIP-generated metadata, there are 361 common files: 346 unchanged and 15 changed. Fourteen files are added, and all eight `fubix-data/shard-*.redb` files are removed. The new collector implementation is not claimed to be byte-identical to the earlier six-file patch; its additional source changes and tests are intentional and visible in Git.

Git object checking returns success. Dangling objects are reported, but no missing or corrupt object is reported. The uploaded working-tree bytes match all tracked HEAD files; its only untracked path is `__MACOSX/`.

## 2. Collector remediation review

### 2.1 Per-record corruption is reported after independent cleanup commits

At `crates/fubix-store/src/engine.rs:4913-4924`, the expiry selector handles `StoreError::Corrupt` from the per-operation eligibility predicate by recording a deferred fault, retaining that row, and continuing its bounded scan. Other error variants propagate and remain transaction-fatal.

The eligibility predicate at `engine.rs:4839-4878` still distinguishes validated terminal operations from active operations, missing local evidence, undecodable records, and evidence that does not match its indexed operation and expiry. The patch does not reinterpret malformed or absent evidence as cleanup authority.

The collected fault count enters `CollectReport`; `store.rs:642-660` retains the fault after the shard call succeeds, continues later shards and fence processing, and only returns the deferred error at `store.rs:716-719`. The writer transaction boundary remains `shard.rs:751-785`: fatal errors abort; replies from successful jobs are sent only after commit. This addresses the originally identified logical-record rollback path, not all possible storage or I/O failures.

### 2.2 Exclusive cursor boundaries survive deletion of their former row

The new implementation goes beyond the earlier supplied patch. A purge-expiry cursor is an exclusive key boundary, not a foreign key to a row that must still exist. Deleting the last scanned terminal row must not clear that boundary and repeatedly restart from an earlier blocked prefix.

The removal of the post-cleanup reset at `engine.rs:5318-5319`, and the matching change in consistency checking/repair at `engine.rs:5659-5660`, preserve that distinction. The range scan only uses a previous boundary when it precedes the horizon, skips the boundary key itself, advances under an exhausted budget, and wraps after a completed scan. An arbitrary future boundary is not deletion authority and does not make a future-dated row eligible.

### 2.3 Regression coverage is materially stronger

The native fixture `poisoned_cleanup_cursor_commits_and_wraps_across_all_schedules` at `engine.rs:7420-7436` enumerates `4! × 4 × 2 = 192` schedules. Its helper covers malformed operation bytes, malformed or mismatched terminal evidence, missing evidence, and valid terminal evidence; budgets 1–4; strict expiry at 100 s versus collection at 101 s; zero-budget preservation; explicit transaction abort and reopen; committed cursor movement; and wrap.

Additional native fixtures cover deletion of the boundary row followed by consistency repair, insertion behind a saved boundary, a future boundary, a real redb table-open error, and committed cleanup on both the affected shard and a later shard. The table-open fixture verifies error categorization and transaction rollback. It is not a disk-failure or sudden-power-loss test.

These fixtures were inspected here. Their native execution is supported by the supplied transcript, not independently repeated in this environment. The separate 96-schedule Python model and the complete checked Python-model suite were independently executed here and passed.

## 3. Verification performed in this review

| Gate | Result |
|---|---|
| Read every ZIP member with CRC validation | PASS |
| Git object integrity | PASS, with dangling objects reported |
| All tracked bytes versus HEAD | PASS, 375 files |
| Declared file hashes and original-input preservation | PASS, 31 + 4 checks |
| `git diff --check` across the supplied changes | PASS |
| Executable model suite versus committed outputs | PASS |
| Terminal-cleanup adversarial model | PASS, 96 schedules |
| Source-export fixture suite | PASS, 12/12 |
| Release-verifier fixture suite | PASS, 8/8 |
| Mach-O normalizer tests | 1 passed; 1 macOS-only integration test skipped |
| Python syntax checks | PASS, 29 sources |
| Shell syntax checks | PASS |
| JavaScript syntax checks | PASS |
| Checked-in WASM validation and import inspection | PASS |
| Actual exporter on an untouched ZIP extraction | FAIL CLOSED, exit 2; untracked `__MACOSX/` |
| Actual exporter after excluding only ZIP metadata | PASS |
| Completed source TAR/XZ readback and file hashes | PASS, 374 files |

A first multi-command check invocation exceeded its enclosing tool timeout before a release-test result was recorded. The release tests were rerun to completion; only the completed run is counted. The transcript preserves this distinction.

### 3.1 Supplied native and build evidence

The supplied `docs/security-review/fubix-archive2-remediation-verification.txt` contains explicit commands, results, and exit markers, rather than just a count of Rust test attributes. Its locked-workspace result lines sum to:

`27 + 57 + 39 + 283 + 0 + 25 + 0 + 12 + 36 + 28 + 23 = 530` passing tests.

The supplied record also reports formatting, Clippy, rustdoc, two specifically named Miri tests, browser execution, TLC and ProVerif checks, canonical WASM comparison, and a complete two-build release comparison. Its header expressly limits Miri coverage and identifies the native platform as macOS/aarch64. Only the final full-workspace run is represented as covering the final implementation; the earlier Miri run and subsequent boundary-specific run are distinguished by the record itself.

This review checks that the declared revision, current file hashes, retained evidence, and included WASM are mutually consistent. It does not independently authenticate the execution environment or re-run those native/build claims. A text log and matching file hashes are not independent build attestation.

Locally, Rust/Cargo/rustfmt/Clippy/rustup, Docker, OCaml and Apple codesign are unavailable. Chromium and Java are present, but browser end-to-end execution was not attempted without a buildable native server, and TLC was not rerun. No local native Rust, Miri, source-to-WASM, ProVerif, macOS signing, or reproducible-release pass is claimed.

### 3.2 WASM identity

The included browser engine is 1,603,145 bytes, SHA-256:

`88a22a908d8dbd9e5dba10855d123cd9460afe5539f30353daccee08e75d67c3`

It matches the supplied two-build correspondence record. Node validates the module and finds exactly one function import, `fubix::host_random`, and 37 exports. This confirms the included bytes and module/import shape, not source-to-binary equivalence independently of the supplied rebuild record.

## 4. Residual observations and bounded scope

### FZ-01 — ZIP metadata blocks an otherwise clean checkout export [low; packaging]

The ZIP contains 13 AppleDouble metadata files totaling 4,860 bytes under `__MACOSX/`. They are not tracked or ignored. `scripts/export-source.sh:56-60` intentionally rejects any untracked working-tree file, so the untouched extraction fails with `source export requires a clean, committed source tree`.

A separate copy excluding exactly this metadata has an empty Git status and exports successfully. There is no need to weaken the clean-source gate or change collector code. The included clean source export was produced using that verified path. This is not a failure of the logged clean-checkout export: the extra metadata was introduced into the delivered ZIP, outside the tracked source.

The former case-collision is independently closed. At the base commit the uppercase and lowercase review-document blobs were identical: 20,128 bytes with SHA-256 `2ae0e6952bbe2941b805bcc1f1dcea4b51df9852e25de469885a4c80f5cf1a66`. Only the uppercase path remains tracked. The eight operational databases from the previous ZIP are also absent.

### FZ-02 — Export-validation complexity is depth-dependent [low; documentation]

The new ledger describes the path validator as expected `O(L)` time and space, where `L` is total path-component data. At `scripts/export-source.sh:49-54`, it instead constructs, normalizes, and stores every complete prefix of each path. With maximum depth `D`, a general upper bound is expected `O(LD)` time and `O(LD)` stored string data; it reduces to `O(L)` under a fixed-depth assumption.

For one path of `d` one-character components, the constructed prefix lengths are `1, 3, 5, ..., 2d−1`, totaling `d²` characters. This falsifies an unconditional linear bound. It is an asymptotic accounting correction, not a demonstrated service denial-of-service defect, and does not affect this upload's successful cleaned export.

### Existing protocol boundaries remain open

The uploaded `wire.rs:86` still sets `NEW_RETAINED_DROP_PURGE_ALLOWED = false`. The atomic retained-history compaction transition required by the handover has not been implemented by this change. No conclusion about that feature's availability should be inferred from passing terminal-cleanup tests.

`wire.rs:988-990` still describes `DestructiveReceipt` as request-bound and explicitly not a server-signed third-party erasure attestation. Cleanup isolation is assessed within that same-service trust boundary. A strict requirement for independently verified signed inter-node receipts remains a different, unresolved protocol requirement.

The startup repair/check path already exists at `shard.rs:291-297` and still runs repair followed by consistency validation when enabled. It should not be reported as wholly absent merely because the older handover described it as missing. This review did not re-prove every unchanged destructive-state repair rule.

On a pass that commits cleanup but returns deferred corruption, the caller still receives `Err` rather than a report containing the successful counters. That pre-existing observability trade-off is not a new loss of committed progress. Liveness remains conditional on retries and successful transaction commits; this patch does not turn persistent storage failure into guaranteed progress.

## 5. Assumption register and falsification probes

| ID | Assumption and dependent conclusion | Probe / result |
|---|---|---|
| A1 | The uploaded ZIP is the intended new revision. Revision-specific comparison and disposition depend on it. | ZIP digest, Git HEAD/tree, and all 375 tracked files measured. |
| A2 | The supplied manifest accurately names the implementation whose tests it records. Evidence-to-source binding depends on it. | All 31 hashes match; the three later changes are documentation only. Log authenticity and remote execution were not independently authenticated. |
| A3 | Independent valid operations may commit while a malformed operation remains fail-closed. Cleanup-isolation interpretation depends on it. | Source preserves bad rows and all non-corruption error propagation; native fixtures express abort/commit ordering. A policy requiring every logical fault to abort all shard work would require different transaction partitioning. |
| A4 | The collector retries, storage commits succeed, and the finite test horizon is eventually reached. Eventual progress depends on it. | Python model rerun; native bounded schedules and cursor tests inspected. Infinite workload insertion or permanent I/O failure is outside the proven finite schedules. |
| A5 | ZIP AppleDouble files are packaging metadata, not implementation inputs. Clean-export equivalence depends on it. | Remove only `__MACOSX/` in a disposable copy; Git becomes clean and all 374 exported files equal HEAD. |
| A6 | The completion receipt is trusted as same-service state, not an independently signed external attestation. Scope of Step 1 closure depends on it. | The type's own contract is inspected; strict signed-receipt semantics remain unimplemented. |

## 6. Algorithmic bounds

For `N` purge-expiry entries, budget `B`, per-record validation time `V`, and temporary validation storage `M`, selection has a balanced-tree model bound of `O(log N + B(log N + V))` time and `O(B + M)` temporary space. The selected expiry keys alone contain at most `60B` payload bytes, excluding vector allocation overhead. The logical-corruption counter is constant-size; no constant bound on arbitrary corrupt-record decoding is assumed.

Reclaiming `D_p` disposition keys for a selected operation retains the existing `O(D_p log N)` table-operation estimate and `O(D_p)` key buffering. The pass-count statement for the fixed four-row regression is `ceil(4/B) + 1` for positive `B`, not a wall-clock deadline or an unconditional concurrent-workload fairness theorem. Zero budget preserves the cleanup cursor. The export-path bound is corrected separately in FZ-02.

## 7. Provenance and artifacts

Primary sources are the current uploaded archive, the prior attached archive and corrected source export, the four earlier retained review artifacts, and the code and execution record embedded in the current upload. No outside code or externally sourced protocol fact was added. No source code was copied into a new implementation.

Repository metadata declares `AGPL-3.0-or-later`. The source archive retains the uploaded sources; this review makes no new licensing assertion about third-party assets. Local executable checks used CPython 3.13.5, Node.js 22.16.0, and the installed Git/shell tooling; exact availability and command outputs are recorded in the transcript.

Delivered files:

- `fubix-latest-review.md`: this review.
- `fubix-latest-verification.txt`: independently executed checks and their outputs.
- `fubix-latest-comparison.json`: archive delta and source-file digests.
- `fubix-latest-identity.json`: all declared/evidence hash checks and exported-file identities.
- `fubix-latest-source-evidence.txt`: line-numbered primary-source excerpts.
- `fubix-f100aa1-source.tar.xz`: 374-file clean committed-source export; no implementation modifications.
- `fubix-latest-review-SHA256SUMS`: hashes of these review artifacts.

The earlier integration objection is closed for this uploaded revision. The broader experimental/production status is not changed by this review.
