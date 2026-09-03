# FUBIX protocol v10.1 addressed-2 security disposition

The addressed-2 review bundle was treated as a fresh security delta against
commit `d9d809f8d73425baffbb33ab1b3731b19685a82d`. Every artifact named by its
completion manifest was hash-checked, both ZIP archives passed integrity
testing, and all six supplied executable-model outputs were reproduced before
source integration. The outer archive named by the reviewer was not present,
so its reported outer hash could not be independently rechecked.

The submitted tree was correctly rejected. The integrated correction closes
all nine numbered findings and the two source-addressable residual findings;
it also preserves the earlier fail-closed prohibition on initiating a new
retained-Drop Purge. Delete, exact terminal replay, and autonomous completion
of already-authorized operations remain available.

## Finding disposition

| Finding | Disposition |
|---|---|
| F10.1A2-01 | Collector errors are logged, delayed, and retried; they no longer terminate the task. |
| F10.1A2-02 | Object and child-permit expiry use persistent bounded cursors that rotate past frozen prefixes. |
| F10.1A2-03 | Destructive work is discovered through a dedicated bounded index rather than terminal-history scans. |
| F10.1A2-04 | Collector accounting is charged in target units and every operation advances by at most the remaining budget. |
| F10.1A2-05 | Destructive state has an explicit schema marker. Legacy 13-field rows fail before service start; safe 19-field rows migrate to the current 20-field terminal-sync shape. |
| F10.1A2-06 | A shard/operation/fence failure is deferred while unrelated bounded work is still attempted. |
| F10.1A2-07 | Server configuration rejects collection budgets outside `1..=4096`. |
| F10.1A2-08 | `repair_on_open` reaches each shard and executes the consistency repair before its writer starts. |
| F10.1A2-09 | Immediate retries require both remaining work and actual bounded progress; complete all-frozen sweeps return to the configured interval. |
| R10.1A2-01 | Closed: terminal receipts are idempotently replicated to participating target shards. Cleanup requires local exact evidence, while terminal fan-out remains recoverable in the durable work queue. No global pending-operation gate remains. |
| R10.1A2-02 | Closed: consistency checking covers destructive rows, work/synced state, expiry relations, dispositions, terminal evidence, and all persistent collector cursors, with safe derived-index repair. |
| R10.1A2-03 | Established locally, not independently: the pinned workspace compiles and passes its locked all-feature matrix, and the checked-in WASM was rebuilt from this source with only `fubix::host_random` imported. |

Two additional integration defects were found and corrected during executable
verification. The Drop action bar now disables Delete while a capability open
owns the browser writer, preventing a confirmation from being silently ignored.
The TLA runner now pins immutable stable release `v1.7.4`; upstream replaces the
asset behind its rolling `v1.8.0` prerelease tag, which had invalidated the
repository's recorded digest and made the CI gate fail closed.

## Verification boundary

The repository tests include binary regressions for frozen-prefix fairness,
all-frozen no-spin behavior, corrupt-operation rotation, bounded target work,
terminal-evidence cleanup isolation, v1 terminal-row migration, destructive
state repair, and startup repair propagation. The six addressed-2 finite models
are part of `scripts/verify-executable-model.sh`; the terminal-cleanup and schema
models were strengthened to match the implemented evidence and migration paths.
The real-browser workflow passes create, same-document open, fragment scrubbing,
writer fencing, and Delete without console errors. TLC 1.7.4 exhausts the
checked configuration with 12,336,121 generated states, 894,648 distinct states,
and depth 23; ProVerif 2.05 proves both checked correspondence queries. The
repository has no fuzz targets, and Miri is unavailable for its pinned Rust 1.90
toolchain, so neither is represented as locally executed evidence.

This is a source-and-local-verification disposition, not an independent
production approval. Hosted release identity, offline signatures, operator
retention/deletion policy, independent audit, and trust in distribution/origin
freshness remain deployment or release-process gates rather than properties
that repository code can establish.

The original findings and supplied candidate are retained verbatim in the
[`fubix-v10-1-addressed2-review-bundle`](fubix-v10-1-addressed2-review-bundle/)
directory for auditability.
