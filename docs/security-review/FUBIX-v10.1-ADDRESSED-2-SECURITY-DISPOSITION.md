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
repository has no fuzz targets. Miri is unavailable for its pinned stable Rust
1.90 toolchain; the Archive(2) follow-up separately runs selected storage
regressions under the installed nightly Miri interpreter, as recorded below.

This is a source-and-local-verification disposition, not an independent
production approval. Hosted release identity, offline signatures, operator
retention/deletion policy, independent audit, and trust in distribution/origin
freshness remain deployment or release-process gates rather than properties
that repository code can establish.

The original findings and supplied candidate archive were preserved in the
external review bundle outside the trimmed production source tree (and in the
pre-cleanup repository history).

## Follow-up: poisoned expiry-row isolation

A subsequent source audit found that the coarse `PURGE_PENDING` cleanup gate was
already absent, but one narrower coupling remained. `selectable_expired_purge_batches`
propagated a per-row `StoreError::Corrupt` immediately. Because shard jobs execute
inside one redb write transaction, a malformed due operation or terminal-evidence
row therefore rolled back valid terminal cleanup selected for unrelated operations
in the same pass and also rolled back the persistent scan cursor.

The follow-up correction treats only per-record `StoreError::Corrupt` as a deferred
collector fault. The malformed row is retained fail-closed, the bounded cursor and
unrelated proven cleanup commit atomically, and `Store::collect` returns a generic
corruption error only after every shard has received its bounded cleanup opportunity.
Database/storage errors remain transaction-fatal. Regression coverage now includes
both an engine-level poisoned-prefix fixture and a facade-level test proving that
terminal evidence and dispositions are durably reclaimed before the corruption is
reported. The executable verification set also includes
`scripts/adversarial_tests/test_terminal_purge_decoupling.py`, which checks crash
cuts and 96 cursor/budget schedules.

Native integration adds 192 ordering/budget/evidence schedules with actual redb
abort, commit, database reopen, and cursor wrap boundaries. It also found and
removed a second source/model discrepancy: reclaiming the last examined expiry
row previously cleared the scan cursor. The purge expiry cursor is an exclusive
key boundary; collection and consistency repair now preserve it after its row is
removed. Separate tests cover repair, insertions behind the boundary, future
boundaries, storage errors, and continued cleanup on a later shard. The complete
requirement and evidence ledger is in
[`fubix-archive2-remediation.md`](fubix-archive2-remediation.md).
