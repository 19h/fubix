# FUBIX v10.1 purge remediation disposition

Date: 2026-09-01

Scope: the separately supplied `fubix-v10-1-*` multi-batch purge review bundle.
This document does not replace or reinterpret the earlier 2DA transaction
review whose finding identifiers overlap. The supplied review artifacts remain
unaltered evidence inputs.

## Artifact intake

- The attachment was a 1,024-byte truncated whitespace-separated path list; its
  trailing `...modified-pa` fragment resolves to the separately supplied
  `docs/fubix-v10-1-modified-paths.txt`. No standalone `ths.txt` exists.
- `unzip -t docs/fubix-v10-1-modified-files.zip` passed.
- All 13 ZIP members matched the exact names, byte counts, and SHA-256 digests in
  `docs/fubix-v10-1-modified-paths.json`.
- The ZIP review explicitly reported that its automatic patch made no
  production-source changes. Findings were therefore reviewed against the live
  repository rather than treated as already remediated.

## Finding disposition

| Finding | Disposition | Implemented invariant |
|---|---|---|
| F10.1-01 | Remediated in source | The Head-shard transaction authenticates one complete plan, persists it, and sets the per-anchor mutation freeze before any target deletion. |
| F10.1-02 | Remediated in source | Only the begin command is authorized. Every later batch and cursor is derived from the durable operation; current mutable Grant/Head state is not consulted again. |
| F10.1-03 | Remediated in source | The durable record contains the canonical signed begin command, predecessor/policy commitments, authorizing authority summary and Grant commitment, full target inventory, cursor, counts, and terminal phase. `Store::collect` invokes autonomous resumption, so restart does not require the initiating process, capability, or Grant. |
| F10.1-04 | Remediated in source | Terminal receipts bind the authoritative inventory commitment and exact target, removed, and missing counts. Accounting must sum exactly before terminal state. |
| F10.1-05 | Remediated in repository tests and checked model; independent rerun still required | Rust tests cover every Head mutation class under freeze, malformed progress/manifests, expiry crossing, more than one internal batch, clean-device open, and a real database restart at the target-deletion/anchor-cursor cut. The checked model places every mutation class and a restart at every durable boundary; both supplied models also pass. |
| R10.1-01 | Open architectural residual | Clean-device freshness still depends on retained local or independently witnessed monotonic anchors. Purge does not manufacture an independent freshness oracle. |
| R10.1-02 | Open deployment residual | Browser integrity still trusts the serving origin. No source patch can prove an uncompromised deployment origin. |

## Corrected transaction

1. A controller commits a parentless authenticated current-state snapshot and
   verification floor. Purge-only authority is insufficient for this cutover.
2. The client journals and signs one canonical complete target plan.
3. In one Head-shard transaction the store verifies current authority,
   generation, manifest, plan ordering/hash/counts, and target membership; it
   then persists the canonical signed command, predecessor/policy commitments,
   authorizing authority/Grant commitment, entire inventory/progress record,
   and Head freeze.
4. The store slices that record into bounded internal batches. Each target shard
   atomically commits deletion or absence together with a durable per-target
   disposition.
5. The Head shard accepts only the exact next record-derived slice, removes its
   inventory accounting, advances the cursor, and accumulates checked counts.
6. At exact completion, Purge releases the Head freeze or Delete buries the Head
   and binds the terminal receipt into its tombstone.
7. An exact begin-command replay returns the durable terminal receipt. A
   periodic collector drives any nonterminal record after restart.

## Verification performed

```text
cargo test --workspace
  518 passed; 0 failed

cargo clippy --workspace --all-targets -- -D warnings
  passed

python3 docs/fubix-v10-1-purge-linearization-model.py
python3 docs/fubix-v10-1-purge-crash-resume-model.py
  passed all embedded assertions

./scripts/verify-executable-model.sh
  Protocol v10 executable model outputs match the checked evidence
```

The checked set includes `protocol_v10_purge_transaction_model.py`.

The Rust crash test rejects mutated durable authorization evidence, commits a
target deletion and its disposition, omits anchor progress to model process
loss, reloads the operation, recovers the same removed/missing result,
terminalizes exactly once, and replays the same receipt after the surviving
Head advances. The large-history test asserts that more than 256 targets are
carried by one signed command while the store processes more than one internal
batch.

## Evidence and claim boundary

This remediation provides active-store transaction safety and request-bound
terminal evidence. It does not prove erasure from replicas, backups, logs,
recipient devices, or other copies. The original review's independent-review
and isolated reproducible-build requirements remain release-process gates; this
implementation and its self-run tests are not independent approval.

The v10.1 request and receipt shapes intentionally reject legacy client-defined
chunk/finalizer journals. Deployment must be coordinated, and any pre-upgrade
pending destructive journal must be reconciled with its matching pre-upgrade
service before rollout. Silently converting a partially executed legacy plan
would recreate the reviewed ambiguity and is forbidden.
