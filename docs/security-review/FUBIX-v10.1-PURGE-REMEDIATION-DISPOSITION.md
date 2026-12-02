# FUBIX v10.1 addressed purge-review disposition

Historical disposition. The 2026-09-06 extension is specified in
[atomic compaction and node receipts](../fubix-atomic-compaction-node-receipts.md).
That extension supersedes statements below that full-history compaction or signed
node evidence is unavailable; the original selective Purge guard remains active.

Date: 2026-09-02

Scope: historical `fubix-v10-1-addressed-review-bundle` (preserved outside the
trimmed production source tree and in pre-cleanup Git history). This disposition
describes the live source after integration and does not claim independent
production approval.

## Artifact intake

- The submitted `10-1-addressed.tar.xz` SHA-256 is
  `49f949583344cb028fe73bbb79c8ae04678dba4d75c13cae3bc11888c8b8070a`,
  matching the review metadata.
- Every entry in `fubix-v10-1-addressed-review-manifest.sha256` verifies.
- Both ZIP sidecar digests and both ZIP integrity tests verify.
- Generated `__pycache__`/`.pyc` material listed by the correction workspace is
  intentionally excluded from source integration.
- The supplied direct correction guarded only one library method and did not
  change the collector; closure therefore required independent source work.

## Finding disposition

| Finding | Disposition | Enforcement |
|---|---|---|
| F10.1A — cutover/intent linearization | Mitigated fail-closed; future protocol work remains | A shared protocol policy disables new retained-Drop Purge. Both Drop methods, Session preparation, CLI dispatch, RPC/Store authorization reject before local or remote side effects. |
| F10.1B — targeted semantic mismatch | Mitigated fail-closed; semantics remain undefined | No selective or compaction operation is exposed. A future revision must use distinct typed operations whose visible and physical effects agree. |
| F10.1C — global collector starvation | Remediated | A pending operation no longer returns from `Store::collect`. Ordinary bounded expiry continues on all shards; only purge-proof cleanup that cannot independently establish cross-shard terminal state is deferred, with `more_work` set. |
| F10.1D — incomplete creation-path guard | Remediated | Library, CLI, server RPC, and direct Store boundaries enforce the same policy. Browser/WASM exposes journal restoration but no creation API. Valid custom-client tests exercise RPC and Store bypass attempts. |

Exact terminal/idempotency replay is evaluated before the server creation gate,
and server-owned pending operations continue autonomously. Whole-Drop Delete
uses its distinct inventory-owned path and remains supported.

## Required future retained-purge protocol

A future operation must atomically bind predecessor Head/policy, authenticated
cutover, complete target inventory, operation identity, exact signed command,
freeze, cursor, receipt semantics, history floor, and clean-client openability
before either cutover selection or target removal. Selective revision removal,
full-history compaction, and whole-Drop deletion must be distinct types.

## Evidence boundary and residual limits

Checked Rust regressions and executable models test fail-before-side-effect,
custom-client bypass, Delete independence, frozen-anchor collection, and
already-durable continuation. They do not constitute an independent audit.
Clean-device freshness still needs an independent monotonic anchor; browser code
still trusts its origin; recipient plaintext cannot be revoked; and a malicious
operator cannot be forced to erase undisclosed replicas, backups, or logs.
