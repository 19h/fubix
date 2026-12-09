# Protocol v10 review dispositions

The supplied v9 review artifacts are retained unchanged. Protocol v10 is an
incompatible remediation boundary.

| Finding | Disposition |
|---|---|
| F9-01 | Closed: durable-profile preflight; exact canonical signed-request/successor journal before CAS; atomic local anchor after CAS; catalog and post-publish persistence before success; browser host acknowledgements. |
| F9-02 | Closed: recovered checkpoints remain candidates; existing anchors and capabilities are retained; all anchors require exact authenticated ancestry before promotion. |
| F9-03 | Closed as an assurance claim: same-service recovery is always labelled `unanchored; freshness unknown`; witness/quorum classifications require independent evidence. |
| F9-04 | Closed: descriptor authority set, deterministic non-downgrading union, local annotation policy, hard equal-generation fork errors. |
| F9-05 | Closed: epoch derives from immutable creation boundary; recovery detects, removes, and republishes legacy duplicate locations. |
| F9-06 | Closed: native and browser Grant install; native parent-token nested offer/install; exposed delegation depth and quotas. Shelf/account stewardship is explicitly outside Drop-Grant scope. |
| F9-07 | Closed: signed fair per-Grant/class quotas, nested-quota attenuation and shared subtree budgets, controller reserves, no-op coalescing, revoked-subtree compaction, expired failed-CAS child reclamation. |
| F9-08 | Closed as an assurance claim: UI and protocol state the honest-store clock limitation and make no cryptographic real-time claim. |
| F9-09 | Closed: prune on every catalog write, live-boundary retention, short empty tombstones, durable published removal. |
| F9-10 | Superseded by the v10.1 addressed review: new retained-Drop Purge is fail-closed. Snapshot cutover, exact destructive intent, freeze, and post-operation openability still require one future typed transaction. |
| F9-11 | Closed: releases use the allowlisted clean committed `git archive` export; operational databases are prohibited. |
| F9-12 | Closed: recovery-share output describes the fail-closed threshold, set, index, and key-commitment checks. |

## Disposition of the supplied v10 review

The supplied review evidence is retained unchanged. Its proposed patch and
modified-path archive contain no source changes, and its Rust logs record that
`cargo` was unavailable; closure therefore rests on the independently
implemented source changes and locally executed regressions below.

| Finding | Disposition |
|---|---|
| F10-01 | Closed: the journal stores the complete canonical signed CAS request before send. Recovery validates its signature and all request/predecessor/successor bindings and replays those identical bytes only when the authenticated service state is the exact predecessor. Exact successor and descendant states finalize without reconstruction or replay; unavailable, malformed, corrupt, and forked states preserve the journal. |
| F10-02 | Closed: successor anchoring is idempotent. An already anchored exact successor or newer proven descendant is preserved, the mutation phase can advance again safely, and an anchored-predecessor contradiction fails closed. |
| F10-03 | Closed: equality-only untrusted `Shelf::record` remains strict. Forward advancement uses `AuthenticatedObservation`, an opaque value carrying the exact authorization-manifest lineage produced during authenticated open. CLI, browser, and recovery paths use that API. |
| F10-04 | Fail-closed in v10.1: the snapshot-first sequence did not make cutover and destructive intent one crash-atomic transaction. Every supported initiation boundary now rejects new retained-Drop Purge before side effects; whole-Drop Delete and existing-operation continuation remain supported. |

Residual limits remain explicit: same-service recovery is not independent
freshness evidence; transport ambiguity permits at-least-once delivery but the
full-command idempotency commitment makes repeated identical requests one
logical effect while retained; browser-origin compromise remains in scope; and
purge cannot erase reader copies, operator backups, or other replicas.

The later multi-batch purge review is dispositioned separately in
[`security-review/FUBIX-v10.1-PURGE-REMEDIATION-DISPOSITION.md`](security-review/FUBIX-v10.1-PURGE-REMEDIATION-DISPOSITION.md).

## Disposition of the supplied post-remediation review

The supplied manifest-authenticated evidence is retained unchanged. Its proposed
patch changes only the stale CI model selection, and its own source-correction
report marks the native implementation and regression-source corrections as
`FAIL`; those implementation findings were therefore closed independently.

| Finding | Disposition |
|---|---|
| F10R-01 | Closed: the response-driven journal deletion API was removed. Every post-send outcome, including apparent acceptance, preserves the exact request until an authenticated follow-up observation proves the successor/descendant and durable anchoring completes. Integration tests cover false acceptance and replace a successfully committed Head CAS response with every protocol rejection code. Automatic edit/rotation retry on an ambiguous `Conflict` was removed. |
| F10R-02 | Closed: the journal capability validates and replays only its signed request. `open_reconciling_mutation` opens and returns with the current caller capability; a Control journal replayed through a Read link remains exactly Read. |
| F10R-03 | Closed at the implemented browser boundary: WASM stages state and commits memory only after successful host acknowledgement. IndexedDB acknowledgement occurs only on transaction `complete`, with strict durability requested where supported. Prepare, Shelf, and clear failures retain the correct prior state. Browser-origin authenticity remains an explicit deployment limitation. |
| F10R-04 | Closed: CI executes the v10 executable and dedicated false-rejection models, checks their exact outputs, and uses v10 artifact labels throughout. The main TLA+ model now represents adversarial replies that cannot clear prepared evidence. |

The review's R10-01, R10-02, R10-04, and R10-05 remain deployment/protocol
limits rather than locally solvable implementation defects. R10-03 is partially
mitigated by transactional same-Shelf pending checks and the browser persistence
lease; a cross-process native lock spanning the full network sequence remains an
operator-visible requirement and is not claimed as complete.
