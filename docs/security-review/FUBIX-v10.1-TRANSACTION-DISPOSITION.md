# FUBIX v10.1 transaction-review disposition

Historical disposition. The 2026-09-06 extension is specified in
[atomic compaction and node receipts](../fubix-atomic-compaction-node-receipts.md).
That extension supersedes statements below that full-history compaction or signed
node evidence is unavailable; the original selective Purge guard remains active.

This is the implementation disposition for the supplied 2DA review. It does
not rewrite the review or turn its rejection of the submitted archive into an
independent production approval. The reviewed evidence remains separate; this
document maps each finding to the corrected source and executable regression
boundary in the current workspace.

## Evidence intake

The two supplied ZIP sidecar digests match their archives, and the recorded
fixed/modified trees match their extracted contents. The corrected archive did
not modify production source: it added the review, static evidence, reference
pseudocode, and four executable models. Its own auto-patch status records no
applied source transformation and no Cargo execution.

The supplied review manifest has a provenance defect: eight model/output paths
use `fubix-v10-…` names that are absent from the archive. The four model hashes
instead match the present `formal/executable/protocol_v10_*.py` sources, and
running those supplied sources reproduces the absent output hashes. The
evidence is therefore authenticated by content, but the incorrect path labels
must not be represented as present files.

The supplied reference files were treated as review aids, not copied into the
production implementation. In particular, the browser sketch recursively
reacquires the same exclusive lock at the predecessor case; a non-reentrant Web
Lock can deadlock there. The concrete client performs replay inside one already
held command/tab transaction instead.

## Finding closure

| Finding | Disposition | Enforcement and regression boundary |
|---|---|---|
| F10.1-01 — authenticated descendant downgrade | Implemented | `AuthenticatedObservation` exposes its exact checkpoint; `MutationJournal::accepted` receives that observation; `Shelf::anchor_reconciled_mutation` authenticates the expected successor in its lineage, records the exact observed descendant, and only then merges journal authority. The descendant recovery test asserts exact manifest/policy checkpoint equality and a generation strictly above the expected successor. |
| F10.1-02 — native transaction-span serialization | Implemented | `LocalWriterLease` locks `<state>.writer.lock`; CLI `Context` retains one shared lease for the complete command. Every Shelf save requires a preceding load, compares and increments `shelf_revision` in the same redb transaction, and rejects checkpoint removal, generation regression, and equal-generation fork replacement. Shared-handle and stale-read-modify-write tests exercise both layers. |
| F10.1-03 — destructive exact-request journal and terminal reconciliation | Implemented | `PendingDestructiveOperation` durably binds the one canonical signed complete-plan command, operation, scope, predecessor, ordered target manifest, lifetime, and immutable receipt identity. Native redb and browser IndexedDB have separate encrypted destructive journals. The store retains the server-owned operation and per-target dispositions through `absolute_max_expiry`, commits Delete's terminal commitment with its Head tombstone, and returns authoritative target/removed/missing accounting. The client confirms that record by byte-identical begin-command replay, persists the receipt-bearing Shelf, then retires the journal. Lost/falsified reply, target-delete/cursor crash, long-retention replay, native durability, browser failed-clear, and resurrection regressions cover the crash boundaries. |
| F10.1-04 — cross-tab exclusion and actual IndexedDB completion | Implemented | `web/storage.js` uses the `fubix.writer.v10` Web Lock where available and an authoritative monotonic IndexedDB owner/revision/expiry fence in all cases. Malformed fence records fail closed; every durable store/remove checks and renews the fence in the same transaction. Host acknowledgements are emitted only after `transaction.oncomplete`; the full WASM operation runs under the lease. Unit tests and the live-browser harness cover abort/failure, serialized writers, malformed/superseded fences, and destructive retirement. |

## Assumption and residual-risk disposition

| Review item | Current disposition |
|---|---|
| A10.1-01 exact persisted/transmitted bytes | Enforced by canonical-byte journals and byte-identical replay tests. Every decoded field, signature, nonce, and target manifest is revalidated before replay. |
| A10.1-02 highest authenticated observation | Enforced by the typed observation passed to the journal and exact checkpoint assertion in the descendant regression. |
| A10.1-03 every writer participates | Native mutating CLI commands share the command-wide lease. The shipped browser host wraps complete actions in the Web Lock/IndexedDB fence. Direct third-party access to the state file/database remains outside the application trust boundary and is detected by revision/fence or authenticated-state validation where possible. |
| A10.1-04 IndexedDB acknowledgement | Enforced at the transaction `complete` event. Request success alone never acknowledges the WASM persistence step. |
| A10.1-05 destructive retention | New whole-Drop Delete records and already-durable destructive records expire only at the immutable Drop boundary, the maximum possible client-journal lifetime. New retained-Drop Purge creation is disabled; exact replay and continuation preserve existing records. Ambiguous failures retain the local journal. The v10.1 complete-plan shape intentionally rejects older client-chunk journals; rollout must reconcile any such journal with its matching pre-upgrade service rather than silently reinterpret it. |
| R10.1-01 / A10.1-06 clean-device freshness | Open by design and stated as such. One Byzantine service can replay a complete authentic historical snapshot. Independent monotonic witness/checkpoint distribution is required for a stronger claim. |
| A10.1-07 artifact correspondence | The checked-in WASM is rebuilt from the corrected Rust before release/browser verification. Release staging inventories `storage.js` and every shipped byte, but independent builders and signatures remain operational requirements. |
| R10.1-03 / A10.1-08 browser origin | Open by design and shown in the browser honesty statement. Same-origin code can access live keys/plaintext; use an independently obtained verified native build when that threat matters. |

## Terminal-state claim boundary

The request-bound terminal receipt is deliberately narrower than a deletion
certificate. It confirms deterministic state in the honest active store and
prevents this client from accepting later live resurrection before the immutable
lifetime boundary. The service does not sign an externally auditable erasure
claim, and a Byzantine service can lie about its own disks. Replica, backup,
log, cache, recipient, screenshot, and previously downloaded copies remain
outside the proof boundary.

## Release gate

The implementation is eligible for the repository's verification gates only
after formatting, warning-free Clippy, the complete workspace test suite,
dependency policy, executable models, release-verifier tests, a fresh WASM
build, and an in-browser multi-tab/fence/destructive run all pass. Independent
security review and independently distributed release/witness trust roots remain
required for sensitive production use.
