# Atomic history compaction and storage-node receipts

This extension implements the two protocol requirements separated from FZ-01
and FZ-02 in the latest review. It uses the existing local-shard topology; it
does not introduce a remote federation or independent storage operators.
The final verification and source identity are recorded in
[the remediation ledger](fubix-latest-remediation.md).

## Operation contract

| Operation | Code | Visible result | Removal inventory |
|---|---:|---|---|
| Legacy selective Purge | 3 | New creation remains unavailable | Existing durable operations retain exact replay |
| Whole-Drop Delete | 4 | Head becomes a terminal tombstone | All anchored children, including pending authorizations |
| CompactHistory | 15 | Current document becomes one parentless snapshot | All inventoried Revision, Visibility and Attachment objects except that snapshot |

Compaction retains administrative HeadAuthorization, HeadTransition and
GrantEnvelope objects. These proofs authenticate the retained snapshot to a
clean client. Consequently, compaction reduces **content history**, while the
authorization chain and its existing resource ceiling remain. Unselected
persisted content is included in the server's inventory. The server refuses a
new compaction while child persistence reservations remain unresolved.

The native API is `Drop::compact_history()`; `purge_history()` delegates to it.
The CLI exposes `fubix purge <controller-link> --yes`. The browser has a separate
confirmation and `fubix_op_compact_history` export. Each path requires controller
authority and a durable journal. A fork that cannot reconstruct one current
Document must be resolved before snapshot construction.

## Linearization and recovery

1. The client constructs a parentless encrypted snapshot and its transition and
   authorization proofs. These uploads remain unselected before begin.
2. The client signs a sealed successor with operation `CompactHistory`, then
   signs an outer `PurgeRequest` containing that exact nested request. It stores
   the complete canonical outer bytes, authenticated predecessor, expected
   successor, operation identity and expected receipt in its durable journal.
   An ordinary mutation's local/catalog publication phase must finish first;
   its pending journal cannot coexist with a new compaction journal.
3. One Head-shard redb transaction verifies the predecessor/policy and both
   signatures, derives the complete inventory, accepts the successor, persists
   the signed command and inventory, and installs the freeze and initial cursor.
   All errors after successor acceptance are transaction-fatal. No target
   removal is dispatched until the transaction commits.
4. Bounded target work records each removed/missing disposition in the same
   target transaction as removal. Exact replay preserves those dispositions
   when the target commit precedes anchor progress.
5. The anchor verifies node replies, advances durable accounting, and releases
   the retained Head freeze only at complete inventory accounting. It retains
   queued work until signed terminal evidence is acknowledged by every target
   shard.
6. The client confirms terminal identity through exact request replay, refreshes
   and authenticates the expected successor or descendant, and saves that
   checkpoint and receipt in one Shelf update. Journal retirement follows that
   durable update. A failed retirement leaves exact replay available.

An extracted inner request is refused by ordinary CAS, including its replay
path. This prevents the former snapshot-first workflow from being reconstructed
by sending the nested request separately. `Store::begin_destructive` returns an
intent acknowledgment after step 3; `Store::purge` returns terminal completion.
The background collector can finish an accepted operation without its client.

Legacy Purge/Delete canonical bytes and journal encodings remain unchanged:
the optional nested request and successor fields are emitted only for the new
operation. The destructive-storage marker advances from 2 to 3 without
resetting existing work or scan cursors. Prior schema-2 binaries reject marker
3, preventing a silent return to unsigned node boundaries. Unknown fields and
operation codes still fail closed. An older
binary cannot interpret CompactHistory and is not a downgrade path for a store
or client journal containing it.

## Signed node protocol

Each shard has a separately generated 32-byte signing seed persisted in its
database. The ordered list of distinct public keys is pinned in every shard;
the membership commitment acts as the key epoch. Shard selection remains the
leading two locator bytes, interpreted as an unsigned big-endian integer,
masked by `shard_count - 1`. Counts are powers of two in `1..=1024`.
No message supplies a public key that becomes trusted merely by being carried
with its signature. A missing membership after installation, reordered keys,
changed keys or changed shard count fails startup. Unix shard files use mode
`0600` before signing seeds are stored; other platform ACLs require deployment
configuration. Complete replacement of both data and trust state requires an
externally retained public-key pin to detect.

`NodeEvidence` uses the repository's strict canonical CBOR codec. Its envelope
is `{1: body_bytes, 2: signature}`. The body is
`{1: 1, 2: phase, 3: membership, 4: signer_index, 5: binding,
6: removed_count, 7: missing_count}`. The signature uses the existing Ed25519
primitive over a length-framed, domain-tagged BLAKE3 digest with domain
`fubix/node-evidence/v1`. This is an application prehash signed with Ed25519,
not the distinct Ed25519ph variant. The primitive is specified by
[RFC 8032](https://www.rfc-editor.org/rfc/rfc8032); deterministic encoding rules
are specified by [RFC 8949 §4.2.1](https://www.rfc-editor.org/rfc/rfc8949#section-4.2.1).
The concrete framing and closed schemas are primary source in
`crates/fubix-proto/src/{crypto/hash.rs,crypto/sign.rs,codec.rs,node.rs}`.

| Phase | Signer | Binding and acceptance condition |
|---|---|---|
| Authorization (1) | Anchor | Exact operation/receipt identity, complete inventory hash, authorization time, progress, batch index, finalization/terminal flags and bounded target hash; targets are the current durable inventory slice |
| Disposition (2) | Target | Exact authorization evidence and its assigned target partition; removed plus missing equals partition size; signature is returned after commit |
| Terminal (3) | Anchor | Every field of the complete DestructiveReceipt; signing reloads validated durable terminal state |
| TerminalAck (4) | Target | Exact terminal evidence; returned only after local evidence commit |

Non-disposition phases require zero result counts. The anchor verifies exact
partition coverage and rejects duplicate, omitted, substituted or stale replies
before cursor advancement. Terminal acknowledgments cover the exact proof;
advancement verifies the participating shard set for the current synchronization
slice. Stored terminal signatures are reverified before disposition cleanup.
Logical corruption retains the affected row while independent valid cleanup
can commit, preserving the preceding review's isolation result.

`SignedDestructiveReceipt` contains the semantic receipt and anchor evidence.
`Store::signed_destructive_receipt` returns it after terminal synchronization.
Its public verifier takes the separately pinned key list. The existing client
RPC continues to carry the request-bound semantic receipt; it does not advertise
an independently pinned client-side node attestation.

At first upgrade, existing unsigned terminal bytes receive a separate digest
pin. They retain their historical same-service provenance; they are not
retroactively described as signed. New or altered unsigned evidence fails
verification. A durable installation marker prevents missing membership from
reopening that legacy intake. Key rotation and reshaping a populated shard set
require an explicit migration; they never happen implicitly on restart.

## Assumption register and falsification probes

| ID | Assumption; dependent result | Probe and limit |
|---|---|---|
| P1 | “Node” means the repository's local storage shard; signed-boundary closure | Distinct persisted keys, per-recipient verification and key-replacement refusal are tested. Remote federation is absent and independent operators are not claimed. |
| P2 | redb commit provides the configured durability; crash recovery | Real subprocess aborts occur with live handles before begin, after begin and after terminal completion. Reopen verifies generation, freeze, autonomous continuation, clean open and journal retirement. Sudden power loss and hardware faults are not simulated. |
| P3 | Controller/client input represents the intended current Document; clean snapshot semantics | Native and browser round trips preserve content. Unselected inventory is removed. A missing journal causes no store mutation; extracted inner CAS is refused. The opaque server does not independently decrypt controller ciphertext. |
| P4 | Node signing seeds and pinned trust state are protected; receipt provenance | Actual signature verification rejects per-byte changes, wrong key, wrong phase, changed batch/counts, duplicate/omitted replies and changed membership. Local administrative compromise can expose all local keys. |
| P5 | Exact pre-upgrade terminal bytes are trusted at their original same-service level; legacy cleanup compatibility | A dedicated test permits only their pinned digest and rejects modified/new unsigned evidence. Old records receive no claim of original signed provenance. |
| P6 | Storage commits and retries eventually succeed; progress | Crash/replay tests and the finite model establish conditional continuation. Permanent I/O failure, unbounded interference and wall-clock completion guarantees are outside the result. |
| P7 | Existing authorization-chain quotas remain applicable; repeat operation availability | Administrative proofs deliberately survive. Compaction does not reset the maximum authenticated proof-chain length or promise unlimited edits. |

## Algorithmic bounds

Let `N <= 4096` be inventoried children, `B <= 256` targets per execution batch,
`S <= 1024` shards and `P <= min(S, B)` participating target shards. Begin scans
and stores the ordered inventory in `O(N)` additional time/space, besides
existing database lookups, signature verification and CAS proof validation.
Each execution reloads the durable operation; no constant-time inventory access
is claimed. Node verification includes hashing the complete inventory and
checking the pinned membership. A conservative per-batch additional bound is
`O(P(N + B + S log S))` time and `O(N + B + S)` peak auxiliary space, excluding
database caches and signature-library internals. There are at most
`ceil(N/B)` removal batches when every batch consumes `B` targets, plus bounded
terminal synchronization; concurrent retries can add work. The target budget
therefore bounds target mutations, not all CPU time or bytes decoded.

One inventory contains at most `4096 × 32 byte = 131072 byte` of locator payload
before container/codec overhead. Ed25519 public keys and signatures contain
32 byte and 64 byte respectively. Times in signed records are integer seconds;
they express server observations and authorization times, not independent clock
attestation. Counts, byte lengths and generation arithmetic use checked bounds.

## Bounded additional findings

- **High impact:** extracting the nested CAS could recreate a split cutover;
  both public CAS and journal replay reject the compound operation type.
- **High impact:** newly persisted node seeds change filesystem confidentiality
  requirements; Unix shard permissions are restricted before seed persistence.
- **High impact:** a schema-2 binary would otherwise ignore new signature
  tables. Destructive storage now uses schema 3, which older binaries reject.
- **Medium impact:** the CLI's former post-purge path expected an ordinary CAS
  journal. It now publishes the compaction-anchored Shelf and resumes an existing
  compaction without creating another operation. Executable tests cover both
  Shelf profiles and a committed reply lost before the CLI receives it.
- **Medium impact:** unselected persisted revisions are outside a client's
  reachable graph; the authoritative server inventory includes them.
- **Medium impact:** the older generic process-crash fixture dropped its Store
  before aborting. Abort now occurs while the Store and writer threads are alive.
- **Medium impact:** preserved administrative proof chains retain their quota;
  content compaction is not unlimited authorization-history compression.
- **Low impact:** a browser-test generation selector initially concatenated
  adjacent generation and lifetime text. The assertion now selects the generation
  element explicitly; the observed compaction itself preserved content.

The executable model explores 24 reachable states and 52 transitions with
transaction and signature primitives assumed. It rejects the previous split
cutover as a negative control. Native tests exercise the actual codec, signature
and storage primitives. Neither finite exploration nor an execution transcript
constitutes an independent implementation audit.
