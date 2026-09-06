# Fubix protocol v10 security transition contract

Protocol v10 is an incompatible cutover from v9. Protocol code points, wire
endpoints, capability fragments, cryptographic domains, local browser state,
the store schema, package versions, and release manifests all use v10
namespaces. A pre-v10 Drop is never reinterpreted as v10; plaintext can enter only
through an explicit controller-authorized fresh import.

This transition incorporates every finding in the supplied v9 adversarial
review. The archived review and its executable attacks remain unchanged as
evidence of the prior boundary.

## Durable mutation success

`SuccessfulMutationReported` implies that the exact successor is durably
retained before the report. Every client writes an encrypted `PendingMutation`
before CAS containing the scope, operation, exact predecessor, exact expected
successor generation/manifest/policy, capability, request nonce, and the complete
canonical signed `CasRequest`. The persisted request is decoded and cross-checked
against the capability, signature, locator, nonce, predecessor, sealed Head,
authority vector, requested expiry, and successor before recovery may use it.
No post-send response removes the intent. The service controls both commit and
reply and can return a syntactically valid `Conflict` or other rejection after
committing, so accepted, rejected, unavailable, malformed, hostile, and missing
responses all leave the journal for authenticated reconciliation. The remote
Head can also race from predecessor to fork between fetch and replay. After any
apparently accepted CAS, the client fetches again from its retained predecessor
and proves the exact successor or a descendant before atomically advancing the
local Shelf anchor. A recoverable profile
then publishes the dirty catalog slots, persists the post-publish Shelf, and only
then reports success. Native and browser journals atomically refuse a second
pending Head mutation for the same Drop.

On restart, recovery opens against the retained trusted checkpoint and the
pending predecessor, never against the unproved successor. Its cases are closed:

- exact predecessor: replay the persisted canonical request byte-for-byte;
- exact successor: authenticate it, durably anchor it, and finish the intent;
- authenticated descendant: prove the exact successor in its authorization
  lineage, preserve the newer checkpoint, and finish the intent;
- same-generation alternate successor or higher alternate fork: fail closed and
  preserve the intent;
- unavailable or malformed state: preserve the intent.

Anchoring is idempotent when the Shelf already contains the exact successor or a
newer ancestry-proven checkpoint. A locally anchored journal paired with a served
predecessor is a rollback error and is never replayed.
The browser uses explicit host-acknowledged durable-write steps before CAS and
before its operation may return `done`. The engine stages mutations without
changing in-memory state, and the host acknowledges only the `complete` event of
an IndexedDB read-write transaction (requesting strict durability where
supported); ordinary end-of-handler storage calls are not the mutation boundary.
The `fubix.writer.v10` Web Lock serializes participating tabs where supported.
In every browser, an IndexedDB fence is authoritative: acquisition increments a
monotonic revision, a bounded lease is renewed while work is active, and every
durable store/removal validates the exact owner and revision in the same
transaction. A stale or superseded tab cannot acknowledge persistence or send a
later protocol batch.

Native commands hold one operating-system lock on the local-state writer file
from their first read until the command finishes. Each Shelf write compares and
increments a monotonic redb revision in the same transaction. This is a fence in
addition to the lock: a stale handle cannot replace an intervening Shelf, remove
an anchored checkpoint in place, or substitute an equal-generation fork.

The capability stored in the journal authenticates and replays only the already
signed request. Reconciliation opens, refreshes, and returns the live Drop using
the capability supplied by the current caller. A Control-authored journal may
therefore be recovered through a Read link without upgrading the returned handle.

## Recovery and catalog merge

`RecoveryMerge(existing_anchor, recovered)` cannot remove, weaken, or supersede
the existing anchor before exact ancestry is proved. Catalog checkpoints are
initially untrusted candidates. Recovery retains every local and recovered
anchor, opens the corresponding Drop using all of them, replays exact
authorization ancestry, and only then records the current Head. Equal-generation
manifest or policy disagreement is a hard fork error.

Untrusted record/import remains equality-only when a Shelf checkpoint already
exists. Forward advancement uses a separate opaque authenticated observation
created by the completed Head-authorization replay; callers cannot manufacture
that evidence from a public `HeadState`.

Descriptors retain a canonical set of validated capabilities; importing a read
link cannot overwrite control authority. Titles and tags follow explicit local
preference, witness roots are checked through the common authenticated open,
and duplicate records merge deterministically. The catalog epoch is derived
from authenticated immutable creation time
`absolute_max_expiry - MAX_LIFETIME`, never an import clock. Recovery scans and
removes legacy duplicate locations and publishes the canonical location.

A checkpoint recovered from the same mutable service is explicitly classified
`unanchored; freshness unknown`. It proves only internal ancestry. The other
UI classifications are rollback-anchored local observation, independently
witness-anchored, and quorum-anchored. Only separately configured signed witness
or quorum evidence can make an independent freshness claim.

## Historical authorization and policy

Every Head mutation has one immutable `HeadAuthorization`. The proof carries:

- exact signed predecessor and successor manifests;
- exact canonical predecessor and successor `ServerAuthority` vectors;
- the operation, required right, authorizer key, time, epochs, lineage, and
  preceding proof reference;
- typed policy evidence: no evidence for an unchanged policy, the complete
  countersigned `Grant` for one delegation, or the exact Grant identifier for
  one revocation.

`fubix-proto::objects::policy_transition_valid` is the shared store/client
predicate. It requires a single canonical controller root, pins that root
through exact unchanged records, validates every parent/attenuation/validity
edge, verifies the new Grant's two-sided evidence and envelope-derived record,
and permits only the exact operation-specific delta. Non-policy operations
require byte-for-byte equal authority vectors. Clean replay carries the exact
successor vector into the next proof and terminates only at the
capability-pinned genesis key.

## Checkpoint ancestry and repair

A checkpoint commits to an exact generation, signed manifest digest,
service-visible authority-policy digest, immutable lifetime, observation time,
and retained witness tree heads. Numeric generation is only a floor check; it
is not ancestry evidence.

Open, refresh, Shelf advancement, and anchored repair replay the authorization
chain and require every retained local, device, and witnessed checkpoint to
match the exact manifest and policy at its generation. Two different anchors at
one generation are a fork and fail closed. A higher-generation alternate branch
also fails, even if it reaches the same genesis and an append-only witness has
logged both branches. Witness consistency supplements, but never replaces,
manifest ancestry.

`RepairEvidence` checkpoints are checked before signing and again by future
readers against the authenticated authorization-manifest map. If ancestry
cannot be proved, only the explicitly named unanchored destructive recovery API
is available; it makes no rollback-safety claim.

## Resource agreement

Semantic history remains independently bounded by `MAX_HISTORY_OBJECTS`.
Authorization replay uses `MAX_AUTHORIZATION_PROOFS = 4096`. The store checks
the same bound transactionally when admitting a Head-authorization child, so it
cannot honestly create a proof chain that clean clients reject for length.
Every Grant signs controller-selected object and byte ceilings plus separate
history, attachment, Grant-envelope, and authorization-proof budgets. The fair
default is strictly below Drop-wide capacity. A nested Grant must attenuate
every quota class and every descendant is charged both to its leaf Grant and to
the top-level non-root Grant that owns the delegation subtree budget; issuing
many descendants therefore cannot multiply capacity. Controller object, byte,
history, and proof depth remain reserved. Expired unselected immutable children
are fenced and reclaimed even when their payload reached storage before a
failed CAS. A revocation removes its complete subtree from the bounded live ACL
while the immutable authorization chain retains the proof commitment.

Wall-clock validity remains an honest-storage-clock assumption: signatures
authenticate the stated interval but cannot prove real-world time or stop a
Byzantine service from backdating its local acceptance decision. Native and web
security panels state this limitation; protocol v10 makes no end-to-end time
claim.

## Grant and stewardship scope

The complete Drop Grant flow is Invite, Offer, Countersign, and Install. Native
installation is `fubix grant install <control-link> <countersigned-token>` and
the browser exposes the equivalent verified installation operation. Install
persists the exact Grant envelope, performs the authenticated policy CAS, and
uses the durable mutation boundary above. Offer depth and resource ceilings are
explicit controller choices. Nested delegation supplies the installed immediate
parent envelope to both native steps with `--parent <parent-grant>`; the offer is
made through that parent's delegate link, and installation verifies the complete
parent-child attenuation before publishing the new Head.

Grants target a single `DropScope`. Protocol v10 deliberately has no account,
Recovery-Key, or Shelf-steward Grant and makes no stewardship claim. A future
stewardship protocol requires a distinct encrypted feed/snapshot and separate
keys; it must never clone the Recovery Key or be inferred from Drop Grants.

## Catalog retention and destructive administration

Every catalog write prunes expired descriptors. Slot expiry is the greatest
live immutable Drop boundary plus one scan epoch; an empty removal slot is a
one-epoch authenticated tombstone. Delete and forget publish removal.

Creation of a retained-Drop Purge is disabled in v10.1. The former workflow
selected a controller-authorized parentless snapshot before the exact Purge
intent and server freeze shared a durable linearization point. A crash could
therefore retain the history-floor cutover with no recoverable operation.
Targeted Purge also changed visibility as full-history compaction while naming
only a subset for physical removal. Neither behavior is a supported operation.

`NEW_RETAINED_DROP_PURGE_ALLOWED` is false. `Drop::purge`,
`Drop::purge_history`, `Session::prepare_destructive`, the CLI, the generic
Purge RPC, and direct Store authorization reject a new Purge before snapshot
construction, Head mutation, local journaling, randomness, network I/O, server
freeze, or deletion. Browser/WASM exports provide restoration of encrypted
pre-existing destructive journals but no retained-purge creation operation.
Whole-Drop Delete is separately typed and remains supported.

An already-durable `PendingDestructiveOperation` or server operation is not
stranded by the creation gate. The client may replay its exact canonical begin
command, and the Store consults terminal and idempotency state before applying
the new-operation policy. Autonomous server continuation also remains enabled.

For such an existing operation, the Head-shard record contains the canonical
signed begin command, exact predecessor/policy commitments, authorizing
authority summary and Grant commitment, complete target inventory,
cursor/counts, terminal phase, and a mutation freeze established before the
first target deletion. From that point, the store derives bounded batches and
cursors exclusively from the durable plan.
Restart revalidates the signed command against the exact frozen evidence; it
never reinterprets the operation against a later mutable policy. Each target
shard commits a removed/missing
disposition in the same transaction as deletion, so a crash between target
deletion and anchor progress replays the same accounting. The background
collector autonomously resumes nonterminal operations after process restart
without the initiating client or Grant.

Terminalization leaves the operation in a durable work queue until its exact
terminal receipt has been idempotently replicated to every participating target
shard. The anchor records a bounded synchronization cursor and removes the work
entry only after all target slices acknowledge the evidence. A target shard may
reclaim dispositions after the immutable boundary only when that local receipt
matches the operation identity, lifetime, and complete accounting. Thus a stuck
operation cannot globally retain unrelated terminal state, while absence of an
anchor record is never treated as proof of completion.

Collector discovery and expiry scans are independently bounded and persist
round-robin cursors. The configured per-shard budget is restricted to
`1..=4096` and destructive continuation charges target units rather than whole
operations. Errors are surfaced after other bounded work has had an opportunity
to progress, and the collector backs off before retrying a faulty pass. An
explicit destructive-state schema marker rejects unsafe legacy rows before the
listener starts; startup repair checks operation/work/synchronized state,
expiry/disposition/evidence relations, and persistent cursors.

Existing operation state and its dispositions survive through the Drop's immutable
`absolute_max_expiry`, rather than the shorter generic nonce window. After the
frozen inventory is fully accounted, Delete atomically commits the Head
tombstone's terminal commitment; an existing Purge atomically releases the Head freeze. The
terminal receipt binds the operation, locator, predecessor, signed plan,
complete authoritative inventory commitment, target count, removed count,
missing count, request commitment, and immutable lifetime. The client replays
the same begin command and requires the identical authoritative terminal receipt
a second time, then persists that receipt before retiring its journal.

This terminal receipt is request-bound evidence about the honest active store,
not a server-signed external attestation. A Byzantine service can lie about its
own storage, and neither the protocol nor absence on fetch proves erasure from
replicas, backups, logs, recipients, or other copies.

## Release provenance and source exports

Release staging rejects dirty or uncommitted trees and rejects a supplied
revision that differs from `HEAD`. Manifest version 2 binds the source commit,
commit-tree identifier, repository, `SOURCE_DATE_EPOCH`, Rust compiler, linker,
build-workflow SHA-256, package/protocol versions, and every shipped asset.
Independent rebuilds must compare canonical manifests and asset bytes before
offline threshold signing.

`scripts/export-source.sh OUTPUT_DIRECTORY` exports an explicit set of source
roots from a pinned `HEAD` commit. `scripts/export-source.sh --zip OUTPUT_ZIP`
creates the same source as a Git-generated ZIP under `fubix/`, validates its CRCs,
and publishes the completed file without overwriting an existing destination.
Both forms retain the clean, committed source gate. They exclude unlisted
top-level content and refuse committed cache, database, case/NFC-colliding, or
desktop metadata paths. Untracked `__MACOSX/` directories and `._*` sidecars are
reserved packaging metadata: Git ignores them and the export never consumes
their bytes. Ordinary untracked source and tracked modifications still prevent
export. Source ZIPs omit `.git` and cannot themselves be re-exported until made
into a committed repository; use the included source directly for building.

## Formal scope and evidence boundary

The v10 executable model enumerates crash cuts and the repaired mutation,
recovery, freshness, catalog-merge/clock, quota, Grant-install, pruning, and
post-purge deletion rules. The checked v10.1 purge transaction model rejects
new initiation and places every mutation class and a restart at every boundary
of an already-durable operation. The
supplied review models separately demonstrate the old partial-deletion
counterexample and the corrected frozen restart path; Rust tests cover an
actual database restart at the target-disposition/anchor-cursor crash boundary.
`FubixV10.tla` exhausts a branchable manifest graph
with prepared mutations, atomic local anchoring, publication-before-success,
retained exact checkpoints, and unproved recovery rejection. The v10 ProVerif
model uses the actual stepwise trust shape: historical manifests are signed by
their operation authorizers and delegation evidence is countersigned by the
grantor and delegate; it does not assume the root directly signs every proof.

These models are bounded abstractions, not proofs of the Rust implementation.
The checked Rust regressions, model-output diffs, release tests, and independent
tool runs are separate gates. Independent witness and release trust roots still
have to be distributed outside the service/repository administration boundary.
