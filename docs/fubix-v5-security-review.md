# Fubix protocol v5 — adversarial protocol and implementation review

## 1. Executive disposition

**Disposition: reject protocol v5 for production deployment or real secrets.**

Protocol v5 is materially stronger than v4 and implements most of the previous remediation faithfully. In particular, the nonce-confusion deletion primitive from v4 is no longer present in the reviewed control flow. Idempotency is now typed by phase, bound to a complete canonical command commitment, scoped to the relevant shard, and backed by durable child/purge authorization records. Epoch cutovers, visibility attribution, current-Head expiry checks, recovery-share identifiers, and release tooling have also improved substantially.

The dominant remaining failure is no longer primitive cryptography. It is **semantic state-transition authorization**:

> The protocol authenticates who changed the Head and which encrypted Head cell changed, but it does not authenticate that the newly selected revision or visibility event is the exact immutable child that was authorized and that it is a valid successor of the prior state.

An ordinary authorized editor can therefore advance the signed Head generation while selecting a missing object, an old revision, or a valid newly signed parentless revision. This can brick the Drop, perform an undetectable semantic rollback, or replace the reachable immutable edit history with a new root. A `MERGE` holder can similarly select a revision that omits live branches. No signature forgery, AEAD break, server compromise, or management authority is required.

This is a release-blocking protocol invariant failure. The current aggregate Head manifest correctly prevents v3-style cell splicing, but it commits to the **value of the selection pointer**, not to a verifiable transition relation between that pointer, the persisted revision, its parent set, and the predecessor Head.

### Severity summary

| ID | Severity | Finding | Security property affected |
|---|---:|---|---|
| F5-01 | **Critical** | Head selection and visibility-pointer transitions are not bound to exact persisted children or valid parent/tip relations | Immutable history, rollback resistance, availability, merge integrity |
| F5-02 | **High** | `MAX_HEADS = 32` but `MAX_PARENTS = 16`, producing a reachable state that honest edit/merge/rotation cannot leave | Availability and concurrency integrity |
| F5-03 | **High** | A valid post-cutover visibility action targeting prior history bricks current-epoch scoped readers | Future-key redaction usability and availability |
| F5-04 | **High** | A public bare-`GrantRecord` insertion path bypasses countersigned Grant evidence | Delegation consent, provenance, auditability |
| F5-05 | **High** | Signed Grant target and encrypted wrapped-capability scope are not semantically cross-bound | Grant meaning, recipient consent, cross-Drop provenance |
| F5-06 | **High** | Encrypted Grant state and clear server authority state have independent commitments and can diverge | Authorization consistency and availability |
| F5-07 | **High** | Full-history and visibility traversal are hard-capped at 4096 without a protocol-enforced compaction/count invariant | Recoverability and long-lived availability |
| F5-08 | **High** | Release quorum verifier reopens mutable paths for each signature and for subsequent asset verification | Release authenticity under concurrent mutation |
| F5-09 | **Medium** | Formal models construct honest parent relations by assumption and omit the failing selection transition | Assurance validity |
| F5-10 | **Medium** | Local keyfile consumes unauthenticated Argon2 parameters and writes secrets non-atomically before permission restriction | Local DoS and secret-file integrity |
| F5-11 | **Medium** | `TRANSFER` is advertised as a distinct right but has no signed operation or implementation path | Requirement completeness |
| F5-12 | **Medium / operational** | Default public admission cost is approximately 2^10 BLAKE3 evaluations | Abuse resistance and affordability |
| F5-13 | **Medium** | Full Grant envelopes are not persisted/retrieved as immutable evidence despite an object type for them | Auditable delegation and chain reconstruction |

## 2. Remediation status from protocol v4

| Previous v4 finding | v5 status | Review determination |
|---|---|---|
| Nonce-only idempotency outcome confusion | **Closed** | Typed namespaces and complete command commitments prevent changed-command replay; durable records are reloaded before execution. |
| Current-epoch-only links cannot open after rotation | **Materially closed** | Rotation creates a current-epoch full snapshot and a cutover floor. |
| Historical visibility/epoch loading failures | **Partially closed** | Floor semantics are implemented, but F5-03 remains for new current-epoch events targeting prior revisions. |
| Visibility Persona/Grant/context not bound | **Object-level binding closed** | Event verification now binds scope, epoch, Grant commitment, Persona, parent manifest/generation, and right. The Head pointer still lacks exact event-transition binding under F5-01. |
| Clear control-anchor metadata linkage | **Explicitly accepted** | Documentation accurately states that the service can cluster all children of one Drop. |
| Formal model omissions | **Improved but not closed** | Nonce, purge, cutover, visibility attribution, revocation, and rollback are modeled; arbitrary authorized selection transitions are absent. |
| Weak recovery-share identifiers | **Closed in format** | Split identifier is 128 bits and commitments/checksums are substantially enlarged. |
| No release trust policy | **Tooling implemented; assurance incomplete** | Threshold policy exists, but F5-08 permits mixed-manifest quorum under a mutable verification tree. Independent operators remain external. |
| No independent witness deployment | **Protocol/tooling only** | No independently operated witness or out-of-band pin set ships. |
| Epoch-list lifetime bound | **Closed structurally** | Cutover-based current-state sharing removes the accumulating 64-key design. |
| Attacker-selected server Argon2 parameters | **Closed on network path** | Network admission uses fixed-cost BLAKE3 verification. Argon2 remains local only. |

## 3. Critical finding

### F5-01 — Authenticated Head generation does not authenticate a valid history transition

#### Affected source

- `crates/fubix-store/src/engine.rs:736-839`
- `crates/fubix-proto/src/objects/revision.rs:111-200`
- `crates/fubix-proto/src/objects/mod.rs:974-1050`
- `crates/fubix-client/src/drop.rs:443-545`
- `crates/fubix-client/src/drop.rs:626-653`
- `crates/fubix-client/src/drop.rs:675-782`
- `crates/fubix-client/src/drop.rs:1191-1331`
- `docs/PROTOCOL-v5.md:60-78`

#### Root cause

The store validates `HeadEdit` by shape:

```text
one selected digest -> one different selected digest
or
N selected digests -> N+1 selected digests containing all previous digests
```

It validates `HeadMerge` only as:

```text
more than one selected digest -> one selected digest
```

It does not require the new digest to identify a persisted `Revision`, does not consume the durable permit for that exact revision, and does not check that the revision's authenticated parent set equals the required predecessor tip set. The server cannot inspect encrypted revision plaintext, and the current clear child permit does not expose an authenticated logical revision digest plus parent-set relation for Head transition consumption.

The revision format itself permits an empty parent list at any nonzero `parent_generation`. Empty parents are described as initial-revision semantics, but `RevisionBody::validate()` does not constrain them to genesis. The Head manifest authenticates the selected digest and predecessor manifest, but no immutable transition object binds those two facts to the revision DAG.

The same composition defect exists for visibility. `HeadVisibility` verifies only that the encrypted visibility cell changed while other semantic cells did not. It does not consume an exact persisted visibility-event permit or require the new event's authenticated `parent` to equal the prior visibility tip.

#### Exploits available to an ordinary authorized editor

An `EDIT` holder has the Drop locator key, current epoch key, per-Grant API signing key, and a valid Persona. A modified client can therefore produce cryptographically valid objects and Head manifests while violating the intended state relation.

1. **Missing-tip denial of service**
   - Sign a valid `HeadEdit` that selects a random digest.
   - The store accepts the 1→1 selection shape.
   - Every clean reader attempts to fetch the selected revision and fails with `IncompleteHistory`.

2. **Semantic rollback without generation rollback**
   - Select a prior valid revision digest.
   - Advance the Head generation and predecessor manifest normally.
   - Local generation checkpoints and witnesses see a newer signed manifest, not a rollback.
   - Readers reconstruct the older reachable DAG and silently lose later revisions from their view.

3. **Parentless history reset**
   - Create a valid signed snapshot revision with `parents = []`, current `parent_manifest`, current `parent_generation`, and valid Grant attribution.
   - Select it using `HeadEdit`.
   - Readers accept a new DAG root and no longer discover the preceding immutable history.

4. **Branch-omitting merge**
   - From multiple selected tips, create or select a revision whose parents omit one or more live branches.
   - `HeadMerge` accepts any many→one selection shape.
   - Omitted revisions become unreachable even though the interface and protocol claim lossless branch preservation.

5. **Visibility rollback or bricking**
   - A `HIDE` holder can advance the Head while selecting a stale valid event tip, undoing later hide/restore events without a generation rollback.
   - Alternatively, select a random event digest and make clean clients fail while loading the visibility chain.

#### Why existing protections do not stop it

- **Ed25519:** proves that an authorized key signed the malformed semantic transition.
- **XChaCha20-Poly1305:** authenticates the exact malformed state chosen by that authorized writer.
- **Aggregate `HeadManifest`:** prevents server-side cell splicing but faithfully commits to the invalid selection.
- **CAS generation/predecessor:** prevents stale concurrent replacement, not an authorized forward transition to an invalid DAG state.
- **Witness:** can attest that the invalid newer Head existed; it does not determine whether the transition was semantically valid.
- **Revision signature:** authenticates revision fields but does not establish that the Head was entitled to select that revision.
- **Client helper methods:** construct correct relations, but malicious delegates are in scope and may use the public protocol directly.

#### Required correction

Introduce an immutable, typed selection-transition object or equivalent server-consumable transition permit. At minimum it must bind:

```text
protocol version
Drop scope
operation: edit | branch-add | merge | rotate | visibility
predecessor Head manifest and generation
exact prior selected-tip set / prior visibility tip
exact new selected-tip set / new visibility tip
selected child locator
logical child digest
child ciphertext commitment
child object type
child parent-set commitment / visibility-parent digest
Grant ID and current Grant commitment
key epoch
request nonce
```

The required transition rules are:

- **Genesis revision:** empty parent set is legal only when the prior selected set is empty and the Head is in the genesis transition.
- **Ordinary edit:** the selected revision must have exactly the one current tip as parent.
- **Branch publication:** the newly added revision must have the exact tip set observed when its child permit was issued, and the resulting selected set must preserve all currently selected tips plus that exact revision.
- **Merge:** the merge revision's parent set must equal the complete current selected set.
- **Rotation:** the cutover snapshot's parent set must equal the complete current selected set.
- **Visibility:** the event's parent must equal the prior visibility tip, and the Head must consume the permit for that exact event digest.

The Head manifest should commit to the immutable transition-object digest. A clean client must be able to verify the transition chain independently; server-only checking is insufficient for a malicious-server threat model.

A direct executable abstraction is provided in `fubix-v5-history-pruning-model.py`.

## 4. High-severity findings

### F5-02 — Reachable 17–32-tip states are unmergeable by the honest implementation

#### Affected source

- `crates/fubix-proto/src/objects/head.rs:46-48`
- `crates/fubix-proto/src/objects/revision.rs:48-49, 168-199`
- `crates/fubix-client/src/drop.rs:448-466, 499-545`
- `crates/fubix-client/src/drop.rs:626-653`
- `crates/fubix-client/src/drop.rs:791-849`

`HeadState` accepts 32 selected tips, while a revision may name only 16 parents. Conflict reconciliation can add sibling tips one at a time until that Head limit is reached. At 17 tips:

- `edit()` tries to create a revision with all 17 tips as parents;
- `merge()` tries to create a snapshot with all 17 tips as parents;
- `rotate()` tries to create a cutover snapshot with all 17 tips as parents;
- `append_only()` likewise uses the current complete tip set.

All fail `TooManyParents`. The protocol therefore admits a state that its own ordinary API cannot progress from. A custom malicious client can escape only by exploiting F5-01 and omitting parents, which is not a valid recovery mechanism.

#### Required correction

At minimum:


a. require `MAX_PARENTS >= MAX_HEADS` and test the exact maximum-tip merge and rotation; or

b. redesign merging as authenticated hierarchical/subset merges where each intermediate transition proves which tips it consumes and the Head preserves unconsumed tips.

The service must reject any transition that creates a selected-tip count for which no valid next transition exists.

### F5-03 — Valid post-cutover visibility events can deny current-epoch readers

#### Affected source

- `crates/fubix-client/src/drop.rs:675-782`
- `crates/fubix-client/src/drop.rs:1191-1370`
- `crates/fubix-proto/src/objects/head.rs:61-66`
- `docs/PROTOCOL-v5.md:84-99`

A full-root owner retains old epoch keys and loads pre-cutover revisions. After rotation, that owner may legitimately call `hide(old_revision)` or `restore(old_revision)`. The new event is sealed under the current epoch and becomes the new visibility tip.

A current-epoch-only reader:

1. loads the cutover snapshot and stops before its old parents;
2. loads the new current-epoch visibility event;
3. checks that every event target exists in its scoped revision map;
4. rejects because the old target was intentionally excluded by the history floor.

Thus one valid owner action after cutover makes all current-state links fail closed.

#### Required correction

Choose one explicit semantic rule:

- prohibit post-cutover events from targeting revisions below the current history floor; or
- let scoped clients apply/ignore such events against an authenticated cutover accumulator without requiring the old revision body; or
- include an authenticated membership structure for prior revision digests in the cutover, allowing target membership to be proven without prior epoch keys.

The last option preserves full-root exact history and current-state usability, at the cost of exposing prior digest membership.

### F5-04 — `record_grant()` bypasses countersigned Grant verification

#### Affected source

- `crates/fubix-client/src/drop.rs:960-992`
- `crates/fubix-proto/src/objects/grant.rs:597-713`
- `crates/fubix-store/src/engine.rs:502-659`

`install_grant()` and `install_subgrant()` verify full `Grant` objects, but public `record_grant(record)` accepts an arbitrary `GrantRecord` after only checking that the caller holds `DELEGATE`. The server sees and validates only the summary authority graph. It cannot prove that:

- the alleged delegate countersigned the offer;
- the recorded Persona belongs to the delegate;
- a complete offer existed;
- the Grant target and wrapped capability matched;
- the full chain evidence is retrievable.

A delegator can therefore place a server-enforceable authority and a claimed delegate Persona into the Head without any recipient acceptance signature. This violates the explicit countersigning requirement and allows false claims of recipient consent/participation.

#### Required correction

- Make bare `record_grant()` private or remove it from the public API.
- Persist the complete countersigned Grant as an immutable `GrantEnvelope` child.
- Bind the Head Grant entry to that exact envelope locator/hash.
- Require readers to retrieve and verify the complete Grant chain before accepting the record for attribution or delegation.
- Derive the clear server authority summary from the same full Grant commitment.

### F5-05 — Grant target and wrapped capability describe independently chosen Drops

#### Affected source

- `crates/fubix-proto/src/objects/grant.rs:260-422`
- `crates/fubix-proto/src/objects/grant.rs:616-697`
- `crates/fubix-client/src/grants.rs:153-215`
- `crates/fubix-client/src/drop.rs:960-984`

The HPKE associated data authenticates the signed offer's `target`, but the encrypted `WrappedCapabilities` contains its own `scope`, locator key, epoch map, and attribution mode. After decrypting, neither `unwrap_capabilities()`, `countersign_inner()`, nor `capability_from()` requires:

```text
offer.target == Drop(wrapped.scope)
wrapped.scope == current Drop scope
wrapped attribution == authenticated Head attribution
offer.content_key_epoch consistent with wrapped epoch set
child Grant target == parent Grant target
```

The honest offer helper supplies matching values, but public lower-level constructors permit mismatch. A grantor can sign an offer claiming Drop A while delivering and installing capability material for Drop B. The recipient's acceptance signature then attests to a semantically ambiguous object.

#### Required correction

Perform exact semantic validation before countersigning and again before installation:

```text
offer.version == capability.version == current Head version
offer.target == TargetScope::Drop(wrapped.scope)
wrapped.scope == opened/current Drop scope
wrapped.attribution == current Head attribution
offer.content_key_epoch is present and policy-consistent
all conveyed epochs are allowed by the offer policy
subgrant target == parent target
grant record hash == full immutable Grant envelope hash
```

### F5-06 — Clear server authorities and encrypted Grant state can diverge

#### Affected source

- `crates/fubix-proto/src/objects/head.rs:216-307`
- `crates/fubix-proto/src/wire.rs:206-311, 359-380`
- `crates/fubix-client/src/drop.rs:1125-1184`
- `crates/fubix-client/src/drop.rs:1537-1574`
- `crates/fubix-store/src/engine.rs:565-659, 809-827, 1331-1415`

The aggregate Head manifest commits to the encrypted Grant cell. Separately, the signed API request commits to a clear replacement `ServerAuthority` list. No authenticated field requires those two canonical representations to describe the same Grant set.

A malicious `DELEGATE` holder can therefore submit:

```text
encrypted Head Grant cell: root + Grant M
clear server authority list: root + Authority B
```

Each side may independently satisfy its transition rules. The server accepts and stores both. Honest readers later detect the mismatch in `fetch_head()` and reject the Drop as tampered, but that check occurs after the state has already been committed. A clear-only ghost authority may also sign later Head requests accepted by the server; readers then reject because the manifest authorizer is absent from the encrypted Grant set.

This is an authenticated state-divergence denial of service.

#### Required correction

Define one canonical authority commitment and bind it in all three places:

1. the signed `HeadManifest`;
2. the encrypted Grant cell;
3. the signed request's clear replacement list.

Readers must recompute it from decrypted records. The server must recompute it from clear authorities. Both must equal the manifest field before transition acceptance. Full immutable Grant envelopes should be the source of truth, with both views derived from them.

An executable abstraction is provided in `fubix-v5-authority-divergence-model.py`.

### F5-07 — Traversal bounds create an attacker-triggered permanent recovery failure

#### Affected source

- `crates/fubix-client/src/drop.rs:61-66`
- `crates/fubix-client/src/drop.rs:1191-1285`

Revision and visibility traversal stop at 4096 objects. There is no lower server-enforced per-Drop object-count invariant, no mandatory authenticated compaction that makes prior history independently recoverable, and no paginated verification path.

A valid editor can append 4097 sequential revisions. A valid `HIDE` holder can append 4097 visibility events. Clean clients then fail to open the Drop. This is reachable within the 180-day lifetime at approximately:

\[
\frac{4097}{180\times24} \approx 0.948\ \text{events/hour},
\]

so it is not merely a theoretical high-frequency limit. Rotation helps current-epoch scoped readers, but a full-root recovery path follows prior parents and remains subject to the global bound.

#### Required correction

- Enforce a protocol-level count/weight budget below every client traversal bound; and
- require an authenticated compaction/checkpoint transition before the bound; or
- implement streaming/paginated verification with resource accounting while retaining a cryptographic accumulator for omitted historical segments.

No authorized writer should be able to make the Recovery Key incapable of reopening its own Drop merely by using permitted operations.

### F5-08 — Release signature quorum is vulnerable to mutable-path mixing

#### Affected source

- `scripts/verify-trusted-release.py:37-154`
- `scripts/verify-release.py:12-77`

`verify-trusted-release.py` invokes OpenSSL separately for each operator, and every invocation reopens `dist/release-manifest.json` by pathname. After counting signatures, it launches a second script that reopens the manifest and every asset by pathname, then the parent script reopens the manifest again to update monotonic state.

If the supplied release tree remains mutable—by a local attacker, malicious extraction target, symlink/FUSE behavior, or concurrent updater—the verifier can observe:

- manifest A while verifying operator 1's signature;
- manifest B while verifying operator 2's signature;
- manifest B or C during asset verification/state update.

The counter may report a 2-of-N quorum even though no single manifest has two valid signatures.

#### Required correction

1. Open and read the canonical manifest exactly once into immutable owned bytes.
2. Hash those bytes once.
3. Verify every signature over those exact bytes, using a protected temporary file or a library API accepting bytes.
4. Copy/hardlink safely into an owned, non-writable verification staging tree or open assets through pinned descriptors with no symlink traversal.
5. Verify asset bytes and update monotonic state against the same manifest digest and exact staged tree.
6. Add race tests that swap the manifest and assets between signature and verification phases.

The abstract mixed-manifest quorum reproduction is in `fubix-v5-release-quorum-toctou-model.py`.

## 5. Medium-severity and completeness findings

### F5-09 — Formal models prove a narrower system than the implementation claims

The executable, TLA+, and ProVerif artifacts materially improve coverage, but they model child creation with `parents = current Head heads` by construction. They do not permit an authorized adversarial client to propose:

- a random selected digest;
- a parentless non-genesis revision;
- an incomplete merge parent set;
- a stale or random visibility tip;
- a 17–32-tip state;
- a post-cutover visibility event targeting inaccessible prior history;
- divergent clear/encrypted Grant states;
- a bare GrantRecord without full countersigned evidence.

For example, `formal/FubixV5.tla:76-85` directly assigns `parents |-> head.heads`; there is no Head-edit action that consumes an independently created child and checks a transition relation. The reported invariant result is therefore non-contradictory but not evidence for F5-01/F5-02.

Required model expansion:

- model arbitrary messages from authorized malicious clients;
- represent immutable revision/event objects independently of Head selection;
- model a durable exact child-transition permit;
- assert reachability and ancestry invariants;
- assert that every accepted merge consumes all prior tips;
- include branch and traversal limits;
- include clear/encrypted authority equality;
- include Grant-envelope evidence and cutover visibility targets.

### F5-10 — Local keyfile parameters and write path are not fail-safe

#### Affected source

- `crates/fubix-cli/src/keyfile.rs:83-168, 193-205`
- `crates/fubix-proto/src/keys.rs:469-495`

The wrapped keyfile stores `memory_kib` and `passes` outside the AEAD-protected plaintext. `read()` sends those unauthenticated values directly to `Argon2::Params` before the AEAD tag can be checked. A corrupted or attacker-controlled local keyfile can therefore request extreme memory/CPU cost.

The write path uses `std::fs::write()` and only afterward applies mode `0600`. It is non-atomic, follows symlinks, can transiently create a more permissive file subject to the process umask, and can leave a truncated keyfile after interruption.

Required correction:

- accept only named, bounded KDF profiles before invoking Argon2;
- authenticate the profile identifier as part of the envelope;
- write to a same-directory temporary regular file created with exclusive/no-follow semantics and mode `0600`;
- flush and `fsync()` the file;
- atomically rename and `fsync()` the directory;
- reject symlinks and non-regular input files.

### F5-11 — `TRANSFER` exists only as a bit

`Rights::TRANSFER` is part of `CONTROLLER` and `MUTATING`, but no `Operation::HeadTransfer`, management-set state transition, threshold-controller representation, or client workflow exists. The implementation cannot currently satisfy the stated ability to transfer or countersign account/Shelf-level control.

Either remove `TRANSFER` from current protocol claims or implement an explicit, independently authorized management-set transition with recovery and revocation semantics.

### F5-12 — Default proof of work is not meaningful public admission control

The design accurately calls BLAKE3 PoW a speed bump and avoids the former server-side Argon2 resource attack. However, the public default requires only 10 leading zero bits:

\[
E[\text{evaluations}] = 2^{10} = 1024.
\]

That cost is negligible for bulk automation and provides no economic defense against encrypted storage/bandwidth abuse. It is not a confidentiality flaw, but a public deployment using defaults remains operationally unsafe.

Required deployment gate:

- calibrated, operation/size-weighted costs;
- global storage and bandwidth budgets;
- bounded concurrency and queueing;
- anonymous one-use tokens or prepaid blind vouchers for sustained use;
- published phone/browser/GPU/server benchmarks;
- no claim that PoW alone provides equitable abuse resistance.

### F5-13 — GrantEnvelope is defined but not used as recoverable evidence

`ObjectKind::GrantEnvelope` is recognized by protocol and server authorization, but the client workflow does not persist, anchor, fetch, or verify a complete Grant envelope when installing a Grant. The Head retains only `GrantRecord` summaries.

Consequences:

- countersignatures are not reconstructible from a clean client;
- nested Grant evidence depends on callers retaining external objects;
- readers cannot audit the offer/acceptance chain;
- a `grant_hash` in a summary is not useful when the object it commits to is unavailable.

The complete Grant chain should be immutable, content-addressed, anchored to the Drop, and referenced by every active `GrantRecord`.

## 6. Positive security properties retained

The following controls are substantively correct and should remain in the next protocol revision:

1. **Fresh AEAD nonces.** The v2 repeated-nonce failure remains closed.
2. **Canonical aggregate Head manifest.** It prevents v3-style cross-generation cell splicing and binds predecessor, complete cell commitments, scope, epoch, expiry, witness anchor, and authorizer.
3. **Typed command idempotency.** Create, child authorization, child persistence, CAS, and purge authorization have separate domains.
4. **Complete command commitments.** Locator, payload, authority replacement, signed request, child anchor, purge targets, batch index, and finalizer are covered.
5. **Durable child and purge records.** A cached acceptance is not reinterpreted without reloading exact durable authorization state.
6. **Current-Head child authorization.** Revocation, right, Grant, epoch, manifest, generation, object kind, ciphertext commitment, and expiry are checked transactionally.
7. **Current-Head expiry gating.** Existing children are unavailable after effective Drop expiry.
8. **Revision and visibility attribution.** Persona, Grant, scope, epoch, parent context, and stable Grant commitment are checked at object load.
9. **Current-state epoch cutover.** A current-epoch-only reader can open a full snapshot without prior content keys.
10. **Conflict preservation in the honest client.** The exact losing immutable revision is re-published as a branch rather than replaced by a new edit.
11. **Complete-or-error catalog recovery.** Partial network/decryption failure is no longer silently reported as complete recovery.
12. **Expanded recovery-share metadata.** Split identity and commitment sizes are now defensible.
13. **Honest privacy disclosures.** Browser-origin trust, direct-IP visibility, catalog-recovery grouping, and clear within-Drop control-anchor linkage are documented.
14. **Browser shell hygiene.** JavaScript parses; CSP/static-resource design is improved; capability fragments are scrubbed; plaintext Recovery Key is not intentionally persisted in `localStorage`.
15. **Release policy direction.** Distinct operator identities/public keys, canonical manifests, all-asset coverage, same-version replacement rejection, and monotonic state are useful foundations once F5-08 is repaired.

## 7. Assumption register

| ID | Assumption | Dependent findings/results | Falsification or stress probe |
|---|---|---|---|
| A5-01 | Authorized delegates may run modified clients and submit arbitrary valid protocol messages. | F5-01, F5-02, F5-04–F5-07 | Construct a valid signed revision/Head outside `Drop::edit()` and submit through the generic CAS/create API. |
| A5-02 | Immutable edit history means later authorized edits may append/merge but may not silently make prior accepted revisions unreachable. | F5-01 | Select a parentless current-generation snapshot and recover from a clean Read Link. |
| A5-03 | A current-state link issued after cutover must remain usable after every valid operation permitted to the owner. | F5-03 | Hide a pre-cutover revision after rotation, then open using only the current epoch. |
| A5-04 | Countersigning is a security/product requirement, not merely a convenience helper. | F5-04, F5-05, F5-13 | Add a bare `GrantRecord` without a delegate signature and inspect server/client acceptance. |
| A5-05 | The clear ACL and encrypted Grant state are intended to represent one authority graph. | F5-06 | Submit different but independently valid records in each representation. |
| A5-06 | A clean Recovery-Key holder must remain able to open every non-expired valid Drop. | F5-07 | Append 4097 revisions/events, erase local cache, and recover. |
| A5-07 | The release directory is untrusted and may be mutable during verification. | F5-08 | Swap manifest paths between OpenSSL invocations or serve them through a mutable filesystem. |
| A5-08 | A local attacker may corrupt or replace the keyfile but does not already know its passphrase. | F5-10 | Encode very large Argon2 parameters and measure allocation before AEAD failure. |
| A5-09 | Public deployment may use default configuration unless explicitly prevented. | F5-12 | Benchmark bulk challenge solving at difficulty 10 and compare against storage/bandwidth cost. |
| A5-10 | Rust claims must be independently executed before being treated as verified. | Verification boundary | Re-run locked tests, Clippy, Miri/fuzzing, audit/deny, WASM rebuild, TLC, and ProVerif under pinned toolchains. |

## 8. Verification performed

### Independently completed

- ZIP structural integrity and extraction;
- repository/commit/version inventory;
- SHA-256 of archive and checked-in WebAssembly;
- JavaScript syntax checks;
- Python byte-compilation;
- shell syntax checks;
- WebAssembly magic/version inspection;
- execution of the four supplied release-verifier regression tests;
- execution and byte comparison of the supplied v5 Python model against its committed output;
- source-level tracing of idempotency, child authorization, Head transitions, purge/delete, cutover, visibility, Grants, recovery, release verification, and keyfile handling;
- executable abstract reproductions for history pruning, branch/cutover liveness, authority divergence, and release-quorum path mixing.

### Not independently completed

The review container did not contain Rust/Cargo, TLC, ProVerif, Tamarin, `wasm-tools`, or dependency-audit tooling. An isolated Rust 1.90 installation attempt failed because DNS/network access was unavailable. Consequently, the following repository claims remain unverified here:

- 442 Rust tests;
- strict all-target/all-feature Clippy;
- formatting result;
- Miri and fuzz targets;
- RustSec audit and cargo-deny;
- exact source reproduction of `web/fubix_web.wasm`;
- claimed two-runner byte-identical release builds;
- Chromium end-to-end test;
- TLC state-count result;
- ProVerif/Tamarin execution.

Static source contains 439 `#[test]`/`#[tokio::test]` attributes and no `proptest!` invocation. That count neither confirms nor disproves the documented 442 executed tests, because generated/harness tests may differ.

### Artifact identities

```text
archive SHA-256:
  f261a9c98efeb52dc5288048f5ac704cea00adc9d1c955771714d974d24de12d

checked-in web/fubix_web.wasm SHA-256:
  f9ab6a835b895ad76a2ef420a7331c438da5ffc5193aefad72b4f7c2668ccc30

git commit:
  b6e9cb1bbe4b87c25ea4024787c21638126765e4

workspace/package version:
  0.5.0

protocol version:
  5
```

## 9. Required remediation order

Protocol v5 should remain **experimental / cryptographic preview**. No additional product functionality should precede these gates:

1. **Bind every Head pointer transition to one exact durable immutable child and its authenticated semantic relation.**
2. **Make the selection/event transition chain independently verifiable by clean readers.**
3. **Eliminate the 32-head/16-parent liveness contradiction and test the maximum reachable branch state.**
4. **Define valid post-cutover visibility semantics for prior-history targets.**
5. **Persist and verify complete immutable countersigned Grant envelopes; remove bare summary insertion.**
6. **Cross-bind Grant offer target, wrapped scope, current Drop, attribution mode, epoch policy, and parent target.**
7. **Use one canonical commitment for encrypted Grant records and clear server authorities.**
8. **Introduce authenticated history compaction or a protocol-enforced object budget below traversal limits.**
9. **Make release verification operate on one immutable manifest and one immutable asset snapshot.**
10. **Harden local keyfile parameter validation and atomic file creation.**
11. **Implement or remove the advertised `TRANSFER` authority.**
12. **Extend TLA+/ProVerif/Tamarin models to include malicious authorized clients and all newly identified relations.**
13. **Repeat independent build, test, fuzz, formal, witness, deployment, and operational review.**

## 10. Self-red-team quality gates

| Gate | Result |
|---|---|
| Requirement coverage | Passed for protocol, implementation, operations, release path, and prior remediation mapping. |
| Primitive-crypto claims | No new primitive break asserted; findings distinguish state-machine composition from cryptographic primitive failure. |
| Exploit preconditions | Stated explicitly. F5-01 requires only ordinary authorized edit/hide authority and a modified client. |
| False-positive check | F5-01 survives aggregate-manifest, AEAD, signature, CAS, local-checkpoint, and witness analysis because each authenticates the invalid forward state rather than its DAG relation. |
| Availability-versus-confidentiality separation | Preserved. PoW and traversal findings are not mislabeled as plaintext compromise. |
| Server-versus-client enforcement | Separated. Honest helper correctness is not treated as protocol enforcement against authorized malicious clients. |
| External claims | Rust/formal/build claims not independently executable are marked unverified rather than accepted or denied. |
| Reproducibility | Four executable models, outputs, static-evidence annex, hashes, and source ranges are supplied. |
| Unresolved contradiction | None known within the bounded reviewed source. Residual uncertainty remains where compilation/runtime tools were unavailable. |

## 11. Bounded scope expansion

| Impact | Opportunity or residual risk | Consequence |
|---|---|---|
| **High** | Make child permits consumable capabilities for one exact Head transition | Closes revision, merge, rotation, and visibility pointer substitution with one unified invariant. |
| **High** | Preserve an immutable Head-transition ledger separate from mutable Head storage | Enables clean-reader verification of semantic evolution and makes witness commitments meaningful beyond mere existence. |
| **High** | Full Grant envelopes as content-addressed children | Unifies consent, nested-chain verification, server ACL derivation, and audit recovery. |
| **High** | Authorized-writer adversary in every formal model | Prevents helper-generated honest state from making core invariants vacuous. |
| **Medium** | Authenticated prior-history accumulator at epoch cutover | Allows scoped visibility decisions about old targets without exposing plaintext. |
| **Medium** | Hierarchical merge protocol | Avoids a hard parent-count ceiling while preserving every branch. |
| **Medium** | Immutable release extraction/staging primitive | Removes signature and asset-verification pathname races. |
| **Medium** | Protocol-level cost budget for revision/event history | Prevents Recovery-Key denial through permitted writes. |
| **Low** | Raise default PoW alone | Increases honest-device cost but remains asymmetric in favor of optimized abuse; tokens/budgets are still required. |

## 12. Final determination

Protocol v5 closes the prior cross-tenant nonce-confusion deletion and substantially improves the cryptographic envelope, Head aggregation, child authorization, epoch cutover, visibility attribution, recovery, and operational honesty.

It does **not** yet provide the central integrity property promised by an immutable, attributable edit log. An authorized writer can advance to a cryptographically valid but semantically unrelated selection, and clean clients have no immutable transition evidence with which to reject it. Until Head transitions consume exact persisted-child semantics and readers can verify that relation, signed generations and witnesses can certify the existence of a forged history view rather than prevent it.

**Production disposition: reject.**

**Development disposition: retain the architecture, freeze protocol v5, and design an incompatible protocol v6 around authenticated child-to-Head transition permits and an immutable selection-transition ledger.**

## 13. Provenance

### Reviewed source

- `/mnt/data/asd13.zip`, SHA-256 `f261a9c98efeb52dc5288048f5ac704cea00adc9d1c955771714d974d24de12d`.
- Git commit `b6e9cb1bbe4b87c25ea4024787c21638126765e4`.
- Workspace version `0.5.0`, protocol version 5, AGPL-3.0-or-later.
- Detailed source extracts are preserved in `asd13-v5-static-evidence.md`.

### Standards and primary specifications used as review baselines

- RFC 5869 — HKDF.
- RFC 8032 — Ed25519.
- RFC 8439 — ChaCha20-Poly1305 nonce and AEAD requirements.
- RFC 8949 — CBOR and deterministic encoding considerations.
- RFC 9106 — Argon2.
- RFC 9180 — HPKE.
- RFC 9162 — append-only Merkle consistency model.
- RFC 9458 — Oblivious HTTP deployment separation.
- RFC 9576 / RFC 9577 — Privacy Pass architecture and HTTP authentication scheme.
- NIST FIPS 203 — ML-KEM.

No external source code was incorporated into the review artifacts. The executable reproductions are original abstract models of the reviewed control-flow invariants and use only the Python standard library.
