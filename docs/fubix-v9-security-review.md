# Fubix Protocol v9 — Adversarial Security and Integrity Review

## Review target

| Item | Value |
|---|---|
| Supplied archive | `s2.zip` |
| Archive SHA-256 | `a4f44846adb881616651745c841137722887dca81e8a61a6249e6649eb4c8dce` |
| Git commit | `b05ebcbfeb23fbc6e5eb68df9e9e23f2daa1ae2b` |
| Commit subject | `feat: implement protocol v9` |
| Protocol/package | v9 / `0.9.0` |
| Checked-in WebAssembly SHA-256 | `c45b372caacfce7cbc40d8cd47b21bf7ddc441a80d235aff2590fee850d2ed0d` |
| Review date | 2026-08-31 |

## Verdict

**Reject protocol v9 for production deployment or real secrets.**

Protocol v9 is the strongest revision reviewed so far. The three principal v8 failures are materially repaired in the core authorization path:

1. exact predecessor and successor policy vectors are now carried through immutable authorization proofs and checked by one shared policy-transition predicate;
2. a higher-generation Head is accepted only when retained checkpoints occur at the exact manifest and policy commitments in the served authorization ancestry;
3. the store and clients share a 4,096-proof authorization-chain boundary.

Those are substantive corrections. No break of XChaCha20-Poly1305, Ed25519, HPKE, HKDF, BLAKE3, or the canonical codec was established in this review.

The remaining release blockers are now concentrated in a different layer: **durability and provenance of rollback anchors, recovery-catalog merge semantics, and resource isolation**. The core proof chain is stronger than the state-management code that supplies its trust anchors.

The most serious concrete defect is this:

> A successful CLI edit, revocation, rotation, visibility operation, merge, or expiry change advances the remote Head but does not persist the resulting authenticated checkpoint. A malicious service can immediately replay the pre-operation Head and the same client accepts it as the latest state.

A second critical composition failure occurs during recovery:

> `fubix shelf recover` replaces the existing local Shelf with server-recovered catalog state before establishing that its checkpoints descend from the device’s previously trusted checkpoints. Recovery can therefore erase the very rollback anchor needed to reject the replay.

A clean device has an unavoidable additional limitation: a Recovery Key plus one mutable Byzantine catalog service cannot prove that the returned encrypted catalog and Heads are the latest versions. The repository documents that independent witnesses are not deployed, but the current recovery UI and state model still treat replayable recovered checkpoints as usable trust anchors.

## Release-blocking findings

| ID | Severity | Finding | Minimum adversary | Principal consequence |
|---|---:|---|---|---|
| F9-01 | **Critical** | Successful CLI mutations are not durably checkpointed after CAS | Malicious or equivocating service after one legitimate mutation | Immediate undetectable rollback of the user’s own edit, revocation, rotation, expiry, merge, or visibility change |
| F9-02 | **Critical** | Recovery can replace or outrank an existing trusted checkpoint before ancestry verification | Malicious service replaying an older catalog; or conflicting valid multi-device catalog state | Local rollback protection is erased or displaced by untrusted recovery data |
| F9-03 | **High / critical assurance gap** | Clean-device recovery has no independently fresh catalog root | One Byzantine mutable catalog/blob service | Authentic but stale Shelf and Drop state is accepted as successful recovery |
| F9-04 | **High** | Shelf recording and catalog merging can downgrade authority and silently discard conflicts | Honest user activity on multiple devices; malicious service ordering duplicate slots | Recoverable Control authority can become Read-only; same-generation forks are hidden |
| F9-05 | **High** | Catalog slot address derives from unauthenticated local import time | Clock skew, multi-device import, or malicious local clock | Duplicate records, recovery nondeterminism, or a live Drop placed outside every current recovery scan |
| F9-06 | **High** | The shipped Grant workflow cannot install a countersigned Grant; Shelf-level stewardship is absent | Ordinary user workflow | Delegated edit authority cannot become active through the CLI/browser; account/Shelf control requirement is unmet |
| F9-07 | **High** | One delegate can monopolize almost all non-controller Drop capacity; revoked Grant slots never compact | Authorized delegate with `DELEGATE` or a repeatedly usable mutation right | Permanent collaboration denial and exhaustion of future Grant capacity |
| F9-08 | **High/Medium** | Grant time expiry is not end-to-end enforceable against a malicious service | Malicious service plus an expired signing key | Backdated post-expiry transitions can verify as historically timely |
| F9-09 | **Medium** | Catalog slots can retain expired capabilities and metadata for approximately another 187 days | Later Recovery-Key compromise or storage disclosure | Retention exceeds the Drop’s configured lifetime; stale descriptors remain decryptable if the root is later exposed |
| F9-10 | **Medium** | `purge` deliberately strands a live but unreopenable Head, and the normal CLI delete path then cannot start | Controller invoking the documented purge command | Zombie Drop that remains allocated but cannot be reopened or normally removed |
| F9-11 | **Low** | The submitted ZIP contains eight ignored runtime database files | Packaging error | Future handoffs can accidentally include operational state or secrets |
| F9-12 | **Low** | CLI recovery-share warning contradicts implemented fail-closed reconstruction | Ordinary user | Misleading recovery guidance despite correct cryptographic validation |

---

# 1. Confirmed v8 remediation

## 1.1 Exact historical policy transitions

`HeadAuthorization` now binds exact signed predecessor and successor Head manifests, exact predecessor and successor `ServerAuthority` vectors, operation, required right, authorizer, policy evidence, epochs, lineage, and predecessor proof. `policy_transition_valid()` is shared by the store and clean-client replay path.

The policy verifier now checks:

- one canonical controller root;
- exact root continuity;
- Grant parentage, depth, validity, and attenuation;
- complete countersigned Grant evidence for delegation;
- exact one-Grant addition or exact permitted revocation delta;
- byte-for-byte unchanged policy for non-policy operations.

This closes the v8 temporary-root-substitution and successor-policy-laundering construction in the principal implementation path.

Primary implementation: `crates/fubix-proto/src/objects/authorization.rs:475–1036`.

## 1.2 Exact checkpoint ancestry

The v9 client distinguishes a numeric checkpoint floor from ancestry. During authorization-chain replay, retained checkpoints are required to match the exact manifest and authority commitment at their generation. A merely higher alternate branch no longer suffices.

Primary implementation:

- `crates/fubix-client/src/shelf.rs:278–388`;
- `crates/fubix-client/src/drop.rs:2470–2556`;
- `docs/PROTOCOL-v9.md:34–52`.

This closes the isolated v8 higher-generation fork exploit **when the correct retained checkpoint is actually supplied and preserved**. Findings F9-01 through F9-03 concern the lifecycle and provenance of that checkpoint, not the ancestry predicate itself.

## 1.3 Authorization proof limit agreement

The protocol and store now share:

```text
MAX_AUTHORIZATION_PROOFS = 4096
```

The store checks the same boundary at immutable authorization-proof admission that clean clients use during replay. This closes the specific v8 2,049-proof honest-store/client contradiction.

## 1.4 Other retained improvements

The following earlier repairs remain present:

- fresh random XChaCha20-Poly1305 nonces;
- signed aggregate Head manifests;
- public authenticated child semantics as the sole topology authority;
- selection-lineage barriers for rotation and repair;
- typed request-bound idempotency;
- durable child permits and purge records;
- current-Head expiry and authority gating;
- exact revision Persona-to-Grant binding;
- branch preservation under concurrent edit races;
- complete-or-error catalog probing;
- full-width recovery-share identifiers and reconstructed-root commitments;
- authoritative inventory-driven whole-Drop deletion;
- immutable release-manifest snapshot verification;
- atomic local keyfile writes and fixed trusted KDF limits;
- source-export allowlisting from `git archive HEAD`.

---

# 2. F9-01 — Successful CLI mutations are not durably checkpointed

## 2.1 Source path

Every non-ephemeral CLI command calls `open_drop()`:

```text
open_drop()
  load persisted Shelf checkpoint A_n
  Drop::open_checked(..., A_n)
  shelf.record(current remote Head A_n)
  local.save_shelf()
  return Drop
```

Source: `crates/fubix-cli/src/main.rs:1087–1113`.

The command then performs its mutation:

- edit: `main.rs:637–657`;
- hide/restore: `668–691`;
- merge: `694–708`;
- rotate: `711–722`;
- expiry: `725–741`;
- revoke: `1066–1081`.

The mutation pipeline updates only the in-memory `Drop` after successful CAS:

```text
self.head = next
self.head.generation = accepted.generation
self.head_sealed = accepted_sealed
...
```

Source: `crates/fubix-client/src/drop.rs:1926–1942`.

No command subsequently calls `Shelf::observe_authenticated()`, `Shelf::record()`, or `Context::save_shelf()` with the successor Head. The local operation journal is used for Drop creation only.

The pre-command `open_drop()` persistence also invokes `local.save_shelf()` rather than `Context::save_shelf()`, so even a newly observed Head is not published to the recoverable catalog at that point.

## 2.2 Attack trace

Let the last durable local checkpoint be:

```text
A10 = manifest at generation 10
```

The user executes:

```text
fubix revoke <control-link> <grant-id>
```

1. `open_drop()` verifies and persists A10.
2. The revocation succeeds; the service stores A11.
3. CLI prints `Revoked.`
4. Process exits with the Shelf still checkpointed at A10.
5. A malicious service retains or reconstructs the valid A10 Head and serves it on the next open.
6. `Drop::open_checked(..., checkpoint=A10)` finds exact ancestry at A10 and accepts it.

The same construction rolls back:

- a content edit;
- a key rotation;
- a visibility change;
- an expiry shortening;
- a branch merge;
- a Grant revocation.

The attack does not forge a signature, Head, authorization proof, or ciphertext. It exploits omission of the accepted successor from durable client state.

Independent model output:

```text
post-mutation Head: A11
persisted Shelf checkpoint: A10
rollback to pre-mutation Head accepted: True
successful mutation omitted from accepted ancestry: True
```

## 2.3 Severity

**Critical.** Rollback protection is load-bearing, and the failure affects the ordinary native client after every successful mutation. A revoked writer or old content epoch can be restored immediately after the CLI explicitly reported success.

## 2.4 Required correction

After every successful Head mutation, before reporting success:

1. derive the exact successor manifest and policy commitment;
2. call `Shelf::observe_authenticated(&drop, now)`;
3. atomically persist the Shelf;
4. in the recoverable profile, publish the updated descriptor;
5. persist the post-publish dirty state;
6. only then print success.

That still leaves a crash window between remote CAS and local checkpoint persistence. Close it with a durable transition journal:

```text
PendingMutation {
    Drop scope,
    operation,
    predecessor checkpoint,
    expected successor generation,
    expected successor manifest commitment,
    request nonce,
    phase
}
```

The journal must be written before CAS. On restart, the client fetches the Head and accepts only one of:

- the predecessor, proving CAS did not commit;
- the exact expected successor or a descendant containing it;
- an explicit fork/error requiring reconciliation.

The browser has a narrower but still real crash boundary between remote completion, `engine.apply()`, and local-storage persistence. The same journal or an independently durable witness receipt is required for the strong malicious-server claim.

---

# 3. F9-02 — Recovery can destroy a stronger trusted checkpoint

## 3.1 CLI overwrite path

`fubix shelf recover` performs:

```text
recovered = Shelf::recover(...).into_complete()
context.save_shelf(&local, &mut recovered)
```

It does not load or merge the existing local Shelf first. Source: `crates/fubix-cli/src/main.rs:870–888`.

Therefore a replayed but authentic old catalog descriptor can replace a newer device checkpoint.

Attack:

```text
local trusted checkpoint: A10
catalog service replays:  descriptor with A5
CLI saves recovered Shelf: A5
next Head replay:          A5
ancestry check:            succeeds relative to A5
```

Independent model output:

```text
checkpoint after replayed recovery: A5
older Head accepted after recovery overwrite: True
previously trusted A10 retained: False
```

## 3.2 Browser merge path

The browser does not replace the whole Shelf, but its merge rule remains unsafe:

```rust
keep local iff existing.generation >= incoming.generation
otherwise replace the entire descriptor
```

Source: `crates/fubix-client/src/shelf.rs:416–436` and `crates/fubix-web/src/engine.rs:322–339`.

Problems:

- a higher-generation incoming checkpoint replaces the local descriptor before ancestry against the local checkpoint is proved;
- a same-generation different manifest is silently ignored rather than reported as a fork;
- an incoming descriptor with no checkpoint can replace one with a checkpoint because the `zip()` predicate evaluates to false;
- title, tags, authority capability, Grant ID, and witness heads are replaced as one unit.

## 3.3 Required correction

Catalog recovery must produce **untrusted observations**, not trusted checkpoints.

A safe merge requires:

1. retain every existing local/device/witness anchor;
2. never lower or remove an existing anchor;
3. classify a recovered checkpoint as `server_recovered_unanchored`;
4. open the corresponding Drop while supplying all retained anchors;
5. require the incoming checkpoint and current Head to lie in the same exact authenticated ancestry;
6. only then promote and persist the newer checkpoint;
7. treat same-generation manifest or policy disagreement as an explicit fork error;
8. never overwrite a stronger capability with a weaker one during this process.

The CLI must load the current Shelf and perform that verified merge. It must not use `save_shelf(recovered)` as replacement semantics.

---

# 4. F9-03 — Clean-device recovery has no fresh root

## 4.1 Property boundary

A catalog slot is a mutable encrypted object with a monotonic generation. A clean client knows the decryption/authorization keys derived from the Recovery Key, but it does not know the greatest generation previously accepted.

`Shelf::recover()` accepts any AEAD-valid `CatalogSlot` returned from each probed locator and inserts live descriptors. Source: `crates/fubix-client/src/shelf.rs:607–738`.

The server can replay:

- an older valid catalog slot;
- an older valid catalog descriptor;
- the older valid Head named by that descriptor;
- the older valid authorization history;
- the older valid witness receipts embedded in that Head.

On a clean device there is no local A10 checkpoint against which to reject A5. A replayed witness receipt proves that A5 was once logged; it does not prove that A5 is the latest application state.

Independent model output:

```text
actual latest state: A10
malicious service replays catalog and Head: A5
all returned ciphertext/signatures remain authentic: True
clean-device recovery accepts replay: True
omitted later states detectable without another anchor: False
```

## 4.2 Why complete-or-error probing is insufficient

The recovery report distinguishes occupied, absent, malformed, transport, and task outcomes. This is valuable availability/error handling. It does not authenticate absence or freshness:

- an HTTP-level absence is not a cryptographic non-membership proof;
- a complete set of replies can be a complete set of stale replies;
- slot generation is useful only after a client has retained a prior generation;
- an append-only witness log can contain both an old and a newer Head without telling an offline client which application branch should be considered current.

RFC 9162-style Merkle consistency proves append-only log evolution, not application-object ancestry or latest-value semantics.

## 4.3 Required correction

At least one independent monotonic source is required:

- an append-only catalog-update chain whose roots are submitted to independently operated witnesses;
- direct client retrieval of the latest signed witness tree heads from independently pinned witness endpoints;
- gossip among trusted devices;
- a quorum of non-colluding catalog replicas;
- an offline signed recovery checkpoint carried with the Recovery Key backup.

Clean recovery should report one of:

```text
rollback-anchored recovery
quorum-anchored recovery
witness-anchored recovery
unanchored recovery — freshness unknown
```

It must not treat a checkpoint recovered from the same mutable service as independently trusted evidence against that service.

---

# 5. F9-04 — Authority downgrade and conflict loss in Shelf merging

## 5.1 Opening a weaker link replaces stronger authority

`Shelf::record()` preserves local title and creation time for an existing Drop but unconditionally replaces `CatalogAuthority` with the capability used for the current open. Source: `crates/fubix-client/src/shelf.rs:190–252`.

Consequently:

```text
Shelf currently stores: Control capability
user opens same Drop through: Read Link
Shelf after record: Read capability
```

The next recoverable-catalog publication can permanently remove the only recoverable copy of Control authority even though the user did nothing intended to relinquish it.

## 5.2 Higher generation replaces authority, annotations, and checkpoint as one unit

`merge_entry()` decides solely by checkpoint generation. It does not define a capability lattice or preserve incomparable authorities. A higher-generation Read descriptor can replace a lower-generation Control descriptor.

Same-generation different manifests are not errors. They silently keep the local descriptor.

## 5.3 Duplicate slots are last-writer wins

`Shelf::absorb()` performs unconditional `entries.insert(scope, descriptor)`. Native recovery consumes asynchronous probe completions, so the selected duplicate can depend on completion order. `CatalogSlot::upsert()` only deduplicates within one slot; it cannot reconcile the same Drop placed in multiple epochs.

Independent model output:

```text
opening Read Link downgrades stored Control: True
higher-generation recovered Read replaces local Control: True
same-generation manifest conflict is reported: False
duplicate-slot recovery can select weaker stale descriptor: True
```

## 5.4 Required correction

A catalog descriptor must not contain one destructively replaceable authority. Use either:

- a set of independently validated scoped capabilities keyed by Grant ID; or
- a non-downgrading capability selection rule that retains all incomparable authorities and chooses a preferred one for UI use.

Merge dimensions independently:

```text
checkpoint anchors: exact-ancestry merge, conflict on equal generation mismatch
authorities: retain maximal/incomparable valid capabilities
title/tags: explicit local conflict policy
witness heads: union by witness with consistency verification
creation epoch: one authenticated canonical value
expiry: only from authenticated Head
```

Do not use one descriptor’s generation to overwrite unrelated dimensions.

---

# 6. F9-05 — Catalog location depends on local import time

## 6.1 Source path

For a first local record, `Shelf::record()` sets:

```rust
created_at: now.coarse()
```

Source: `crates/fubix-client/src/shelf.rs:227–246`.

The slot epoch is then:

```text
epoch = created_at / 7 days
```

Source: `crates/fubix-proto/src/objects/catalog.rs:81–101`.

Recovery scans only the current 27 weekly epochs. Source: `catalog.rs:128–142`.

## 6.2 Consequences

### Multi-device duplicates

Two devices importing the same Drop at different times place it in different epoch slots. Both records remain valid. Recovery then depends on duplicate merge order, triggering F9-04.

### Clock-behind orphan

A client clock more than the recovery window behind places a live Drop in an epoch the current scan never probes.

### Clock-ahead delayed/permanent orphan

A client clock ahead places the descriptor in a future epoch not yet probed. Catalog slots are bounded by the store to approximately 187 days from server-side creation. A sufficiently future-skewed address can expire before its epoch ever enters the recovery scan.

Independent model output:

```text
recovery epochs searched: 27
future-skewed slot visible in current scan: False
slot expires before its epoch first enters the scan: True
past-skewed slot visible in current scan: False
```

## 6.3 Required correction

Derive the catalog epoch from an authenticated immutable Drop value, not local wall time. The present Head already carries `absolute_max_expiry`; because the maximum lifetime is fixed, a canonical creation bucket can be derived from:

```text
absolute_max_expiry - MAX_LIFETIME
```

Alternatively include an authenticated canonical creation epoch in the genesis Head and every capability descriptor.

During migration or conflict repair, enumerate all old candidate locations for that scope, merge them deterministically, write the canonical slot, and remove/tombstone obsolete duplicates.

---

# 7. F9-06 — Delegation workflow and Shelf stewardship remain incomplete

## 7.1 No Grant installation command

The CLI exposes:

```text
invite
grant
countersign
revoke
```

It does not expose an `install` command. Source: `crates/fubix-cli/src/main.rs:193–230`.

The recipient’s `countersign` command explicitly prints:

```text
Send this back so the grantor can install it
```

Source: `main.rs:1022–1063`.

No CLI or browser path calls `Drop::install_grant()`. Repository-wide search finds installation only in library/test code. Thus a countersigned editor Grant cannot become part of the active Head policy through the shipped product.

Read capability material may be usable independently because reads do not require installation, but editable/delegable authority is not server-active until the full Grant is installed.

## 7.2 No Shelf/account target

`TargetScope` has one variant:

```rust
TargetScope::Drop(DropScope)
```

Source: `crates/fubix-proto/src/objects/grant.rs:60–106`.

There is no Shelf snapshot, steward feed, future-Drop delegation, or account-level co-controller target, despite the original requirement for countersigning another identity at account or entry level.

## 7.3 Nested delegation inaccessible in shipped path

The CLI hardcodes:

```rust
max_delegation_depth: 0
```

Source: `main.rs:992–1000`.

The lower-level protocol supports depth up to eight, but the product workflow does not expose it.

## 7.4 Required correction

Add:

```text
fubix grant install <control-link> <countersigned-grant-token>
```

and a browser equivalent. Installation must:

1. verify the complete Invitation, offer, acceptance, scope, rights, epochs, parent, and one-time claim;
2. persist the immutable Grant envelope;
3. commit the exact policy transition;
4. checkpoint and publish the successor Head before reporting success.

For Shelf-level control, define a separate encrypted steward feed or snapshot protocol. Do not share the Recovery Key as the ordinary implementation of co-management; that is root cloning, not scoped delegation.

---

# 8. F9-07 — Resource isolation permits delegate monopolization

## 8.1 Current bounds

```text
MAX_DROP_CHILD_OBJECTS     = 4096
CONTROLLER_OBJECT_RESERVE  = 64
MAX_GRANT_CHILD_OBJECTS    = 4096
MAX_GRANTS                 = 256
```

Sources:

- `crates/fubix-store/src/engine.rs:430–449`;
- `crates/fubix-proto/src/objects/grant.rs:51–56`;
- `engine.rs:978–1021`.

A non-controller can therefore consume up to 4,032 Drop object positions—the entire non-controller share—because the per-Grant ceiling is not a fair-share ceiling.

The 64-object controller reserve preserves emergency controller work, but every other delegated writer can be denied service.

## 8.2 Grant-record exhaustion

Revoked and expired Grant records remain in the canonical authority graph as historical/revocation evidence. There is no policy compaction transition. A delegate with delegation authority can create and revoke self-controlled Grants until the 256-record limit is reached. Revocation does not reopen a slot.

## 8.3 Low-semantic-value mutation exhaustion

A holder of a repeatedly usable right such as `EXPIRY` can alternate between two valid expiry values. Each accepted mutation consumes immutable authorization-proof/storage capacity. The protocol rejects exact no-ops, but not low-value toggling.

Model result:

```text
non-controller Drop object budget: 4032
one Grant may consume: 4032
other non-controller capacity afterward: 0
non-root Grant slots: 255
slots after creating and revoking all Grants: 0
average interval to consume 4032 operations over 180 days: 1.071 hours
```

The 64 MiB per-Grant byte cap may bind before the object cap depending on proof size, but that does not provide fair isolation among delegates.

## 8.4 Required correction

Implement:

- controller-configurable per-Grant object and byte subquotas;
- a default fair-share ceiling substantially below the whole Drop budget;
- operation-class budgets for authorization proofs, attachments, Grants, and semantic history;
- rate limits or coalescing for repeated expiry/visibility toggles;
- bounded reclaimable reservations;
- an authenticated policy-compaction/checkpoint mechanism preserving historical proof commitments while freeing current-policy slots;
- garbage collection for immutable objects abandoned by failed CAS attempts;
- controller-reserved capacity in every relevant budget, including authorization-proof depth.

---

# 9. F9-08 — Time-bounded Grants are not end-to-end against a malicious service

Grant validity is checked against `HeadIntent.authorized_at`, which is a signer-provided timestamp. The honest store also checks its own clock. A malicious store can accept an expired key and a newly generated proof whose signed time is backdated into the Grant’s validity interval.

A clean client can prove only:

```text
claimed time lies within Grant interval
claimed times are ordered consistently
```

It cannot prove that the signature was created at that time.

The repository correctly states this boundary in `docs/IMPLEMENTATION.md:42–44`. The remaining issue is property naming and reliance: wall-clock Grant expiry is an honest-store control, not an end-to-end authorization fact.

Required alternatives:

- generation- or policy-epoch-bounded Grants;
- an independently witnessed transition commitment obtained before `valid_until`;
- short-lived threshold-signed time permits;
- explicit documentation that malicious-server expiry requires retained checkpoints preventing alternate forks.

Do not state simply that an expired key cannot authorize future transitions under the malicious-server model.

---

# 10. F9-09 — Catalog retention exceeds Drop retention

Every catalog slot is requested with an expiry approximately:

```text
session.now + 180 days + 7 days
```

Source: `crates/fubix-client/src/shelf.rs:537–580`.

The server independently clamps CatalogSlot lifetime to the same maximum. Source: `crates/fubix-store/src/engine.rs:1814–1829`.

The slot may therefore retain an encrypted descriptor containing:

- full capability fragment;
- Grant ID and rights;
- local title and tags;
- exact rollback checkpoint;
- witness heads;
- Drop timing metadata

for approximately 187 days after a late import or publication, even when the Drop itself has one day remaining.

`write_slot()` does not call `CatalogSlot::prune(now)` before resealing. Expired descriptors survive until explicit Shelf pruning or slot expiry.

This does not let the service decrypt the descriptor. It increases the consequence of later Recovery-Key compromise and conflicts with a strict interpretation that all user-entered metadata expires with the Drop.

Required correction:

1. prune expired descriptors before every slot write;
2. request slot expiry equal to the maximum live descriptor boundary in that slot plus only the minimum epoch-overlap margin;
3. delete or tombstone empty slots;
4. publish catalog deletion when a Drop is deleted or forgotten;
5. expose catalog-retention semantics separately from Drop-content retention.

---

# 11. F9-10 — Purge creates a stranded live Drop

`purge_history()` removes every client-observed revision, visibility, transition, authorization, and attachment locator while leaving the Head. Source: `crates/fubix-client/src/drop.rs:1621–1713`.

The regression test explicitly establishes the intended result:

```text
Head remains
Drop::open() returns IncompleteHistory
```

Source: `crates/fubix-client/tests/protocol.rs:1544–1598`.

The CLI then exits. A later `fubix remove` starts by calling `open_drop()`, which cannot reconstruct the purged Drop. Therefore the normal command cannot reach `drop.delete()`.

The library test succeeds in deleting only because it retains the already-open in-memory `Drop` object across purge and delete. The CLI does not.

Independent model output:

```text
Head remains after purge: True
required history remains after purge: False
clean client can reopen Drop: False
normal CLI remove path can subsequently start: False
```

Required correction options:

- rename the operation to `crypto-shred-history` and make the stranded-state consequence explicit;
- combine purge with an authenticated cutover Head containing a minimal live snapshot and compact authorization accumulator;
- provide a controller-only `remove-by-capability` flow that verifies current server authority and exact Head commitment without requiring full history reconstruction;
- retain a local signed deletion token before purge;
- use authoritative server inventory rather than client-observed history for an “all history” claim.

---

# 12. Lower-severity findings

## 12.1 Runtime database files in the review ZIP

The archive contains:

```text
fubix-data/shard-000.redb
...
fubix-data/shard-007.redb
```

Each is 1,056,768 bytes and all eight have SHA-256:

```text
cd7f02e0777a503060e739123b367fbacaf28ec168a24adbd9ebacaa27ab9a60
```

They appear to be identical initialized/empty stores; no secret was identified. They are ignored by Git and excluded by the source-export script. The handoff ZIP nevertheless demonstrates that ad hoc workspace packaging can include runtime state. Security reviews and releases should be built exclusively from the allowlisted source export.

## 12.2 Incorrect Shamir warning

`recovery::combine()` rejects:

- fewer than threshold shares;
- inconsistent split IDs, thresholds, totals, commitments, or indices;
- duplicate shares;
- reconstructed roots failing the full 256-bit commitment.

Source: `crates/fubix-proto/src/recovery.rs:343–397`.

The CLI nevertheless prints:

```text
Shamir reconstruction from too few produces an unrelated value rather than an error.
```

Source: `crates/fubix-cli/src/main.rs:501–516`.

That statement describes an older failure mode and is false for v9. Remove it; report successful verification of threshold/set identity and root commitment instead.

---

# 13. Threat-model disposition

## 13.1 Properties currently strong under the stated assumptions

| Property | Current assessment |
|---|---|
| Content confidentiality against storage-only compromise | Strong, assuming endpoint/client integrity, correct RNG, and primitive implementation |
| Per-object integrity | Stronger; no AEAD or signature bypass established |
| Head semantic integrity with an honest store and conforming client | Materially improved |
| Historical policy replay when supplied the correct checkpoint | Materially improved |
| Cross-Drop cryptographic key separation | Present by construction in reviewed paths |
| Normal absolute 180-day Head lifetime | Present in reviewed store lifetime type |
| Whole-Drop active-store deletion under honest-store semantics | Substantially improved through inventory-driven deletion |
| Release manifest consistency | Materially improved in supplied verifier tests |

## 13.2 Properties not yet established

| Property | Blocking reason |
|---|---|
| Rollback resistance for ordinary CLI mutations | F9-01 |
| Preservation of local rollback anchors through recovery | F9-02 |
| Fresh clean-device recovery against one malicious service | F9-03 |
| Non-downgrading multi-device authority recovery | F9-04/F9-05 |
| Complete usable delegation workflow | F9-06 |
| Fair multi-delegate availability | F9-07 |
| Malicious-server enforcement of wall-clock Grant expiry | F9-08 |
| Drop-coincident catalog erasure | F9-09 |
| Recoverable state after selective history purge | F9-10 |
| Malicious-origin browser resistance | No independently authenticated client distribution in the web profile |
| Source-address anonymity | Tor/OHTTP/relay deployment absent |
| Independent consistency witnessing | No independently operated and pinned witness deployment ships |

## 13.3 Browser-origin boundary

The browser profile continues to trust the origin on every load. Non-extractable WebCrypto keys do not prevent hostile same-origin script from invoking those keys, reading plaintext after decryption, or exporting the user-visible capability through another channel. CSP and a narrow WASM import surface reduce accidental exposure; they do not authenticate the top-level application against its own server.

## 13.4 Network privacy boundary

Direct HTTP(S) exposes source and timing to the service. OHTTP can separate client network identity from request content only under the specified relay/gateway non-collusion assumptions; it does not conceal application-layer Drop topology from the storage gateway. The repository does not deploy OHTTP, Tor, onion service, relay separation, or independent operators.

---

# 14. Assumption Register

| ID | Assumption | Results depending on it | Falsification/stress probe |
|---|---|---|---|
| A9-01 | The endpoint and browser/native process are not compromised | All plaintext and key confidentiality | Inject a same-origin script/extension that invokes keys, reads DOM, clipboard, memory-facing ABI, and local state |
| A9-02 | OS CSPRNG produces independent random values | AEAD nonce, key, locator, and identifier security | Force RNG repetition/failure across process clone, tab clone, crash restore, and concurrent creation |
| A9-03 | The client artifact is authentic | Protection from malicious application origin | Serve a targeted bundle that exports fragments/plaintext; verify signed client refuses it |
| A9-04 | A retained checkpoint is durable and cannot be silently replaced | Rollback and revocation integrity | Crash and restart between CAS and local save; run `shelf recover` against replayed catalog |
| A9-05 | Clean recovery has an independent freshness source | Latest-state recovery | Replay a complete old catalog, old Head, and old valid witness receipt to a clean device |
| A9-06 | Client clocks remain within the catalog epoch window | Catalog discoverability | Set clock ±30 weeks during first import and attempt immediate and delayed clean recovery |
| A9-07 | Multiple devices merge descriptors without losing authority | Recoverable Control/Grant material | Publish Control on one device and Read on another at higher/same generation; vary probe completion order |
| A9-08 | A successful mutation is durably recorded before success is exposed | Revocation/rotation/edit durability | Kill process immediately after server CAS at every instruction boundary and replay predecessor |
| A9-09 | Grant validity time is enforced by an honest clocked store | Time expiry | After expiry, sign a proof with a backdated `authorized_at` and have a malicious store accept it |
| A9-10 | Delegates do not intentionally exhaust shared resource budgets | Collaboration availability | One Grant consumes object/byte budget, cycles expiry, and fills Grant slots with self-controlled invitations |
| A9-11 | Catalog retention beyond Drop expiry is acceptable | Six-month deletion claim | Publish a one-day-remaining Drop into a fresh slot; inspect record survival after Drop expiry |
| A9-12 | Purge users retain an in-memory deletion path | Post-purge cleanup | Run CLI purge, exit, then attempt ordinary CLI remove from a fresh process |
| A9-13 | Independent witness/publication operators do not collude | Strong consistency/source privacy profiles | Operate all roles under one observer and correlate timing, commitments, and application records |
| A9-14 | Authorized recipients may retain plaintext indefinitely | Revocation/deletion limits | Copy, screenshot, export, and cache every revision before revocation |
| A9-15 | Provider logging/backup behavior matches policy | Retrospective metadata minimization | Audit proxy, object store, host, load balancer, DNS, crash, flow, support, and backup systems separately |
| A9-16 | The supplied Rust claims correspond to executed binaries | Test/formal/release evidence | Rebuild from the exact clean commit on independent runners and compare every asset byte and test transcript |

---

# 15. Verification performed

## 15.1 Independently completed

- ZIP integrity, CRC, path-traversal, duplicate-name, and symlink checks;
- archive and WebAssembly SHA-256 calculation;
- Git commit, parent, status, object integrity, and whitespace checks;
- Rust source/test inventory;
- Python, JavaScript, and shell syntax validation;
- WebAssembly magic/version validation;
- execution and byte-for-byte comparison of the supplied v9 finite model;
- all eight supplied release-verifier regression tests;
- all four supplied source-export regression tests;
- source-level tracing of authorization replay, Shelf recording/recovery, catalog location, Grants, quotas, purge/delete, and release handling;
- five independent executable adversarial abstractions.

## 15.2 Not independently executable in this environment

The environment did not contain:

- Rust/Cargo or the pinned Rust 1.90 toolchain;
- Clippy or Miri;
- cargo-audit or cargo-deny;
- wasm-tools;
- TLC;
- ProVerif;
- Tamarin;
- ShellCheck.

Therefore this review does **not** independently confirm the repository’s claimed Rust tests, Clippy/Miri/fuzzing, RustSec/cargo-deny results, TLA+/ProVerif runs, browser integration, or source-to-WASM/native reproducibility.

The repository contains 486 static `#[test]`/`#[tokio::test]` attributes. Static inventory is not an executed test result.

## 15.3 Executed model results

### Checkpoint persistence and recovery

```text
post-mutation Head: A11
persisted Shelf checkpoint: A10
rollback to pre-mutation Head accepted: True
successful mutation omitted from accepted ancestry: True
checkpoint after replayed recovery: A5
older Head accepted after recovery overwrite: True
previously trusted A10 retained: False
corrected rollback accepted: False
corrected recovery may replace A11 with A5: False
```

### Catalog merge

```text
opening Read Link downgrades stored Control: True
higher-generation recovered Read replaces local Control: True
same-generation manifest conflict is reported: False
duplicate-slot recovery can select weaker stale descriptor: True
authority-lattice merge retains Control: True
```

### Clean recovery freshness

```text
actual latest state: A10
malicious service replays catalog and Head: A5
all returned ciphertext/signatures remain authentic: True
clean-device recovery accepts replay: True
omitted later states detectable without another anchor: False
```

### Resource monopolization

```text
non-controller Drop object budget: 4032
one Grant may consume: 4032
other non-controller capacity afterward: 0
non-root Grant slots: 255
slots after creating and revoking all Grants: 0
```

### Catalog clock and purge liveness

```text
future-skewed slot visible in current scan: False
slot expires before its epoch first enters the scan: True
past-skewed slot visible in current scan: False
Head remains after purge: True
clean client can reopen Drop: False
normal CLI remove path can subsequently start: False
```

---

# 16. Required protocol-v10 order

1. **Add durable post-mutation checkpointing to every client operation.**
2. **Journal the expected successor before CAS and reconcile it after restart.**
3. **Never let recovery replace a retained trust anchor before exact ancestry verification.**
4. **Define clean recovery as unanchored unless an independent fresh witness/quorum/offline checkpoint is available.**
5. **Replace single-capability catalog descriptors with non-downgrading multi-authority state.**
6. **Make same-generation manifest/policy disagreement a hard fork error.**
7. **Derive catalog epoch from authenticated immutable Drop creation state, not local import time.**
8. **Canonicalize and garbage-collect duplicate catalog records.**
9. **Ship Grant installation in CLI and browser, with post-install checkpoint durability.**
10. **Implement a separately specified Shelf-stewardship protocol or explicitly remove that requirement.**
11. **Introduce per-Grant fair-share quotas and policy/history compaction.**
12. **State wall-clock Grant expiry as honest-store-only unless independently timestamped.**
13. **Prune catalog records on every write and align slot retention with live descriptors.**
14. **Redesign purge so the Drop remains administratively recoverable/deletable.**
15. **Extend formal models to checkpoint persistence, recovery replacement, duplicate catalog slots, authority lattices, clock skew, and quota monopolization.**
16. **Add binary integration regressions reproducing F9-01 through F9-10.**
17. **Build and verify releases only from the allowlisted clean source export, never an ad hoc workspace ZIP.**

The two mandatory correspondence properties for v10 are:

```text
SuccessfulMutationReported(device, successor)
    => successor is durably retained as a local or independently witnessed anchor
       before the report is exposed
```

and:

```text
RecoveryMerge(existing_anchor, recovered_state)
    => recovered_state cannot remove, weaken, or supersede existing_anchor
       until exact authenticated ancestry is proved
```

---

# 17. Self-red-team and quality gates

## Contradiction checks

- The v9 exact-ancestry verifier is not described as broken. The defect is that clients fail to persist or preserve the correct anchors supplied to it.
- Clean recovery replay is not presented as an AEAD/signature failure. All replayed objects can be authentic.
- The witness limitation distinguishes append-only log consistency from application-state freshness and ancestry.
- Grant time expiry is separated into honest-store enforcement and malicious-server end-to-end enforcement.
- Purge is distinguished from whole-Drop delete and from recipient-copy erasure.
- Resource exhaustion is bounded by both object and byte limits; the report does not assume the object ceiling always binds first.
- The runtime `.redb` files are reported as packaging risk; no unsupported claim that they contain secrets is made.

## Falsification conditions

The principal findings would be invalidated by the following evidence:

- F9-01: a post-mutation path, not identified in the reviewed source, atomically persists the exact successor checkpoint before CLI success;
- F9-02: recovery merges against retained checkpoints using exact ancestry before any local overwrite;
- F9-03: a separately contacted, independently pinned monotonic catalog/witness root is required during clean recovery;
- F9-04: the Shelf retains multiple authorities or proves non-downgrading replacement semantics;
- F9-05: catalog epoch is derived from authenticated Drop genesis rather than first local record time;
- F9-06: a shipped install/steward workflow exists outside the reviewed command/ABI surface;
- F9-07: hidden per-Grant fair-share or policy-compaction rules constrain the modeled consumption;
- F9-10: a fresh-process deletion path exists that does not require reopening purged history.

No such evidence was found in the supplied commit.

---

# 18. Provenance

## Repository evidence

- Fubix commit `b05ebcbfeb23fbc6e5eb68df9e9e23f2daa1ae2b`.
- Supplied archive SHA-256 `a4f44846adb881616651745c841137722887dca81e8a61a6249e6649eb4c8dce`.
- Exact source excerpts and command transcripts are included in the accompanying evidence annex and verification output.

## External standards

- RFC 9162, *Certificate Transparency Version 2.0*. Used only for the distinction between append-only Merkle-log consistency and application-object freshness/ancestry. https://www.rfc-editor.org/rfc/rfc9162
- W3C, *Web Cryptography API Level 2*. Used for the same-origin script and key-invocation trust boundary. https://www.w3.org/TR/webcrypto-2/
- RFC 9180, *Hybrid Public Key Encryption*. Relevant to the Grant-envelope transport boundary; HPKE Base mode does not independently authenticate an application identity. https://www.rfc-editor.org/rfc/rfc9180
- RFC 9458, *Oblivious HTTP*. Used for relay/gateway privacy and non-collusion boundaries. https://www.rfc-editor.org/rfc/rfc9458
- RFC 9614, *Partitioning as an Architecture for Privacy*. Used for the limits of role separation when parties collude or metadata can be correlated. https://www.rfc-editor.org/rfc/rfc9614
- RFC 9576, *The Privacy Pass Architecture*. Relevant to future one-use anonymous admission rather than reusable identity/rate-limit state. https://www.rfc-editor.org/rfc/rfc9576

No external source code was incorporated into this review.
