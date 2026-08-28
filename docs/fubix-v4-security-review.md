# fubix protocol v4 — adversarial security review

**Reviewed artifact:** `/mnt/data/asd3.zip`  
**Artifact SHA-256:** `099bb383a26fe9a4ce45bf314bcb55af0bbcd953f41e27b8b47c0825e7857995`  
**Workspace identity:** fubix `0.4.0`, protocol v4, AGPL-3.0-or-later  
**Review date:** 2026-08-28  
**Disposition:** **REJECT FOR PRODUCTION OR REAL SECRETS**

## 1. Executive determination

Most of the protocol-v3 findings were addressed directly and materially. The aggregate signed Head manifest closes the prior cell-splicing defect; normal child creation now resolves live authority; attacker-selected Argon2 parameters are gone; live Head expiry gates child retrieval; audit revisions are bound to a Grant Persona; and the release/witness machinery is substantially more concrete.

Protocol v4 nevertheless contains a new **critical authorization/idempotency confusion**:

> The server records an accepted mutation outcome under a 16-byte nonce alone and returns that outcome for any later request using the same nonce on the same storage shard, before checking the later request's operation, locator, signature, body, Grant, manifest, targets, or finalization fields.

The purge facade then acts on the **later caller's unverified fields**. An attacker can therefore seed an `Accepted` nonce using their own valid Drop and replay that nonce as an unsigned `Delete` finalizer against another Drop on the same shard. The victim Head is tombstoned if the attacker supplies its current generation. This is cross-tenant, requires no victim Control/Edit key, and is practical for anyone holding a victim Read Link.

The current implementation also has release-blocking epoch and visibility failures:

- a recipient granted only the current epoch cannot open the current document after rotation because the loader always traverses every pre-rotation ancestor;
- any pre-rotation visibility event causes post-rotation history loading to fail even for a full-root holder;
- visibility-event attribution is self-signed but not bound to the live countersigned Grant/Persona.

The repository correctly labels itself experimental. That label must remain.

## 2. Finding summary

| ID | Severity | Finding | Security property affected |
|---|---:|---|---|
| F4-01 | **Critical** | Nonce-only outcome replay permits cross-operation, cross-object, and cross-tenant unauthorized deletion | Authorization, integrity, availability, tenant isolation |
| F4-02 | **High** | Current-epoch-only Grants cannot open a rotated Drop | Delegation correctness, future-key redaction, availability |
| F4-03 | **High** | Rotation invalidates historical visibility events | History availability and integrity |
| F4-04 | **High** | Visibility attribution is not bound to the live Grant Persona | Audit attribution and pseudonymous continuity |
| F4-05 | **High / design non-conformance** | Clear `control_anchor` reveals exact within-Drop object membership | Metadata unlinkability requirement |
| F4-06 | **Medium** | Supplied formal models omit the critical state and adversary classes | Assurance validity |
| F4-07 | **Medium** | Shamir split identity and reconstructed-root commitment are only 32 and 64 bits | Recovery integrity under active manipulation |
| F4-08 | **Medium / deployment gate** | Release reproducibility exists, but independent trust-root enforcement does not | Malicious-origin resistance |
| F4-09 | **Medium / deployment gate** | Witness verification exists, but no independent witness deployment or out-of-band trust root ships | Rollback and split-view resistance |
| F4-10 | **Medium** | Epoch rotation is unbounded while scoped capabilities support at most 64 epoch keys | Long-lived sharing and recovery availability |
| F4-11 | **Low** | Admission documentation still calls BLAKE3 proof of work “Argon2” or “memory-hard” | Assurance/documentation accuracy |

## 3. Verification boundary

The following checks were independently executed:

- archive identity and file inventory;
- JavaScript syntax with Node.js 22.16.0;
- Python helper syntax and execution;
- shell helper syntax;
- checked-in WebAssembly magic/version and hash;
- execution of the supplied finite Python state model, with byte-for-byte matching output;
- source-level control-flow, canonical encoding, authorization, capability, history, recovery, release, and witness review;
- two executable source-grounded abstract reproductions generated during this review.

The review container did **not** contain `cargo`, `rustc`, TLC, ProVerif, Tamarin, or a WebAssembly disassembler. I therefore could not independently execute the claimed Rust test suite, Clippy, Miri, fuzz targets, server integration tests, formal tools, or reproduce `web/fubix_web.wasm` from source. The repository contains 429 static Rust test attributes; that count is not equivalent to executed tests or doctests, so it neither confirms nor disproves the repository's claim of 432 executed tests.

Checked-in WASM:

```text
SHA-256 14f4fb60b30063165f52a5fbf44a968188f303e8eb2759312497a3b772f43113
size    948213 bytes
```

The complete source excerpts and executed checks are in the accompanying static-evidence annex.

---

# 4. Detailed findings

## F4-01 — Critical: nonce-only replay permits unauthenticated cross-tenant deletion

### Affected source

- `crates/fubix-store/src/record.rs:346-370`
- `crates/fubix-store/src/engine.rs:70-83`
- `crates/fubix-store/src/engine.rs:190-214`
- `crates/fubix-store/src/engine.rs:687-706`
- `crates/fubix-store/src/engine.rs:825-913`
- `crates/fubix-store/src/engine.rs:916-945`
- `crates/fubix-store/src/engine.rs:1008-1042`
- `crates/fubix-store/src/engine.rs:1134-1209`
- `crates/fubix-store/src/store.rs:216-223`
- `crates/fubix-store/src/store.rs:294-366`
- `crates/fubix-store/src/engine.rs:1340-1360`
- `crates/fubix-server/src/api.rs:257-287`

### Root cause

`NonceRecord` stores only:

```text
Outcome
expiry
```

The database key is only the 16-byte request nonce:

```text
NONCE[request_nonce] = NonceRecord
```

It does not store or compare:

- operation namespace;
- locator;
- expected generation;
- expected manifest;
- Grant ID;
- signer/public key;
- object kind;
- body hash;
- authority-set hash;
- requested expiry;
- child anchor;
- purge operation ID;
- purge target-set commitment;
- batch index;
- `finalize` flag;
- exact target list;
- signature.

Every mutating engine path invokes `replay()` before validating the current request. A cached `Accepted` outcome therefore means only:

> Some request with this nonce was accepted earlier in this shard.

It does **not** mean:

> This exact request was accepted earlier.

`Store::purge()` treats any accepted result as authorization, then consumes the current caller's `targets`, `operation`, `finalize`, `expected_generation`, and purge manifest. For `Delete`, `finalize_delete()` checks only that the target locator currently contains a Head at the supplied generation; it does not recheck the signature, Grant, operation body, manifest, or nonce binding.

### Cross-tenant attack

Let the storage service use `S` power-of-two shards. The default is:

\[
S=8.
\]

Shard selection is:

\[
\operatorname{shard}(L)
=
\operatorname{u16be}(L_0,L_1)\mathbin{\&}(S-1).
\]

Because Head locators are pseudorandom, grinding an attacker-controlled Drop into one selected shard takes an expected:

\[
E[T]=S
\]

trials: 8 under the default and at most 1024 under the accepted configuration maximum. If the shard count is unknown, an attacker can seed every possible shard with no more than 1024 successful creations.

Attack sequence:

1. Obtain a victim Read Link. This reveals enough locator material to derive the victim Head locator, and fetching the Head exposes its current generation.
2. Generate attacker-owned Drop roots until one Head locator maps to the victim Head's shard.
3. Submit a valid attacker Head creation with chosen nonce `N`. The shard records `NONCE[N] = Accepted` for 24 hours.
4. Submit a second, different request to the victim locator using nonce `N`:
   - `operation = Delete`;
   - `expected_generation = victim_current_generation`;
   - `finalize = true`;
   - empty target list;
   - `batch_count = 0`;
   - arbitrary malformed body and invalid signature.
5. `authorize_purge()` returns the unrelated cached `Accepted` before validation.
6. `Store::purge()` observes `Delete + finalize` from the current request and invokes `finalize_delete()`.
7. The victim Head is buried and tombstoned. Child fetches subsequently fail because their clear control anchor no longer resolves to a live Head.

No victim mutation key is required. The victim's content remains cryptographically confidential, but the Drop becomes unavailable and cannot be recreated at the tombstoned locator until its original maximum-lifetime boundary lapses.

### Secondary consequences

The same primitive allows:

- target substitution between two purge requests;
- `Purge` to `Delete` operation substitution;
- replay of an accepted pre-revocation outcome after revocation;
- unrelated accepted mutation to false-success CAS or create operations;
- construction of unauthenticated child permits on the Head shard;
- caller-controlled `batch_count` execution in `finish_purge()` after deletion, allowing severe shard-writer CPU/database exhaustion with a very large `u32` value.

### Executable reproduction

The accompanying model reproduces the concrete control-flow invariant:

```text
v4 vulnerable model
default shards: 8
victim shard: 6
attacker locator grind trials: 2
attacker Create accepted: True
forged Delete signature valid: False
forged Delete replay returned accepted: True
victim Head still present: False

request-bound corrected model
changed-command same-nonce accepted: False
victim Head still present: True
```

This is an abstract executable model of the source, not a compiled-server exploit. The attack does not depend on a cryptographic primitive failure.

### Required correction

A nonce is an idempotency key, not an authorization token. Persist an exact command binding:

```text
NonceRecord {
    protocol_version,
    idempotency_namespace,
    object_locator,
    request_commitment,
    exact_response,
    expiry
}

request_commitment = H(
    "fubix/idempotency/v4-fixed" ||
    canonical_complete_mutation_request
)
```

Required semantics:

1. New nonce: validate and execute the request, then store its exact commitment and response.
2. Same nonce + same namespace + identical request commitment: return the exact prior response and repeat only the original idempotent effect.
3. Same nonce + any different operation, locator, generation, manifest, body, Grant, target, batch, or finalization field: reject uniformly and perform no effect.
4. A mismatch must never overwrite the original nonce record.
5. The cache should be keyed by at least `(namespace, locator, nonce)` and must still compare a 256-bit request commitment.

The two-phase child flow requires distinct typed domains:

```text
ChildAuthorize
ChildPersist
```

A generic `Outcome::Accepted` must not be reinterpreted as a `ChildPermit`. Persist or MAC an internal permit bound to:

```text
anchor
current manifest commitment
current generation
Grant ID and required right
child kind and locator
child body hash
requested expiry
external request commitment
```

For purge/delete:

- dispatch targets from the durable authenticated `PurgeBatchRecord`, not from the current caller after a replay result;
- bind finalization to the exact stored operation ID, manifest, target-set hash, generation, and Head-manifest commitment;
- delete the Head only after retrieving and validating that durable finalization state;
- impose a strict protocol maximum on `batch_count` before every loop, including replay paths.

### Required regression matrix

For every pair of mutation classes `(A,B)`, test:

```text
execute valid A with nonce N
execute B with nonce N and one changed field
assert B is uniformly rejected and has no side effect
```

Changed fields must independently include operation, locator, object kind, body, authority set, Grant, signature, generation, expected manifest, expiry, anchor, target list, purge manifest, batch index, and `finalize`. Repeat on one-shard and multi-shard configurations, before and after revocation, and across two unrelated Drops.

---

## F4-02 — High: current-epoch-only Grants cannot open a rotated Drop

### Affected source

- `crates/fubix-proto/src/capability.rs:88-159`
- `crates/fubix-client/src/grants.rs:229-256`
- `crates/fubix-client/src/drop.rs:442-466`
- `crates/fubix-client/src/drop.rs:754-817`
- `crates/fubix-client/src/drop.rs:1099-1154`

### Failure

The capability model correctly permits an explicit epoch subset. A Grant issued after rotation can therefore contain only epoch `e+1`, intentionally withholding epoch `e`.

The loader, however, starts at every current Head tip and recursively fetches every parent revision. It requires a decryption key for every encountered stored epoch. Rotation only increments `Head.key_epoch`; it does not create an authenticated current-state cutover.

The following states all fail for a recipient holding only epoch 1:

1. **Immediately after rotation:** the Head still selects the epoch-0 revision.
2. **After the first epoch-1 edit:** normal edit logic usually produces a patch whose parent is epoch 0.
3. **After an epoch-1 full snapshot:** the loader still follows the snapshot's epoch-0 parent because snapshots do not define a traversal floor.

Thus the implemented property is:

> The recipient cannot decrypt prior epochs.

but the required usable property is:

> The recipient can open the current state without decrypting prior epochs.

The first holds; the second does not.

### Required correction

Rotation must create an authenticated cutover, not merely increment a key index.

A valid design requires one atomic semantic transition containing:

```text
new content epoch
new full-snapshot revision under that epoch
new selected Head
history-floor/cutover commitment
old-history availability policy
```

Because the current Head transition model permits exactly one semantic cell to change, this likely requires a dedicated `HeadRotateCutover` operation that is explicitly authorized to change the epoch and selection/history-floor state together.

The cutover revision must be a full snapshot. The Head manifest must bind:

```text
cutover revision hash
cutover epoch
cutover parent manifest
authenticated traversal floor
whether prior history remains available to full-history readers
```

A scoped current-state reader may stop traversal at that cutover only after validating the manifest-bound full snapshot. A full-root reader may continue into prior epochs.

Attachments, merge branches, visibility state, hidden revisions, and multiple consecutive rotations need explicit cutover semantics.

### Required tests

- rotate, grant current epoch only, open immediately;
- rotate, create patch, grant current epoch only, open;
- rotate with mandatory snapshot, validate traversal floor;
- multiple rotations and current-epoch-only access;
- rotation with concurrent heads and merge;
- attachments across cutover;
- hidden revision and visibility state across cutover;
- malformed cutover snapshot, wrong epoch, wrong parent manifest, and rollback.

---

## F4-03 — High: rotation invalidates visibility history

### Affected source

- `crates/fubix-client/src/drop.rs:659-721`
- `crates/fubix-client/src/drop.rs:754-767`
- `crates/fubix-client/src/drop.rs:1156-1191`

### Failure

Visibility events are sealed under the epoch current when the event is created. After rotation, `load_history()` decrypts an event under its own stored epoch and then rejects it unless:

```text
stored_event_epoch == current_Head_epoch
```

Therefore:

- a full-root holder with both epoch keys cannot open a Drop containing a pre-rotation visibility event after rotation;
- a new epoch-1 visibility event chained to an epoch-0 event fails when traversal reaches the old event;
- legitimate `hide` or `restore` history can brick ordinary reopening after a legitimate `rotate()`.

This is independent of the scoped-reader issue in F4-02: it affects the owner/full-root holder as well.

### Required correction

At minimum, the event body must carry its own authenticated `key_epoch`, and the loader must compare:

```text
event.body.key_epoch == stored.header.key_epoch
```

rather than comparing an historical event with the current Head epoch.

That only repairs full-history readers. For current-epoch-only recipients, choose one explicit design:

1. a stable, independently granted visibility-metadata key;
2. epoch-local visibility chains plus a manifest-authenticated resolved visibility snapshot at rotation;
3. an epoch cutover event that summarizes current visibility without requiring prior event keys.

The design must state whether a late reader may learn that inaccessible historical revision hashes were hidden.

---

## F4-04 — High: visibility attribution is not Grant-bound

### Affected source

- `crates/fubix-proto/src/objects/visibility.rs:83-150`
- `crates/fubix-proto/src/objects/visibility.rs:153-227`
- `crates/fubix-client/src/drop.rs:659-721`
- `crates/fubix-client/src/drop.rs:1156-1191`
- comparison: `crates/fubix-proto/src/objects/revision.rs:511-534`

### Failure

Audit revisions now have the correct additional verification layer: the reader resolves the claimed Grant in authenticated Head state and requires exact equality among the Grant attribution commitment, Grant Persona, revision Persona, and `APPEND` right.

Visibility events do not.

`VisibilityBody` lacks:

- Drop scope;
- event key epoch;
- Grant attribution commitment;
- parent Head manifest commitment;
- parent Head generation.

`VisibilityEvent::verify()` verifies only the attestation under the Persona key contained in the event itself, or the group tag under an epoch key. `load_history()` ignores the sealed object's rich `ChildContext` and never reconciles it with the event body or current Grant state.

A holder of a legitimate `HIDE` Grant can therefore use a modified client to:

- generate unlimited new Persona keypairs;
- self-sign each visibility event under a new Persona;
- place an arbitrary `grant_id` in the event body;
- have the server accept the child under the holder's actual request Grant while readers accept the unrelated body attribution.

This does not forge another Persona's Ed25519 signature. It defeats the promised stable mapping from a countersigned Grant identity to the visible edit-log actor.

### Required correction

Implement `VisibilityEvent::verify_authorized()` parallel to `Revision::verify_authorized()`.

The signed/tagged visibility body should bind:

```text
Drop scope
event ID
target revision
hidden/restored state
audience
key epoch
actor Persona
Grant ID
Grant attribution commitment
parent visibility event
parent Head manifest commitment
parent Head generation
client time and time-source type
```

Reader verification must require exact equality between:

- body and header `ChildContext`;
- body Grant and an authenticated Head Grant record;
- body Persona and `GrantRecord.delegate_persona` in audit mode;
- Grant attribution commitment;
- required `HIDE` right at creation context;
- target revision and the authenticated reachable revision graph.

Persona rotation should occur only through a new countersigned Grant or a separately authenticated Persona-rotation event.

---

## F4-05 — High/design non-conformance: exact within-Drop membership is server-visible

### Affected source

- `crates/fubix-store/src/record.rs:15-42`
- `crates/fubix-store/src/store.rs:234-254`
- `README.md:34-39`
- `docs/IMPLEMENTATION.md:36-42`

### Determination

This is not concealed by the implementation; the README states it accurately. Every immutable child record stores a clear `control_anchor`, and every child fetch follows that anchor to the Head.

The service can therefore determine exactly which stored objects belong to the same Drop, including:

- revisions;
- attachments;
- visibility events;
- Grant envelopes;
- revision and branch count;
- write/read cadence;
- purge membership;
- active lifetime of the object group.

It does not thereby learn the owner across different Drops, plaintext, titles, or the secret mapping from revision digests to locators. It nevertheless violates the original strict requirement that the server should not know “what data belongs where” if that requirement includes within-Drop grouping.

### Architectural tradeoff

The clear anchor repairs current-authority and current-expiry enforcement. A single ordinary key-value server cannot simultaneously obtain all of the following without an additional mechanism:

1. immediate Head-controlled expiry shortening for all children;
2. current-policy authorization for child creation and purge;
3. no server-visible grouping between Head and children;
4. inexpensive direct fetches with no PIR/ORAM, anonymous lease system, or non-colluding party.

Choose and document one of these positions:

- **Accept the leakage:** preserve v4's explicit “cross-Drop owner unlinkability, but not within-Drop unlinkability” boundary.
- **Separate operators:** authorize against the Head service and redeem blind, object-bound, short-lived fetch/write leases at a child store through an unlinkable relay.
- **Use oblivious storage:** PIR/ORAM or download-all shards for child access and expiry-group state.
- **Bound expiry lag:** short renewable child leases with no stable anchor, accepting a documented maximum interval before shortening takes effect.

The product claim must match the selected point. No wording should compress “no server account” into “the server cannot group objects.”

---

## F4-06 — Medium: formal models omit the critical state

### Affected source

- `formal/FubixV4.tla:1-90`
- `formal/fubix-v4-auth.pv:1-51`
- `docs/fubix-v4-state-model.py`

### TLA+ model

The TLA+ model has only:

```text
head
children
usedNonces
```

It does not model:

- a nonce-to-request or nonce-to-outcome map;
- operation namespaces;
- changed-request replay;
- purge or delete;
- purge batches/finalization;
- signatures;
- revocation;
- malicious server behavior;
- witness equivocation;
- epoch cutovers;
- visibility events.

Its `NoReplay` invariant is:

```text
Cardinality(usedNonces) >= Cardinality(children)
```

That property remains true during F4-01. It is not an idempotency-safety invariant.

### ProVerif model

The ProVerif model emits `ChildStored` immediately after `ChildAuthorized` inside the same server process and does not model the nonce cache, purge/delete, rights bitmap, revocation, expiry, manifest transitions, witness, or malicious server. Its correspondence queries therefore cannot detect the new replay confusion or epoch/visibility failures.

### Required formal expansion

Model at least:

```text
nonce -> (namespace, exact request commitment, exact response)
changed-command same-nonce rejection
cross-object and cross-tenant replay
child authorize/persist domains
purge batches and delete finalizer
Grant rights, ancestry, revocation, and time
rotation cutover and scoped current-state readers
visibility Grant/Persona binding
malicious storage rollback and split views
```

A useful TLA+ idempotency invariant is structurally closer to:

```text
For every nonce N:
  every accepted execution carrying N has the same request commitment,
  same operation namespace, same object scope, and same externally visible effect.
```

Formal-tool execution logs are necessary but insufficient; the model must contain the vulnerable state before a successful run is probative.

---

## F4-07 — Medium: recovery-share integrity fields are undersized

### Affected source

- `crates/fubix-proto/src/recovery.rs:127-160`
- `crates/fubix-proto/src/recovery.rs:300-311`

A Shamir share contains:

```text
split_id   = 32 bits
commitment = 64 bits
```

This is a major improvement over unlabelled shares and correctly rejects ordinary accidental mixing. It is not commensurate with the project's stated high-grade adversarial target.

For random 32-bit split identifiers, the birthday-collision probability reaches approximately 50% at:

\[
n \approx 1.1774\sqrt{2^{32}} \approx 77{,}163
\]

independent split operations.

The 64-bit root commitment gives approximately:

- `2^64` work for a targeted matching commitment under ideal-hash assumptions;
- `2^32` work for an unconstrained collision search.

Bech32m protects transcription but is not an authenticity mechanism; an active adversary can alter a share and recompute its checksum. The reconstructed-root commitment is the active-mixing defense.

### Required correction

Use at least:

```text
split_id   >= 128 bits
commitment >= 128 bits
```

A full 256-bit commitment is preferable. The current single-token 90-character Bech32m constraint cannot accommodate those fields with the 32-byte share payload. Do not reduce security to preserve that visual format. Use a multi-line human representation, QR/UR encoding, or a versioned binary envelope with a strong checksum and explicit fields.

---

## F4-08 — Medium/deployment gate: release provenance is not yet an independent client trust path

### Positive implementation

The repository now includes:

- Rust 1.90.0 pinning;
- locked builds;
- deterministic staging;
- path remapping and build-ID suppression;
- all-asset canonical manifests;
- byte comparison across two clean builds;
- SBOM generation and GitHub attestations;
- detached Ed25519 manifest signing helper;
- version-floor checking;
- strict WASM import-surface check.

### Residual

Both “independent” rebuild jobs run under the same GitHub Actions operator, same workflow, same repository-controlled scripts, same action dependencies, and same `ubuntu-latest` environment. They detect nondeterminism; they are not organizationally independent rebuild evidence.

`scripts/verify-release.py` validates the manifest and bytes but does not verify `release-manifest.sig`. Signature verification is a separate optional shell invocation. The CLI continues to report `NativeUnverified`, which is honest, but there is no installed-client update path that enforces:

- a separately distributed release public key;
- threshold or independently held signing custody;
- signature verification before execution/update;
- key rotation and revocation;
- transparency-log inclusion;
- monotonic version state resistant to rollback;
- matching rebuild evidence from independent organizations/toolchains.

No hardened malicious-origin claim is supportable until those operational components exist.

---

## F4-09 — Medium/deployment gate: witness mechanism lacks deployed independence

The witness data structures, signatures, inclusion proofs, consistency proofs, manifest anchoring, quorum policy, and pin-rotation concepts are materially improved.

The archive does not establish:

- two independently administered witness services;
- out-of-band distribution of witness pins;
- an externally visible append-only log;
- signed-root gossip among clients or monitors;
- operational key rotation/revocation;
- behavior under witness disagreement, withholding, or partial outage;
- a browser-independent trust path for witness code and pins.

The UI and claims must continue to distinguish:

```text
local checkpoint
application-operated witness
one independently pinned witness
independent quorum
```

The first two do not protect a clean client from a jointly malicious application/storage origin.

---

## F4-10 — Medium: unbounded rotation conflicts with the 64-epoch capability limit

### Affected source

- `crates/fubix-proto/src/capability.rs:63`
- `crates/fubix-proto/src/capability.rs:274-314`
- `crates/fubix-client/src/drop.rs:754-767`

`rotate()` permits the epoch to advance until `u32` exhaustion. Scoped capabilities and read-link export permit at most 64 epoch keys.

After epoch 63, an owner with the full root remains able to derive all epoch keys locally, but `to_read_only(current_epoch)` fails rather than producing a full-history Read Link. Grants similarly cannot carry an unbounded historical set.

This is a protocol lifecycle inconsistency, not a theoretical `u32` edge case: routine rotation as a revocation operation can eventually make full-history sharing impossible.

Resolve it through the same authenticated snapshot/cutover scheme required by F4-02. Capabilities should carry a bounded current-state key plus optional archived-history packages, rather than linearly accumulating every epoch key forever. The protocol must also set and enforce an explicit maximum rotation count or compaction rule.

---

## F4-11 — Low: admission documentation misstates the implemented primitive

### Affected source

- `crates/fubix-server/src/admission.rs:1-9`
- `crates/fubix-client/src/session.rs:397-402`
- comments in server API/wire code referring to Argon2 or memory hardness

The actual network admission mechanism is a fixed-verification-cost BLAKE3 proof of work. Several comments still call it:

- a “memory-hard puzzle”;
- “Argon2id verification”;
- “hundreds of milliseconds of memory-hard work.”

These statements are false for the current implementation and can mislead abuse-resistance analysis. BLAKE3 proof of work is computationally parallelizable and has different botnet/GPU/ASIC economics from Argon2id.

Correct the documentation and benchmark the chosen difficulty across browser, phone, desktop, GPU, and server-verification workloads. The code's fixed verification cost is the important repaired property; do not describe it using a primitive that is no longer present on the network path.

---

# 5. Prior-v3 remediation status

| Prior finding | v4 status | Review determination |
|---|---|---|
| F3-01 split-Head splicing | **Closed** | Aggregate signed manifest and exact transition validation materially close the reported attack. |
| F3-02 read-derived child write authority | **Closed on the normal authorization path** | Live Head/Grant/right checks are present, but F4-01 bypasses them through replay confusion. |
| F3-03 attacker-selected Argon2 | **Closed** | Network-selected Argon2 costs are removed; fixed-cost verification is implemented. |
| F3-04 child expiry divergence | **Closed under accepted metadata leakage** | Live clear anchor gates child fetch; exact within-Drop grouping is now intentionally visible. |
| F3-05 arbitrary revision Persona | **Closed for revisions** | Revision Grant/Persona equality is implemented. Visibility events still lack the same binding. |
| F3-06 release provenance | **Mechanism substantially implemented; operational gate open** | Reproducibility and signing helpers exist; independent trust-root enforcement does not. |
| F3-07 witness independence | **Protocol mechanism implemented; deployment gate open** | No genuinely independent operator/pin distribution is demonstrated. |
| F3-08 distributed/formal semantics | **Partially addressed** | Models exist but omit nonce confusion, purge/delete, epochs, visibility, and malicious-server state. |

# 6. Positive security assessment

The following work should be retained:

1. **Fresh AEAD nonces.** The v2 repeated-nonce failure remains closed.
2. **Aggregate Head integrity.** The signed `HeadManifest` commits scope, predecessor, all cell commitments, epoch, both expiry bounds, transition type, and authorizer.
3. **Exact transition validation.** The server compares old/new manifests and operation-specific cell changes rather than trusting an opaque monolith.
4. **Current-authority child creation.** Normal child creation is checked against live Head generation, manifest, Grant, rights, body hash, kind, and expiry.
5. **Current-expiry child fetch.** Existing children stop serving when the live Head expiry shortens.
6. **Revision Grant/Persona binding.** Audit revisions fail closed when attribution does not match authenticated Grant state.
7. **Conflict preservation.** The design retains losing immutable revisions as reachable branches.
8. **Recovery error reporting.** Recovery is no longer silently partial.
9. **Recovery-share metadata.** Threshold, total, split set, index, and root check now exist, even though two fields need widening.
10. **Release engineering.** Deterministic staging, asset manifests, pinned actions/toolchain, SBOMs, and WASM import checks are substantial.
11. **Honest boundary language.** README disclosures about browser-origin trust, direct-source visibility, witness non-independence, and clear within-Drop grouping are materially accurate.
12. **Browser surface.** JavaScript syntax passes, no third-party resource requirement was observed in the reviewed shell, and the checked-in WASM has a valid module header.

# 7. Threat-model consequences

| Adversary | Newly confirmed capability or residual |
|---|---|
| Read-Link holder | Can derive Head locator/generation and exploit F4-01 to delete the Drop after shard seeding. |
| Anonymous service user | Can create enough own Drops to seed an accepted nonce in every possible shard. |
| Revoked former delegate | Can replay an earlier accepted nonce under the current nonce-cache design; exact impact depends on the consuming operation. |
| Legitimate HIDE delegate | Can reset visible Persona attribution and claim an unrelated body Grant ID for visibility events. |
| Late recipient with current epoch only | Cannot open the current state after rotation. |
| Full-root owner | Can lose access to visibility history after rotation. |
| Honest-but-curious server | Learns exact within-Drop object clusters through `control_anchor`. |
| Malicious application origin | Still controls ordinary browser-delivered code and witness-pin presentation. |
| Supply-chain attacker | Is constrained by reproducibility/manifest machinery only when users enforce an independent trust root. |
| Malicious storage server | Rollback resistance depends on local state or actually independent witnesses; code alone does not create them. |

# 8. Assumption Register

| ID | Assumption | Dependent results | Falsification probe |
|---|---|---|---|
| A4-01 | A remote client can choose request nonces and construct canonical protocol requests rather than using only the official UI. | F4-01 | Build a request with a caller-selected 16-byte nonce through the protocol types or raw canonical encoder. |
| A4-02 | A Read-Link holder can derive the Head locator and observe the current generation. | F4-01 | Open a Read Link, fetch the Head, and inspect `StoredObject.generation`. |
| A4-03 | Attacker-generated Head locators are pseudorandom across configured shards. | F4-01 work factor | Generate roots and measure shard frequencies; reject the estimate if distribution is materially biased. |
| A4-04 | The nonce tables are separate per shard but global to every object in that shard. | Cross-tenant aspect of F4-01 | Create two unrelated Drops on the same shard with one nonce and inspect replay behavior. |
| A4-05 | The 24-hour nonce retention is active in production. | F4-01 window | Configure/inspect `NONCE_RETENTION`; repeat just before and after expiry. |
| A4-06 | Current-epoch-only Grants are an intended supported use, as documented. | F4-02 | Issue `OfferTerms::read_only(..., current_epoch)` after rotation and open from a clean client. |
| A4-07 | A snapshot with parents is still recursively traversed. | F4-02 | Create an epoch-1 snapshot with an epoch-0 parent and grant only epoch 1. |
| A4-08 | Audit-mode visibility events are intended to identify the countersigned Grant Persona. | F4-04 | Create one event with a fresh Persona and mismatched body Grant while signing the request under a valid HIDE Grant. |
| A4-09 | “Server must not know what data belongs where” includes within-Drop membership rather than only cross-Drop owner identity. | F4-05 severity | Resolve the product requirement explicitly; downgrade this from non-conformance only if within-Drop clustering is accepted. |
| A4-10 | Recovery shares face active modification, not only accidental transcription. | F4-07 | Give an adversary a valid share, permit checksum recomputation, and measure the intended forgery work factor. |
| A4-11 | GitHub-hosted duplicate builds are not considered organizationally independent. | F4-08 | Obtain matching rebuilds and signatures from separately administered builders and trust channels. |
| A4-12 | Witness independence is a deployment fact, not a source-code flag. | F4-09 | Provision two operators, distribute pins out of band, and test disagreement/gossip. |
| A4-13 | Rust claims in the repository are not independently established in this environment. | Verification confidence | Run the locked workspace, formal tools, fuzzers, and reproducible build on an independently provisioned system. |

# 9. Required remediation order

1. **Replace the nonce cache before any other release work.** Treat this as a wire/storage protocol migration; reject or migrate old nonce records.
2. **Make purge/delete consume authenticated durable state only.** No caller field may influence side effects solely because an unrelated cached outcome was accepted.
3. **Add exhaustive changed-request/same-nonce tests across every mutation pair and shard topology.**
4. **Redesign rotation as an authenticated snapshot cutover.** Current-epoch readers must obtain current state without old keys.
5. **Repair visibility epoch semantics and add Grant-bound visibility verification.**
6. **Resolve the within-Drop metadata requirement explicitly.** Either accept and specify the anchor leakage or introduce a separate oblivious/lease architecture.
7. **Expand formal models to contain idempotency records, purge/delete, revocation, rotation cutovers, visibility, and malicious-server behavior.**
8. **Widen recovery-share integrity fields.**
9. **Establish independent release builders, signature enforcement, key custody/rotation, and witness operators before hardened claims.**
10. **Correct admission documentation and benchmark the real BLAKE3 puzzle.**

# 10. Minimum release gates for protocol v5

A release candidate should not advance until all of the following hold:

- [ ] A nonce is cryptographically bound to one exact canonical command and response.
- [ ] Same-nonce changed-command tests cover all operation pairs, locators, shards, Grants, signatures, bodies, generations, manifests, targets, and finalization flags.
- [ ] Delete finalization is impossible without exact current management authorization and durable target-accounting state.
- [ ] Current-epoch-only readers can open a manifest-authenticated snapshot after rotation.
- [ ] Full-root readers can load visibility history across rotations.
- [ ] Visibility audit attribution resolves exactly to the authenticated Grant Persona.
- [ ] The metadata leakage budget explicitly states whether within-Drop membership is revealed.
- [ ] The TLA+/symbolic models contain the real idempotency, purge, epoch, and visibility state.
- [ ] Independent Rust tests, Clippy, Miri/fuzzing, formal runs, and source-to-WASM reproduction are published.
- [ ] Independent release and witness trust roots are operational rather than repository-local mechanisms.

# 11. Self-red-team and quality-gate result

| Gate | Result |
|---|---|
| Requirement coverage | Passed: prior findings, current implementation claims, original anonymity requirements, crypto, recovery, delegation, expiry, revisions, release, and witnesses reviewed. |
| Assumptions exposed | Passed: assumptions and falsification probes are listed above. |
| Reproducibility | Partial: source-grounded Python models execute; Rust/formal binaries unavailable. |
| Contradiction handling | Passed: the report separates normal-path repairs from replay-path bypasses and separates code mechanisms from deployment facts. |
| Cryptographic factuality | Passed within scope: no primitive break is alleged; F4-01 is authorization state confusion, not cryptanalysis. |
| Edge cases | Passed for identified classes: cross-operation, cross-locator, cross-tenant, shard grinding, revocation replay, empty finalizer, huge batch count, epoch patches/snapshots, visibility chains, and >64 rotations considered. |
| Provenance | Passed: archive/WASM hashes, source paths/line ranges, generated model hashes, and verification limitations are recorded. |
| Production determination | **Failed:** F4-01 alone is a production-blocking critical vulnerability. |

# 12. Provenance

## Reviewed local sources

- `/mnt/data/asd3.zip`, SHA-256 `099bb383a26fe9a4ce45bf314bcb55af0bbcd953f41e27b8b47c0825e7857995`.
- fubix source files and exact line ranges listed throughout this report and reproduced in `asd3-v4-static-evidence.md`.
- Checked-in WASM SHA-256 `14f4fb60b30063165f52a5fbf44a968188f303e8eb2759312497a3b772f43113`.
- Supplied finite model `docs/fubix-v4-state-model.py`; committed output reproduced exactly.

## Standards and primary specifications relevant to the reviewed design

- RFC 8439, *ChaCha20 and Poly1305 for IETF Protocols* — nonce uniqueness and AEAD construction background. The v2 nonce defect remains repaired in v4.
- RFC 9180, *Hybrid Public Key Encryption* — Grant-envelope construction context.
- RFC 9162, *Certificate Transparency Version 2.0* — append-only Merkle inclusion and consistency proof model used by the witness design.
- RFC 8949, *Concise Binary Object Representation* — deterministic/canonical encoding context.
- RFC 5869, *HMAC-based Extract-and-Expand Key Derivation Function* — domain-separated derivation context.
- RFC 8032, *Edwards-Curve Digital Signature Algorithm (EdDSA)* — Ed25519 signature context.
- Shamir, A., “How to Share a Secret,” *Communications of the ACM* 22(11), 1979, DOI `10.1145/359168.359176` — threshold-secret-sharing basis.

No external source code was incorporated into the review artifacts. The generated proof models are original review code and use only the Python standard library.
