# fubix v0.2.0 / Protocol v2 Security and Architecture Review

> Historical review input. Protocol v2 remains rejected. The current workspace
> implements an incompatible protocol v3; the disposition and fresh verification
> evidence are maintained in
> [`SECURITY-REMEDIATION-v3.md`](SECURITY-REMEDIATION-v3.md).

**Review date:** 2026-08-28  
**Reviewed artifact:** `asd.zip`  
**Artifact SHA-256:** `9a10a60064db58a83027c13234b8354dfd05a6e364ad156490d332ee32af4018`  
**Workspace:** six Rust crates, 27,311 lines of Rust, protocol version 2, crate version 0.2.0  
**Declared license:** AGPL-3.0-or-later  

## 1. Determination


After source-level review, static browser validation, direct inspection of the shipped WebAssembly module, and an independent executable cryptographic probe, the implementation should be classified as:

> **REJECT FOR PRODUCTION USE OR REAL SECRETS. PROTOCOL V2 REQUIRES A VERSIONED REDESIGN BEFORE DEPLOYMENT.**

The repository is substantially better engineered than the earlier Umbra prototype. It has a coherent crate split, a shared Rust protocol implementation across native and WebAssembly clients, canonical encodings, independent per-Drop roots, immutable revision objects, explicit capability tiers, absolute-lifetime concepts, a transactional store, a generic browser shell, and unusually disciplined browser-side rendering.

Those strengths do not compensate for four protocol-level critical failures:

1. **The AEAD construction reuses the same XChaCha20-Poly1305 key/nonce context in several normal execution paths.** This directly compromises confidentiality and authentication assumptions.
2. **The service cannot enforce the advertised granular rights over encrypted Head transitions.** An `APPEND` authority is sufficient for every Head CAS, including semantically unrelated operations.
3. **Rollback and witness protection are not actually enforced by either shipped client.** The browser destroys the checkpoint before comparing it; the CLI does not compare it at all.
4. **Purge/delete authorization uses stale per-object ACLs and is not gated by successful authorization at the current Head.** A revoked former delegate can still purge historical ciphertext that retains the old ACL.

There are also high-impact defects in read-link key attenuation, concurrent-edit preservation, catalog recovery, history completeness, attestation enforcement, delegation, local key persistence, and security-state claims.

### Confidence statement

| Area | Confidence | Basis |
|---|---:|---|
| Protocol and source findings | High | Direct inspection of the complete supplied source tree and exact control/data flows |
| Fixed-nonce exploitability | High | Independently reproduced with a standalone libsodium-based probe |
| Browser shell hygiene | High | JavaScript parser checks, HTML/CSS scans, and WebAssembly import/export inspection |
| Build correctness and test results | Unknown | No Rust toolchain was installed in the review environment; the claimed Rust test suite could not be executed |
| Deployment anonymity/no-log behavior | Unknown | No production deployment, infrastructure configuration, or provider evidence was supplied |
| Shipped WASM correspondence to supplied Rust source | Unverified | The module is valid and its interface is plausible, but no reproducible-build comparison was possible |

No finding below relies on accepting the repository’s own test assertions as evidence.

---

## 2. Scope and method

### 2.1 Reviewed components

- `fubix-proto`: canonical encoding, key hierarchy, capabilities, AEAD, revisions, visibility, Grants, catalog, recovery, witness structures, wire protocol.
- `fubix-client`: Drop operations, revision traversal, Shelf recovery, local encrypted state, transaction journal, Grants, transport.
- `fubix-store`: authorization, CAS, purge/delete, tombstones, expiry, consistency repair.
- `fubix-server`: API parsing, admission control, security headers, storage command construction.
- `fubix-cli`: Recovery Key handling, sharing, edit/revoke/rotate flows, security-state rendering.
- `fubix-web` and `web/`: WebAssembly ABI, browser host, persistence, capability routing, UI shell.
- `README.md` and `docs/IMPLEMENTATION.md`: claimed properties and test evidence.

### 2.2 Checks successfully performed

- Parsed `web/app.js` and `scripts/browser-test.mjs` with Node.js.
- Confirmed the static HTML contains no inline scripts or inline styles.
- Confirmed there are no third-party web resources; the only apparent URL-like string is the SVG XML namespace.
- Confirmed no `eval`, `new Function`, or `innerHTML` assignment in the browser host.
- Confirmed no CSS `url()` resources.
- Compiled the supplied WASM module with the local WebAssembly engine.
- Confirmed the WASM module imports exactly one function: `fubix::host_random`.
- Enumerated 31 expected engine/identity/document/operation exports.
- Counted 396 Rust `#[test]` or `#[tokio::test]` attributes. The documentation claims 399 tests; doctests or generated cases may explain the difference, but that is unverified.
- Reproduced the AEAD nonce-reuse consequence independently using system libsodium.

### 2.3 Checks not performed

The environment contained no `cargo`, `rustc`, or `rustup`, and network installation was unavailable. Therefore this review did **not** independently execute:

- `cargo test`;
- `cargo clippy`;
- Rust doctests;
- Miri;
- fuzz targets;
- server/store integration tests;
- browser end-to-end tests against a running service;
- `cargo audit`, OSV, or supply-chain vulnerability scans;
- reproducible compilation of `web/fubix_web.wasm`.

The absence of those executions is not evidence that they would fail. It means their claimed success remains unverified.

---

## 3. Severity model

| Severity | Meaning in this review |
|---|---|
| **Critical** | Direct compromise of core confidentiality, authorization, destructive integrity, or rollback guarantees in a realistic supported flow; protocol redesign required. |
| **High** | Material violation of a primary requirement, serious loss of data/control, or a misleading security boundary; release-blocking. |
| **Medium** | Important hardening, recovery, operational, or claim-accuracy defect; should be fixed before public security claims. |
| **Low** | Defense-in-depth or maintainability issue with limited standalone security impact. |

---

# 4. Critical findings

## C-01 — Fixed-nonce AEAD context reuse compromises confidentiality

**Severity:** Critical  
**Affected properties:** content confidentiality, local-secret confidentiality, revision confidentiality, catalog confidentiality, AEAD authenticity assumptions  
**Primary evidence:**

- `crates/fubix-proto/src/crypto/aead.rs:1-31`
- `crates/fubix-proto/src/crypto/aead.rs:52-103`
- `crates/fubix-proto/src/objects/mod.rs:297-346`
- `crates/fubix-client/src/local.rs:49-50, 287-309`
- `crates/fubix-client/src/shelf.rs:471-489`
- `crates/fubix-client/src/drop.rs:781-820`
- `crates/fubix-client/src/shelf.rs:266-349`

### Construction

The implementation derives an encryption subkey and commitment from `(key, aad)`, then encrypts every plaintext with an all-zero 24-byte XChaCha20-Poly1305 nonce:

```text
okm          = HKDF(key, "fubix/aead-v2" || aad, 64)
k_enc        = okm[0..32]
k_com        = okm[32..64]
ciphertext   = k_com || XChaCha20-Poly1305(k_enc, nonce = 0, aad, plaintext)
```

The construction is safe only if every `(key, aad)` pair is used for **exactly one plaintext for all time**. The source comments assert that this is structurally guaranteed. It is not.

### Confirmed repeated contexts

| Path | Key/AAD reuse condition | Coexisting distinct plaintexts possible? |
|---|---|---:|
| Local journal | Every journal row and every phase rewrite uses the same `LocalStore.key` and constant `JOURNAL_AAD` | Yes |
| Shelf export | Every save uses the same local key and constant `fubix/shelf-export-v2` AAD | Yes, across saved versions and exported copies |
| Concurrent Head update | Two editors starting from generation `g` both produce generation `g+1`, therefore the same derived object key and AAD | Yes; the server receives both requests even if one CAS loses |
| Concurrent catalog-slot update | Two clients updating the same slot generation derive the same key/AAD | Yes; one request can lose CAS after its ciphertext has already reached the server |
| Retry after state reconstruction | Recreating a logical slot with changed plaintext but identical discriminator can reuse the context | Possible depending on caller state |

The key commitment prefix does not repair stream-cipher nonce reuse. Under equal `k_enc` and nonce:

\[
C_1 = P_1 \oplus S,\qquad C_2=P_2\oplus S,
\]

therefore:

\[
C_1\oplus C_2=P_1\oplus P_2.
\]

If either plaintext is known or sufficiently structured, the other is recoverable:

\[
P_2=P_1\oplus C_1\oplus C_2.
\]

The Poly1305 one-time authentication key is also reused, invalidating the mode’s security conditions.

### Independent reproduction

The supplied review probe reproduced the project’s HKDF derivation and fixed-nonce XChaCha20-Poly1305 behavior using libsodium. Two local-journal plaintexts produced:

```text
same commitment: True
C1 xor C2 == P1 xor P2: True
recovered second plaintext exactly: True
recovered: operation=delete; capability=SECRET-B; phase=3
```

The probe is provided separately as `fubix-nonce-reuse-probe.py`.

### Impact

- A local attacker who obtains multiple journal rows can recover capabilities and operation data from known or inferred entries.
- A malicious or compelled server observing two concurrent Head or catalog writes can learn XOR relations between encrypted states and potentially recover structured fields.
- Authentication-security assumptions of the AEAD are no longer valid for those contexts.
- The claim that “nonce reuse is structurally impossible” is materially false.

### Required remediation

1. **Retire protocol v2 for new encrypted data.** This cannot be safely patched without changing ciphertext framing.
2. Use a fresh CSPRNG-generated 24-byte nonce for every XChaCha20-Poly1305 seal and serialize the nonce with the ciphertext.
3. For idempotent retries, persist and resend the original sealed bytes; do not deterministically re-encrypt.
4. Alternatively use a standardized, reviewed nonce-misuse-resistant AEAD where implementation and platform support justify it; do not improvise a deterministic mode.
5. Add concurrency tests that capture both losing and winning ciphertexts and assert distinct nonce values.
6. Add stateful property tests over all mutable object paths proving that no seal invocation can repeat `(key, nonce)`.
7. Migrate or re-encrypt local Shelf/journal state under a new framing version before accepting it into a corrected client.

### Falsification criterion

This finding is falsified only if every pair of seal invocations under the same derived encryption key can be proven to carry identical plaintext, including concurrent requests, interrupted retries, local-state history, and adversarially scheduled clients. The source contains direct counterexamples, so the criterion is not satisfiable for protocol v2.

---

## C-02 — Granular rights are not enforceable over encrypted Head transitions

**Severity:** Critical  
**Affected properties:** least authority, edit/control separation, expiry control, key rotation, revision selection, hiding, merge authorization  
**Primary evidence:**

- `crates/fubix-proto/src/rights.rs:44-68`
- `crates/fubix-proto/src/wire.rs:91-113`
- `crates/fubix-store/src/engine.rs:249-320`
- `crates/fubix-client/src/drop.rs:410-430, 509-635, 675-706`

The protocol defines separate rights for `APPEND`, `EDIT`, `MERGE`, `HIDE`, `EXPIRY`, `DELEGATE`, `REVOKE`, `ROTATE`, `PURGE`, `DELETE`, and `TRANSFER`.

The server, however, recognizes only one mutable-object operation: `Operation::Cas`. Its required right is hard-coded to `APPEND`:

```rust
Self::Cas => Rights::APPEND
```

The Head contains, inside one encrypted plaintext:

- selected revision heads;
- visibility-tip selection;
- content-key epoch;
- current expiry;
- Grant records;
- witness checkpoint.

The service cannot decrypt the Head and therefore cannot distinguish an append-related transition from an edit, merge, hide, restore, rotation, expiry change, or arbitrary rollback-like selection. All semantic checks are performed only by the cooperative client before constructing the ciphertext.

### Exploit model

A holder of an `APPEND` signing key and the required content key can use a modified client to submit a valid generation-bound CAS that:

- selects or deselects arbitrary known revision hashes without `EDIT`;
- collapses or fabricates a branch set without `MERGE`;
- replaces or removes a visibility tip without `HIDE`;
- shortens or extends expiry within the server’s absolute bound without `EXPIRY`;
- changes the encrypted key-epoch value without `ROTATE` where it can construct a decryptable next state;
- rewrites encrypted Grant records without `REVOKE` or `TRANSFER`, producing client/server ACL divergence even when the clear authority list is left unchanged;
- inserts a malformed but AEAD-valid semantic state that honest clients accept if it passes the limited `HeadState::validate` checks.

The server verifies only that:

- the request signature belongs to an authority with `APPEND`;
- the generation matches;
- the payload hash matches;
- expiry remains within the server record’s lifetime.

This is not a minor server-side omission. It is a structural incompatibility between opaque monolithic state and server-enforced semantic rights.

### Impact

The advertised distinction among appenders, editors, hiders, mergers, expiry managers, and rotators is not a cryptographic authorization boundary. It is a convention observed by the official clients. Any delegate able to sign a Head CAS can bypass it.

### Required remediation

The mutable state must be decomposed so that independently authorized semantics map to independently verifiable server operations. A viable protocol-v3 shape is:

- immutable revision creation under an `APPEND`-specific authority;
- a revision-selection cell writable only by an `EDIT` authority;
- a merge/branch-resolution operation or cell writable only by `MERGE`;
- a visibility-log pointer writable only by `HIDE`;
- an expiry record writable only by `EXPIRY`;
- a content-epoch/key-distribution record writable only by `ROTATE`;
- an ACL/Grant record writable only by management rights;
- deletion/purge anchored to a current management object.

The operation type, relevant state-cell locator, expected generation, complete payload hash, and any replacement authorization set must be signed.

Merely adding an `operation = "rotate"` field while retaining one opaque monolithic Head is insufficient: a malicious client can label an arbitrary ciphertext as a rotation. The server-verifiable object topology must constrain what each operation can modify.

---

## C-03 — Rollback and witness protection are non-functional in shipped clients

**Severity:** Critical  
**Affected properties:** rollback detection, fork consistency, revocation integrity, user-visible security state  
**Primary evidence:**

- `crates/fubix-client/src/shelf.rs:123-185`
- `crates/fubix-web/src/engine.rs:300-318`
- `crates/fubix-client/src/drop.rs:290-299, 1002-1020`
- `crates/fubix-cli/src/main.rs:747-763, 992-996`
- `crates/fubix-proto/src/objects/head.rs:58-115, 229-263`

### Browser failure

On every `OpOutput::Drop`, the web engine executes:

1. `Shelf::record(...)`, which unconditionally replaces the descriptor and sets the checkpoint to the newly served Head;
2. `Shelf::observe(...)`, which compares the same Head to the checkpoint just written;
3. discards both errors with `let _ = ...`.

An old valid Head returned by a malicious server therefore replaces the newer checkpoint before any comparison can reject it.

### CLI failure

The CLI helper opens a Drop directly through `Drop::open`. It does not load and compare the Shelf checkpoint before accepting the Head. Its status renderer treats the mere presence of `head.witness` as `WitnessState::Witnessed`.

### Checkpoint incompleteness

`Shelf::observe` rejects only `head.generation < previous.generation`. It does not reject:

- a different Head ciphertext at the same generation;
- a same-generation change in selected revision hashes;
- a same-generation change in `grant_state_hash`;
- a same-generation split view shown to different clients.

The checkpoint does not commit to the authenticated Head ciphertext or a complete canonical Head digest.

### Witness incompleteness

`WitnessCheckpoint` contains only:

- witness public key;
- tree size;
- Merkle root;
- witness time;
- signature over those values.

It contains no current-Head commitment, leaf index, inclusion proof, prior signed tree head, or consistency proof. `HeadState::validate` does not verify the witness signature. No production client path establishes that the current Head is represented by the signed tree root.

### Impact

A malicious or compelled server can replay an older valid Head, restoring older Grant state, old content selection, or prior expiry state without the shipped clients reliably detecting it. The UI can display a witnessed state without verifying that the current Drop state was witnessed.

### Required remediation

1. Load the prior local checkpoint **before** fetching or accepting a new Head.
2. Check the new Head against the prior checkpoint before mutating Shelf state.
3. Store at minimum:
   - generation;
   - hash of the complete canonical Head plaintext or authenticated sealed object;
   - `grant_state_hash`;
   - absolute maximum expiry;
   - witness identity and prior tree head where applicable.
4. Reject a different digest at the same generation.
5. Do not discard verification errors in the browser engine.
6. Bind a witness receipt to a specific Head commitment and verify:
   - pinned witness key;
   - signed tree head;
   - leaf inclusion proof;
   - consistency proof against the prior trusted tree head.
7. Render “witnessed” only after all checks succeed.
8. Model clean-device recovery honestly: without an independent witness or out-of-band checkpoint, rollback remains undetectable.

---

## C-04 — Revoked historical authorities can still purge ciphertext

**Severity:** Critical  
**Affected properties:** revocation, destructive authorization, revision-history integrity, availability  
**Primary evidence:**

- `crates/fubix-client/src/drop.rs:493-504, 589-599`
- `crates/fubix-store/src/engine.rs:134-148, 322-399`

Every immutable revision and visibility object is created with a copy of the Drop’s current clear server authority list. Those ACLs never change because the objects are immutable.

The purge/delete routine claims the primary object is the authorization anchor, but successful primary authorization is not a prerequisite for processing targets:

1. It attempts authorization against the primary current record and initializes `outcome`.
2. Regardless of failure, it loops through every target.
3. Each target is authorized independently against its own historical authority list.
4. `authorize` verifies the request signature and rights against that stale list; it does not require the signed context locator to equal the target locator.
5. Any recognized target is buried even when the current primary authorization failed.

### Concrete consequence

A former delegate with `PURGE` or `DELETE` whose Grant has been revoked in the current Head still retains:

- its signing private key;
- its Grant ID;
- a public key and unrevoked Grant record embedded in each old revision’s clear server ACL.

It can sign a purge request that fails authorization against the current Head but succeeds against historical child objects, causing their ciphertext to be deleted.

The inverse is also broken: a newly granted controller is absent from old immutable ACLs and therefore cannot purge older history even when the current Head grants that authority.

### Required remediation

1. Treat successful authorization against the **current control anchor** as a hard gate. On failure, process zero targets.
2. Do not replicate the complete mutable Drop ACL into every immutable child object.
3. Authorize child removal through one of:
   - an authenticated reachability manifest committed by the current Head;
   - a stable per-Drop management authority that can be rotated through a control anchor;
   - child-specific derived deletion tokens wrapped in the current management state;
   - a two-stage purge manifest signed by current management authority and validated by the store.
4. Bind every target operation to both the current control object and the target locator.
5. Add regression tests for:
   - revoked old controller attempting to purge old and new objects;
   - newly granted controller purging old objects;
   - unauthorized primary with otherwise recognizable child authority;
   - partial shard retries.

---

# 5. High-severity findings

## H-01 — “Read-only” links retain the full Drop root and every future epoch

**Affected files:** `crates/fubix-proto/src/capability.rs:86-134, 268-281`; `crates/fubix-cli/src/main.rs:730-743`; `crates/fubix-web/src/engine.rs:345-349`

`ContentAccess::Root` is explicitly defined as access to every locator and every present or future content epoch. `Capability::to_read_only()` removes mutation authority but clones `self.content` unchanged. Therefore a Read Link derived from an owner/control capability is a permanent full-root reader.

Consequences:

- future key rotation does not deny this link future content;
- there is no Grant record to revoke;
- the holder can derive all future epoch keys locally;
- the common browser/CLI “copy read link” path creates this capability silently.

The CLI’s revocation message says rotation denies a revoked delegate future content, but that is true only for scoped Grant recipients, not holders of root-derived Read Links.

**Required fix:** Generate Read Links as `ContentAccess::Scoped` with an explicit set of permitted epochs and a Head/key-distribution design that does not require the content root. If a perpetual root-reader link is intentionally supported, label it as permanent and non-revocable across rotations rather than as an ordinary Read Link.

---

## H-02 — Concurrent edits do not preserve the losing revision as a reachable branch

**Affected files:** `crates/fubix-client/src/drop.rs:410-506, 781-820`; `crates/fubix-client/tests/protocol.rs:253-349`

An edit writes its immutable revision first, then attempts a single-head CAS. If CAS conflicts:

- the losing revision exists in the store;
- it is only present in that in-memory `Drop.revisions` map;
- `refresh()` clears the map;
- no server-visible append inbox, branch registry, or local durable journal records the orphan revision hash;
- the losing client’s subsequent edit creates a new revision from the winner’s current tip.

The concurrency test does not establish its stated property. Bob’s first `"bob"` revision is orphaned after the conflict. The test refreshes and creates a second `"bob"` revision, then confirms that the second one is reachable. The “genuine fork” test constructs a forked Head and discards it without committing it.

**Required fix:** On conflict, durably preserve the exact losing revision hash and retry a Head CAS that unions the server’s current heads with the orphan hash. Alternatively provide an authenticated append inbox or branch registry. Tests must assert that the exact hashes from both original racing writes remain reachable.

---

## H-03 — Replacement authority lists are not covered by the request signature

**Affected files:** `crates/fubix-proto/src/wire.rs:146-220, 621-665`; `crates/fubix-client/src/session.rs:178-205`; `crates/fubix-proto/src/objects/head.rs:173-188`

`RequestContext` signs the sealed payload hash but contains no hash of `CasRequest.authorities`. The wire documentation states that a `grant_state_hash` in the signed context commits to the replacement authority list, but no such field exists.

The service verifies management authority before accepting a replacement list, but the replacement bytes themselves are not authenticated by that signature. Clients also ignore the `StoredObject.authorities` returned on fetch and do not reconcile it with the encrypted Head’s Grant state.

**Impact:** A compromised intermediary inside the trusted service boundary or a malicious server can substitute ACL data without producing a client-detectable inconsistency. The server can already violate authorization if fully malicious, but the missing binding removes the possibility of detecting that violation and contradicts the protocol’s stated invariant.

**Required fix:** Sign a canonical hash of the complete mutation request, including the optional authority set and every clear metadata field. On read, derive the expected server authority representation from authenticated encrypted Grant state and compare it with the returned server record.

---

## H-04 — Missing history objects are treated as normal absence

**Affected files:** `crates/fubix-client/src/drop.rs:829-885`

While traversing revisions, a missing object causes `continue`. A missing visibility event causes `break`. Traversal beyond the revision guard can also silently skip work.

A malicious server can therefore:

- remove an ancestor revision and cause incomplete history loading;
- truncate visibility history;
- selectively hide evidence of a revision or visibility event;
- cause `history()` to return a plausible but incomplete set.

Document reconstruction may later fail for a missing selected ancestor, but the client does not consistently report “history incomplete/tampered” at load time.

**Required fix:** Every hash referenced by an authenticated Head or authenticated revision must resolve to the exact expected object, unless an authenticated purge/redaction tombstone explicitly accounts for it. Absence must be a hard integrity error with a distinct incomplete-history state.

---

## H-05 — Revision and visibility attestations are informational rather than acceptance criteria

**Affected files:** `crates/fubix-client/src/drop.rs:326-380, 829-885`; `crates/fubix-proto/src/objects/visibility.rs:177-195`

`history()` computes an `attested` Boolean, but invalidly attested revisions remain loaded and can be used to reconstruct the current document. `load_history()` verifies hashes and AEAD, not attribution attestations.

For visibility events, `Attestation::GroupTag(_)` is accepted without checking a keyed tag. The non-audit event creation path uses `VisibilityEvent::unattributed`, so group-ambiguous visibility does not even consistently produce the advertised group authentication.

**Required fix:** Verify the attestation mode and signature/MAC before accepting an object into the revision DAG or visibility log. Invalid audit-mode objects must block or enter a quarantined tampered state. Implement a real keyed group tag for visibility events or state that visibility events are unattributed in group-ambiguous mode.

---

## H-06 — Clear per-object ACLs create a server-visible Drop cluster

**Affected files:** `crates/fubix-proto/src/wire.rs:281-337, 704-765`; `crates/fubix-client/src/drop.rs:493-504, 589-599, 908-920`; `crates/fubix-proto/src/objects/mod.rs:165-233`

The server sees, in cleartext for each object:

- object kind;
- content-key epoch;
- mutable discriminator/generation or immutable identifier fragment;
- Grant IDs;
- authorization public keys;
- rights bitmaps;
- validity windows;
- revocation state;
- coarse creation/update/expiry times.

Every revision and visibility event carries the same or closely related full authority set. This creates a strong clustering signal: the server can group objects that share authorization keys and track Grant-state changes over time. The claim that the server never learns “the relationship between two objects” is therefore false for ordinary objects in one Drop.

Independent Drops can still avoid a common global identifier if all keys are correctly scoped, but intra-Drop unlinkability is not present.

**Required fix:** Stop copying the full mutable ACL onto immutable children. Use per-object one-time authorization or a current control anchor plus authenticated reachability. Publish an explicit metadata leakage budget rather than claiming object relationships are hidden.

---

## H-07 — Catalog slots can expire before Drops they describe

**Affected files:** `crates/fubix-proto/src/objects/catalog.rs:42-125`; `crates/fubix-client/src/shelf.rs:248-349`

Catalog slots are weekly. The first creation of a slot fixes the server-side absolute maximum at that slot’s creation time plus 180 days. A later Drop created in the same week can be added to the existing slot, but the service clamps the slot’s expiry to the original slot maximum.

If the first slot occupant is created at time `t1` and a later Drop at `t2 < t1 + 7 days`, then:

```text
slot maximum = t1 + 180 days
Drop maximum = t2 + 180 days
recovery gap = t2 - t1 < 7 days
```

For up to almost seven days, the Drop can remain live while its only recoverable descriptor has expired.

The documentation also states `26 × 256 = 6656` recovery probes, but the actual inclusive scan is `(26 + 1) × 256 = 6912` probes. The code’s 27-epoch scan is defensible because calendar alignment requires it; the documentation’s cost statement is wrong.

**Required fix:** Use daily epochs, renew descriptors into later slots, or permit catalog-slot retention at least one full epoch beyond the maximum Drop lifetime. Recovery completeness must be proven across every creation offset within an epoch.

---

## H-08 — Opening a Drop can erase Shelf metadata and create stale catalog slots

**Affected files:** `crates/fubix-client/src/shelf.rs:123-219, 241-263`; `crates/fubix-web/src/engine.rs:304-310`

`Shelf::record` reconstructs the entire descriptor with:

- `title = None`;
- empty tags;
- `created_at = now`;
- a checkpoint derived from the newly served Head.

The browser calls `record` whenever a Drop result is applied. This can erase local annotations, move the descriptor to a new epoch address, and mark only the new location dirty. The old catalog slot is not necessarily removed.

`Shelf::forget` removes the descriptor and marks only the scope dirty. During publish, a missing descriptor uses `session.now()` to derive the slot address, so an old descriptor in its original creation epoch can remain on the server.

**Required fix:** Merge into an existing descriptor; preserve original creation time, title, tags, and prior checkpoint. Track exact old and new `SlotAddress` values in a durable dirty journal so migration or deletion updates both locations.

---

## H-09 — Recovery returns partial Shelves as successful recovery

**Affected files:** `crates/fubix-client/src/shelf.rs:352-440`

The native recovery path accepts only `Ok(Ok(Some(slot)))`; task failures, transport errors, malformed occupied slots, and decryption errors are discarded. The WebAssembly path similarly treats errors as absence.

This conflates:

- a genuinely absent candidate locator;
- network interruption;
- server refusal;
- malformed storage;
- tampered ciphertext;
- a client/runtime task failure.

A scan can therefore produce a partial Shelf and report success with no completeness indication.

**Required fix:** Return a structured recovery result containing successful slots, confirmed absences, failed probes, malformed occupied records, and retry state. A recoverable profile must not claim completeness while any candidate probe remains indeterminate.

---

## H-10 — Shamir shares cannot detect insufficient or mixed sets

**Affected files:** `crates/fubix-proto/src/recovery.rs:123-243, 390-418`; `crates/fubix-cli/src/main.rs:449-490`

Each share encodes only:

- format version;
- x-coordinate/index;
- 32 field elements.

It omits:

- threshold;
- total share count;
- split-set identifier;
- Recovery Key commitment/fingerprint;
- integrity binding among shares.

`combine` accepts any two or more distinct indexes. A 3-of-5 split combined with only two shares produces a plausible unrelated Recovery Key rather than an error; the test explicitly accepts this behavior. Mixed shares from different splits can likewise produce a plausible unrelated key.

Although Shamir secrecy means insufficient shares reveal no information, a production recovery format should not silently convert operator error into a valid-looking wrong identity.

**Required fix:** Include a random split-set ID, threshold, total, and commitment to the reconstructed Recovery Key or derived recovery-check key in every share. Reject mixed sets, insufficient share counts, and reconstruction whose commitment fails.

---

## H-11 — CLI `share --tier edit` fails capability attenuation

**Affected file:** `crates/fubix-cli/src/main.rs:730-743`

For both `Edit` and `Control`, the CLI returns the original capability unchanged. If the supplied link is a Control capability, requesting an Edit share prints a Control capability.

**Required fix:** Remove the Edit-Link option until an actual scoped editor Grant can be generated, or implement a separate edit capability with strictly reduced rights and no management authority. Add a test that parses the emitted link and asserts exact rights and secret material.

---

## H-12 — Browser “remember” persists the Recovery Key in plaintext

**Affected file:** `web/app.js:20-26, 231-233, 1157-1163`

The file comment states that nothing stored by the host is plaintext. `rememberKey` writes the complete Recovery Key string directly to `localStorage`, then automatically imports it on startup.

Any same-origin script, browser extension with storage/DOM access, local profile theft, cloud-synchronized browser data, or forensic acquisition can recover the root identity. This is materially more authority than the encrypted Shelf itself.

**Required fix:** Do not persist the Recovery Key in web storage. Persist a least-authority device Grant or wrap the root with a WebAuthn PRF/platform-backed key after explicit user consent. Make “remember root on this browser” a high-consequence mode with a precise threat statement.

---

## H-13 — “Signed native client” is a product claim without a signing system

**Affected files:** `README.md`; `crates/fubix-cli/Cargo.toml`; `crates/fubix-cli/src/main.rs:747-763`; `docs/IMPLEMENTATION.md`

The CLI is labelled `ClientIntegrity::SignedNative`, but the repository supplies no evidence of:

- signed release manifests;
- a release signing-key policy;
- threshold signing;
- reproducible-build verification;
- update signature verification;
- downgrade prevention;
- transparency log;
- independently mirrored release hashes.

A native binary is not “signed” merely because it is native or because its source is available.

**Required fix:** Report `NativeUnverified` or equivalent until a complete signed-release and update-verification system exists. Add reproducible builds and independent artifact verification before claiming resistance to a malicious web origin.

---

## H-14 — Shelf-level and nested delegation are schema-only or root-only

**Affected files:** `crates/fubix-proto/src/objects/grant.rs:60-72`; `crates/fubix-client/src/grants.rs:220-257`; `crates/fubix-client/src/drop.rs:675-679`

`TargetScope` defines `ShelfSnapshot` and `ShelfSteward`, but no encrypted grant feed, snapshot workflow, polling, revocation, or client UX implements them. The actual offer path always creates `TargetScope::Drop` and sets `parent = None`. Grant installation verifies with no parent.

Therefore:

- account/Shelf-level countersigning is not implemented;
- present-and-future steward delegation is not implemented;
- nested delegation chains are not implemented despite depth fields existing in the wire model.

**Required fix:** Either remove these modes from claimed functionality or implement the complete encrypted grant-feed and parent-chain validation protocol, including revocation and recovery behavior.

---

## H-15 — Purge/delete cannot process the supported maximum history

**Affected files:** `crates/fubix-proto/src/wire.rs:74-75, 668-700`; `crates/fubix-client/src/drop.rs:708-779`

A purge request accepts at most 256 target locators. Revision traversal permits up to 4096 objects. `purge_history()` and `delete()` collect all reachable locators and issue one request; there is no chunking or transaction manifest.

Large Drops therefore cannot reliably purge or delete all supported history through the provided client path.

**Required fix:** Introduce a signed, idempotent multi-part purge manifest with an operation ID and target-set commitment. Process bounded chunks, verify completion, and delete the current control anchor only after all intended children have been accounted for.

---

# 6. Medium-severity findings

## M-01 — Store repair can reopen a locator before its original maximum lifetime

`crates/fubix-store/src/engine.rs:598-669` removes metadata whose payload is missing without leaving a tombstone. The same locator can subsequently be recreated even though its original capability may still circulate. Preserve the original absolute maximum and a tombstone/reservation during repair.

## M-02 — Server does not cross-check clear object header against request/store metadata

`crates/fubix-server/src/api.rs:135-225` and the store accept the request’s declared object kind separately from `SealedObject.header.kind`. They also do not comprehensively validate header generation/discriminator and key epoch against the signed context and stored generation. Authorized malformed combinations can create inconsistent records and ambiguous client behavior. Validate every redundant clear field before storage.

## M-03 — CLI root key is plaintext by default despite documentation saying wrapping is default

`crates/fubix-cli/src/keyfile.rs:31-36` states that the desktop CLI uses wrapping by default. `fubix init` requires an opt-in `--wrap`; otherwise the root is stored in cleartext with mode `0600` on Unix. On non-Unix systems the permission-hardening function is a no-op. Make platform key wrapping or passphrase wrapping the default and require explicit unsafe opt-out.

## M-04 — Blind capacity tokens are not operationally implemented

The store contains one-use nullifier support and the protocol has dependencies for blind signatures, but the service refuses tokens it cannot verify and exposes only proof of work as a complete path. This is acceptable for a prototype but does not satisfy the proposed anonymous prepaid-capacity design.

## M-05 — Strong anonymity components are design placeholders, not a deployment

No supplied deployment demonstrates separate catalog/blob operators, onion service, OHTTP relay/gateway separation, PIR/ORAM, independent witness operation, cover traffic, or a privacy-preserving quota issuer. Direct HTTPS can still correlate source address, object access, timing, ACL clusters, and recovery scans. Claims must remain limited to the implemented transport and actual deployment.

## M-06 — Security documentation overstates verified properties

Examples include:

- “no way for the operator to read anything,” despite active-origin and fixed-nonce failures;
- “rollback consistency detectable,” despite non-functional client enforcement;
- “concurrent edits branch rather than overwrite,” despite orphaning the exact losing revision;
- “grant_state_hash in the signed context,” despite no such field;
- “signed native client,” without a signing system;
- “399 tests,” while 396 Rust test attributes are present and none were independently run;
- “nonce reuse is structurally impossible,” contradicted by normal flows.

Correct these before external review or deployment. Security documentation is part of the attack surface because users make authority and disclosure decisions from it.

## M-07 — “No recovery” wording contradicts recoverable Shelf functionality

The CLI description and README say “no recovery,” while the same product implements Recovery Keys and `shelf recover`. The intended claim appears to be “no server-mediated reset or recovery without the Recovery Key.” Use that exact language.

## M-08 — Dependency and supply-chain status is unknown

The workspace pins a `Cargo.lock`, forbids most unsafe Rust, and uses current-looking primitives, but no independent vulnerability scan or source-vs-WASM reproducibility check was possible. Treat dependency security and the shipped WebAssembly provenance as unverified until CI publishes signed SBOMs, audit results, and reproducible hashes.

---

# 7. Positive controls and sound design choices

The review found substantial work worth preserving in a protocol-v3 redesign.

| Area | Positive finding |
|---|---|
| Architecture | Clear separation among protocol, client, service, store, CLI, and WebAssembly crates |
| Cross-client consistency | Native and browser clients use the same Rust protocol core rather than parallel cryptographic implementations |
| Encoding | Canonical, bounded decoding is used for signed/hashed/encrypted objects |
| Key scoping | Independent per-Drop roots, locators, Personas, and API authorization seeds are modelled |
| Mutation authorization | Requests are signed with scoped keys rather than transmitting raw mutation bearer secrets to the server |
| Revision model | Revisions and visibility events are immutable objects with hash-addressed parent relationships |
| Expiry | Normal object creation records an immutable maximum lifetime and uses tombstones on ordinary deletion |
| Browser shell | No inline code/styles, no third-party assets, no dynamic HTML parsing, no `eval`, and a narrow WASM import surface |
| Capability handling | URL-fragment routing and fragment scrubbing are explicitly implemented |
| Local corruption | Shelf decryption failure poisons local state and refuses overwrite rather than silently initializing an empty Shelf |
| Parser/resource bounds | Maximum frames, authorities, Grants, traversal, files, tags, and other collections are bounded |
| Secret hygiene | Secret types generally redact debug output and use zeroization-supporting primitives |
| Honesty statements | The UI recognizes that recipients can copy plaintext and that direct networking does not imply anonymity |
| Store design | Transactional redb state, expiry indexes, nonce replay records, tombstones, and consistency checking are present |
| Admission | A complete proof-of-work path exists and is bound to object creation context |

These controls show that the repository is not superficial. The problem is that several load-bearing protocol invariants are false despite the surrounding engineering quality.

---

# 8. Requirement coverage matrix

| Requirement from the consolidated architecture | Status | Review determination |
|---|---|---|
| Client-side E2EE content | **Fail in v2** | Intended and broadly implemented, but fixed-nonce context reuse breaks the confidentiality proof |
| No conventional server account/login | **Met** | No global account record is required for ordinary object access |
| Independent per-Drop identity material | **Mostly met** | Per-Drop roots/Personas/authorities exist; server-visible ACLs still cluster objects within a Drop |
| Recovery after local-state loss | **Partial** | Epoch-sharded catalog exists, but slot lifetime, error swallowing, and Shelf-address migration can lose descriptors |
| Ephemeral/local/recoverable profiles | **Mostly met in model** | Core profile distinctions exist; hardened deployment profile is not supplied |
| Read/Edit/Control attenuation | **Partial/fail** | Read removes write key but keeps full future root; CLI Edit sharing returns Control unchanged |
| Immutable revision history | **Partial** | Revision objects are immutable, but missing objects are accepted and concurrent losers become unreachable |
| Visible edit log with editor Persona | **Partial** | Personas and attestations exist, but verification is informational rather than enforced |
| Hide revision without rewriting history | **Conceptually met** | Visibility events are append-only; integrity/truncation and authorization enforcement remain broken |
| Revision purge/delete | **Fail for full model** | Stale ACL exploit and 256-target cap make destructive semantics unsafe/incomplete |
| Absolute maximum expiry | **Mostly met on normal path** | Store lifetime clamp works normally; repair and catalog-lifetime edge cases violate surrounding guarantees |
| Scoped countersigned Drop Grants | **Partial** | HPKE/countersign structures exist, but authorization-list binding and semantic rights are defective |
| Shelf-level co-control | **Not implemented** | Enum variants exist without grant-feed or client workflow |
| Nested delegation | **Not implemented in client flow** | Parent/depth schema exists; actual offers/installations are root-level |
| Per-Drop pseudonymous avatar/Sigil | **Mostly met** | Scoped Persona/Sigil model exists |
| Audit mode | **Partial** | Public signatures exist, but invalid attestations do not block use |
| Deniable/group-ambiguous mode | **Partial** | Revision group tags exist; visibility group tags are not verified/consistently generated |
| Rollback resistance | **Fail** | Local and witness checks are not enforced by shipped clients |
| Split-view detection | **Not operational** | Witness structures lack leaf binding/proofs and no independent witness is deployed |
| Source-address anonymity | **Deployment-dependent/not demonstrated** | Direct transport does not provide it; no supplied Tor/onion deployment evidence |
| Access-pattern privacy | **Not implemented** | Correctly disclaimed in places; recovery and object reads remain groupable |
| No IP/access logs | **Not verifiable from source** | Requires complete infrastructure/provider evidence and prospective-compulsion model |
| Malicious web-origin resistance | **Not met by browser client** | A signed native release system is claimed but not implemented |
| Anonymous quota enforcement | **Partial** | Proof of work exists; blind-token issuer/redemption path is incomplete |

---

# 9. Required protocol-v3 remediation order

## Phase 0 — Freeze and relabel

- Stop describing protocol v2 as production-ready or “high-grade cryptography.”
- Mark existing deployments, if any, as experimental and unsuitable for secrets.
- Preserve the supplied corpus for migration testing; do not silently reinterpret v2 ciphertext as v3.
- Correct documentation claims immediately.

## Phase 1 — Replace the encryption envelope

1. Add an explicit ciphertext-format version.
2. Serialize a fresh random XChaCha nonce with every ciphertext.
3. Persist sealed bytes for retries.
4. Use separate local-state framing for Shelf and journal records, each with unique random nonces.
5. Add cross-client known-answer vectors and stateful uniqueness tests.
6. Define migration that decrypts v2 locally, re-encrypts into v3, and rejects any ambiguous/corrupt record.

## Phase 2 — Rebuild authorization topology

1. Separate immutable append from mutable selection/control state.
2. Give each semantic operation a server-verifiable object or authority domain.
3. Sign the full canonical request, including replacement ACLs and all clear metadata.
4. Stop copying full ACLs into immutable children.
5. Anchor purge/delete to current control authority and authenticated reachability.
6. Generate genuinely attenuated scoped Read and Edit capabilities.

## Phase 3 — Enforce history and consistency

1. Preserve exact losing concurrent revision hashes and form real branch sets.
2. Treat every missing referenced object as an integrity failure unless covered by an authenticated purge marker.
3. Verify revision/visibility attestations before document reconstruction.
4. Compare local checkpoints before state mutation and reject same-generation divergence.
5. Implement a complete witness receipt with inclusion and consistency proofs.
6. Add adversarial server tests for rollback, split view, selective omission, stale ACLs, and conflicting CAS.

## Phase 4 — Repair recovery and delegation

1. Fix catalog-slot retention across epoch boundaries.
2. Preserve descriptor creation time/annotations and track exact old/new slot addresses.
3. Return explicit incomplete-recovery errors instead of partial success.
4. Add Shamir split identifiers, thresholds, totals, and root commitments.
5. Implement or remove Shelf snapshot/steward and nested delegation claims.
6. Add durable multi-part purge manifests for histories larger than 256 objects.

## Phase 5 — Establish deployable assurance

1. Ship reproducible native builds with signed manifests and downgrade protection.
2. Publish SBOMs and automated vulnerability-audit results.
3. Wrap local root keys by default; persist least-authority device Grants where possible.
4. Operate and document separate blob/catalog/witness/relay roles for hardened profiles.
5. Provide an onion endpoint or correctly separated OHTTP deployment before claiming source-address privacy.
6. Audit all logging layers, provider flow logs, crash collection, backups, and support tooling.
7. Commission independent protocol and implementation audits after the v3 design is frozen, not before.

No real-secret deployment should occur before Phases 1–3 are complete and independently tested.

---

# 10. Assumption Register

| ID | Assumption | Dependent conclusions | Stress test / falsification probe |
|---|---|---|---|
| A-01 | The supplied source is the intended implementation. | All source-level findings. | Compare against repository commit, signed release manifest, and build provenance. |
| A-02 | The shipped WASM was built from the supplied source. | Browser protocol equivalence. | Reproducibly rebuild and compare `SHA-256 7b2b4cced133c85cbd0929e24007759989587ab9a516511844f90d06945d445d`. |
| A-03 | XChaCha20-Poly1305 follows standard stream-cipher nonce-reuse behavior. | C-01. | Independent libsodium probe already confirms the XOR relation. |
| A-04 | The service can be malicious or prospectively compelled. | Rollback, ACL, metadata, and signed-client findings. | Instrument selective replay, request mutation, split views, and targeted client delivery. |
| A-05 | The endpoint/browser extension is not already compromised. | All client-side confidentiality. | Inject a test extension and same-origin script; confirm that all active keys/plaintext become accessible. |
| A-06 | Recovery Keys and per-Drop roots are generated with full CSPRNG entropy. | Resistance to guessing and locator enumeration. | Replace/rollback RNG, clone processes/tabs, and run collision/health tests. |
| A-07 | Authorized recipients may copy plaintext indefinitely. | Revocation/deletion are future-only. | Export, screenshot, and cache content before revocation. |
| A-08 | A direct HTTPS deployment exposes source and timing metadata. | Anonymity limitations. | Capture origin-side traffic and correlate object/recovery access. |
| A-09 | The Rust test count and success claims are untrusted until reproduced. | Build-quality confidence. | Run clean CI with pinned Rust 1.90, all features, doctests, Clippy, Miri where applicable, and fuzzers. |
| A-10 | No hidden external witness, relay, token issuer, or release-signing system exists beyond the archive. | Deployment-gap findings. | Supply operational architecture, keys, manifests, and independent logs for review. |
| A-11 | Server clear ACLs are observable and comparable by the operator. | Object-clustering finding. | Group records by public-key/Grant-set similarity and timing. |
| A-12 | A user expects “Read Link” not to silently imply permanent access to every future epoch. | H-01 severity. | User test plus explicit product specification; relabel as permanent root reader if that is intentional. |

---

# 11. Self-red-team and residual uncertainty

## 11.1 Potential overstatement checks

- The review does **not** claim that every encrypted object is immediately decryptable by the server. C-01 states that repeated contexts expose XOR relations and can enable recovery where plaintext is known or structured; the executable journal example demonstrates exact recovery.
- The review does **not** claim that a remote unauthenticated party can exploit C-02. It requires a valid scoped authority and content material, but it defeats the advertised separation among delegated rights.
- The review does **not** claim that the store intentionally permits revoked delegates to delete the current Head. C-04 is narrower and stronger: historical child records retain stale ACLs and are processed even when primary authorization fails.
- The review does **not** claim that all 399 documented tests are fabricated. It records 396 source test attributes and states that the full count/success is unverified.
- The review does **not** claim that browser shell hygiene protects against a malicious origin. The static shell is strong against accidental XSS/resource leakage, while top-level origin trust remains a separate boundary.

## 11.2 Potential understatement checks

The following areas could contain additional defects because runtime and formal analysis were unavailable:

- HPKE mode selection, sender authentication, and hybrid/PQ interoperability;
- canonical decoder differential behavior;
- Argon2 admission-cost denial of service;
- redb crash/recovery behavior under actual faults;
- WebAssembly ABI memory safety and host pointer lifecycle;
- request timing-uniformity under load;
- padding/compression side channels;
- SOCKS/Tor DNS and connection-isolation behavior;
- dependency vulnerabilities;
- browser history, clipboard, download, and local-storage retention;
- concurrency interleavings beyond the reviewed Head/catalog cases.

## 11.3 Quality gates

| Gate | Result |
|---|---|
| Requirement coverage | Pass: architecture, crypto, recovery, history, delegation, privacy, browser, store, and operations reviewed |
| Assumptions explicit | Pass |
| Calculations reproducible | Pass: nonce XOR relation, 180-day/weekly catalog gap, and 6912-probe count shown |
| Contradictions isolated | Pass: documentation claims are compared with source behavior |
| Provenance | Pass: exact local paths/lines, artifact hashes, and standards identifiers provided |
| Unknowns stated | Pass: build/test/deployment status explicitly unverified |
| Bounded scope expansion | Pass: signed releases, deployment roles, recovery formats, and destructive workflows included |

---

# 12. Provenance

## 12.1 Reviewed local artifacts

- `/mnt/data/asd.zip` — SHA-256 `9a10a60064db58a83027c13234b8354dfd05a6e364ad156490d332ee32af4018`
- `web/fubix_web.wasm` — SHA-256 `7b2b4cced133c85cbd0929e24007759989587ab9a516511844f90d06945d445d`
- `Cargo.lock` — SHA-256 `77b35fb5f6681ecba54fdec254321b55d93cb2bb04e46df610c5951b3b2bc654`
- `README.md` — SHA-256 `f67a0e31405c89a9491f6cfa84d9c0164b13c4857f4e3b88e851eb75dcfa4403`
- `docs/IMPLEMENTATION.md` — SHA-256 `d0b11d5e656679ed4fda3602cffc3c99f22a97e5697601c92f65d637abe96c1b`

## 12.2 Standards used for cryptographic evaluation

- RFC 8439, *ChaCha20 and Poly1305 for IETF Protocols*, especially the requirement that a nonce not repeat for the same key.
- RFC 9053, *CBOR Object Signing and Encryption (COSE): Initial Algorithms*, AEAD nonce/key uniqueness requirements.
- RFC 9180, *Hybrid Public Key Encryption*.
- RFC 8949, *Concise Binary Object Representation* and deterministic encoding considerations.
- RFC 5869, *HMAC-based Extract-and-Expand Key Derivation Function*.
- RFC 8032, *Edwards-Curve Digital Signature Algorithm*.

## 12.3 Executable review artifact

- `fubix-nonce-reuse-probe.py` independently reproduces the project’s AEAD subkey derivation and demonstrates exact known-plaintext recovery under repeated XChaCha20-Poly1305 context.
- The probe uses the system libsodium implementation; it incorporates no source code from the reviewed repository.

## 12.4 Licensing

No third-party source code was incorporated into this report. The reviewed repository declares `AGPL-3.0-or-later`. The standalone probe is original review code and is provided solely to reproduce the finding.

---

# 13. Final disposition

The repository should be retained as an architecture prototype and implementation testbed, not deployed as an anonymous high-grade cryptographic service in its current form.

The strongest reusable parts are the code organization, canonical protocol core, scoped identity model, immutable-object direction, browser shell discipline, explicit honesty language, and transactional storage foundation.

The protocol must nevertheless be versioned forward because its central guarantees currently fail at the exact boundaries that matter most:

- encryption-context uniqueness;
- least-authority enforcement;
- rollback acceptance;
- revocation and destructive control;
- preservation of concurrent history;
- recovery completeness;
- accurate client-integrity claims.

A local patch series that leaves the v2 envelope and monolithic Head authorization model intact would not be sufficient.
