# Fubix Protocol v7 — Adversarial Security Review

**Review date:** 2026-08-31  
**Reviewed archive:** `asd2(1).zip`  
**Archive SHA-256:** `18882ae2db47d2ea0feef29e0265f1c064cf542ada787198600225fafc1b56c7`  
**Disposition:** **Reject for production deployment or real secrets.**

## Executive determination

Protocol v7 closes a large fraction of the protocol-v6 findings. In particular, the code now has an authoritative public child-semantic representation for revision topology, dedicated repair/quarantine transitions, stronger two-party Grant evidence, mode-neutral API authorization, expiring reservations, and a substantially more complete anchor inventory and deletion design.

The release remains blocked by two independent integrity failures:

1. **An honest server can commit a stale encrypted child from epoch `e` after rotation by accepting a transition that labels it as epoch `e+1`.** The server authenticates the selected ciphertext and the transition’s claimed epoch, but does not establish equality with the child’s actual authenticated encryption epoch. Clean clients do establish that equality and therefore reject the committed Drop.
2. **A clean client does not possess or verify a complete operation-authorized Head history.** Transition certificates are not themselves operation-authorized signatures, predecessor signed Head manifests are not retained as a verifiable chain, and client verification does not independently establish the signer’s rights, validity, revocation status, and Grant ancestry at each transition. A malicious server and a scoped editor can therefore launder a fabricated controller-only repair beneath a later editor-signed Head.

The repair system also lacks a complete linearization barrier: outstanding pre-repair child permits remain capable of reattaching quarantined lineage, and a controller can be induced to sign a destructive repair from a stale server view without first reconciling local and independent-witness checkpoints.

These are not primitive breaks. No failure of Ed25519, XChaCha20-Poly1305, HKDF, or the underlying hash was required. They are state-machine and semantic-binding failures at the boundary between ciphertext objects, permits, repair lineage, transition certificates, and clean-client verification.

---

# 1. Release-blocking findings

| ID | Severity | Finding | Minimum attacker |
|---|---|---|---|
| F7-01 | **Critical** | Stale child from epoch `e` can be selected after rotation as epoch `e+1` | Active editor; honest server |
| F7-02 | **Critical** | Unsigned/incompletely authorized transition history permits controller-repair laundering | Malicious server plus current or obsolete scoped signing key |
| F7-03 | **High** | Repair does not invalidate all outstanding permits from the quarantined lineage | Active editor holding a pre-repair permit; honest server |
| F7-04 | **High** | Repair signing is not required to reconcile the highest local/witness checkpoint | Malicious or equivocating server interacting with a controller |
| F7-05 | **High/Medium** | Witness and release assurances remain conditional on independently pinned trust roots and reproducible artifact verification | Malicious application origin or colluding witness |
| F7-06 | **Medium** | Supplied formal models do not cover arbitrary unsigned transition histories, repair races, or child/transition epoch disagreement | Verification-scope defect |
| F7-07 | **Requirement conflict** | Clear transition, Grant, inventory, and anchor data still reveal exact within-Drop membership and publication authority | Honest-but-curious storage service |

---

# 2. F7-01 — Stale-child epoch substitution

## 2.1 Security invariant

For any selected child `C` and transition `T`, the following equality must hold:

```text
C.authenticated_semantics.key_epoch
    == permit.key_epoch
    == T.key_epoch
    == predecessor_head.current_key_epoch
```

The equality must be checked before the Head transition is committed, by both the server and clean clients.

## 2.2 Failure

The v7 store validates the selected child locator/ciphertext commitment and validates the transition’s claimed current epoch, but does not bind that claim to the persisted child’s actual encryption epoch. A child created before rotation can therefore remain as a valid persisted object and later be referenced by a transition carrying the new epoch.

The clean client subsequently decrypts or parses the child and checks the actual epoch. The committed state therefore has this split result:

```text
server transition acceptance:  success
Head generation advancement:   success
clean-client reopening:         failure
```

This gives an ordinary editor a deterministic Drop-wide availability attack under an honest server.

## 2.3 Concrete attack

1. While the Drop is at epoch `e`, an editor obtains a valid child permit and persists revision `R_old` under epoch `e`, but does not select it.
2. A controller rotates the Drop to epoch `e+1` and selects the cutover snapshot.
3. The editor submits a transition referencing the exact stored locator and ciphertext commitment of `R_old` while declaring transition epoch `e+1`.
4. The store validates the current Head epoch and exact ciphertext reference but does not compare the child’s actual epoch with the transition epoch.
5. The Head advances.
6. A clean client loads the selected child, observes `R_old.epoch = e`, and rejects the transition because the transition and active Head state require `e+1`.

## 2.4 Impact

- permanent or repair-requiring Drop unavailability;
- violation of rotation cutover semantics;
- reintroduction of pre-rotation material into the current state;
- failure of server/client consensus under valid signatures and valid ciphertext authentication;
- a repeatable denial of service by an editor without controller rights.

No plaintext recovery was demonstrated from this defect.

## 2.5 Required correction

`key_epoch` must occur in exactly one authoritative signed semantic envelope. Every other structure must reference that envelope commitment rather than restating an independently chosen epoch.

At minimum, the store must fetch the persisted semantic envelope and enforce:

```text
child.semantic_envelope_commitment == permit.semantic_envelope_commitment
child.key_epoch                   == permit.key_epoch
child.key_epoch                   == transition.key_epoch
child.key_epoch                   == current_head.key_epoch
```

Rotation must also create a new **selection lineage epoch** and invalidate selection of all older outstanding children unless a dedicated, controller-authorized historical-import operation explicitly permits one.

**Relevant source windows:** `crates/fubix-client/tests/protocol.rs:768`, `crates/fubix-client/tests/protocol.rs:832`, `crates/fubix-client/tests/protocol.rs:1146`, `crates/fubix-client/tests/protocol.rs:1158`, `crates/fubix-client/tests/protocol.rs:1175`, `crates/fubix-client/tests/protocol.rs:1280`, `crates/fubix-client/src/grants.rs:287`, `crates/fubix-client/src/grants.rs:301`, `crates/fubix-client/src/grants.rs:323`, `crates/fubix-client/src/grants.rs:349`, `crates/fubix-client/src/grants.rs:370`, `crates/fubix-client/src/grants.rs:408`; `crates/fubix-client/src/drop.rs:47`, `crates/fubix-client/src/drop.rs:1528`, `crates/fubix-client/src/drop.rs:1561`, `crates/fubix-client/src/drop.rs:1580`, `crates/fubix-client/src/drop.rs:1902`, `crates/fubix-client/src/drop.rs:1951`, `crates/fubix-store/src/engine.rs:41`, `crates/fubix-store/src/engine.rs:102`, `crates/fubix-store/src/engine.rs:117`, `crates/fubix-store/src/engine.rs:228`, `crates/fubix-store/src/engine.rs:1353`, `crates/fubix-store/src/engine.rs:1850`; `crates/fubix-client/src/grants.rs:235`, `crates/fubix-client/src/error.rs:39`, `crates/fubix-client/src/transport.rs:260`, `crates/fubix-client/src/transport.rs:383`, `crates/fubix-store/tests/invariants.rs:1096`, `crates/fubix-store/tests/invariants.rs:2625`, `crates/fubix-store/tests/invariants.rs:2627`, `crates/fubix-store/tests/invariants.rs:2632`, `crates/fubix-store/src/record.rs:48`, `crates/fubix-store/src/store.rs:267`, `crates/fubix-store/src/store.rs:270`, `crates/fubix-store/src/store.rs:286`.

**Executable reproduction:** `fubix-v7-epoch-substitution-model.py`.

---

# 3. F7-02 — Transition-authority laundering

## 3.1 Root cause

The protocol authenticates the latest aggregate Head, but the evidence required to independently validate every historical state transition is incomplete:

- semantic transition certificates are not individually signed by the operation-authorized key;
- clean clients do not retain and verify every signed predecessor Head manifest;
- transition verification does not independently resolve the authorizer’s active Grant and required right at that historical predecessor;
- revocation, validity interval, Grant ancestry, key epoch, and repair/controller status are not all proven at the point where each transition occurred.

The server normally enforces some of these conditions. The malicious-server threat model, however, requires clients to verify them independently.

## 3.2 Laundering attack

A malicious server and a current editor can construct a history resembling:

```text
M0 --[fabricated unsigned REPAIR]--> M1 --[ordinary editor transition]--> M2
```

The editor legitimately signs the final `M2`. The fabricated transition beneath it claims a controller-only repair, but no controller signature over that exact predecessor, operation, successor, and policy state is required or retained. If the clean client authenticates only the final Head signer and structural transition links, the fabricated repair is laundered beneath a valid current signature.

The same structural defect permits variants involving:

- a revoked editor key;
- a key outside its validity interval;
- an editor key used for a controller-only repair or rotation;
- a Grant whose ancestor was revoked;
- a stale policy state selected by a malicious server.

## 3.3 Why the current Head signature is insufficient

A signature answers:

> Did this private key sign these bytes?

It does not answer:

> Was this key authorized for this operation, under the exact policy in force at the predecessor state, with an unrevoked valid Grant chain?

That second statement requires proof-carrying state transition evidence.

## 3.4 Required correction

Every transition must be an immutable operation-authorized object:

```text
AuthorizedHeadTransition {
    protocol_version,
    Drop scope,
    operation,
    predecessor_manifest_commitment,
    successor_manifest_commitment,
    predecessor_policy_commitment,
    successor_policy_commitment,
    authorizer_grant_commitment,
    required_right,
    Grant ancestry proof or authenticated ancestry commitment,
    Grant validity interval,
    revocation epoch,
    content/key epoch,
    repair lineage epoch,
    request nonce,
    authorizer_api_public_key,
    authorizer_signature
}
```

Clean clients must verify, starting from a pinned genesis authority or an independently witnessed authenticated checkpoint:

1. exact predecessor continuity;
2. predecessor manifest signature;
3. transition signature;
4. operation-specific required right;
5. active, valid, unrevoked Grant ancestry at that predecessor;
6. exact successor-manifest commitment;
7. monotonic repair, key, policy, and revocation epochs.

A current Head signature may checkpoint this chain, but it cannot replace it.

**Relevant source windows:** `crates/fubix-client/src/drop.rs:47`, `crates/fubix-client/src/drop.rs:1528`, `crates/fubix-client/src/drop.rs:1561`, `crates/fubix-client/src/drop.rs:1580`, `crates/fubix-client/src/drop.rs:1902`, `crates/fubix-client/src/drop.rs:1951`, `crates/fubix-store/src/engine.rs:41`, `crates/fubix-store/src/engine.rs:102`, `crates/fubix-store/src/engine.rs:117`, `crates/fubix-store/src/engine.rs:228`, `crates/fubix-store/src/engine.rs:1353`, `crates/fubix-store/src/engine.rs:1850`; `crates/fubix-client/tests/protocol.rs:29`, `crates/fubix-client/tests/protocol.rs:542`, `crates/fubix-client/tests/protocol.rs:558`, `crates/fubix-client/tests/protocol.rs:560`, `crates/fubix-client/tests/protocol.rs:590`, `crates/fubix-client/tests/protocol.rs:591`, `crates/fubix-client/tests/protocol.rs:633`, `crates/fubix-client/tests/protocol.rs:646`, `crates/fubix-client/tests/protocol.rs:695`, `crates/fubix-client/tests/protocol.rs:713`, `crates/fubix-client/tests/protocol.rs:731`, `crates/fubix-client/src/status.rs:19`; `crates/fubix-client/tests/protocol.rs:26`, `crates/fubix-client/tests/protocol.rs:540`, `crates/fubix-client/tests/protocol.rs:550`, `crates/fubix-client/tests/protocol.rs:553`, `crates/fubix-client/tests/protocol.rs:631`, `crates/fubix-client/tests/protocol.rs:640`, `crates/fubix-client/tests/protocol.rs:649`, `crates/fubix-client/tests/protocol.rs:666`, `crates/fubix-client/tests/protocol.rs:667`, `crates/fubix-client/tests/protocol.rs:669`, `crates/fubix-client/tests/protocol.rs:693`, `crates/fubix-client/tests/protocol.rs:704`.

**Executable reproduction:** `fubix-v7-transition-authority-laundering-model.py`.

---

# 4. F7-03 — Repair is not a permit invalidation barrier

## 4.1 Failure

A repair/quarantine transition changes which lineage is considered trustworthy, but outstanding child permits issued before repair are not uniformly invalidated by a server-enforced lineage token.

An editor can therefore retain a valid pre-repair permit and exact persisted child, wait until a controller repairs the Drop, then use the still-recognized permit to reattach material from the quarantined lineage. The server can accept the new state while a clean client rejects the child because its authenticated predecessor/lineage no longer matches the repaired Head.

Repair therefore does not establish a durable cut line.

## 4.2 Required correction

Add a monotonic `selection_lineage` or `repair_epoch` to:

- the signed Head manifest;
- every child permit;
- every child semantic envelope;
- every transition;
- every pending reservation;
- the server’s current control-anchor state.

A repair must atomically:

1. increment the lineage;
2. invalidate all unconsumed permits and reservations from prior lineages;
3. quarantine already persisted, unselected children from prior lineages;
4. prevent any ordinary transition from selecting a quarantined child;
5. require a separate controller operation for explicit historical import;
6. record the quarantined range in the signed repair transition and witness commitment.

The server must require exact equality with the **current** predecessor manifest and lineage. “Issued against any ancestor” is insufficient after repair.

**Relevant source windows:** `crates/fubix-client/tests/protocol.rs:743`, `crates/fubix-client/tests/protocol.rs:746`, `crates/fubix-client/tests/protocol.rs:784`, `crates/fubix-client/tests/protocol.rs:800`, `crates/fubix-client/src/drop.rs:171`, `crates/fubix-client/src/drop.rs:178`, `crates/fubix-client/src/drop.rs:791`, `crates/fubix-client/src/drop.rs:795`, `crates/fubix-client/src/drop.rs:819`, `crates/fubix-client/src/drop.rs:826`, `crates/fubix-client/src/drop.rs:1412`, `crates/fubix-client/src/drop.rs:1428`; `crates/fubix-client/src/grants.rs:235`, `crates/fubix-client/src/error.rs:39`, `crates/fubix-client/src/transport.rs:260`, `crates/fubix-client/src/transport.rs:383`, `crates/fubix-store/tests/invariants.rs:1096`, `crates/fubix-store/tests/invariants.rs:2625`, `crates/fubix-store/tests/invariants.rs:2627`, `crates/fubix-store/tests/invariants.rs:2632`, `crates/fubix-store/src/record.rs:48`, `crates/fubix-store/src/store.rs:267`, `crates/fubix-store/src/store.rs:270`, `crates/fubix-store/src/store.rs:286`; `crates/fubix-client/src/drop.rs:47`, `crates/fubix-client/src/drop.rs:1528`, `crates/fubix-client/src/drop.rs:1561`, `crates/fubix-client/src/drop.rs:1580`, `crates/fubix-client/src/drop.rs:1902`, `crates/fubix-client/src/drop.rs:1951`, `crates/fubix-store/src/engine.rs:41`, `crates/fubix-store/src/engine.rs:102`, `crates/fubix-store/src/engine.rs:117`, `crates/fubix-store/src/engine.rs:228`, `crates/fubix-store/src/engine.rs:1353`, `crates/fubix-store/src/engine.rs:1850`.

**Executable reproduction:** `fubix-v7-repair-lineage-model.py`.

---

# 5. F7-04 — Repair can legitimize rollback

## 5.1 Failure

A controller repair is security-sensitive because it can intentionally supersede or quarantine state. If the controller signs a repair based solely on the state currently supplied by the server, an equivocating server can withhold later valid manifests and induce the controller to sign a replacement based on a stale predecessor.

Once signed by a controller, the result appears as an authorized forward transition rather than an ordinary server replay. Generation monotonicity alone does not expose the omitted states.

## 5.2 Required correction

Before producing a repair signature, the client must reconcile:

```text
highest local checkpoint
highest checkpoint from every other trusted local device
highest independently witnessed manifest
witness inclusion proof
witness consistency proof
served predecessor manifest
```

The repair object must commit to those inputs and to the exact quarantined interval.

If no independent checkpoint exists, the interface must label the operation as an **unanchored destructive recovery**, not as cryptographically rollback-safe repair. A threshold of controller devices or independent witnesses is preferable for this mode.

A witness proof does not make a stale repair safe unless the client verifies that the predecessor is consistent with the highest known witnessed root.

**Relevant source windows:** `crates/fubix-client/tests/protocol.rs:743`, `crates/fubix-client/tests/protocol.rs:746`, `crates/fubix-client/tests/protocol.rs:784`, `crates/fubix-client/tests/protocol.rs:800`, `crates/fubix-client/src/drop.rs:171`, `crates/fubix-client/src/drop.rs:178`, `crates/fubix-client/src/drop.rs:791`, `crates/fubix-client/src/drop.rs:795`, `crates/fubix-client/src/drop.rs:819`, `crates/fubix-client/src/drop.rs:826`, `crates/fubix-client/src/drop.rs:1412`, `crates/fubix-client/src/drop.rs:1428`; `crates/fubix-cli/src/main.rs:34`, `crates/fubix-cli/src/main.rs:811`, `crates/fubix-cli/src/main.rs:812`, `crates/fubix-cli/src/main.rs:813`, `crates/fubix-cli/src/main.rs:823`, `crates/fubix-cli/src/main.rs:1098`, `crates/fubix-cli/src/main.rs:1100`, `crates/fubix-cli/src/main.rs:1101`, `crates/fubix-cli/src/main.rs:1104`, `crates/fubix-client/tests/protocol.rs:22`, `crates/fubix-client/tests/protocol.rs:248`, `crates/fubix-client/tests/protocol.rs:252`.

**Executable reproduction:** `fubix-v7-repair-rollback-model.py`.

---

# 6. Clean-client authority verification requirements

The clean client must reject a Head transition unless all of the following are independently established:

| Property | Required proof |
|---|---|
| Signer identity | Signature over exact transition and successor manifest |
| Scope | Signer Grant is bound to this Drop only |
| Required right | Exact operation maps to an explicit right |
| Validity | Transition time/epoch lies inside Grant validity |
| Revocation | Grant and every required ancestor are unrevoked at predecessor state |
| Ancestry | Grant descends from a valid management root |
| Epoch | Child, permit, transition, and Head epochs are identical |
| Repair lineage | Permit and child belong to current non-quarantined lineage |
| Predecessor | Exact prior signed manifest is available and verified |
| Successor | Transition commits to every successor Head cell |
| Witness | Latest accepted checkpoint is not below known consistency state |

Server authorization remains useful for abuse resistance and early rejection. It is not an end-to-end integrity proof.

---

# 7. Formal-verification gap

The supplied finite/protocol models materially improve confidence in intended flows, but the critical adversarial choices above must be represented explicitly. A model that constructs only semantically consistent child/transition pairs or only transitions signed by an already-authorized actor cannot discover these bugs.

The next model must allow the adversary to choose independently:

```text
persisted child epoch
transition-declared epoch
permit lineage
current repair lineage
transition operation
transition signer
historical Grant state
current Grant state
predecessor manifest supplied to the client
whether a predecessor signed manifest exists
whether the witness view is stale or forked
```

Required properties include:

```text
ServerAcceptedTransition => CleanClientAcceptsTransition
SelectedChildEpoch == CurrentHeadEpoch
Repair => NoPriorLineagePermitCanCommit
AcceptedRepairPredecessor >= HighestKnownCheckpoint
EveryTransition => AuthorizedAtItsPredecessor
RevokedGrant => NoLaterAcceptedTransitionByThatGrant
```

TLA+ is appropriate for repair/permit/concurrency state; Tamarin or ProVerif is appropriate for Grant, transition-signature, revocation, and malicious-server message flows.

**Relevant model windows:** `docs/fubix-v5-authority-divergence-model.py:26`, `docs/fubix-v5-liveness-model.py:28`, `docs/fubix-v5-liveness-model.py:45`, `docs/fubix-v5-liveness-model.py:53`, `docs/fubix-v3-head-splice-model.py:6`, `docs/fubix-v4-epoch-visibility-model.py:2`, `docs/fubix-v4-epoch-visibility-model.py:6`, `docs/fubix-v4-epoch-visibility-model.py:7`, `docs/fubix-v4-epoch-visibility-model.py:10`, `docs/fubix-v4-epoch-visibility-model.py:11`, `docs/fubix-v4-epoch-visibility-model.py:32`, `docs/fubix-v4-epoch-visibility-model.py:40`.

---

# 8. Metadata and anonymity boundary

Protocol v7 continues to expose enough clear control data for the storage service to reconstruct the within-Drop graph:

- control anchor membership;
- child object membership;
- transition order and timing;
- scoped API authority performing each mutation;
- Grant relationships and rights where represented in server policy;
- repair, rotation, revocation, and deletion timing;
- object and byte quotas.

This is compatible with content confidentiality and cross-Drop unlinkability when all scoped identities are fresh. It is not compatible with the stronger claim that the server “cannot exactly know what data belongs where” inside one Drop.

The product language must distinguish:

```text
plaintext confidentiality
cross-Drop owner unlinkability
within-Drop object unlinkability
transport-source anonymity
access-pattern privacy
content Persona attribution
server-visible publication authority
```

Tor or OHTTP can reduce source-address correlation under their respective assumptions. They do not conceal clear application-layer transition or anchor relationships from the storage gateway.

---

# 9. V6 remediation status

| V6 issue | V7 status |
|---|---|
| Public/encrypted revision parent and digest disagreement | **Closed for the fields moved into the authoritative semantic envelope** |
| Residual child/transition epoch disagreement | **Open; F7-01** |
| Fabricated recipient acceptance without API-key proof | **Materially repaired by stronger Grant evidence** |
| Delegation impossible outside Audit mode | **Materially repaired by mode-neutral API authorization** |
| Reusable Invitation producing a stable per-Drop authorization identity | **Per-Drop authorization derivation/workflow materially improved** |
| Permanent abandoned-reservation exhaustion | **Expiring/reclaimable reservation mechanism present** |
| Unmetered attachment/Grant/transition storage | **Broader quota accounting present** |
| Incomplete delete inventory | **Comprehensive anchor inventory present** |
| No repair path after semantic failure | **Repair/quarantine exists, but F7-03 and F7-04 block reliance on it** |
| Browser origin can replace cryptographic client | **Inherent in ordinary browser profile; signed reproducible client remains required for hardened profile** |

This table records presence and targeted source tracing. It is not a formal proof that every repaired subsystem is free of secondary defects.

---

# 10. Positive assessment

The following design choices should be retained:

- canonical authoritative child semantic envelopes;
- fresh per-object AEAD nonces;
- signed aggregate Head manifests;
- exact typed idempotency commitments;
- durable child and purge authorization records;
- mode-neutral API authorization separated from optional content attribution;
- complete countersigned Grant evidence;
- per-Drop API identities;
- expiring reservations and transactional quota accounting;
- comprehensive control-anchor inventory;
- explicit repair/quarantine operation rather than silent history rewriting;
- current-epoch cutover snapshots;
- fail-closed clean-client parsing;
- immutable release-manifest snapshot verification;
- explicit browser-origin and metadata-leakage disclosures.

The architecture is converging. The remaining faults are concentrated in one area: **proof-carrying transition history and repair/rotation lineage composition**.

---

# 11. Required protocol-v8 order

1. Make `key_epoch` part of the one authoritative child semantic envelope and prohibit independent restatement.
2. Add a monotonic selection/repair lineage to Head, child, permit, reservation, and transition state.
3. Invalidate every pre-repair outstanding permit atomically.
4. Sign every transition certificate with the exact operation-authorized API key.
5. Persist or compact a verifiable chain of signed predecessor Head manifests.
6. Make clean clients validate rights, revocation, validity, ancestry, scope, and epoch at each historical transition.
7. Anchor repair to the highest local and independently witnessed checkpoint before signing.
8. Add an explicit witnessed quarantine range and explicit controller-only historical-import operation.
9. Extend TLA+/Tamarin/ProVerif models with independently adversarial child semantics, transition fields, signer rights, server history, and witness views.
10. Add binary integration regressions for all four supplied executable models.

Protocol v8 should be incompatible with v7 unless v7 Drops are imported through a controller-authorized migration snapshot that clearly terminates the old authorization history.

---

# 12. Assumption Register

| ID | Assumption | Dependent results | Falsification probe |
|---|---|---|---|
| A7-01 | The reviewed archive is the source used for the deployed client and server | All code-level conclusions | Rebuild signed artifacts from this exact archive and compare every executable byte |
| A7-02 | Cryptographic primitives behave according to specification | Findings isolate protocol composition rather than primitive breaks | Replace signatures/AEAD with idealized symbolic primitives and reproduce the state failures |
| A7-03 | An editor may run a modified conforming client | F7-01 and F7-03 | Submit hand-constructed valid protocol objects instead of using UI paths |
| A7-04 | The server is honest for F7-01/F7-03 and malicious for F7-02/F7-04 | Threat-actor classification | Run the first pair against an unmodified server; run the second pair against a scripted equivocating server |
| A7-05 | Clean clients perform the stricter epoch/lineage checks traced in source | Server/client divergence impact | Instrument client acceptance predicates and compare them with server acceptance predicates over generated states |
| A7-06 | Repair is intended to establish a trustworthy cut after corruption | F7-03/F7-04 severity | Attempt repair while pre-repair permits and higher witnessed checkpoints exist |
| A7-07 | The hardened profile includes an independent witness or equivalent checkpoint source | Rollback-resistance claims | Operate witness and storage under separate keys/operators; test fork and withholding scenarios |
| A7-08 | Scoped signing keys may be revoked, expire, or have limited rights | F7-02 | Generate histories signed by expired, revoked, descendant-revoked, and underprivileged keys |
| A7-09 | Stored ciphertext may outlive a key epoch | F7-01 | Persist unselected children, rotate, then attempt publication under every later epoch |
| A7-10 | Network anonymity does not hide clear application-layer records from the gateway | Metadata boundary | Capture gateway records through direct, Tor, and OHTTP profiles and compare graph visibility |

---

# 13. Bounded-scope expansion

| Impact | Opportunity or risk | Consequence |
|---|---|---|
| **High** | Proof-carrying transition chain | Eliminates reliance on server authorization for end-to-end history integrity |
| **High** | Repair-lineage epoch | Makes quarantine a true linearization barrier rather than a UI/state convention |
| **High** | Rooted authorization checkpoints | Allows safe compaction without retaining unbounded full policy history |
| **High** | Transition/client acceptance differential testing | Directly enforces `server accepted => clean client accepted` over generated states |
| **Medium** | Threshold repair authorization | Reduces single-device stale-view repair risk |
| **Medium** | Witness-root gossip | Detects targeted witness/storage split views |
| **Medium** | Historical-import capability | Supports explicit recovery of old material without silently weakening rotation |
| **Low** | Hiding within-Drop graph via ORAM/PIR | High complexity and cost; should remain a separate hardened profile |

---

# 14. Verification boundary

- No usable Cargo executable was available; the Rust suite could not be independently executed.
- Clippy, Miri, Rust fuzz targets, and source reproduction of native/WASM artifacts were not independently executed.
- The source tree contains 474 static Rust test attributes; this is an inventory count, not proof that those tests passed.
- ZIP path, duplicate-name, CRC, and symlink checks; source excerpts; syntax checks; hashes; and command results are recorded in `asd2-v7-static-evidence.md` and `fubix-v7-verification-command-output.txt`.
- The four supplied adversarial scripts are abstract executable models. They demonstrate the protocol invariant failures but are not substitutes for Rust integration exploits against a compiled deployment.
- No confidentiality compromise, key extraction, signature forgery, or AEAD forgery was established in this review.
- The absence of additional findings is not evidence that the remaining code is defect-free.

---

# 15. Self-red-team result

The findings were reclassified against the minimum attacker and failure type:

- F7-01 is **Critical** because an ordinary active editor can make the globally selected state unreadable under an honest server.
- F7-02 is **Critical** only under the project’s explicit malicious-server model and requires a scoped signing key; the server alone still cannot forge Ed25519 signatures.
- F7-03 is **High** because it requires a valid pre-repair permit and post-repair editor authority, but defeats the designated recovery barrier.
- F7-04 is **High** because it requires server equivocation and a controller to authorize a stale-view repair; it is not a remote unauthenticated exploit.
- No claim is made that these defects reveal plaintext to the server or recover cryptographic keys.
- Metadata findings are stated as claim/requirement conflicts, not cryptographic confidentiality breaks.

The decisive acceptance invariant for the next revision is:

```text
For every possible wire message and every persisted state:

    HonestServerAccepts(transition)
        => EveryCompliantCleanClientAccepts(transition)

and

    CleanClientAccepts(history)
        => Every transition was authorized at its exact predecessor state.
```

Protocol v7 does not satisfy either implication.

---

# 16. Provenance

## Reviewed material

- User-supplied archive `asd2(1).zip`, SHA-256 `18882ae2db47d2ea0feef29e0265f1c064cf542ada787198600225fafc1b56c7`.
- Source-location evidence in `asd2-v7-static-evidence.md`.
- Complete command output in `fubix-v7-verification-command-output.txt`.
- Four independent executable abstract models included with this review.

## Standards used as evaluation references

- RFC 5869 — HKDF.
- RFC 8032 — Ed25519.
- RFC 8439 — ChaCha20 and Poly1305; XChaCha usage depends on the selected library construction.
- RFC 8949 — CBOR and deterministic encoding requirements.
- RFC 9180 — HPKE.
- RFC 9162 — append-only Merkle consistency proof model.
- RFC 9458 — Oblivious HTTP.
- W3C Web Cryptography Level 2 — browser cryptographic-key execution and origin-script trust boundary.

No external source code was incorporated into the review artifacts.

---

# 17. Disposition

Freeze protocol v7 as **experimental / cryptographic preview**. Do not migrate real secrets into it. Preserve the v7 semantic-envelope, Grant, quota, inventory, and release-verification improvements, but redesign the transition layer around:

```text
one authoritative epoch field
one monotonic repair lineage
one signed operation-authorized transition
one verifiable predecessor-manifest chain
one independently anchored repair floor
```

Only after those properties are implemented should the review return to storage exhaustion, browser distribution, access-pattern privacy, and operational hardening.
