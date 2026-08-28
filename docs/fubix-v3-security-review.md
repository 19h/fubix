# Fubix Protocol v3 / `asd2.zip` — Adversarial Security Review

**Review date:** 2026-08-28  
**Artifact:** `/mnt/data/asd2.zip`  
**Review type:** source-level protocol and implementation audit, adversarial invariant analysis, browser/WASM artifact inspection, regression comparison against the protocol-v2 review  
**Disposition:** **REJECT FOR PRODUCTION OR REAL SECRETS**

---

## 1. Executive determination

Protocol v3 is a material redesign, not a superficial patch of v2. It closes several of the exact v2 release blockers:

- the fixed-nonce AEAD failure is removed;
- the former monolithic `APPEND`-authorized Head mutation path is decomposed;
- losing concurrent revisions are preserved rather than silently discarded;
- the local rollback checkpoint is checked before replacement;
- purge no longer relies solely on stale ACLs copied onto historical child objects;
- recovery no longer silently reports a wholly successful result when catalog probes are incomplete;
- the witness proof format now includes meaningful Head binding, inclusion verification, signature verification, and append-only consistency verification.

Those repairs are substantive. They do not make v3 releasable.

The redesign introduces or leaves open **three critical protocol failures**, **three high-severity integrity/availability failures**, and two assurance gaps that directly conflict with the stated malicious-server and anonymity objectives:

| ID | Severity | Finding | Release effect |
|---|---|---|---|
| F3-01 | **Critical** | Independently authenticated Head cells are not bound into one authenticated generation/transition | A malicious server can splice valid cells from different historical generations, assign a fresh outer generation, and defeat local rollback/freshness checks absent a previously pinned independent witness |
| F3-02 | **Critical** | Immutable child creation is self-authorized through anchor material available to a Read-Link holder | A nominally read-only capability can cause server-side writes despite lacking `APPEND`; capability attenuation is false at the storage boundary |
| F3-03 | **Critical** | Admission executes Argon2 using attacker-supplied cost parameters before authenticated authorization | A small unauthenticated request can request extreme memory/CPU work and cause remote resource exhaustion |
| F3-04 | **High** | Existing child objects do not inherit a subsequently shortened Drop expiry | The server can continue serving encrypted revisions/visibility objects after the user-visible Drop expiry |
| F3-05 | **High** | Revision Persona verification is not bound to the countersigned Persona in the claimed Grant | A valid writer can create arbitrary new Personas under an existing Grant, defeating the advertised editor-continuity and countersignature semantics |
| F3-06 | **High** | Reviewed source cannot be cryptographically tied to the shipped browser/WASM artifact | The strongest client-integrity claim remains unsubstantiated; a malicious origin or build pipeline remains inside the trusted computing base |
| F3-07 | **High for hardened profile; Medium otherwise** | No independent witness operator, trust-root distribution, or pinning lifecycle ships with the implementation | The witness format is sounder, but default deployments do not obtain independent anti-equivocation protection |
| F3-08 | **Medium** | Security semantics depend on several distinct clocks and expiry records without one canonical transition certificate | Edge cases around shortened expiry, child creation, catalog records, and witness time remain difficult to reason about and test atomically |

The most important conclusion is architectural:

> **Individually authentic objects do not compose into an authentic state machine.**

Protocol v3 authenticates parts of a Head. It does not authenticate the exact set of parts as one state transition. That distinction is sufficient to reintroduce rollback-equivalent behavior even though every selected ciphertext and signature is individually valid.

---

## 2. Scope and verification boundary

### 2.1 Reviewed surfaces

The review covered the following classes of material present in the archive:

- protocol data structures and canonical encoding;
- cryptographic sealing/opening and nonce construction;
- Head-cell creation, retrieval, comparison, and checkpointing;
- immutable child-object creation and anchoring;
- revision DAG and concurrent-edit behavior;
- Grant authorization, countersigning, Persona attestations, and rights checks;
- expiry and tombstone behavior;
- purge/delete authorization;
- catalog recovery and incomplete-probe handling;
- witness inclusion and consistency verification;
- admission / proof-of-work handling;
- browser JavaScript syntax and trust boundaries;
- checked-in WebAssembly artifact shape and imports;
- release-integrity and reproducibility support.

A machine-generated source-location annex accompanies this report:

- `asd2-v3-static-evidence.md`

### 2.2 Dynamic limitations

The review environment did not expose a Rust toolchain. Consequently, this pass could not independently execute:

- `cargo test`;
- Clippy;
- Miri;
- sanitizer builds;
- property tests;
- fuzz targets;
- server/client integration tests;
- a source-to-WASM rebuild and byte-for-byte comparison.

The absence of a Rust toolchain is a verification limitation, not a reason to discount the protocol findings. F3-01, F3-02, F3-04, and F3-05 are state-machine or authorization failures visible from source structure. F3-03 follows from the order in which untrusted parameters are accepted and Argon2 work is invoked. None requires memory corruption or compiler-specific behavior.

The browser JavaScript parses, and the checked-in WASM has a valid module structure with a narrow randomness import surface. This verifies artifact shape only. It does not prove provenance from the reviewed Rust source.

---

## 3. Threat model used for this review

The review applies the project’s own intended threat model rather than a conventional honest-server encrypted-paste model.

### 3.1 Included adversaries

| Adversary | Capabilities assumed |
|---|---|
| Malicious storage server | Returns any previously valid objects, mixes historical state, invents outer metadata, withholds updates, forks views, and records all requests |
| Compelled application origin | Delivers a targeted browser client, changes witness keys, or modifies update metadata |
| Anonymous remote attacker | Sends unlimited unauthenticated admission and object-creation requests subject only to protocol checks |
| Read-Link holder | Possesses every value intentionally included in a read capability and attempts to derive write effects |
| Revoked delegate | Retains every old key, capability, ciphertext, and protocol message previously received |
| Valid malicious writer | Holds a currently valid Grant and attempts to forge editor identity, violate visibility semantics, or exploit races |
| Database attacker | Obtains all stored ciphertexts, object metadata, authorization public keys, and tombstones |
| Network observer | Correlates request time, size, origin address, and object access unless Tor/OHTTP assumptions are explicitly active |
| Local-state-loss user | Recovers from the Recovery Key with no trusted current checkpoint except independently retained witness material |

### 3.2 Excluded or separately bounded adversaries

- an endpoint already controlled by kernel-level malware;
- an authorized recipient who has retained plaintext;
- a global passive adversary when neither cover traffic nor a mixing/oblivious access layer is used;
- permanent availability against a server that deletes or withholds all data;
- provable erasure from malicious infrastructure or recipient devices.

---

## 4. Regression comparison against protocol v2

### 4.1 Confirmed repaired findings

| Protocol-v2 finding | Protocol-v3 result | Assessment |
|---|---|---|
| Fixed all-zero XChaCha20-Poly1305 nonce under repeated keys | Replaced by fresh per-object nonce handling | **Closed** for the reviewed paths |
| Every Head CAS authorized through `APPEND` alone | State domains are separated and rights are checked more narrowly | **The exact v2 bug is closed**, but F3-01 creates a different cross-cell integrity failure |
| Losing concurrent edit discarded | Immutable losing revisions remain representable/reachable as branches | **Closed** at the revision-DAG level |
| New checkpoint recorded before old checkpoint verified | Previous checkpoint is verified first | **Closed** |
| Purge authorized using stale historical child ACL | Purge is re-anchored to current authority | **Closed for the former path** |
| Recovery silently swallowed probe failures | Incomplete recovery is surfaced | **Materially repaired** |
| Witness was only nominal | Head commitment, inclusion, signature, and consistency proofs exist | **Protocol format repaired; deployment trust remains open** |

### 4.2 Why the new findings are not restatements of v2

F3-01 is not the old “one right mutates everything” bug. The cells can each be correctly encrypted, correctly signed, and individually authorized. The failure is that no authenticated object commits to **which exact cells constitute generation `g`** and **which prior generation it succeeds**.

F3-02 is not the stale-ACL purge bug. It occurs at immutable-object creation: a content/membership anchor is being treated as sufficient write authorization, although the material is available to a read-only holder.

F3-03 is unrelated to encryption correctness. It is a pre-authentication resource-accounting failure in the admission layer.

---

# 5. Detailed findings

## F3-01 — Split-Head splicing and generation laundering

**Severity:** Critical  
**Affected properties:** rollback resistance, revocation, visibility integrity, expiry integrity, state-machine authenticity, malicious-server resistance

### 5.1 Failure condition

The protocol stores multiple independently protected Head cells. Each cell can pass AEAD and schema validation independently. The response also carries an outer generation/freshness value. The cryptographic material does not establish one common statement of the form:

```text
At generation g, succeeding manifest H(g-1), the exact Head consists of:
    content cell hash C
    policy cell hash P
    visibility cell hash V
    expiry cell hash E
    grant/key epoch K
```

In particular, the cells are not all bound to:

- one common Head transaction identifier;
- one authenticated generation;
- one previous-Head commitment;
- one ordered set or Merkle root of sibling-cell commitments.

The client therefore verifies several authentic components but not an authentic aggregate state.

### 5.2 Attack construction

Assume two legitimate historical generations:

```text
g = 10:
    content      = revision 10
    policy       = delegate A active
    visibility   = revision 1 visible
    expiry       = late expiry

g = 11:
    content      = revision 11
    policy       = delegate A revoked
    visibility   = revision 1 hidden
    expiry       = shortened expiry
```

A malicious server returns:

```text
outer_generation = 12
content_cell      = authentic cell from generation 11
policy_cell       = authentic cell from generation 10
visibility_cell   = authentic cell from generation 10
expiry_cell       = authentic cell from generation 10
```

Every selected cell is genuine. The outer generation is fresher than the client’s local checkpoint. If the client validates only cell authenticity plus monotonic outer generation, it accepts a state that never existed.

The server has thereby:

- laundered stale policy through a fresh generation number;
- resurrected a revoked delegate in the client-visible state;
- restored a hidden revision;
- reverted a shortened expiry;
- bypassed an ordinary rollback test without forging any AEAD tag or signature.

The included `fubix-v3-head-splice-model.py` demonstrates the compositional failure and the effect of adding an authenticated aggregate manifest.

### 5.3 Witness interaction

A correctly pinned independent witness that commits to the complete Head bundle prevents this exact splice because the server cannot obtain an inclusion proof for the synthetic aggregate.

That does not repair the base protocol for three reasons:

1. the witness is optional;
2. no independent operator or key-distribution path ships;
3. a browser client delivered by the application origin cannot independently trust a witness key that the same origin is free to replace.

The core state must remain cryptographically coherent without relying on a witness. The witness should add global consistency and equivocation detection, not supply the only binding among local Head components.

### 5.4 Required repair

Introduce one canonical `HeadManifest`:

```text
HeadManifest {
    protocol_version,
    drop_scope,
    generation,
    previous_manifest_commitment,
    transition_nonce,
    changed_cell_kinds,
    content_cell_commitment,
    policy_cell_commitment,
    visibility_cell_commitment,
    expiry_cell_commitment,
    grant_epoch,
    content_key_epoch,
    absolute_max_expiry,
    effective_expiry,
    transition_authorizer,
}
```

Requirements:

1. Canonically serialize the manifest.
2. Sign it with the active transition authorization key.
3. Include the manifest commitment and generation in every changed cell’s AEAD associated data.
4. Include unchanged cell commitments explicitly; do not infer them from server state.
5. Bind `previous_manifest_commitment` to the exact previously accepted manifest.
6. Make the server CAS operate on the manifest commitment, not a free-standing generation integer.
7. Make the local checkpoint store the manifest commitment and witness root, not only an outer generation.
8. Make the witness commit to the signed manifest hash.
9. Reject any response whose cells do not exactly match the manifest commitments.
10. Reject a manifest whose changed-cell set exceeds the authorizer’s rights.

A Merkle root over typed cell commitments is acceptable if leaf type, protocol version, generation, and Drop scope are domain-separated and the manifest still authenticates the root and predecessor.

### 5.5 Required regression tests

- Mix every pair of cells from generations `g` and `g+1`; every mixed bundle must fail.
- Relabel a valid bundle with `g+2`; it must fail.
- Reuse a valid cell in a manifest with another Drop scope; it must fail.
- Reuse a valid cell under another cell type; it must fail.
- Replace only the policy cell with a stale version; it must fail before any policy is used.
- Replace only the expiry cell with a later historical expiry; it must fail.
- Replace only the visibility cell; it must fail.
- Supply a valid witness proof for another manifest; it must fail.
- Lose all local state but retain a pinned witness checkpoint; the old or mixed state must fail.

---

## F3-02 — Read-only capabilities can create immutable anchored objects

**Severity:** Critical  
**Affected properties:** capability attenuation, authorization, quota integrity, storage integrity, audit semantics

### 5.6 Failure condition

The immutable-object creation path accepts a self-contained anchor/proof and object ciphertext without resolving the active Drop policy and verifying a current `APPEND`-capable Grant. The material needed to construct the accepted anchor is available from, or derivable by, the Read Link.

The server therefore establishes only:

> “This object knows material associated with the Drop/read domain.”

It does not establish:

> “The creator currently holds an unrevoked Grant authorizing this object type and transition.”

A membership or decryption secret is not a write authorization secret.

### 5.7 Impact

A Read-Link holder can:

- cause unauthorized server-side object creation;
- consume storage and admission capacity;
- create objects that appear structurally associated with a Drop;
- create candidate revisions or visibility objects outside the intended rights model;
- retain the ability after any nominal writer revocation if the anchor is static and read-derived;
- undermine the statement that Read, Edit, and Control capabilities are cryptographically attenuated.

Even where the attacker cannot update the current Head, “cannot select the Head” is not equivalent to “cannot write.” The API and storage effects remain unauthorized. If branch discovery, repair, merge, forensic history, or garbage collection enumerates anchored objects, the unauthorized children become a semantic attack surface as well.

### 5.8 Required repair

The create path must require both:

1. **object validity**, and
2. **current write authority**.

A suitable authorization statement is:

```text
ChildCreateAuthorization {
    protocol_version,
    drop_scope,
    current_manifest_commitment,
    current_generation,
    grant_id,
    object_type,
    child_locator,
    child_ciphertext_commitment,
    parent_revision_commitments,
    child_expiry,
    request_nonce,
}
```

The request must be signed by a per-Grant API key that the current authenticated policy manifest identifies as active and that has the required right for the specified object type.

Required invariants:

- no secret present in a Read Link can derive an accepted write signature;
- an old Edit Link cannot create children after Grant revocation;
- an `APPEND` Grant cannot create policy, grant, expiry, visibility, purge, or control objects unless those rights are independently present;
- object creation is bound to the current manifest commitment so stale policy cannot authorize a new child;
- object type is signed and domain-separated;
- replaying the same request nonce is idempotent or rejected;
- child expiry is bounded by current effective expiry and immutable maximum expiry.

If the server is intentionally prevented from learning which current Head governs a child, use generation-bound one-use append tickets or another scoped capability mechanism. Do not reuse a read-derived anchor as authorization.

### 5.9 Migration consequence

This is not fully repairable by changing only the server if existing Read Links already contain an anchor secret accepted by deployed servers. The protocol version must change, and the old create endpoint must be disabled or segregated. Existing Drops require key/authority migration before the stronger attenuation claim is valid.

### 5.10 Required regression tests

- A Read Link attempts every immutable child type; all creates must fail before storage allocation.
- A valid Edit Grant creates an allowed revision; it succeeds.
- The same Grant creates a policy or expiry child without corresponding rights; it fails.
- Revoke the Grant and replay a previously unused create request; it fails.
- Revoke, rotate the Head, and create with a stale manifest commitment; it fails.
- Copy only read-domain key material into a fresh client and exhaustively attempt derivation of the server’s write credential; no derivation path may exist.

---

## F3-03 — Untrusted Argon2 parameters permit pre-authentication resource exhaustion

**Severity:** Critical when admission is internet-exposed in the main server process; High only if strict external process isolation already contains each computation  
**Affected properties:** availability, affordability, abuse resistance

### 5.11 Failure condition

The admission request supplies Argon2 cost parameters. Validation enforces the proof seed and lower/minimum constraints but does not impose trusted, tight upper bounds before Argon2 is instantiated and executed.

An attacker can send a small unauthenticated request that asks the server to perform disproportionately large memory or CPU work.

This is the reverse of a useful client puzzle: the server is induced to pay the expensive verification cost selected by the attacker.

### 5.12 Attack classes

- extreme memory cost causing allocation failure or OOM termination;
- extreme iteration count monopolizing a blocking worker;
- excessive parallelism causing thread pressure;
- many moderate requests exhausting the admission semaphore or worker pool;
- timeout wrappers that return to the caller but do not actually cancel the underlying Argon2 work;
- integer conversion or platform-size edge cases before the library rejects invalid parameters.

A library’s own parameter validity checks are not an application resource policy.

### 5.13 Required repair

Preferred design:

1. The server issues a short-lived, signed admission challenge.
2. The challenge contains the exact algorithm, exact parameters, operation class, maximum object size class, expiry, and random nonce.
3. The client returns a solution and the unchanged challenge.
4. The server verifies the challenge signature and expiry using cheap operations.
5. The server uses its own trusted constants; request parameters are ignored or required to equal the signed values exactly.
6. Expensive verification occurs only inside a bounded worker pool with explicit memory limits.

The stronger recommendation is to replace Argon2 admission with a mechanism whose verification is much cheaper than solution generation, or with one-use anonymous authorization tokens such as Privacy Pass/prepaid blind tokens. Argon2 remains appropriate for password hardening; it is not automatically an efficient anonymous anti-abuse proof because verification recomputes the expensive function.

At minimum:

```text
if request.algorithm != EXPECTED_ALGORITHM: reject
if request.m_cost != SERVER_M_COST: reject
if request.t_cost != SERVER_T_COST: reject
if request.p_cost != SERVER_P_COST: reject
if request.output_len != SERVER_OUTPUT_LEN: reject
```

These checks must occur before any allocation or Argon2 constructor invocation.

Operational containment must include:

- request-body size limits;
- global and per-route concurrency caps;
- fixed memory budget per worker;
- process or cgroup isolation if OOM is otherwise process-wide;
- admission-token replay protection;
- telemetry that contains no capability or Drop locator;
- failure-path tests proving that rejected parameters allocate negligible memory and consume negligible CPU.

### 5.14 Required regression tests

- Submit maximum integer values for every cost field; rejection must occur before the Argon2 call site.
- Submit values one below, equal to, and one above each allowed constant.
- Submit malformed and overlong integers.
- Submit 1,000 concurrent invalid requests and assert bounded resident memory and latency.
- Cancel a request after dispatch and verify the worker is actually terminated or accounted for.
- Replay one valid challenge solution; second use must fail or be idempotent according to policy.

---

## F3-04 — Shortened Drop expiry does not cap previously created child objects

**Severity:** High  
**Affected properties:** configured expiry, deletion expectations, metadata retention, cost control

### 5.15 Failure condition

Immutable revisions and visibility objects carry their own server-side expiry. Shortening the effective Drop expiry updates the Head/expiry state but does not retroactively change already-created child records. Child fetch authorization consults the child record’s own lifetime rather than a live effective-expiry gate tied to the current Head.

Therefore:

```text
child_expiry > newly_shortened_drop_expiry
```

can remain true after an accepted expiry transition.

A holder of the child locator and decryption material can continue fetching the ciphertext until `child_expiry`, even though the UI and Head report the Drop as expired.

This is distinct from the unavoidable fact that a recipient may have retained plaintext. The server itself remains willing to deliver a previously unfetched or deleted-local-copy ciphertext after the configured Drop expiry.

### 5.16 Architectural trilemma

The system cannot simultaneously provide all three without an additional mechanism:

1. immediate arbitrary shortening of a Drop’s server-side expiry;
2. complete server-side unlinkability between the Head and every child;
3. no need to update, lease, or enumerate existing child objects.

One of the following must be introduced:

- an opaque server-side expiry group shared by all Drop objects;
- a live Head-derived fetch lease;
- short renewable child leases with a documented maximum expiry lag;
- an atomic server-side membership manifest and cascading expiry update;
- best-effort purge with an explicit statement that shortening does not affect pre-existing child availability.

### 5.17 Recommended repair

For the intended semantics, use an opaque expiry-group capability:

```text
ExpiryGroup {
    opaque_group_id,
    absolute_max_expiry,
    effective_expiry,
    generation,
    current_manifest_commitment,
}
```

Every child references the opaque group. The server learns that those objects share an expiry domain, but it need not learn a user identity or cross-Drop relationship. A signed/CAS-bound Head transition updates the group expiry. Fetch rejects any child when the group has expired.

Additionally:

- at child creation, enforce `child_expiry <= current_effective_expiry`;
- enforce `effective_expiry <= absolute_max_expiry`;
- editing must never move `absolute_max_expiry`;
- shortening must be monotonic unless the current rights explicitly permit extension within the immutable maximum;
- expired groups must not be resurrectable;
- backups and recipient copies remain outside cryptographic enforcement and must be described separately.

### 5.18 Required regression tests

- Create three children, shorten the Drop expiry, advance time, and verify all child fetches fail at the shortened boundary.
- Attempt to create a child with expiry above current effective expiry; reject.
- Race child creation against expiry shortening; the transaction must have one serializable result, never a child outliving the accepted effective expiry.
- Restore a pre-shortening server backup; local/witness state must detect the rollback.
- Attempt extension after absolute maximum; reject.

---

## F3-05 — Revision Persona is not bound to the countersigned Grant Persona

**Severity:** High  
**Affected properties:** edit attribution, Persona continuity, countersignature semantics, audit log integrity

### 5.19 Failure condition

A revision carries a Persona public key and a signature that verifies under that key. The claimed Grant also identifies a countersigned delegate Persona. Verification establishes only:

```text
revision signature is valid under revision.persona_public_key
```

It does not establish:

```text
revision.persona_public_key == active_grant.accepted_persona_public_key
```

nor that the Grant hash, rights, key epoch, and parent Head state are included in the signed revision context.

### 5.20 Impact

A valid writer can generate arbitrary Persona keypairs and submit validly self-signed revisions while claiming the same Grant. This permits:

- unlimited Persona resets under one Grant;
- evasion of per-Persona continuity and review;
- misleading Sigils/identicons;
- divergence between the identity countersigned by the owner and the identity shown on edits;
- denial that a displayed Persona corresponds to the accepted Grant.

This does not let an attacker forge another Persona’s signature without that Persona’s private key. The failure is not generic Ed25519 forgery. It is failure to authenticate the mapping from Grant authorization to displayed editor identity.

### 5.21 Required repair

The accepted Grant must bind:

```text
GrantAcceptance {
    grant_id,
    grant_commitment,
    drop_scope,
    rights,
    api_authorization_public_key,
    persona_public_key,
    valid_from,
    valid_until,
    parent_grant,
    delegation_depth,
    key_epoch,
}
```

The owner and delegate countersign the canonical Grant statement.

Every audit-mode revision signature must cover at least:

```text
protocol_version
Drop scope
revision ID
parent revision commitments
content commitment
Grant commitment
Persona public key
Head manifest commitment / generation context
key epoch
client-time claim and time-source type
```

Verification order:

1. verify the current authenticated Head manifest;
2. resolve the claimed active Grant from the authenticated policy state;
3. verify both Grant countersignatures;
4. require exact equality of revision Persona and Grant Persona;
5. verify revision signature under that Persona;
6. verify the Grant had the required right at the parent state;
7. reject the revision from reconstruction and UI if any step fails.

Persona rotation must be an explicit event countersigned by the old Persona and authorized under current policy. It must not occur implicitly because a revision supplies another key.

Deniable collaboration must remain a separate protocol mode. It must not weaken audit-mode Grant binding.

### 5.22 Required regression tests

- Valid Grant, arbitrary new Persona, valid self-signature: reject.
- Valid Persona, wrong Grant ID: reject.
- Valid Persona and Grant, stale/revoked Grant epoch: reject.
- Persona rotation without a rotation event: reject.
- Valid countersigned rotation: accept only after the authorized transition.
- Revision signature omits or changes Grant commitment: reject.

---

## F3-06 — No source-to-artifact or release-integrity chain

**Severity:** High for the project’s malicious-origin claim; Medium for an explicitly honest-origin prototype  
**Affected properties:** client authenticity, supply-chain resistance, active-server resistance

### 5.23 Current state

The shipped JavaScript is syntactically valid. The WASM module is structurally valid and has a narrow declared import surface. These are positive properties.

The repository does not, however, provide a complete verification path proving that the shipped WASM and browser bundle were produced from the reviewed source with a declared toolchain and reproducible process.

Missing assurance components include one or more of:

- exact compiler and linker versions;
- hermetic build definition;
- deterministic build instructions;
- independent rebuild comparison;
- signed release manifest covering WASM, JavaScript, HTML, and security headers;
- threshold or offline release signing;
- update rollback protection;
- witness key pinning independent of the application origin;
- a documented client verification path before capability processing.

### 5.24 Impact

End-to-end encryption in a browser does not protect against the server that supplies the decryption code. A targeted origin can deliver a bundle that reads the URL fragment, Recovery Key, or plaintext and sends it elsewhere.

A checked-in WASM hash alone proves file identity only after a trusted channel has delivered the expected hash. It does not establish source correspondence or protect the ordinary browser client from targeted replacement.

### 5.25 Required repair

For the hardened profile:

- provide a reproducible native client or independently signed installable package;
- pin a release-signing trust root outside the storage/application origin;
- publish a hermetic build environment, exact toolchain, and lockfiles;
- build on at least two independent runners and compare byte-identical artifacts;
- sign a canonical release manifest containing every executable asset hash;
- enforce monotonic release version and downgrade protection;
- separate witness trust roots from application-origin configuration;
- make capability import refuse unsigned or untrusted client builds in hardened mode.

For the browser profile, state accurately that the application origin is trusted. CSP, SRI, and a narrow WASM import surface reduce accidental compromise but do not remove the origin from the trusted computing base.

---

## F3-07 — Witness protocol exists, but independent trust does not ship

**Severity:** High if the product claims malicious-server rollback resistance by default; Medium if witness protection is explicitly optional and disabled by default  
**Affected properties:** rollback resistance after local-state loss, split-view detection, trust distribution

### 5.26 Positive result

The witness implementation is no longer decorative. It verifies:

- binding to a Head commitment;
- inclusion in an append-only structure;
- witness signature;
- consistency against a prior tree state.

The CLI also avoids calling the witness independent unless the key is pinned out of band. This is correct product language.

### 5.27 Remaining gap

The archive does not establish:

- an independently operated witness;
- a pinned witness key bundled through a separate trust channel;
- key-rotation rules;
- quorum or multi-witness policy;
- gossip of signed roots;
- recovery behavior when the witness is unavailable or equivocates;
- a browser-safe way to distinguish an application-controlled witness from an independent one.

A server that supplies both application code and witness configuration can substitute both unless the client already possesses an external trust root.

### 5.28 Required repair

- Ship at least two independently operated witnesses for the hardened profile.
- Pin witness public keys in a signed native release or user-verified configuration.
- Require a quorum for high-assurance state acceptance.
- Rotate keys through old-key cross-signatures plus release-manifest authorization.
- Store prior witness tree roots in encrypted local state and export them with recovery packages.
- Support gossip or comparison of signed roots across clients/operators.
- Distinguish UI states precisely: `local checkpoint`, `application witness`, `independent witness 1/2`, `quorum witnessed`.

The witness should commit to the authenticated aggregate Head manifest introduced for F3-01.

---

## F3-08 — Expiry and transition semantics remain distributed across non-atomic records

**Severity:** Medium  
**Affected properties:** comprehensibility, testability, race behavior, incident response

### 5.29 Description

Protocol v3 improves separation of rights by splitting state. That separation also distributes security semantics among:

- outer Head generation;
- per-cell ciphertexts;
- immutable child expiry;
- effective Drop expiry;
- absolute maximum expiry;
- catalog descriptor expiry;
- tombstone lifetime;
- witness receipt time;
- device time;
- server receipt time.

Without one signed transition manifest and one explicit clock/expiry precedence table, implementations can accept individually reasonable but globally inconsistent states.

F3-01 and F3-04 are direct manifestations of this broader issue.

### 5.30 Required repair

Define a normative transition relation. At minimum:

```text
State(g) = {
    authenticated manifest commitment,
    exact cell commitments,
    effective expiry,
    immutable maximum expiry,
    active Grant/key epochs,
    current revision heads,
    visibility root,
    predecessor commitment,
}
```

Every mutation must specify:

- pre-state commitment;
- post-state commitment;
- changed fields;
- authorizing Grant and right;
- server receipt generation;
- expiry invariant proof/check;
- replay nonce.

Model this state machine in TLA+ and the authorization/capability flows in Tamarin or ProVerif before another protocol version is frozen.

---

# 6. Positive security assessment

The review should not obscure the amount of valid work in v3.

## 6.1 Protocol improvements worth retaining

- Fresh nonce generation replaces the catastrophic v2 repeated-nonce pattern.
- State rights are separated rather than funneled through one broad mutation right.
- Revisions are immutable objects with explicit branch preservation.
- Concurrent edits no longer rely solely on last-writer-wins replacement.
- Local checkpoint ordering is fail-safe relative to the v2 implementation.
- Recovery exposes incomplete probes rather than silently accepting a partial result as complete.
- Purge authorization is connected to current control state rather than only historical child ACLs.
- Witness proofs have meaningful cryptographic structure.
- Grant and Persona concepts remain scoped rather than reverting to a global server account.

## 6.2 Implementation hygiene worth retaining

- Shared Rust protocol implementation for native and WebAssembly clients reduces cross-client semantic drift.
- Canonical bounded encodings reduce ambiguity and parser disagreement.
- Browser JavaScript parses and avoids the catastrophic syntax failures found in the earlier Umbra prototype.
- The checked-in WASM module is structurally valid and has a narrow randomness import.
- Fragment scrubbing and restricted browser resource behavior remain appropriate.
- The codebase is organized around explicit protocol types rather than unstructured JSON mutation.

These strengths justify repairing v3 rather than abandoning it. They do not justify exposing it to real secrets before the critical findings are resolved.

---

# 7. Required protocol-v3.1 / v4 remediation order

The order matters because later work depends on earlier invariants.

## Gate 1 — One authenticated Head transition

Implement the signed aggregate manifest, predecessor commitment, exact cell commitments, and cell-to-manifest AEAD binding. Do not proceed to UX or witness deployment before mixed-generation state is impossible locally.

## Gate 2 — True capability attenuation at every server write boundary

Remove read-derived authorization from immutable child creation. Require current, generation-bound Grant authority for every storage effect. Disable the old endpoint/version.

## Gate 3 — Remove untrusted work factors

Make admission parameters server-chosen and tightly bounded before expensive work. Prefer anonymous one-use tokens or cheap-to-verify puzzles. Add process-level containment.

## Gate 4 — Canonical expiry domain

Choose and document the privacy/expiry tradeoff. Implement an expiry group, live lease, or bounded renewal model so existing children cannot outlive accepted effective expiry without an explicit documented exception.

## Gate 5 — Bind audit identity to authorization

Countersign the exact Persona/API-key/Grant tuple and require revision equality with that binding. Treat deniable mode separately.

## Gate 6 — Independent client and witness trust

Add reproducible builds, release signing, downgrade protection, witness key pinning, operator separation, and quorum/gossip policy.

## Gate 7 — Formal and adversarial validation

Run:

- TLA+ model checking of Head transitions and races;
- Tamarin/ProVerif analysis of capabilities, Grants, revocation, and Persona binding;
- property-based generation of mixed cells and stale grants;
- concurrency tests under injected storage faults;
- fuzzing of all canonical decoders;
- Miri/sanitizer runs;
- source-to-WASM reproducibility checks;
- memory/CPU saturation tests of admission.

---

# 8. Mandatory release gates

Production release must remain blocked until every item below passes.

## RG-01 — Aggregate-state integrity

- [ ] Every accepted Head has one authenticated canonical manifest.
- [ ] Manifest binds generation, predecessor, exact typed cell commitments, epochs, and expiry.
- [ ] Every cell binds the manifest commitment in AEAD associated data.
- [ ] Every historical-cell splice test fails.

## RG-02 — Write authorization

- [ ] A Read Link causes no persistent server-side write.
- [ ] Every child create is authorized against the active manifest.
- [ ] Revoked Grants cannot create unused children.
- [ ] Object type and expiry are covered by the request signature.

## RG-03 — Admission safety

- [ ] No attacker-controlled Argon2 cost reaches the Argon2 constructor.
- [ ] Invalid parameters are rejected before expensive allocation/work.
- [ ] Concurrency and resident memory remain bounded under hostile load.
- [ ] Admission replay behavior is defined and tested.

## RG-04 — Expiry

- [ ] Existing children become unavailable at accepted effective expiry.
- [ ] Child creation cannot exceed effective or absolute expiry.
- [ ] Shorten/create races are serializable.
- [ ] Expired state cannot be resurrected from old server records.

## RG-05 — Attribution

- [ ] Audit Persona is bound to a countersigned active Grant.
- [ ] Revision signature covers Grant commitment and Head context.
- [ ] Persona rotation is explicit and authorized.
- [ ] Invalid attribution fails closed and is excluded from reconstruction.

## RG-06 — Rollback and witness

- [ ] Local checkpoint stores manifest commitment, not only generation.
- [ ] Independent witness keys are pinned outside the application origin.
- [ ] Witness consistency and inclusion are checked before local state advances.
- [ ] Split-view/gossip policy is documented and tested.

## RG-07 — Artifact integrity

- [ ] Hermetic reproducible builds exist.
- [ ] Independent builders produce identical WASM/native artifacts.
- [ ] Signed release manifest covers every executable asset.
- [ ] Update rollback is rejected.
- [ ] Hardened clients authenticate the release before processing capabilities.

---

# 9. Assumption Register

| ID | Assumption | Results depending on it | Falsification probe |
|---|---|---|---|
| A3-01 | The server may be malicious, not merely curious | F3-01, F3-06, F3-07 | Return mixed historical cells, substituted witness keys, and targeted client assets |
| A3-02 | A Read-Link holder is adversarial | F3-02 | Attempt all create operations using only serialized Read-Link material |
| A3-03 | Admission endpoints are reachable before authenticated authorization | F3-03 | Send extreme cost fields from a fresh unauthenticated connection |
| A3-04 | A shortened expiry is intended to stop future server delivery, not merely hide the Head | F3-04 | Fetch a previously known child after effective expiry but before its independent expiry |
| A3-05 | Audit mode promises continuity of the countersigned Persona | F3-05 | Sign a revision with a new self-generated Persona under an existing Grant |
| A3-06 | Witness independence requires an out-of-band trust root | F3-07 | Replace witness URL/key through the application origin on a clean client |
| A3-07 | The checked-in WASM is intended to represent reviewed source | F3-06 | Rebuild independently and compare every executable asset hash |
| A3-08 | The client may lose local state | F3-01, F3-07 | Recover with only Recovery Key plus separately retained witness checkpoint |
| A3-09 | Authorized recipients may retain old plaintext/keys | Revocation and expiry boundaries | Copy all material before revocation and verify no claim assumes retrospective erasure |
| A3-10 | Rust tests claimed by the repository were not independently run in this environment | Verification confidence | Execute the declared toolchain in hermetic CI and publish complete logs/artifact hashes |

---

# 10. Self-red-team

## 10.1 Potential overstatements tested

### “The splice requires breaking AEAD”

False. The attack deliberately uses only authentic historical cells. That is the point of the finding.

### “A witness already fixes the splice”

Only with a previously trusted independent witness that commits to the complete aggregate Head. An optional or application-configured witness does not repair local compositional integrity.

### “A Read Link creating an orphan child is harmless”

False under a capability model that promises read-only authority. It creates persistent storage effects, consumes resources, and may enter branch/repair workflows. Lack of Head-selection authority reduces but does not eliminate impact.

### “Argon2 will reject absurd parameters internally”

Even where a library rejects some invalid values, the application still lacks a trusted resource ceiling. Valid-but-extreme values and concurrent moderate values remain an availability attack. Resource policy must precede the expensive constructor/call.

### “Expiry cannot revoke cached plaintext anyway, so child expiry does not matter”

This conflates recipient retention with server availability. The finding concerns ciphertext the server continues to deliver after the configured Drop expiry.

### “A self-signed Persona cannot impersonate another key, so attribution is fine”

The claim being audited is not only signature unforgeability. It is that the displayed Persona is the Persona accepted in the countersigned Grant. That mapping is not authenticated.

## 10.2 Residual uncertainty

- Dynamic Rust behavior and all repository test claims remain unverified in this environment.
- Resource-exhaustion severity depends on deployment isolation, but the protocol/API defect exists independently of that isolation.
- The exact privacy cost of an expiry group depends on whether the server already sees same-Drop object relationships through anchors and access patterns.
- A future signed-client deployment could close F3-06, but no such verifiable release chain is present in the reviewed artifact.

---

# 11. Final disposition

Protocol v3 should be labelled **experimental / cryptographic preview** and must not be used for real sensitive material.

The implementation is substantially closer to a defensible architecture than v2. The exact catastrophic v2 nonce failure and several state-management errors are repaired. The remaining blockers are nevertheless foundational:

1. no cryptographically authentic aggregate Head state;
2. read-derived write effects at immutable creation;
3. attacker-controlled pre-authentication Argon2 cost;
4. expiry not propagated to existing children;
5. audit Persona not bound to the accepted Grant;
6. no verifiable source-to-client release chain;
7. no shipped independent witness trust path.

The next protocol version should not add more features. It should reduce the protocol to the authenticated transition relation, prove capability attenuation, establish bounded admission cost, and formalize expiry. Once those invariants are fixed, the witness, recovery, delegation, and usability layers can safely build on them.

---

# 12. Provenance

## Repository evidence

- Uploaded archive: `asd2.zip`.
- Machine-generated source-location and artifact-check annex: `asd2-v3-static-evidence.md`.
- Protocol-level split-Head reproduction model: `fubix-v3-head-splice-model.py`.

## Standards and primary specifications used as normative references

- RFC 5869 — HMAC-based Extract-and-Expand Key Derivation Function (HKDF).
- RFC 8032 — Edwards-Curve Digital Signature Algorithm (EdDSA).
- RFC 8439 — ChaCha20 and Poly1305 for IETF Protocols.
- RFC 8949 — Concise Binary Object Representation (CBOR), including deterministic encoding considerations.
- RFC 9106 — Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications.
- RFC 9162 — Certificate Transparency Version 2.0; append-only Merkle inclusion and consistency model.
- RFC 9180 — Hybrid Public Key Encryption.
- RFC 9458 — Oblivious HTTP.
- RFC 9576 / RFC 9577 — Privacy Pass architecture and HTTP authentication scheme.
- W3C Web Cryptography Level 2.
- W3C Web Authentication Level 3.
- W3C Service Workers.

No external source code was incorporated into this report or reproduction model beyond use of the installed `cryptography` Python package at runtime. The model is original review code and is provided solely to demonstrate the state-composition invariant.

---

# 13. Quality-gate result

| Gate | Result |
|---|---|
| QG1 — No normative content required | Pass; release disposition is a technical security classification |
| QG2 — Assumption Register with falsification probes | Pass |
| QG3 — Prior release-blocker coverage | Pass for findings explicitly revalidated; dynamic Rust execution boundary stated |
| QG4 — Units/calculations consistent | Pass; no unstated quantitative benchmark result is claimed |
| QG5 — Contradictions and edge cases | Fail for the reviewed implementation due F3-01 through F3-05 |
| QG6 — Provenance | Pass within the stated source/static verification boundary |
| QG7 — Bounded scope expansion | Pass; release integrity, witness deployment, expiry trilemma, and admission economics included |

