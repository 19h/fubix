# Fubix protocol-v6 security review

**Reviewed artifact:** `xyy.zip`  
**Archive SHA-256:** `836cbf722235f7c412168b7bc314fbaa9a41119893d8c78f1e268244c0040e30`  
**Repository commit:** `bbf81a10e1c752717d5395e0b9c546e23adffbd2` (`feat: implement protocol v6`)  
**Workspace version:** `0.6.0`  
**Review date:** 2026-08-31  
**Scope:** protocol composition, authorization, cryptographic binding, delegation, revision integrity, metadata exposure, denial of service, deletion, recovery, formal-model correspondence, release verification, browser/native boundaries, and local secret handling.

# 1. Verdict

**Reject protocol v6 for production deployment or real secrets.**

Protocol v6 is the strongest revision reviewed so far. The implementation genuinely closes the principal v5 history-pruning defect by introducing a content-addressed Head-transition chain, durable child and transition permits, exact predecessor checks, unified authority commitments, aligned branch/parent limits, current-epoch cutovers, and immutable complete Grant envelopes. It also closes the v4 nonce-confusion defect and the v5 release-manifest race.

The remaining primary blocker is a new composition failure at the boundary between encrypted child semantics and the public transition certificate:

> The service proves that a transition certificate refers to one exact persisted ciphertext, but it cannot prove that the encrypted child’s actual logical digest and parent relation equal the digest and parent relation asserted in that certificate.

A legitimate holder of `EDIT` or `HIDE` authority can therefore sign and commit a valid forward Head transition that ordinary clean clients subsequently reject. This allows permanent Drop unavailability and history corruption without `DELETE`, without server compromise, and without breaking Ed25519, AEAD, hashing, CAS, or witness verification.

The Grant layer also remains structurally incomplete: persisted “acceptance” proves control only of an arbitrary Persona chosen inside the acceptance, not control of the delegate API key or the signed Invitation. Group-Ambiguous and Unattributed Drops cannot install Grants at all because the protocol simultaneously requires the grantor Persona to be absent and equal to an always-present authority Persona.

The anonymity objective also remains materially below the original project requirement. The service receives a clear control anchor, complete public transition records, complete public Grant policy/signature envelopes, exact per-operation Grant identifiers, and direct source addresses. This is now partly disclosed, but the “Group-Ambiguous” and “Unattributed” names overstate what is hidden from the server: content attestation may be ambiguous or absent, while publication remains attributable to one exact server authorization key and Grant.

# 2. Executive finding matrix

| ID | Severity | Finding | Security consequence |
|---|---|---|---|
| **F6-01** | **Critical** | Transition certificates are bound to ciphertext bytes but not to decrypted child semantics | An ordinary authorized editor can commit a nonexistent logical child, contradictory parents, or a contradictory visibility predecessor; the Head advances and clean clients can no longer open the Drop. |
| **F6-02** | **High** | Grant acceptance is not bound to the delegate’s signed Invitation, API key, or HPKE key | A grantor can fabricate persisted evidence that a recipient accepted an offer. Original Invitation authenticity and expiry cannot be reverified from the Grant. |
| **F6-03** | **High** | Group-Ambiguous and Unattributed delegation is impossible | Non-Audit Grant evidence requires no grantor Persona, while service authorization requires that missing Persona to equal an installed non-null Persona. |
| **F6-04** | **High / requirement conflict** | Public transition and Grant records expose the complete within-Drop publication and delegation graph | The service can associate each committed revision/visibility event with one Grant/API authority and observe timing/source metadata; strong authorship deniability is not obtained. |
| **F6-05** | **High** | “One-time” Invitations are reusable and become cross-Drop identifiers | Reusing one Invitation repeats its public API key, HPKE key, and Invitation ID across Drops; the service can link them. Original Invitation expiry is not part of installed evidence. |
| **F6-06** | **High** | The 2,048-object history budget is consumed at authorization and never reclaimed | An `APPEND`/`HIDE` delegate can permanently exhaust all future revision, visibility, merge, and rotation capacity using abandoned permits. |
| **F6-07** | **High** | Attachments, Grant envelopes, and transition certificates have no per-Drop/per-Grant object or byte quota | Authorized delegates can consume unbounded active storage and writer work despite the history-object cap and proof of work. |
| **F6-08** | **High/Medium** | Client purge/delete enumeration omits transitions, Grant envelopes, attachments, and abandoned children | A successful delete makes residual objects unavailable through normal fetch but does not remove all anchor-bound ciphertext and metadata from active storage. |
| **F6-09** | **Medium** | Formal models assume the semantic binding missing from the implementation | Successful model runs do not cover the principal v6 integrity defect or the Invitation/API acceptance gap. |
| **F6-10** | **Medium/Low** | Local keyfile reader remains unbounded and secret buffers are not explicitly zeroized | A malicious local file can cause memory exhaustion; passphrase and opened root bytes may remain in ordinary process memory longer than necessary. |
| **F6-11** | **Low** | Visibility object hashing reuses the visibility-signature domain label | Domain separation is weaker than intended and should be corrected before protocol freeze. No practical cross-primitive collision exploit was established. |

# 3. Disposition of the v5 blockers

| v5 finding | v6 disposition | Review result |
|---|---|---|
| Arbitrary Head pointer/history pruning | Immutable transition chain and permits | **Original primitive closed.** A different semantic certificate/body mismatch remains. |
| 32 heads versus 16 parents | Both limits set to 32 | **Closed.** |
| Post-cutover old visibility target | Scoped readers ignore authenticated pre-floor targets | **Closed for the reviewed path.** |
| Bare Grant insertion | Complete immutable Grant envelope required | **Structural insertion path closed.** Acceptance identity remains insufficient. |
| Grant target/wrapped-scope mismatch | Target, attribution, epoch, parent, rights, and scope cross-checks | **Closed for honest Invitation evidence.** The signed Invitation itself is absent from persisted evidence. |
| Clear ACL versus encrypted Grant divergence | One canonical authority commitment | **Closed.** |
| Traversal/store limit mismatch | Both use 2,048 | **Numerically closed, but converted into an exploitable monotonic lifetime quota.** |
| Mutable release-path mixing | Immutable manifest/asset snapshot and no-follow reads | **Closed in reviewed scripts; six regressions passed.** |
| Narrow formal models | Expanded v6 models | **Improved, but still model away the critical semantic split.** |
| Hostile keyfile KDF parameters/non-atomic write | Closed profile, no-follow, atomic 0600 temporary, fsync/rename | **Primary finding closed. Residual bounded-read/zeroization/directory issues remain.** |
| Unused `TRANSFER` right | Removed | **Closed.** |
| Weak public PoW | Public non-loopback listeners refused; baseline increased | **Deployment guard is appropriate. Storage quotas remain absent.** |
| Unused GrantEnvelope | Complete public envelope persisted and verified | **Closed as a workflow, but evidence semantics remain defective.** |

# 4. F6-01 — Critical semantic child/certificate mismatch

## 4.1 Intended invariant

For every accepted semantic Head transition, the following values must describe one and the same immutable child:

- storage locator;
- exact sealed bytes;
- logical node identity;
- revision parent set or visibility predecessor;
- parent Head manifest/generation;
- Drop scope;
- Grant identity and attribution commitment;
- content epoch;
- transition kind.

The server cannot decrypt revision or visibility bodies. It therefore needs either one authoritative clear semantic envelope, a proof that encrypted semantics equal public semantics, or a trusted co-signer that performs that comparison before the state becomes current.

## 4.2 Actual binding

`ChildContext` authenticates only:

```text
anchor
Drop scope
parent Head manifest and generation
Grant ID and Grant commitment
```

It does not authenticate the child’s logical digest, revision parents, visibility predecessor, or target. See:

- `crates/fubix-proto/src/objects/mod.rs:87-145`.

`HeadTransition` separately asserts:

```text
child_locator
child_digest
child_ciphertext
child_parents
visibility_parent
prior/next heads
prior/next visibility
```

See:

- `crates/fubix-proto/src/objects/transition.rs:96-225`.

The service’s child permit records the body hash and the Head state observed when creation was authorized. During transition authorization, it verifies that the certificate’s claimed parents equal the permit’s observed Head values and that its ciphertext commitment equals the persisted child body hash. It never verifies that the encrypted child actually contains those parent or digest values:

- `crates/fubix-store/src/engine.rs:1453-1531`;
- `crates/fubix-store/src/engine.rs:1768-1807`.

That missing comparison occurs only later, when a clean client decrypts the child and compares `ChildEvidence` to the already committed transition:

- `crates/fubix-client/src/drop.rs:1664-1757`.

## 4.3 Attack trace

Attacker prerequisite: one active Grant with `APPEND` plus `EDIT`, or `HIDE` for the visibility variant. The attacker does not need `DELETE`, `PURGE`, `REVOKE`, `ROTATE`, or controller authority.

1. Fetch current Head with selected tip `R0` and manifest `M0`.
2. Construct a valid encrypted revision whose actual body states either:
   - `parents = [X]`, where `X ≠ R0`; or
   - an actual logical digest `H`, while planning to claim a different digest `D`.
3. Persist that exact sealed child under the normal child-create protocol. The service records its ciphertext hash and that the current observed Head was `[R0]`.
4. Construct a valid public `HeadTransition` referring to that exact locator and ciphertext hash, but claim:
   - `child_parents = [R0]`; and/or
   - `child_digest = D`, where `D` has no corresponding child at the locator derived by readers.
5. Sign and persist the transition certificate under the same legitimate Grant.
6. Submit a normally signed `HeadEdit` whose aggregate manifest selects `D` and commits to the certificate.
7. The service accepts because every value it can inspect is internally consistent with the permits and certificate.
8. A clean reader later fails:
   - `IncompleteHistory` when it derives the locator from nonexistent digest `D`; or
   - `Tampered` when decrypted child parents/digest disagree with the certificate.

The Head generation and witness state move forward. This is not conventional rollback; a witness correctly records the maliciously inconsistent new state.

## 4.4 Impact

- permanent Drop unavailability for ordinary clients;
- destruction of usable history by an editor lacking delete authority;
- current-state and full-history readers both fail closed;
- later valid transitions cannot make the complete transition chain valid again;
- migration to a new Drop may recover known plaintext, but does not repair the original object or preserve its verifiable history;
- server and witnesses cannot distinguish the malicious transition from a correct one.

No confidentiality compromise was established. The effect is integrity and availability failure with privilege crossing from edit/hide authority into practical destruction.

## 4.5 Required correction

The most direct design is to stop maintaining two independently chosen semantic descriptions.

Define an immutable, public, signed `ChildSemanticEnvelope` as the authoritative node:

```text
ChildSemanticEnvelope {
    version,
    object_kind,
    Drop_scope,
    node_id,
    revision_parents OR visibility_parent,
    visibility_target_if_applicable,
    parent_Head_manifest,
    parent_Head_generation,
    Grant_id,
    Grant_commitment,
    key_epoch,
    encrypted_content_commitment,
    request_nonce
}
```

Then:

1. Encrypt only content, patch material, private metadata, and attachments.
2. Bind the encrypted content to the complete envelope as AEAD associated data.
3. Derive the child object address from the canonical envelope plus ciphertext commitment.
4. Make the Head and transition select that exact object commitment, not a separately asserted logical digest.
5. Sign the envelope with the current Grant API key; add a Persona signature/tag only according to attribution mode.
6. Do not duplicate authoritative parent/digest values inside encrypted content.
7. Have the server consume one exact child permit when the envelope is persisted, and one exact selection permit when its commitment becomes current.

This reveals no more parent topology than v6 already publishes in `HeadTransition`; it removes the contradictory hidden/public copies.

A zero-knowledge proof that encrypted semantics equal public semantics is theoretically possible but materially more complex, expensive, and difficult to audit. It is not the recommended v7 baseline.

A second independent requirement is an owner/controller recovery transition:

```text
HeadRepair {
    current_manifest,
    last_verified_manifest,
    repair_reason,
    replacement_transition_root,
    controller_signature,
    optional witness quorum
}
```

Repair must be explicit, visible, and incapable of silently rewriting a valid history. It should quarantine the invalid forward state and permit migration to a fresh epoch/snapshot.

## 4.6 Reproduction

The supplied executable abstraction produces:

```text
v6 vulnerable semantic-binding model
server accepted certificate: True
clean reader accepted decrypted child: False
Head advanced: True
ordinary clients can reopen Drop: False
```

Artifact: `fubix-v6-transition-semantic-mismatch-model.py`.

# 5. F6-02 — Grant acceptance does not prove delegate identity or consent

## 5.1 Intended invariant

A complete countersigned Grant should prove that the same prospective delegate who created the Invitation:

- controls the advertised API private key;
- controls the HPKE private key that opens the wrapped capability;
- received and accepted this exact offer;
- selected the per-Drop Persona recorded in the Grant;
- accepted while the original Invitation and offer were valid.

## 5.2 Actual evidence

The Invitation contains and signs the HPKE public key, API public key, rights request, expiry, note, and Invitation ID:

- `crates/fubix-proto/src/objects/grant.rs:109-217`.

The persisted `Grant`, however, does not include the signed Invitation or its hash. `GrantOffer` retains only the Invitation ID and delegate API public key. The HPKE public key is not retained as public evidence:

- `crates/fubix-proto/src/objects/grant.rs:337-417`;
- `crates/fubix-proto/src/objects/grant.rs:627-638`.

`GrantAcceptance` is an Ed25519 signature under an arbitrary `delegate_persona` chosen inside the acceptance. It signs only:

```text
offer_hash
delegate_persona
accepted_at
```

See:

- `crates/fubix-proto/src/objects/grant.rs:554-625`.

`verify_evidence()` verifies that self-signature. It does not require a signature under `offer.delegate_api_public_key`, does not contain the signed Invitation, cannot verify the Invitation’s HPKE key, and cannot verify the original Invitation expiry:

- `crates/fubix-proto/src/objects/grant.rs:763-810`.

## 5.3 Fabricated-acceptance attack

1. A recipient publishes a valid Invitation containing API key `A` and HPKE key `H`.
2. The grantor constructs an offer addressed to `A`/`H`.
3. Instead of obtaining recipient countersignature, the grantor generates Persona key `P_g` that it controls.
4. The grantor signs `GrantAcceptance(offer_hash, P_g, time)` under `P_g`.
5. The complete Grant verifies and can be installed.

The grantor still does not know the recipient API private key `a`, so it cannot perform future requests as that recipient solely from this attack. The exact impact is therefore not recipient-key theft. It is:

- fabricated consent/countersignature evidence;
- false Persona attribution;
- installation of authority the purported recipient never accepted;
- inability of a later verifier to distinguish genuine recipient acceptance from grantor fabrication;
- inability to prove that the original signed Invitation was valid at acceptance.

This is high severity because countersigned delegation is a central project requirement and the public Grant evidence is presented as its source of truth.

## 5.4 Invitation expiry regression

The CLI reconstructs the delegate’s Invitation from the offer using:

```text
invitation_id = offer.invitation_id
requested_rights = offer.rights
expiry = offer.valid_until
note = ""
```

rather than retaining the original signed Invitation:

- `crates/fubix-cli/src/main.rs:1025-1049`.

Consequently, the original Invitation expiry and note are not part of installed evidence. A grantor that received a short-lived Invitation can issue an offer with a later `valid_until`; the delegate-side reconstruction cannot determine that the original Invitation had already expired.

## 5.5 Required correction

Persist either the complete canonical signed Invitation or its full 256-bit commitment plus retrievable immutable Invitation evidence.

Acceptance should be dual-bound:

```text
GrantAcceptance {
    offer_hash,
    invitation_hash,
    Drop_scope,
    delegate_api_public_key,
    delegate_hpke_public_key,
    delegate_persona,
    accepted_at,
    api_signature,
    optional_persona_signature
}
```

Required verification:

1. Verify the Invitation signature under `delegate_api_public_key`.
2. Verify the Invitation was unexpired at offer creation and acceptance.
3. Require exact equality among Invitation, offer, acceptance, and server authority fields.
4. Verify `api_signature` under the delegate API public key.
5. Use the Persona signature only for audit attribution; it is not the mode-neutral proof of acceptance.
6. Bind the HPKE public key and exact wrapped capability commitment into the acceptance.

RFC 9180 HPKE Base mode provides confidentiality to a recipient but no remote-party authentication. Application signatures must therefore supply the missing sender/recipient identity bindings. A self-signed arbitrary Persona is not equivalent to proof of the Invitation/API identity.

# 6. F6-03 — Delegation is impossible outside Audit mode

`Grant::verify_evidence()` enforces:

```text
Audit mode      => grantor Persona and grantor signature must both exist
non-Audit mode  => both must be absent
```

See `crates/fubix-proto/src/objects/grant.rs:781-797`.

The store simultaneously validates a Grant envelope only when:

```text
grant.grantor_persona == signer.delegate_persona
```

See `crates/fubix-store/src/engine.rs:1382-1428`.

Every root and delegated `ServerAuthority` is required to have a non-null `delegate_persona` by the authority well-formedness checks. Therefore, for Group-Ambiguous or Unattributed mode:

\[
y = \texttt{grant.grantor\_persona} = \mathrm{None},
\qquad
x = \texttt{signer.delegate\_persona} = \mathrm{Some}(P),
\]

while the required equality is

\[
y=x.
\]

It is false for every valid installed authority.

The contradiction applies to direct Grants and nested Grants. The CLI also always constructs a signed offer with a grantor Persona.

## Required correction

Separate **authorization identity** from **content attribution mode**:

- every Grant offer is signed with the current scoped API/grant-authority key;
- every acceptance is signed with the delegate API key;
- Audit mode adds Persona signatures;
- Group-Ambiguous mode adds group-authentication evidence only to content events;
- Unattributed mode adds no content Persona attestation;
- server Grant authorization never depends on the optional content Persona.

This mode-neutral API-signature chain is required regardless of whether content revisions are publicly attributable, group-authenticated, or unattested.

# 7. F6-04 — Public authorship/delegation graph conflicts with the anonymity objective

This finding is not a plaintext-confidentiality failure. It is a metadata and claim-boundary failure relative to the project’s stated purpose.

## 7.1 What the server receives in clear

Each public `HeadTransition` exposes:

- prior and next selected revision digests;
- prior and next visibility tips;
- child kind and child locator;
- child ciphertext commitment;
- child parent relation;
- parent Head generation and manifest;
- previous transition reference;
- exact Grant ID and Grant commitment;
- key epoch;
- transition nonce.

The complete canonical transition is stored directly as the object payload:

- `crates/fubix-proto/src/objects/transition.rs:96-143`;
- `crates/fubix-proto/src/objects/transition.rs:237-266`;
- `crates/fubix-proto/src/objects/mod.rs:1340-1373`.

Each complete Grant envelope is also stored as public canonical data. It exposes rights, validity, parent Grant, delegation depth, delegate API public key, Invitation ID, attribution mode, grantor Persona/signature in Audit mode, delegate Persona/signature, and wrapped-capability ciphertext:

- `crates/fubix-proto/src/objects/grant.rs:337-366`;
- `crates/fubix-proto/src/objects/grant.rs:554-638`;
- `crates/fubix-proto/src/objects/mod.rs:1409-1435`.

Each API mutation is signed by one exact Grant API key. The service also stores the clear `control_anchor` linking every child to one Drop and sees direct source address/timing unless an external anonymity layer is deployed.

## 7.2 Meaning of the attribution modes

Even in Group-Ambiguous and Unattributed modes, revision and visibility bodies contain one Persona, Grant ID, and Grant commitment, and client authorization requires those fields to match installed Grant state:

- `crates/fubix-proto/src/objects/revision.rs:111-155`;
- `crates/fubix-proto/src/objects/revision.rs:511-533`;
- `crates/fubix-proto/src/objects/visibility.rs:118-151`;
- `crates/fubix-proto/src/objects/visibility.rs:302-324`.

The modes therefore mean:

| Mode | What is actually hidden |
|---|---|
| Audit | Nothing about pseudonymous event authorship from authorized readers; Persona signature is transferable. |
| Group-Ambiguous | The content attestation can be generated by holders of the group epoch key, but the server still sees which Grant/API key published the event. |
| Unattributed | There is no content-level Persona signature/tag, but the server still sees which Grant/API key authorized and published the event. |

“Unattributed” is therefore inaccurate unless explicitly qualified as “unattributed inside the encrypted content attestation layer.” It is not unattributed to the storage service.

## 7.3 Consequence under compelled disclosure

A normal database plus request-metadata disclosure can reveal:

- all objects belonging to one Drop through the control anchor;
- complete revision/visibility publication order;
- exact scoped API key/Grant responsible for each transition;
- Grant parent/delegation graph and rights;
- source IP and request timing in direct mode;
- cross-Drop linkage when an Invitation or authority key is reused.

It still cannot reveal plaintext without keys. It also does not by itself identify the real-world human behind a scoped key. The correct claim is therefore metadata minimization with pseudonymous scoped authorization—not warrant immunity, strong publication deniability, or server inability to identify which scoped writer performed an operation.

## 7.4 Required product/profile decision

Choose one of these explicitly:

1. **Integrity profile:** retain public transition and Grant evidence, accept exact within-Drop server linkage, and rename the attribution modes accurately.
2. **Metadata-hardened profile:** place transition/Grant evidence with a separate non-colluding operator, use Tor/OHTTP relay separation, and prevent reusable cross-Drop authority material.
3. **Cryptographically opaque authorization:** investigate anonymous credentials, group signatures, ring signatures, or zero-knowledge authorization proofs. This is a separate protocol research project and materially increases cost and audit burden.

OHTTP can separate client network identity from request contents only under its relay/gateway trust assumptions; it does not hide the public transition graph from the gateway/storage service.

# 8. F6-05 — Reusable Invitations become cross-Drop identities

The Invitation is documented as one-time, but no consumed-Invitation state or uniqueness invariant exists.

Keys are deterministically derived from:

```text
device_root
invitation_id
```

See `crates/fubix-proto/src/objects/grant.rs:194-217`.

Every offer publicly repeats:

```text
invitation_id
delegate_api_public_key
```

See `crates/fubix-proto/src/objects/grant.rs:337-366`.

If the same Invitation is sent to two grantors or reused for two Drops, both public Grant envelopes contain the same Invitation ID and API public key. The service obtains an exact cross-Drop link to one cryptographic identity. Deterministic recovery is not the problem; unscoped reuse is.

## 8.1 Strong correction

Use a two-stage invitation:

1. The initial Invitation contains only a one-time HPKE reception key, expiry, and random nonce.
2. The grantor sends an encrypted offer naming the Drop scope.
3. During acceptance, the delegate generates or derives a fresh API key and Persona from `(device_root, Drop_scope, offer_hash, fresh_nonce)`.
4. The delegate signs the acceptance with the new per-Drop API key and optional Persona.
5. The grantor installs that exact accepted key.

This guarantees pairwise per-Drop authorization even if the initial reception Invitation is accidentally reused.

A simpler but weaker alternative is to bind an Invitation to a known Drop scope before publishing it and maintain a local consumed-ID set. That cannot prevent two independent grantors from accepting the same unscoped Invitation, so the two-stage design is preferable.

## 8.2 Invitation note disclosure

`Invitation.note` is documented as “Never leaves the client unencrypted,” but the note is encoded into the canonical Invitation. The CLI’s envelope is Base64URL plus a four-byte checksum, not encryption:

- `crates/fubix-proto/src/objects/grant.rs:125-173`;
- `crates/fubix-cli/src/envelope.rs:23-57`.

Treat the note as public or remove it from the transferable token.

# 9. F6-06 — Monotonic history-permit exhaustion

The protocol defines:

```text
MAX_HISTORY_OBJECTS = 2048
```

and explicitly states that service reservations are monotonic, including abandoned child creates:

- `crates/fubix-proto/src/objects/transition.rs:18-23`.

The store checks this count during `authorize_child()` and increments it immediately when a Revision or Visibility permit is issued, before the child is persisted or selected:

- `crates/fubix-store/src/engine.rs:1379-1382`;
- `crates/fubix-store/src/engine.rs:1516-1529`.

There is no decrement or reclamation path for `history_objects`.

## Attack

An active `APPEND` delegate submits 2,048 distinct, valid child-authorization requests and abandons every permit. After the counter reaches 2,048:

- the owner cannot create a new revision;
- collaborators cannot create revisions;
- visibility events are blocked;
- merges are blocked because they require a new revision child;
- epoch rotation is blocked because it requires a new cutover snapshot revision.

Deletion and revocation remain possible, but productive use of the Drop is permanently exhausted until absolute expiry.

## Rate calculation

For a 180-day maximum lifetime:

\[
\frac{2048}{180}=11.38\ \mathrm{authorizations\,day^{-1}}
\]

and

\[
\frac{180\times 24}{2048}=2.11\ \mathrm{h\,authorization^{-1}}.
\]

This is not only a high-rate synthetic limit. A long-lived collaborative Drop averaging one event every 2.11 h exhausts it legitimately.

## Required correction

- Distinguish short-lived **reservations** from committed history objects.
- Give reservations a bounded TTL and reclaim abandoned entries after expiration.
- Count only committed selected revisions/events against the durable history budget.
- Add per-Grant reservation limits and rate windows.
- Reserve controller-only emergency capacity that delegates cannot consume.
- Make compaction/checkpointing a signed protocol operation before the committed history limit is reached.
- Expose remaining capacity to clients and prevent accepting a Grant whose allowed operation volume exceeds remaining capacity.

# 10. F6-07 — Unbounded non-history child storage

Only Revision and Visibility permits increment the history counter. The authorization map is:

```text
Revision      -> APPEND
Attachment    -> APPEND
Visibility    -> HIDE
GrantEnvelope -> DELEGATE
HeadTransition-> right selected from transition type
```

See `crates/fubix-store/src/engine.rs:1198-1205`.

The generic object framing permits approximately 4 MiB per payload. There is no per-anchor or per-Grant object/byte budget for:

- unreferenced attachments;
- unused valid Grant envelopes;
- abandoned transition certificates;
- repeated certificate permits against one not-yet-consumed semantic child.

The semantic child permit is not consumed when a transition certificate is authorized or persisted. It is consumed only when one certificate is committed through Head CAS. A malicious writer can therefore persist many distinct valid certificates referring to one child before selecting any of them.

Proof of work raises cost but is not storage accounting. A delegate with a legitimate capability can distribute work, use optimized hardware, or proceed slowly over the full lifetime.

## Required correction

Maintain transactional per-anchor and per-Grant counters:

```text
live_object_count
live_bytes
pending_reservations
pending_bytes
attachment_count
Grant_envelope_count
transition_count
```

Enforce:

- total Drop byte/object ceilings;
- per-Grant subquotas;
- one active transition reservation per semantic child permit;
- orphan TTL and garbage collection;
- controller-reserved capacity;
- global storage and egress budgets;
- anonymous one-use or prepaid capacity tokens for any public profile.

Complexity is O(1) counter maintenance per create/delete, plus O(n) eventual anchor inventory or collection.

# 11. F6-08 — Delete does not remove every anchor-bound object

`Drop::reachable_locators()` returns only:

- revision locators;
- visibility-event locators.

See `crates/fubix-client/src/drop.rs:1148-1162`.

`purge_history()` and `delete()` use this list:

- `crates/fubix-client/src/drop.rs:1198-1247`.

It omits:

- `HeadTransition` objects;
- `GrantEnvelope` objects;
- attachments;
- abandoned revisions/visibility children not reachable from current client history;
- unused transition certificates;
- unused Grant envelopes;
- outstanding permits and related metadata.

The server validates and removes only caller-supplied targets. It verifies that each supplied object has the correct control anchor but does not enumerate all children of the anchor:

- `crates/fubix-store/src/store.rs:297-363`;
- `crates/fubix-store/src/engine.rs:2115-2143`.

`finalize_delete()` validates the Head generation/manifest and then buries the Head. It does not assert that the anchor has zero remaining children:

- `crates/fubix-store/src/engine.rs:2145-2189`.

## Impact boundary

After the Head is deleted, ordinary `fetch()` refuses anchor-bound child objects because the live Head no longer exists. This prevents normal application retrieval. However:

- ciphertext remains in active database tables until individual object expiry or collection;
- public transition and Grant metadata remains available to database snapshots/operators;
- storage is not reclaimed immediately;
- the README claim that delete accounts for “every anchor-bound target” is false;
- a warrant or database compromise after user deletion can still obtain residual ciphertext/metadata from active storage.

This is not guaranteed secure erasure—no remote service can prove that against a malicious operator—but the honest implementation should at least remove every known active record it controls.

## Required correction

Add an authoritative server-side `anchor -> child locator` index, updated transactionally on:

- permit reservation;
- child persistence;
- burial/expiry;
- purge;
- abandoned-permit collection.

Delete flow:

1. Freeze new child authorization for the anchor.
2. Enumerate the complete server-side child index in bounded pages.
3. Remove every live child and pending reservation.
4. Verify the index is empty.
5. Commit a signed deletion receipt containing counts and residual status.
6. Bury the Head.
7. Report separately:
   - unavailable to readers;
   - removed from active storage;
   - removed from replicas;
   - removed from backup retention;
   - recipient copies impossible to verify.

This costs O(1) index insertion/removal and O(n) delete enumeration for n anchor-bound records.

# 12. F6-09 — Formal models do not correspond to the critical implementation boundary

The expanded models are useful and materially better than v5. They correctly model exact Head relations, authority commitment equality, finite budgets, and envelope presence. The principal defect is that they encode the desired semantic binding as an assumption.

## Python model

`Child` contains clear `parents`, and `Permit` contains the complete `Child`. `valid_relation()` directly compares child parents to the observed Head. In the real service, the child parents are encrypted and not visible to the server.

- `formal/fubix-v6-executable-model.py:13-95`.

## TLA+ model

`PersistExactChildPermit` persists `child.parents` as if they were service-authenticated. The safety invariant `SelectedChildrenExist` then operates over this idealized child set.

- `formal/FubixV6.tla:37-90`;
- `formal/FubixV6.tla:136-158`.

## ProVerif model

The signed child term explicitly contains clear `parents` and `childBody`, and the durable channel carries those values together. The implementation signs a request containing an opaque body hash and current Head context; it does not expose or verify the encrypted semantic parents.

- `formal/fubix-v6-auth.pv:1-65`.

The Grant model similarly accepts a signature under the arbitrary `delegatePersona` as sufficient countersigning evidence; it does not require a signature under the Invitation/API key.

## Required model changes

Model these as independent adversary-controlled values:

```text
encrypted_child_bytes
actual_decrypted_node_id
actual_decrypted_parents
public_certificate_node_id
public_certificate_parents
child_body_hash
child_locator
Invitation_api_key
Invitation_hpke_key
acceptance_persona
acceptance_api_signature
```

Add:

- arbitrary abandoned permit creation;
- repeated transition certificates for one semantic child;
- non-history attachments and Grant envelopes;
- incomplete deletion target sets;
- Invitation reuse across two Drops;
- all three attribution modes;
- a controller repair state.

Required properties include:

```text
AcceptedHeadTransition ==> ExactPersistedChildSemantics
InstalledGrant ==> DelegateAPIKeyAcceptedExactOffer
DeletedHead ==> NoLiveAnchorChild
NonAuditMode ==> DelegationReachable
ControllerReserve ==> DelegateCannotExhaustAllCapacity
```

# 13. F6-10 — Local keyfile residuals

The primary v5 keyfile defects were repaired: KDF parameters are closed, the final component is opened with `O_NOFOLLOW`, the temporary is created with mode `0600`, and write/fsync/rename/directory-fsync is used.

Residual issues:

1. `read_regular_file()` reads an unbounded regular file into a `Vec<u8>` before canonical decoding:
   - `crates/fubix-cli/src/keyfile.rs:221-235`.
2. Prompted passphrases are copied into an ordinary `String` and are not explicitly zeroized in this function:
   - `crates/fubix-cli/src/keyfile.rs:183-191`.
3. Opened plaintext root bytes remain in an ordinary `Vec<u8>` until normal drop:
   - `crates/fubix-cli/src/keyfile.rs:190-193`.
4. Parent directories are created with `create_dir_all()` and process umask rather than an explicit private mode:
   - `crates/fubix-cli/src/keyfile.rs:166-169`;
   - `crates/fubix-cli/src/keyfile.rs:238-266`.
5. `O_NOFOLLOW` protects the final path component only; parent-directory trust must be explicit.

Corrections:

- reject files larger than a small protocol maximum before allocation/read;
- read exactly the bounded length from metadata and reject growth races;
- store passphrases in `Zeroizing<String>` or equivalent;
- zeroize opened byte buffers immediately after `RecoveryKey` construction;
- create/check configuration directories with mode `0700` on Unix;
- document parent-directory ownership assumptions;
- optionally use `openat2()` with resolution constraints on Linux and platform-equivalent secure directory handles elsewhere.

# 14. F6-11 — Visibility hash/signature domain reuse

`VisibilityEvent::hash()` uses `labels::VISIBILITY_SIGNATURE` as its tagged-hash domain:

- `crates/fubix-proto/src/objects/visibility.rs:262-265`.

The signature operation uses the same label:

- `crates/fubix-proto/src/objects/visibility.rs:280-287`.

No practical exploit was established because the primitives, inputs, and output lengths differ. This is still unnecessary domain overlap. Introduce a distinct immutable label such as:

```text
fubix/visibility-object-hash/v7
```

and make the protocol version incompatible rather than silently changing object addresses.

# 15. Assumption Register

| ID | Assumption | Dependent findings/results | Stress test or falsification probe |
|---|---|---|---|
| A6-01 | Delegated editors are potentially malicious and may use a custom client. | F6-01, F6-06, F6-07 | Submit manually constructed canonical messages rather than library-generated honest messages. |
| A6-02 | `EDIT`, `HIDE`, `DELETE`, and `PURGE` are intentionally distinct authorities. | Severity of F6-01 and F6-08 | Verify rights masks and product UI; if every editor is intentionally a controller, revise the authorization model rather than retaining false attenuation. |
| A6-03 | The service cannot decrypt Revision/Visibility child bodies. | F6-01 remediation constraint | Instrument the server; confirm no epoch/content key is available. |
| A6-04 | No unreviewed external repair tool or complete anchor-child index exists outside the archive. | Persistence of F6-01 and F6-08 | Search deployment code and operational tooling; execute a recovery/delete drill against a corrupted Drop. |
| A6-05 | The implementation running in production corresponds to this source tree. | All implementation findings | Reproduce signed release from commit `bbf81a10e1c752717d5395e0b9c546e23adffbd2` and compare all executable assets. |
| A6-06 | Cryptographic primitives behave according to their specifications. | Findings isolate protocol composition rather than primitive breakage | Run upstream known-answer tests and cross-implementation vectors after Rust tooling is available. |
| A6-07 | The original project requires server-side authorship minimization, not only plaintext confidentiality. | F6-04, F6-05 | Define a formal leakage budget and compare every clear field/network event against it. |
| A6-08 | Invitations may be copied, retried, or presented to more than one grantor. | F6-05 | Reuse one valid Invitation for two independent Drops and inspect public Grant envelopes. |
| A6-09 | A Drop may legitimately remain active for the full 180-day maximum. | F6-06 liveness calculation | Generate one valid event every 2 h and observe exhaustion before expiry. |
| A6-10 | Proof of work is not a purchased or identity-bound storage quota. | F6-07 | Benchmark optimized parallel clients and slow distributed accumulation. |
| A6-11 | “Delete” is expected to remove active operator-controlled records, while recipient copies/backups have separately qualified semantics. | F6-08 | After delete, inspect every storage table and backup tier for the anchor and child records. |
| A6-12 | Group-Ambiguous and Unattributed modes are intended to support the same delegation workflows as Audit mode. | F6-03 | Create, countersign, install, use, nest, revoke, and rotate a Grant in each attribution mode. |
| A6-13 | The source-level path in F6-01 is reachable when compiled. | Critical verdict | Add a Rust integration regression constructing a mismatched child/certificate pair and execute against a real store. |
| A6-14 | Local filesystem attackers are within the CLI hardening scope but not equivalent to an already fully compromised process. | F6-10 | Use oversized regular files, symlinked parent directories, concurrent growth, and memory-dump inspection. |

# 16. Threat-model impact

| Adversary | v6 status after this review |
|---|---|
| Database attacker | Plaintext remains protected, but public transition/Grant graph, control-anchor groupings, and residual post-delete records are available. |
| Honest-but-curious server | Learns exact within-Drop publication/Grant graph and direct network metadata. Cannot validate hidden child semantics. |
| Malicious server | Transition chain, aggregate manifests, local checkpoints, and independent witnesses materially reduce rollback/splice attacks. A malicious server still controls availability and browser delivery. |
| Malicious delegated editor | **Can brick the Drop through F6-01, exhaust history through F6-06, and consume storage through F6-07.** |
| Malicious grantor | Can fabricate recipient countersignature evidence through F6-02. |
| Malicious recipient | Can retain plaintext/capabilities indefinitely; unchanged from prior threat model. |
| Global/network observer | Direct source address and timing remain visible; no Tor/OHTTP deployment ships. |
| Supply-chain attacker | Release scripts are improved, but independent signed reproducibility remains an external gate. Browser origin remains trusted. |
| Local filesystem attacker | Atomic/no-follow keyfile handling is improved; bounded-read and memory-residue issues remain. |

# 17. Required protocol-v7 release order

Do not add further user-facing functionality before these gates are resolved.

## Gate 1 — One authoritative child semantic object

- Eliminate independent encrypted/public digest and parent claims.
- Bind content ciphertext to one canonical semantic envelope.
- Select the exact immutable object commitment in the Head.
- Add an explicit owner/controller repair transition.
- Add binary integration tests for all mismatch permutations.

## Gate 2 — Real countersigned Grant evidence

- Persist the signed Invitation or immutable full hash.
- Require acceptance under the delegate API key.
- Bind HPKE key, API key, Persona, Drop scope, offer hash, and Invitation hash.
- Verify original Invitation expiry.
- Treat Persona signature as mode-specific attribution, not authorization identity.

## Gate 3 — Make every attribution mode operational and honestly named

- Mode-neutral API signatures for Grant creation/acceptance.
- Audit Persona signatures only in Audit mode.
- Group tag only at content-attestation layer.
- Remove mandatory content Persona from Unattributed mode or rename it.
- Document that server request signatures identify one scoped Grant unless an anonymous-authorization layer is deployed.

## Gate 4 — Pairwise one-use delegation keys

- Move per-Drop API key generation into acceptance after Drop scope is known.
- Prevent Invitation reuse from repeating public authority material.
- Remove or mark Invitation notes public.

## Gate 5 — Resource invariants

- Reclaim abandoned reservations.
- Count committed history separately from pending permits.
- Add per-Grant/per-Drop object and byte quotas.
- Reserve controller capacity.
- Ensure one transition reservation per semantic child.
- Add authenticated compaction before fixed bounds.

## Gate 6 — Complete deletion accounting

- Transactional anchor-child index.
- Freeze creates during delete.
- Enumerate all live and pending child classes.
- Refuse finalization while residual active records remain.
- Return an exact deletion-status receipt.

## Gate 7 — Formal correspondence

- Model encrypted child semantics independently of public certificate claims.
- Model Invitation/API/Persona identities independently.
- Model abandoned permits, storage quotas, and incomplete delete sets.
- Execute TLA+/ProVerif/Tamarin independently and retain complete logs/tool versions.

## Gate 8 — Release and deployment assurance

- Reproduce Rust/WASM artifacts on independent builders.
- Distribute release and witness trust roots out of band.
- Deploy source-address privacy only with explicit relay/non-collusion assumptions.
- Audit all logging, backups, TLS termination, and object-store retention.

# 18. Algorithmic and operational complexity

| Mechanism | Time | Space/state |
|---|---:|---:|
| Revision/content sealing | O(m) for m bytes | O(m), or O(chunk) with streaming redesign |
| Transition verification | O(1) per transition; O(r) for full chain | O(r) visited-set/evidence, bounded by protocol limit |
| Grant-chain verification | O(d) for delegation depth d | O(d) evidence |
| Canonical authority commitment | O(g log g) if sorting g Grants; O(g) if already canonical | O(g) |
| Proposed anchor-child index update | O(1) per child insert/delete | O(n) locators for n anchor-bound objects |
| Complete delete | O(n) | O(batch) client/server working memory |
| Quota enforcement | O(1) counters per operation | O(g) per-Grant counters plus O(1) per Drop |
| Recovery scan | Existing bounded catalog cost | Unchanged by these remediations |
| Witness inclusion/consistency | O(log N) proof verification | O(log N) proof |

# 19. Verification performed

Independently completed in this review environment:

- ZIP CRC/integrity, unsafe-path, duplicate-name, and symlink-entry checks;
- Git object consistency and clean-tree review;
- source inventory and static test-attribute count;
- JavaScript syntax check;
- Python syntax check;
- shell syntax check;
- checked-in WASM magic/version, byte length, and SHA-256;
- supplied v6 executable model execution and exact output comparison;
- six supplied release-verifier regression tests;
- source-level tracing of child permits, transition permits, Head CAS, Grant evidence, attribution modes, Invitation derivation, resource counters, purge/delete, formal models, and keyfiles;
- three independent executable adversarial abstractions.

Not independently executed because the environment lacked the required tools:

- 453 claimed Rust tests;
- Clippy, rustfmt, Miri, fuzz targets, sanitizers;
- RustSec and cargo-deny;
- source-to-WASM or native reproducible build;
- browser end-to-end test;
- TLC 1.8.0 run;
- ProVerif or Tamarin;
- hosted two-runner CI and release attestations.

The repository contains 450 statically discoverable `#[test]`/`#[tokio::test]` attributes. This is not contradictory to the claimed 453 executed tests because doctests/generated tests may account for the difference. The claimed execution result remains unverified rather than disproved.

# 20. Self-red-team

## Challenge: Is F6-01 merely a malicious editor editing maliciously?

No. `EDIT` authority permits creating a new version, not permanently destroying the ability of every clean client to open the Drop or invalidating the entire verifiable transition history. The separate `DELETE`/`PURGE` rights demonstrate intended attenuation. F6-01 crosses that boundary.

## Challenge: Does the public transition certificate already authenticate the child?

It authenticates the child ciphertext commitment and separately claimed semantics. It does not prove that decrypted semantics equal the public claims. The clean client performs that comparison only after the state has become current.

## Challenge: Can the owner simply overwrite the bad Head?

The owner can sign a newer Head, but the transition chain still contains the invalid certificate/child relation. Clean full-history verification follows that chain and rejects it. No shipped quarantine/repair operation cuts over from a last-known-good manifest while preserving an explicit corruption record.

## Challenge: Does F6-02 let a grantor steal the recipient’s API key?

No. The report does not claim that. It lets the grantor fabricate countersignature/consent and Persona evidence. Future server requests still require the API private key in the ordinary path.

## Challenge: Are Group-Ambiguous and Unattributed modes intentionally non-delegable?

No such restriction is documented. The CLI exposes those creation modes, the requirements call for delegation at Drop and account/Shelf scope, and the same Grant structures carry attribution mode. The current equality constraints make them unreachable rather than deliberately prohibited.

## Challenge: Is F6-06 expensive because of proof of work?

It requires legitimate signed requests and proof of work, but 2,048 operations over 180 days is a low sustained rate. Proof of work does not restore consumed lifetime capacity.

## Challenge: Does F6-08 matter when child fetch is blocked after Head deletion?

Yes, but its impact is bounded. Normal readers cannot fetch the child through the API. The defect concerns honest active-storage removal, operator/database disclosure after deletion, storage reclamation, and inaccurate deletion claims—not remote recipient erasure.

## Challenge: Are public metadata findings already disclosed?

The README discloses the control anchor, selected digests/count, authority shape, source address, and browser-origin trust. It does not fully state that every transition and complete Grant signature envelope is public and maps exact publications to exact Grants. The implementation is more honest than prior versions, but the leakage budget remains incomplete relative to the original anonymity objective.

# 21. Quality gates

| Gate | Result |
|---|---|
| No unsupported primitive-break claim | Pass. Findings are protocol/composition and authorization defects. |
| Assumptions explicit and falsifiable | Pass; see §15. |
| Previous findings re-evaluated | Pass; see §3. |
| Calculations reproducible | Pass; 2,048/180 and 4,320/2,048 shown with units. |
| Edge cases and counterarguments addressed | Pass; see §20. |
| Source provenance exact | Pass; source-path/line evidence is in the annex. |
| External standards primary | Pass; RFC/W3C sources listed below. |
| Bounded scope expansion | Pass; metadata, resource, deletion, formal, and local-secret boundaries included. |

# 22. Final disposition

Protocol v6 should remain labelled:

```text
experimental / cryptographic preview / no real secrets
```

The repository should not advance to public network exposure or production content before F6-01 through F6-08 are resolved and dynamically verified.

The most important architectural decision is not another validation branch. It is eliminating the duplicate semantic truth split between encrypted child bodies and public transition certificates. Once that is repaired, the next priority is making the Grant acceptance identity cryptographically coherent and independent of attribution mode.

# 23. Provenance

## Repository evidence

- Fubix source tree at commit `bbf81a10e1c752717d5395e0b9c546e23adffbd2`.
- Workspace version `0.6.0`, Rust edition 2024, declared `rust-version = 1.90`.
- Workspace declared license: `AGPL-3.0-or-later`.
- Exact source excerpts and verification output: `xyy-v6-static-evidence.md`.

## Standards and primary specifications

- RFC 9180, *Hybrid Public Key Encryption (HPKE)*, DOI `10.17487/RFC9180`. Relevant point: Base mode provides no remote-party authentication; authenticated identity must come from another binding.
- RFC 8032, *Edwards-Curve Digital Signature Algorithm (EdDSA)*, DOI `10.17487/RFC8032`.
- RFC 8949, *Concise Binary Object Representation (CBOR)*, STD 94, DOI `10.17487/RFC8949`; deterministic encoding requirements are relevant to signed canonical structures.
- RFC 9162, *Certificate Transparency Version 2.0*, DOI `10.17487/RFC9162`; relevant as the append-only Merkle consistency model used for witness reasoning.
- RFC 9458, *Oblivious HTTP*, DOI `10.17487/RFC9458`; relevant to separating client network identity from request content under relay/gateway assumptions.
- RFC 9106, *Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications*, DOI `10.17487/RFC9106`.
- W3C, *Web Cryptography Level 2*, 22 April 2025; relevant to same-origin trust, key persistence, non-extractability limits, and hostile-script access to cryptographic operations.

No external source code was incorporated into the review probes. The probe scripts are independent minimal models written for this review and use only the Python standard library.
