# Fubix Protocol v8 — Adversarial Protocol and Implementation Security Review

**Reviewed artifact:** `xcy.zip`  
**Archive SHA-256:** `8bfddd7bcf52a743bc9137b976465c74c972160a722be0fd3b090b5e9a4405db`  
**Declared package/protocol:** `0.8.0` / protocol `8`  
**Review date:** 2026-08-31  
**Disposition:** **Reject for production deployment or real secrets; retain as experimental cryptographic preview.**

---

## 1. Executive determination

Protocol v8 is a material, non-cosmetic improvement over v7. The implementation now carries one authoritative child epoch and selection lineage through the normal server path; repair and rotation quarantine prior-lineage permits transactionally; every Head mutation has an immutable operation-authorized proof; the capability pins a genesis key; current authority graphs are envelope-validated; delete is inventory-driven; and the release verifier snapshots one immutable manifest and asset tree.

The previous stale-child epoch-substitution and stale-repair-permit attacks appear closed against the honest store path.

Two load-bearing guarantees still fail under the project’s declared malicious-server adversary:

1. **Historical policy transitions are not independently proven to clean clients.** A `HeadAuthorization` carries the full predecessor authority vector but only a hash commitment to the successor policy. The shared verifier checks only a coarse “grants cell changed and policy epoch advanced” shape for Delegate/Revoke. The honest store applies much stronger policy-delta and Grant-envelope rules, but those rules are absent from the immutable proof replayed by clean clients. A malicious service cooperating with one legitimate `DELEGATE` holder can temporarily replace the root authority, execute controller-only transitions under the substituted key, restore the valid final policy, and leave a chain that the shipped clean verifier accepts.

2. **Checkpoint and witness comparison is generation-based rather than ancestry-based.** Any validly signed alternate fork with a generation greater than the retained checkpoint is accepted without proving that the new authorization chain contains the exact checkpointed manifest. A writer valid before an observed revocation can create a longer alternate fork that omits that revocation and later history. The append-only witness proves that both commitments were logged; it does not prove that one Head descends from the other.

A third release blocker is a deterministic liveness mismatch: the honest store can accept 2,049 immutable Head-authorization proofs while every clean client rejects authorization walks longer than 2,048. This is reachable within all modeled Drop, Grant, and history-object limits and does not require malformed cryptography or a malicious server.

No plaintext recovery, key extraction, Ed25519 forgery, XChaCha20-Poly1305 forgery, hash collision, or nonce-reuse defect was established in v8. The critical findings concern **authorization integrity, rollback/fork integrity, and Drop-wide availability**.

---

## 2. Severity table

| ID | Severity | Finding | Minimum attacker | Principal consequence |
|---|---|---|---|---|
| **F8-01** | **Critical** | Historical successor-policy state is committed but not proven; root/policy substitution can be laundered beneath a valid final policy | Malicious server plus one live scoped key with `DELEGATE` | Controller-only operations, revocation/policy manipulation, or root takeover can be accepted by clean clients without any signature forgery |
| **F8-02** | **Critical** | Higher-generation Heads are not required to descend from retained local/device/witness checkpoints | Malicious server plus a key valid at the chosen fork point | Observed history and revocations can be removed by a longer alternate valid fork; rollback-safe repair can anchor the fork |
| **F8-03** | **High** | Store quotas permit more authorization proofs than clean clients will traverse | Ordinary authorized users; honest server | A fully valid non-expired Drop becomes permanently unavailable to clean clients after proof 2,049 |
| **F8-04** | **High/Medium** | Python, TLA+, and ProVerif models encode stronger assumptions than the implementation | Assurance-scope defect | Successful formal runs do not cover F8-01, F8-02, or F8-03 |
| **F8-05** | **Medium** | The supplied v8 tree is not bound to an immutable v8 source revision | Release/build operator or compromised build process | Source-revision claims and independent reproduction cannot be established from this bundle |
| **F8-06** | **Low** | The source archive includes `.git`, generated databases, `__pycache__`, and historical review material | Packaging/process defect | Increased leakage surface and ambiguous review/build provenance |

---

## 3. Scope and method

### 3.1 Reviewed surfaces

The review traced:

- capability and genesis-authority pinning;
- `HeadManifest`, `AuthorizationIntent`, and `HeadAuthorization` construction and verification;
- current and historical `ServerAuthority` validation;
- Delegate/Revoke policy transitions;
- authorization-chain replay;
- local Shelf checkpoints, refresh, repair anchors, and witness receipts;
- child permits, selection lineage, epoch binding, and repair quarantine;
- storage/resource counters and client traversal bounds;
- formal Python, TLA+, and ProVerif models;
- release staging and trusted-release verification;
- archive structure, JavaScript/Python/shell syntax, and checked-in WebAssembly structure.

### 3.2 Independently executed

- ZIP CRC, duplicate-name, path-traversal, and symlink checks;
- JavaScript syntax over the extracted tree;
- Python byte-compilation;
- shell syntax checks;
- checked-in WebAssembly magic/version/import/export inspection;
- supplied v8 finite Python model and checked-output comparison;
- all six supplied release-verification regressions;
- three independent executable adversarial models;
- Git whitespace-diff check.

### 3.3 Not independently executable

The environment did not contain Rust/Cargo, TLC, ProVerif, Tamarin, or `wasm-tools`. Consequently, this review did not independently execute:

- the claimed Rust test suite;
- Clippy, Rustdoc, Miri, sanitizers, or fuzz targets;
- RustSec or `cargo deny`;
- source reproduction of the checked-in WASM or native executables;
- the supplied TLA+ or ProVerif runs;
- Chromium end-to-end behavior;
- hosted CI and two-runner reproducibility jobs.

The source contains **483** static `#[test]`/`#[tokio::test]` attributes. The documentation’s claim of 486 executed tests may include doctests or generated targets; it remains unverified rather than disproved.

---

# 4. F8-01 — Historical policy laundering and root substitution

## 4.1 Finding

`HeadAuthorization` contains:

```text
intent
exact predecessor manifest
exact successor manifest
complete predecessor authority vector
signature
```

It does **not** contain the exact successor authority vector or a typed, independently verifiable Delegate/Revoke state transition.

Relevant source:

- `crates/fubix-proto/src/objects/authorization.rs:343–356`
- `crates/fubix-proto/src/objects/authorization.rs:359–369`
- `crates/fubix-proto/src/objects/authorization.rs:398–455`

The shared verifier establishes:

- both manifest signatures;
- exact predecessor and successor manifest linkage;
- predecessor authority-vector hash;
- operation-specific Head-cell shape;
- predecessor-side authorizer rights, time, and ancestry;
- the authorizer signature over the proof.

For policy-changing operations, however, `manifest_delta_valid()` establishes only:

```text
Delegate:
    grants state changed
    policy_epoch += 1
    revocation_epoch unchanged

Revoke:
    grants state changed
    policy_epoch += 1
    revocation_epoch += 1
```

It does not establish the legal policy delta. See `authorization.rs:532–553`.

The predecessor-authority verifier is also intentionally weaker than the honest store’s full policy verifier. For the root Grant it accepts only:

```rust
if grant == ROOT_GRANT_ID {
    return authority.parent_grant_hash.is_none();
}
```

See `authorization.rs:667–726`, especially `690–692`. It does not require the root key to equal the capability-pinned genesis key, nor does it enforce root rights, depth, validity, envelope, Persona, or immutable-root fields.

## 4.2 Stronger honest-store rules are not carried into the proof

The honest store applies materially stronger rules:

- complete current policy well-formedness, including root shape and child depth;
- exact one-authority addition for Delegate;
- preservation of every existing authority;
- exact parent, rights attenuation, time attenuation, and depth;
- exact one-target revocation with all other fields unchanged;
- descendant relationship between revoker and target.

Relevant source:

- `crates/fubix-store/src/engine.rs:1254–1329` — `authorities_well_formed()`;
- `engine.rs:1331–1361` — `delegated_authorities()`;
- `engine.rs:1390–1428` — `revoked_authorities()`;
- `engine.rs:1680–1711` — operation-specific use by `transition_allowed()`.

This protects an honest service. It does not protect a clean client from a malicious service, because the clean client receives no proof of those exact successor-policy facts.

## 4.3 Clean-client replay gap

`Drop::verify_authorization_chain()` walks immutable authorization objects backward and verifies each object, but carries only the predecessor manifest from one iteration to the next:

- `crates/fubix-client/src/drop.rs:2363–2412`.

It does not retain an “expected successor authority vector,” validate the exact Delegate/Revoke delta, or validate historical Grant envelopes.

`fetch_head()` fully validates only the **current** authority vector and current Grant envelopes:

- `drop.rs:2635–2706`.

A malformed temporary policy can therefore disappear before the final Head and never undergo full validation.

## 4.4 Attack trace: temporary root substitution

Assume valid policy state `P0`:

```text
real root R: CONTROLLER
scoped delegate D: DELEGATE + EXPIRY
```

`D` and the malicious service perform:

1. **Generation 2 — malformed Delegate transition**
   - predecessor policy: valid `P0`;
   - signer: `D`, legitimately possessing `DELEGATE`;
   - successor commitment: malformed `P1` in which the root Grant ID now names attacker key `K_FAKE_ROOT` with controller rights;
   - the proof contains `P0`, not exact `P1` or a legal delta.

2. **Generation 3 — controller-only operation**
   - predecessor vector supplied in the proof: `P1`;
   - `authority_valid()` accepts `K_FAKE_ROOT` as root because `parent_grant_hash == None`;
   - fake root signs `Witness`, `Repair`, `HistoricalImport`, `Rotate`, or another controller-only operation.

3. **Generation 4 — restore the valid policy**
   - fake root signs another Delegate-shaped policy mutation;
   - successor commitment returns to `P0`;
   - no exact policy delta is checked.

4. **Generation 5 — ordinary valid final transition**
   - `D` signs an Expiry transition under valid `P0`;
   - the current policy is fully valid and contains no fake root.

A clean client:

- validates current `P0` and its Grant envelopes;
- verifies each historical proof’s predecessor vector;
- reaches the genuine capability-pinned generation-one root;
- accepts the fake-root controller operation in the middle.

No key is forged. Every signature verifies under a key controlled by the attackers. The failure is that the proof commits to a successor policy hash without proving what legal policy state produced that hash.

The same primitive can introduce a fabricated direct-root controller child instead of replacing the root. Root replacement is the stronger form because it can make the current or historical policy’s controlling root attacker-selected.

## 4.5 Impact

Depending on the chosen operation and whether the malicious policy is later restored, this supports:

- controller-only repair or historical import;
- unauthorized rotation or witness state;
- revocation bypass or authority-graph substitution;
- temporary or persistent root takeover;
- a final apparently valid policy that conceals the unauthorized historical operation;
- false compliance with the documented claim that every historical operation was authorized at its exact predecessor.

The project’s stated malicious-server property is therefore false:

```text
CleanClientAccepts(history)
    does not imply
EveryTransitionWasAuthorizedByALegalPolicyTransition(history)
```

## 4.6 Executable reproduction

Artifact:

- `fubix-v8-policy-laundering-model.py`
- `fubix-v8-policy-laundering-model-output.txt`

Observed result:

```text
proof 1 accepted by v8 clean verifier: True
proof 2 accepted by v8 clean verifier: True
proof 3 accepted by v8 clean verifier: True
proof 4 accepted by v8 clean verifier: True
final current policy fully valid: True
controller-only historical operation accepted: True
historical pinned-root replacement chain accepted: True
fake root remains in final current policy: False
```

## 4.7 Required repair

The honest-store policy validator and the clean-client historical validator must operate over the same canonical transition object.

A minimally sufficient design is an immutable `PolicyTransitionEvidence`:

```text
PolicyTransitionEvidence {
    protocol_version,
    Drop scope,
    predecessor_manifest,
    successor_manifest,
    predecessor_policy_state_ref,
    successor_policy_state_ref,
    operation,
    authorizer_Grant,
    authorizer_API_key,
    required_right,
    declared_time,

    Delegate {
        exact_added_authority,
        immutable_Grant_envelope_ref,
        one_time_Invitation_commitment
    }

    Revoke {
        exact_target_Grant,
        exact_revocation_subtree_or_rule
    }

    signature
}
```

The exact policy vectors may be stored in immutable `PolicyState` objects rather than duplicated in every authorization object. The following invariants are mandatory:

1. `hash(predecessor_policy_state) == predecessor_manifest.authority_commitment`.
2. `hash(successor_policy_state) == successor_manifest.authority_commitment`.
3. A non-policy operation requires byte-identical predecessor and successor policy states.
4. Delegate adds exactly one fully verified countersigned Grant and changes nothing else.
5. Revoke changes exactly the permitted target/subtree and changes nothing else.
6. Every non-root authority’s immutable Grant evidence is verifiable at the historical state in which it appears.
7. The root Grant ID, public key, rights, validity, depth, and immutable fields equal the capability-pinned genesis root in **every** policy state.
8. While replaying backward, the verifier carries the exact expected successor policy state into the next proof; a hash alone is insufficient.
9. The same shared protocol function is called by the honest store and the clean client.
10. Tests must include temporary malformed policies that are restored before the final Head.

Protocol v9 should be incompatible with v8 because already distributed v8 proof objects do not contain the missing successor-policy evidence.

---

# 5. F8-02 — Higher-generation alternate forks bypass checkpoints

## 5.1 Finding

`Shelf::verify_checkpoint()` enforces:

- immutable absolute maximum expiry equality;
- rejection of a lower generation;
- exact manifest and Grant-state equality at the same generation;
- witness-log consistency with previously pinned witness tree heads.

For a higher generation, it does **not** require the served authorization chain to contain the exact checkpointed manifest:

- `crates/fubix-client/src/shelf.rs:297–347`.

Thus:

```text
served_generation > checkpoint_generation
```

is treated as forward progress even when the served Head is on an alternate fork.

## 5.2 The authorization-chain verifier does not receive checkpoints

`Drop::open_checked()` performs the numeric checkpoint comparison before history loading:

- `crates/fubix-client/src/drop.rs:413–451`.

`load_history()` later invokes authorization-chain verification, but `verify_authorization_chain()` has no checkpoint parameter and no ancestry requirement:

- `drop.rs:2363–2412`.

`refresh()` has the same defect: it rejects a lower generation and same-generation substitution, but accepts any higher-generation Head before replacing local state:

- `drop.rs:455–480`.

## 5.3 Attack trace: fork past an observed revocation

Assume the device observed branch A through generation 10:

```text
A1 → A2 → A3 → A4 → A5 → A6 → ... → A10
```

A writer key was valid at A5 and was revoked at A6. The local device retains checkpoint `(10, digest(A10))`.

A malicious service and that writer produce a different validly signed branch from A5:

```text
A1 → A2 → A3 → A4 → A5 → B6 → ... → B11
```

Branch B omits the A6 revocation and all A6–A10 history. It advances one generation beyond the local checkpoint.

The shipped checks produce:

```text
B11.generation = 11 > 10       => numeric checkpoint passes
B11 chain reaches pinned A1    => authorization-chain replay passes
B11 does not contain A10       => never checked
```

The service has converted an observed revocation and later history into a valid longer fork. This is not a signature replay or a lower-generation rollback.

## 5.4 Witnesses do not provide Head ancestry

A `WitnessCheckpoint` proves inclusion of the pair:

```text
(manifest_generation, manifest_digest)
```

and consistency of the global append-only witness tree:

- `crates/fubix-proto/src/objects/head.rs:502–575`.

The witness leaf does not contain a predecessor manifest or an enforceable Drop lineage. An append-only witness may honestly include both A10 and B11. Tree consistency proves that entries were not removed from the witness log; it does not prove that B11 descends from A10.

`Shelf::verify_checkpoint()` validates that the current witness tree extends the previous tree head, then accepts. It never ties the application authorization chain to the checkpointed Head.

## 5.5 Repair inherits the same defect

`Drop::repair_evidence()` calls `Shelf::verify_checkpoint()` for local, trusted-device, and witnessed checkpoints:

- `drop.rs:901–944`.

`RepairEvidence::validate()` requires only that each checkpoint generation be at or below the served generation:

- `crates/fubix-proto/src/objects/transition.rs:58–85`.

It does not prove that the served predecessor descends from those exact checkpoint manifests. A controller can therefore sign an “anchored” repair from the higher alternate fork and convert the fork into a new controller-authorized cutover.

## 5.6 Impact

The defect enables:

- removal of already observed history;
- bypass of an already observed Grant revocation;
- reactivation of a key valid only before the fork point;
- substitution of policy, expiry, visibility, witness, or content history after the fork point;
- rollback-safe repair that legitimizes the alternate fork;
- false confidence from a consistent global witness log.

The implemented property is:

```text
new_generation >= old_generation
```

The required property is:

```text
old_manifest is an ancestor of new_manifest
```

Generation monotonicity is necessary but not sufficient.

## 5.7 Executable reproduction

Artifacts:

- `fubix-v8-checkpoint-fork-model.py`
- `fubix-v8-checkpoint-fork-model-output.txt`

Observed result:

```text
v8 checkpoint comparison accepts: True
alternate chain valid to pinned genesis: True
alternate chain contains checkpointed manifest: False
history after the fork point silently excluded: ['A6', 'A7', 'A8', 'A9', 'A10']
revocation on observed branch bypassed by alternate fork: True
corrected ancestry-aware verifier accepts: False
```

## 5.8 Required repair

The authorization-chain walk already visits every predecessor manifest. It must accept required checkpoint anchors and enforce exact ancestry:

```text
for every trusted checkpoint C:
    locate generation C.generation in the served chain
    require manifest.commitment == C.manifest_digest
    require policy commitment == C.grant_state_hash
```

Required integration points:

1. `open_checked()` passes the retained checkpoint to `verify_authorization_chain()`.
2. `refresh()` treats the currently open manifest as a mandatory ancestor of any higher-generation result.
3. repair validates every local/device/witness checkpoint as an exact ancestor before producing a repair signature.
4. `RepairEvidence::validate()` includes an authenticated ancestry result, not only generation inequalities.
5. a conflicting set of exact checkpoints is reported as a fork; it must not be silently sorted into one numeric floor.
6. witness consistency remains supplemental. It cannot replace application-chain ancestry.
7. an unanchored or ancestry-unprovable state must remain classified as destructive recovery.

Because the client currently walks to genesis, the direct correction is simple and linear in the existing proof count. If later optimization is required, authenticated skip links, a Merkle mountain range, or a per-Drop append-only accumulator may reduce retrieval while preserving exact ancestor proofs.

A witness that independently enforces one Drop lineage would need a stable opaque per-Drop witness identifier and predecessor commitment. That leaks within-Drop linkage to the witness. The current privacy-preserving global transparency log should therefore not be represented as a fork-prevention service.

---

# 6. F8-03 — Authorization-chain liveness mismatch

## 6.1 Finding

The clean client uses:

```text
MAX_TRAVERSAL = MAX_HISTORY_OBJECTS = 2,048
```

for authorization-chain replay:

- `crates/fubix-client/src/drop.rs:66–71`;
- `drop.rs:2380–2382`;
- `crates/fubix-proto/src/objects/transition.rs:19–25`.

The store independently allows:

```text
4,096 immutable children per Drop
512 immutable children per Grant
2,048 Revision/Visibility history objects
```

- `crates/fubix-store/src/engine.rs:433–448`.

Only Revision and Visibility children consume the history counter:

- `engine.rs:2370–2371`.

Every Head mutation persists one `HeadAuthorization`, but those proofs are ordinary immutable children, not history objects. Delegate additionally persists one Grant envelope.

## 6.2 Honest accepted construction

A valid root installs four valid direct delegates. Each installation consumes:

```text
1 GrantEnvelope
1 HeadAuthorization
```

Totals after four Delegates:

```text
Drop children = 8
Head authorization proofs = 4
```

The root and four delegates then perform 2,045 valid Expiry transitions, distributed round-robin. Each consumes one HeadAuthorization and no Revision/Visibility history object.

Final totals:

```text
authorities                     = 5
Drop immutable children         = 2,053 / 4,096
history objects                 = 0 / 2,048
authorization proofs            = 2,049
root per-Grant children         = 417 / 512
each delegate per-Grant children= 409 / 512
```

Every modeled store object-count quota passes. The Head-authorization objects are small enough that the byte ceilings are not the constraining limit for this construction. The clean client rejects when `seen.len() > 2,048`.

No malformed object, malicious server, invalid signature, race, or abandoned permit is required.

## 6.3 Reachability

Over the maximum 180-day lifetime:

\[
\frac{2049}{180}=11.38\ \text{Head transitions per day}
\]

or approximately one transition every:

\[
\frac{180\times24}{2049}=2.11\ \mathrm{h}.
\]

Across five authorized participants, this is not a cryptographically extreme rate.

A separate usability ceiling follows from the 512-object per-Grant limit. A normal semantic edit generally consumes:

```text
Revision + HeadTransition + HeadAuthorization = 3 immutable objects
```

so one Grant has a theoretical upper bound of:

\[
\left\lfloor\frac{512}{3}\right\rfloor=170
\]

semantic edits before attachments, Grant envelopes, witness operations, and abandoned children are counted. Across 180 days that is:

\[
170/180=0.944\ \text{edits per day}.
\]

This may be an intentional abuse-control limit, but it is materially lower than the product’s collaboration model implies and should be explicit.

## 6.4 Executable reproduction

Artifacts:

- `fubix-v8-authorization-chain-liveness-model.py`
- `fubix-v8-authorization-chain-liveness-model-output.txt`

## 6.5 Required repair

At minimum, split protocol limits:

```text
MAX_SEMANTIC_HISTORY_OBJECTS = 2,048
MAX_AUTHORIZATION_PROOFS     = 4,096  // or lower server-enforced value
MAX_DROP_CHILD_OBJECTS       = 4,096
```

Then enforce the same authorization-proof bound transactionally in the store and client.

A more scalable design should add authenticated authorization checkpoints or an append-only policy/authorization accumulator. Any compaction mechanism must preserve:

- capability-pinned genesis root;
- every legal policy transition or an independently verifiable accumulator commitment;
- exact checkpoint ancestry;
- revocation and validity evidence;
- witness anchors;
- resistance to controller-signed proof erasure.

Do not solve the issue by merely increasing the client loop to an unbounded value. Server and client resource limits must be derived from one protocol-level accounting model.

---

# 7. F8-04 — Formal-model correspondence gaps

## 7.1 Executable Python model

`formal/fubix-v8-executable-model.py` hard-codes:

```text
historical_policy == current_policy
```

in both server and clean-client predicates:

- lines `40–55` and `58–71`.

Its operation set contains only Edit, Repair, and Rotate. It does not model Delegate or Revoke policy evolution, exact policy vectors, root replacement, temporary malformed policies, or restoration of a valid final policy.

The model’s `witness_current` field is Boolean. It does not model manifest identities, branches, or ancestor relationships. It therefore cannot represent a higher-generation alternate fork whose witness tree is append-only consistent.

The assertion that “server accepted with pinned genesis implies clean client accepted” is true only because the model assumes the historical policy equality and witness/repair properties that fail in code.

## 7.2 TLA+ model

`formal/FubixV8.tla` similarly:

- requires `candidate.historicalPolicy = head.policy` and `candidate.currentPolicy = head.policy` in `ServerPredicate`;
- does not define Delegate/Revoke policy evolution;
- represents `highestCheckpoint` as a generation integer rather than `(generation, manifest commitment)`;
- defines repair-floor safety numerically.

It cannot express two distinct manifests at one generation or two valid forks sharing a prefix.

## 7.3 ProVerif model

`formal/fubix-v8-auth.pv` verifies each predecessor manifest and Grant evidence directly under the private `pinnedGenesisKey`:

- lines `42–52`.

The implementation instead accepts a chain of delegated signers and mutable authority vectors. The model proves correspondence for a materially stronger and simpler authorization construction, not the implemented historical delegation/policy protocol.

## 7.4 Required formal scope

Protocol v9 models must include:

- multi-step mutable authority vectors;
- Delegate and Revoke as first-class state transitions;
- exact predecessor and successor policy states;
- root replacement and malformed Grant-envelope candidates;
- temporary invalid policies later restored to a valid final state;
- delegated signers with attenuated rights and revoked/expired ancestors;
- branch graphs with manifest identity, not only generation;
- local/device/witness checkpoints as exact manifest commitments;
- witness logs containing both branches;
- authorization-proof and object-quota liveness bounds;
- malicious-server selection of all stored proof objects;
- a clean-client acceptance correspondence test over the implementation’s actual proof format.

A useful core invariant is:

```text
CleanClientAccepts(current Head, proof chain, capability, checkpoints)
    =>
    every policy transition is legal,
    every operation is authorized at its exact predecessor,
    the root is capability-pinned in every policy state,
    and every retained checkpoint is an ancestor of the current Head.
```

---

# 8. F8-05 — Source and release provenance boundary

The archive’s Git repository reports:

```text
HEAD = bbf81a10e1c752717d5395e0b9c546e23adffbd2
commit = feat: implement protocol v6
working-tree changes = 114 paths
```

Protocol-v7 and protocol-v8 changes are therefore not represented by an immutable Git revision in the supplied workspace.

The release staging script requires `FUBIX_SOURCE_REVISION` from the environment, and the manifest writer records the string without proving that the build tree corresponds to it:

- `scripts/stage-release.sh:15–16`;
- `scripts/write-release-manifest.py:42–73`.

This is normal for a low-level manifest writer when an external trusted build attestation supplies the binding. The supplied archive, however, does not provide that immutable v8 source identity. Its checked-in WASM cannot be tied to a committed v8 source tree from this bundle alone.

The trusted-release verifier itself is materially improved: it snapshots one manifest and all assets beneath no-follow file descriptors before validating signatures and assets. The v5 mixed-manifest TOCTOU issue appears closed.

Required release gate:

1. commit protocol v8/v9 source and review artifacts to an immutable revision;
2. build from a clean checkout of that exact revision;
3. make the attestation bind repository URL, commit digest, tree digest, toolchain, workflow identity, and release-manifest digest;
4. publish independent matching rebuild evidence;
5. distribute release and witness trust roots outside the application origin;
6. reject a release whose claimed source revision is not attested by the signer/build provenance.

---

# 9. F8-06 — Archive hygiene

The source bundle contains:

- the entire `.git` directory;
- 114 dirty/untracked paths relative to the v6 commit;
- `docs/__pycache__`;
- eight generated `fubix-data/shard-*.redb` files;
- historical review reports and executable proof-of-concept models.

The eight database files are byte-identical in this archive, which is consistent with generated empty schema stores, but their semantic contents were not independently decoded.

This is not a protocol vulnerability. It is a packaging control failure because future archives can accidentally include:

- real encrypted object stores;
- operator paths or configuration;
- reflog/commit metadata;
- cached bytecode;
- unreviewed generated artifacts;
- a source state different from the claimed release revision.

Produce source releases from an allowlisted clean export rather than zipping a working directory.

---

# 10. Prior-v7 remediation status

| v7 finding | v8 status | Determination |
|---|---|---|
| F7-01 — stale child selected under new epoch | **Closed in normal store path** | Authoritative public child semantics, permit, transition, header, current epoch, and lineage are cross-checked |
| F7-02 — historical transition authority laundering | **Partially repaired; still open in a stronger policy-transition form** | Operation-authorized proof exists, but successor policy legality/root invariants are not proven to clean clients |
| F7-03 — repair fails to invalidate outstanding permits | **Closed against honest transactional store** | Repair/rotation advances lineage and quarantines prior-lineage permits transactionally |
| F7-04 — repair can legitimize rollback | **Still open** | Anchors are compared by generation, not exact manifest ancestry |
| F7-05 — release/witness trust roots | **Implementation improved; deployment gate remains** | Release snapshot verifier is strong, but no independent roots/operators ship and source revision is not immutable in this bundle |
| F7-06 — formal models omit attacks | **Still open** | Models assume policy equality and numeric checkpoint floors; ProVerif models direct genesis signatures rather than delegated historical policy |

---

# 11. Confirmed improvements to retain

The following mechanisms are substantive and should survive the next incompatible revision:

- fresh random XChaCha20-Poly1305 nonces;
- protocol-v8 hard domain/version separation;
- public authenticated `ChildSemantic` as the single child topology/epoch/lineage authority;
- exact header/semantic epoch equality;
- signed aggregate Head manifests with exact predecessor links;
- operation-specific `HeadAuthorization` signatures;
- exact semantic child, transition, authorization, and Grant-envelope permits;
- current-Head authorization and expiry checks for child creation;
- typed request-bound idempotency;
- transactional repair/rotation lineage advancement and permit quarantine;
- inventory-driven whole-Drop deletion and cross-shard fencing;
- complete current authority/Grant-envelope verification;
- immutable countersigned Grant evidence and one-time Invitation controls in the honest path;
- fixed-cost server-selected admission parameters;
- bounded local keyfile reads, no-follow path handling, atomic replacement, and zeroizing wrappers;
- deterministic release manifest snapshot and multi-key verification;
- explicit disclosure of browser-origin trust, direct-network metadata, clear control-anchor linkage, and absence of independent operators;
- complete-or-error Shelf recovery;
- valid JavaScript syntax and structurally narrow checked-in WebAssembly import surface.

---

# 12. Assumption Register

| ID | Assumption | Dependent result | Stress test / falsification probe |
|---|---|---|---|
| A8-01 | A malicious storage service may return arbitrary stored objects but cannot forge participant signatures or AEAD tags. | F8-01 and F8-02 | Implement a test store that bypasses `transition_allowed()` but serves cryptographically valid attacker-generated objects. |
| A8-02 | At least one non-root delegate legitimately possesses `DELEGATE` in F8-01. | Root/policy laundering trace | Create a real countersigned attenuated Grant containing `DELEGATE` and execute the temporary policy/root replacement through a malicious test server. |
| A8-03 | A Delegate can construct and encrypt the Head cells needed for operations its capability advertises. | F8-01 exploitability | Exercise the public client API with a real delegate capability; if it cannot update policy, the advertised delegation feature itself is non-functional. |
| A8-04 | No collision is found in the canonical authority-set hash. | Policy-state identification | Replace model labels with canonical encoded Rust values and verify distinct policies have distinct ordinary digests; no collision attack is required. |
| A8-05 | The local checkpoint at A10 is authentic and retained. | F8-02 | Open A10, save Shelf, fork from A5 in a malicious store, then serve B11 to `open_checked()` and `refresh()`. |
| A8-06 | A key valid at the fork point can sign the alternate branch with monotonically ordered declared times. | Revocation-bypass trace | Revoke a delegate on branch A after A5; retain its private key and produce branch B with signed times inside the fork policy’s validity interval. |
| A8-07 | The witness is append-only but does not enforce per-Drop single-head ancestry. | Witness insufficiency in F8-02 | Append both A10 and B11 to one valid witness log and generate consistency/inclusion proofs for B11 relative to A10’s prior tree head. |
| A8-08 | Five-authority HeadAuthorization objects remain below byte ceilings. | F8-03 | Serialize actual proofs and confirm root use `<64 MiB`, total use `<256 MiB`; the per-object threshold is approximately 128–160 KiB, far above the expected proof size. |
| A8-09 | Expiry can move between at least two legal future values before absolute maximum expiry. | F8-03 construction | Alternate two permitted expiry values in a server integration test for 2,045 sequential operations. |
| A8-10 | The checked-in WASM corresponds to source only if reproducibly rebuilt. | Release assurance boundary | Build twice from a clean immutable v8 revision and compare all bytes and manifest hashes. |
| A8-11 | Generated redb files contain no user data. | Archive-hygiene severity | Decode or inspect the database schema and inventory; fail release packaging if any live or tombstoned object exists. |
| A8-12 | Rust tests may reveal implementation details but cannot repair a protocol proof that omits successor policy or checkpoint ancestry. | Critical finding independence from unexecuted tests | Add integration regressions matching the supplied attack traces; expected current result is clean-client acceptance. |

---

# 13. Threat-model result

| Adversary | v8 result |
|---|---|
| Passive database thief | Content confidentiality remains materially protected under endpoint/key assumptions. |
| Honest server, ordinary writer | Epoch/lineage integrity is stronger; F8-03 still permits an honest-state liveness failure. |
| Malicious server without participant keys | Can deny service and fork availability, but the critical policy-laundering trace additionally needs a legitimately controlled policy-changing key. |
| Malicious server plus `DELEGATE` holder | Can exploit F8-01 to introduce or replace root/controller authority and hide the malformed policy beneath a valid final state. |
| Malicious server plus key valid at an earlier state | Can exploit F8-02 to serve a longer alternate fork omitting observed history/revocation. |
| Malicious browser origin | Still outside browser-profile protection; can exfiltrate keys/plaintext by changing client code. |
| Global traffic observer | Not addressed without Tor/OHTTP/mixing; no contrary claim is made. |
| Malicious recipient | Can retain plaintext and capabilities; revocation remains future-only. |

---

# 14. Required protocol-v9 sequence

1. **Define immutable canonical policy-state objects.**
2. **Define typed Delegate/Revoke transition evidence containing exact predecessor and successor policy states.**
3. **Move one policy-transition verifier into `fubix-proto` and use it unchanged in store and clients.**
4. **Pin the root key and root invariant in every historical policy state.**
5. **Require historical Grant-envelope evidence for every non-root authority.**
6. **Carry exact expected policy state through authorization-chain replay.**
7. **Make retained checkpoints mandatory exact ancestors of higher Heads.**
8. **Apply the same ancestry rule to refresh, trusted-device anchors, witnessed anchors, and repair.**
9. **Separate semantic-history and authorization-proof resource bounds and enforce both on server and client.**
10. **Extend Python/TLA+/ProVerif models to mutable policies and explicit fork graphs.**
11. **Commit the protocol revision to an immutable source revision and rebuild artifacts from a clean checkout.**
12. **Add binary integration regressions for policy laundering, root substitution, higher-generation fork bypass, witnessed dual forks, and proof-chain exhaustion.**

Required correspondence properties:

```text
HonestServerAccepts(transition)
    => EveryCompliantCleanClientAccepts(transition)
```

```text
CleanClientAccepts(history)
    => Every operation was authorized by a legal policy state
       at its exact predecessor
```

```text
CleanClientAccepts(new_head, checkpoint)
    => checkpoint.manifest is an ancestor of new_head.manifest
```

```text
StoreAcceptsReachableDrop(state)
    => CleanClientCanVerifyReachableDrop(state)
```

V8 does not satisfy the last three properties.

---

# 15. Bounded scope expansion

| Impact | Opportunity / risk | Determination |
|---|---|---|
| **High** | Policy snapshots can become large and leak full within-Drop authority evolution | Already within the accepted clear-policy metadata boundary; use immutable canonical snapshots and typed deltas to avoid repetition |
| **High** | Root-key rotation conflicts with immutable capability pinning | Keep the root authorization key immutable in v9, or define an explicit quorum/root-transition protocol and capability migration; silent replacement is prohibited |
| **High** | A global transparency witness is not a per-Drop consistency service | Preserve terminology: “logged/witnessed” is not “descendant/fork-free” |
| **Medium** | Authorization proof compaction can become a new history-erasure primitive | Use append-only accumulators and checkpoint ancestry, not controller-selected truncation |
| **Medium** | Per-Grant 512-object limit may be too low for ordinary collaboration | Specify user-visible quota semantics and reserve sufficient edit capacity; distinguish abuse identity from audit identity |
| **Medium** | Current proof time is participant-asserted | Backdating remains possible on unseen forks; only exact retained/witnessed ancestry constrains it |
| **Low** | Source archives include operational state | Use clean allowlisted source exports and reproducible release tarballs |

---

# 16. Self-red-team and Quality Gates

## QG1 — Normative content

Pass. The report states technical disposition and security properties without ethical judgment.

## QG2 — Assumptions and falsification

Pass. Preconditions and executable falsification probes are explicit in the Assumption Register.

## QG3 — Requirement coverage

Pass for the reviewed delta. The assessment covers the four v7 blockers, proof-carrying authorization, repair anchors, formal models, liveness limits, release provenance, and residual deployment trust.

## QG4 — Calculations and units

Pass. Object-count and 180-day rate calculations are reproducible and dimensionally explicit.

## QG5 — Contradictions and edge cases

Pass after resolution of these distinctions:

- honest-store policy validation is not malicious-server clean-client proof;
- witness append-only consistency is not application Head ancestry;
- generation monotonicity is not fork monotonicity;
- current policy validity is not historical policy-transition validity;
- a static Rust test count is not an executed test result;
- release-manifest source metadata is not itself source provenance.

## QG6 — Provenance

Pass within the available evidence boundary. Every load-bearing claim is tied to local source locations or executable artifacts. No external code or unverifiable external factual claim is incorporated.

## QG7 — Bounded scope

Pass. Additional high-impact design risks are isolated without expanding into unrelated cryptographic redesign.

## Self-red-team challenges

### Challenge: “The honest store already rejects malformed policy transitions.”

Correct but insufficient. F8-01 is explicitly against the declared malicious-server adversary. Clean clients must verify the same policy legality independently; they currently cannot.

### Challenge: “Every proof includes both policy commitments.”

A commitment proves equality to an unknown value, not legal derivation of that value. Without exact successor state or a verifiable typed delta, an arbitrary policy can be committed.

### Challenge: “The chain reaches the pinned genesis key.”

Both attacks preserve the genuine generation-one root. F8-01 substitutes policy after genesis and later restores it. F8-02 creates a different branch from a shared valid prefix. Genesis reachability does not establish unique lineage or legal intermediate policy transitions.

### Challenge: “The witness prevents forks.”

The witness proves global append-only inclusion. It can include both branches. The current leaf has no predecessor relation, and the client never requires the new Head chain to contain the checkpointed manifest.

### Challenge: “2,049 transitions are unrealistic.”

The protocol advertises a 180-day collaborative object with 4,096 immutable-child capacity. The constructed rate is one Head transition every 2.11 h across five authorities and is permitted by every modeled count limit. If the intended operational limit is lower, the server must enforce and document it consistently with the client.

### Challenge: “Unexecuted Rust tests may already reject the attacks.”

A test cannot make omitted successor-policy evidence or omitted checkpoint ancestry available to the verifier. The source-level data model and call graph are sufficient to establish the proof gap. Binary integration tests remain required to confirm exploitability in the full implementation.

---

# 17. Final disposition

Protocol v8 should remain labelled:

```text
experimental / cryptographic preview / no real secrets
```

The next revision must be wire- and proof-incompatible because v8 authorization objects lack the successor-policy evidence needed for independent verification.

The strongest positive result is that the implementation has moved past primitive cryptographic misuse and broad unauthenticated state mutation. The remaining critical defects are now precise protocol-composition failures:

- **a hash of a successor policy is not a proof of a legal successor policy;**
- **a greater generation is not a proof of descent from a retained checkpoint.**

Those two corrections are required before the project’s stated malicious-server integrity and rollback-resistance claims can hold.

---

# 18. Provenance

## Reviewed local sources

- `crates/fubix-proto/src/objects/authorization.rs`
- `crates/fubix-proto/src/objects/transition.rs`
- `crates/fubix-proto/src/objects/head.rs`
- `crates/fubix-client/src/drop.rs`
- `crates/fubix-client/src/shelf.rs`
- `crates/fubix-store/src/engine.rs`
- `formal/fubix-v8-executable-model.py`
- `formal/FubixV8.tla`
- `formal/fubix-v8-auth.pv`
- `scripts/stage-release.sh`
- `scripts/write-release-manifest.py`
- `scripts/verify-release.py`
- `scripts/verify-trusted-release.py`
- `README.md`
- `docs/PROTOCOL-v8.md`
- `docs/IMPLEMENTATION.md`
- `docs/FUBIX-v8-SECURITY-DISPOSITION.md`

## Independent executable artifacts

- `fubix-v8-policy-laundering-model.py`
- `fubix-v8-checkpoint-fork-model.py`
- `fubix-v8-authorization-chain-liveness-model.py`
- `fubix-v8-verification-command-output.txt`

No external source code was incorporated into the review artifacts. The executable models use only the Python standard library and are original review evidence.
