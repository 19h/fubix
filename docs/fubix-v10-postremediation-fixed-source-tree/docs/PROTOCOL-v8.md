# Fubix protocol v8 security transition contract

Protocol v8 is a hard cutover from v7. Wire code points, endpoints, capability
links, encrypted envelopes, cryptographic domains, local state, release
manifests, and populated store schemas are incompatible. There is no automatic
migration or downgrade path. Old plaintext may enter v8 only as a fresh,
controller-authorized historical-import snapshot.

This contract records the security-relevant behavior implemented in this
workspace. It should be read with the
[`v7 adversarial review`](fubix-v7-security-review.md) and the
[`v8 disposition`](FUBIX-v8-SECURITY-DISPOSITION.md).

## 1. One child epoch and one selection lineage

`ChildSemantic` is the authoritative authenticated representation of a
Revision or Visibility child's key epoch, selection lineage, identifier, and
topology. The enclosing object header must repeat the same key epoch, and
canonical decoding rejects a disagreement. The private body carries the
lineage so decryption can cross-check the public semantics; it does not supply
an independently selectable epoch.

Before an honest store advances a Head, it requires exact equality among the
persisted semantic child, child permit, transition certificate, current signed
Head manifest, and control-anchor state. Ordinary publication requires the
current key epoch and selection lineage. Rotation advances both the key epoch
and lineage by one. Repair preserves the key epoch and advances the lineage by
one.

This closes the server/client split in which a pre-rotation ciphertext could be
selected under a post-rotation transition label.

## 2. Proof-carrying Head authorization

Every post-genesis Head mutation stores an immutable `HeadAuthorization` before
the successor Head can be committed. Its signed intent and completed proof bind:

- exact signed predecessor and successor manifests and generations;
- operation, required right, Drop scope, request nonce, and declared time;
- complete canonical authority policy at the predecessor, plus predecessor and
  successor policy commitments;
- authorizing Grant, API public key, validity, revocation state, ancestry, and
  attenuation;
- content epoch, selection lineage, policy epoch, and revocation epoch before
  and after the mutation;
- the exact semantic transition when the operation changes history; and
- the previous authorization proof.

The operation-authorized API key signs the complete proof. The successor
manifest references a stable commitment to its authorization intent, avoiding
a manifest/proof hash cycle while still signing the exact completed successor.
The store loads and verifies that proof and atomically consumes its permit
during Head CAS. It also enforces an operation-specific manifest-cell delta, so
a valid operation cannot carry an unrelated sibling-cell substitution.

Every capability carries an immutable `genesis_authority` public-key pin. Read
attenuation preserves it, and Grant delivery transports it inside the
HPKE-sealed material covered by the signed and countersigned offer. Clean
clients replay the authorization chain independently from the latest signed
Head to a generation-one manifest signed by that exact key and naming the root
Grant. Merely reaching an internally valid genesis is insufficient: a writer
who knows the locator and current content keys could otherwise cooperate with a
malicious service to replace the entire Drop with a self-consistent authority
root of its own.

This walk does not stop at Repair or Historical Import, even though
semantic-history traversal does. Declared authorization times must be
nondecreasing and no later than the client's session clock. A malicious service
therefore cannot place an editor-signed state over an unsigned or
underprivileged controller operation, or substitute the chain's trust root.

`policy_epoch` advances on Delegate and Revoke. `revocation_epoch` advances on
Revoke. Other operations must preserve both. These counters are committed in
the clear signed manifest and encrypted Head state and are checked at every
authorization proof.

This proves authorization at the signed declared transition time. It does not
turn a client wall clock into a trusted timestamp: distinguishing two otherwise
valid signed forks, including a deliberately backdated fork, still requires a
retained or independently witnessed checkpoint.

## 3. Rotation and repair are permit barriers

Child permits, child inventory entries, transition reservations, child
semantics, transitions, Head state, and signed Head manifests all carry the
selection lineage. The same transaction that commits Rotation or Repair walks
the authoritative inventory and quarantines every unconsumed prior-lineage
permit. It releases reservation and pending-accounting state while retaining
already persisted ciphertext for explicit purge or offline recovery.

A quarantined pending or persisted child cannot fund an ordinary Head
transition. Old ciphertext is never relabelled into the current lineage.

## 4. Anchored repair and destructive recovery

Rollback-safe repair requires `RepairAnchors` containing the repairing device's
highest local checkpoint and a checkpoint with independently signed witness
tree heads. Additional trusted-device checkpoints are bounded, sorted, and
deduplicated; the caller is responsible for authenticating their exchange.
Every checkpoint is verified against the served signed Head before any repair
signature is produced, including witness inclusion and append-only consistency
where witness state is present.

`RepairEvidence`, signed through both the semantic transition and Head
authorization, records separately:

- the local checkpoint;
- checkpoints from other trusted devices;
- the independently witnessed checkpoint;
- the exact served predecessor and generation;
- the exact quarantined generation interval; and
- the quarantined semantic-transition tip.

`Drop::open_for_repair` refuses missing, higher, inconsistent, or forked anchor
state and returns a restricted handle that cannot expose unverified history.
When independent anchors do not exist, the separate
`open_for_unanchored_destructive_recovery` and
`repair_unanchored_destructive` APIs make the absence of rollback assurance
explicit. One controller signature is not represented as threshold approval.

## 5. Historical import

The only path that carries quarantined information forward is
`HeadHistoricalImport`, a controller-only operation. It accepts plaintext,
creates a fresh parentless full snapshot under the current epoch and lineage,
clears visibility, installs a new quarantined verification floor, and signs an
exact Historical Import authorization and semantic transition. It cannot
revive an old permit or ciphertext.

## 6. Grant, resource, deletion, and recovery invariants

The v7 improvements retained by v8 remain load-bearing:

- complete countersigned Invitation/Grant evidence, pairwise scoped API keys,
  bounded validity, ancestry attenuation, and one-use Invitation claims;
- mode-neutral API authorization separated from optional content attribution;
- bounded pending and committed child accounting, controller reserves,
  expiring permits, and one active transition reservation per semantic child;
- authoritative inventory-driven whole-Drop deletion with cross-shard fences;
- bounded, fail-closed Recovery-Key file handling; and
- one centrally registered, purpose-specific v8 cryptographic domain per use.

Deletion proves removal only from the honest active store. No signed exact
deletion receipt, replica or backup-erasure proof, or recipient-copy erasure is
implemented.

## 7. Observable metadata and trust boundaries

The service does not receive content or locator keys, but it does see the clear
control anchor, exact within-Drop child membership, public transition graph,
current selection count and digests, scoped Grant/API publisher, authority
ancestry, object sizes, coarse times, and rotation, repair, revocation, and
deletion events. Protocol v8 claims plaintext confidentiality and fresh-key
cross-Drop unlinkability; it does not claim within-Drop object unlinkability,
transport-source anonymity, or access-pattern privacy.

Audit Content provides a Persona signature. Group Content Ambiguous provides a
tag forgeable by any read-key holder. Content Unattributed provides no content
authorship evidence. In every mode, the service still observes the scoped API
publisher.

The browser profile trusts the served origin on every load. The native release
profile becomes meaningful only after an independently distributed threshold
policy verifies the complete release manifest and monotonic version state.
Two rebuild jobs under one CI administration are reproducibility evidence, not
independent operators or trust roots. Witness rollback claims likewise require
separately operated and pinned witnesses.

## 8. Formal and verification correspondence

`formal/fubix-v8-executable-model.py` independently varies child and transition
epochs, permit/current lineages, operation/signer rights, predecessor presence,
historical/current policy, policy and revocation epochs, witness state, and
genesis-pin agreement. It checks both decisive implications from the v7 review
and rejects a self-consistent substituted genesis over 147,456 candidates.

`formal/FubixV8.tla` models permit issuance, rotation, repair invalidation,
authorization state, and checkpoint reconciliation. Its checksum-pinned TLC
configuration completed locally with 61,524,957 generated states, 27,766
distinct states, depth 10, and no invariant violation.
`formal/fubix-v8-auth.pv` expresses proof-carrying authorization
correspondences, with its private `pinnedGenesisKey` representing the authority
distributed in the capability before server state is trusted. Checksum-pinned
ProVerif 2.05 proves both supplied queries; the exact result lines are checked
into `fubix-v8-proverif-output.txt`.

These bounded models and repository tests are regression evidence. They are
not an independent audit or proof that an artifact deployed by an operator was
built from this source.

## 9. Remaining deployment gates

Public or sensitive deployment still requires an independent protocol and
implementation audit, independently published matching rebuilds and offline
release-key custody, independent witness operation and pin distribution,
reviewed TLS/logging/backup/retention policy, global storage and egress
controls, and an explicit source-address privacy design.
