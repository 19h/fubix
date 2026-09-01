# Fubix protocol v7 security transition contract

Protocol v7 is a hard cutover from v6. Wire code points, endpoints, capability
links, encrypted envelopes, domain labels, local state, and populated store
schemas are versioned independently of earlier data. There is no implicit
migration or downgrade path.

This contract records the security-relevant behavior implemented by this
workspace. It should be read with the
[`v6 adversarial review`](fubix-v6-security-review.md) and the
[`v7 disposition`](FUBIX-v7-SECURITY-DISPOSITION.md).

## 1. Authoritative child semantics

Revision and Visibility objects carry one public, authenticated semantic
envelope in `ObjectHeader.child_context`. It binds:

- protocol version, object kind, key epoch, Drop scope, Head manifest and Head
  generation;
- authorizing Grant identifier and commitment;
- Revision identifier plus a bounded canonical parent set, or Visibility event
  identifier, target, and predecessor.

The `CHILD_SEMANTIC` v7 domain produces the logical digest selected by a Head
transition. The transition separately commits to the complete canonical sealed
object. Encrypted Revision and Visibility representations omit independent
copies of topology and reconstruct those fields from the public envelope on
open. Dedicated seal/open functions reject any mismatch.

The service can therefore validate transition topology without decrypting
content. For every non-Repair revision, the public parents must exactly equal
the Head tips observed when its child permit was issued; a Visibility
predecessor must likewise equal the observed visibility tip. A malicious editor
therefore cannot name a nonexistent parent or choose one topology for
authorization and another for clean readers.

## 2. Publication and transition reservations

Publishing a semantic child is a durable two-phase operation:

1. authorize and reserve exact child bytes against the live Head;
2. persist and confirm that child on its locator shard;
3. reserve at most one transition nonce for that semantic child;
4. persist the exact `HeadTransition` certificate;
5. compare-and-swap the Head and atomically consume both permits.

The certificate binds prior and next heads, prior and next visibility tips,
child semantics, complete child ciphertext, predecessor manifest/generation,
prior transition, Grant, epoch, and nonce. Reservations expire after ten
minutes if abandoned. Because child persistence and Head-shard confirmation
cross shards, an expired unconfirmed child remains in a durable outbox and
authoritative inventory until the target shard has buried it or installed an
anchor-specific expiry fence. Such a fence can coexist with a different Drop's
object at the same adversarially selected locator, so cleanup never deletes the
foreign object or wedges the original Drop. A transition reservation is also
released on cancellation, successful CAS, Purge of its child, or Drop deletion.

## 3. Controller repair

`HeadRepair` is a distinct `CONTROLLER` operation. It publishes a parentless
full snapshot under the current epoch, selects only that snapshot, clears the
visibility tip, and replaces any rotation cutover with a `Quarantined` floor.
The repair certificate retains the prior tips and transition reference, but
readers stop semantic-chain verification at the repair boundary.

Repair is visible in the signed Head manifest and cannot be exercised by an
Editor or Reader. It is recovery/compaction, not proof that quarantined history
was valid and not remote erasure of the prior ciphertext.

`Drop::open_for_repair` authenticates the current Head, complete public Grant
evidence, and controller authority without traversing the selected history. It
returns a restricted handle exposing only that Head and a consuming repair
operation, so damaged history is never presented as an ordinary opened Drop.

## 4. Grant evidence and Invitation use

An Invitation is a signed public object containing its identifier, API key,
HPKE key, requested rights, expiry, and public note. A Grant offer embeds that
complete Invitation and is signed by the grantor's current scoped API key.

Acceptance binds the exact offer hash, Invitation hash, fresh pairwise API key,
optional Audit Persona, and acceptance time. It requires signatures from both:

- the original Invitation API key; and
- the fresh scoped API key derived after Drop scope and offer hash are known.

The Invitation, scoped API, and optional Persona proofs use separate signature
domains. Audit Content additionally requires the Persona proof; other modes
forbid a Persona in Grant acceptance. Issue and acceptance times cannot be in
the verifier's future, Invitations are bounded to the protocol maximum lifetime
from offer issuance, and installation requires a still-live Invitation. All
paths also verify Grant validity windows and exact parent attenuation.

The store maintains a global, expiry-bounded Invitation claim. The same
Invitation/Grant/Drop retry is idempotent; another Grant or Drop is rejected.
Consequently, repeated public authority material cannot silently become a
cross-Drop identity during the Invitation lifetime.

## 5. Attribution and observable metadata

The modes describe content evidence only:

| Mode | Content evidence | What the service still sees |
|---|---|---|
| Audit Content | Transferable per-Drop Persona signature | Scoped Grant/API publisher, topology, timing, source metadata |
| Group Content Ambiguous | Shared read-key-holder tag; any holder can forge it | Scoped Grant/API publisher, topology, timing, source metadata |
| Content Unattributed | No content authorship attestation | Scoped Grant/API publisher, topology, timing, source metadata |

No mode promises within-Drop unlinkability from the storage service. Direct
network use also exposes source and timing. Achieving stronger anonymity needs
an additional anonymous authorization and relay design not supplied here.

## 6. Resource invariants

The Head shard maintains transactional committed, pending, per-Drop, and
per-Grant counters plus an authoritative child inventory. Current ceilings are:

| Resource | Ceiling |
|---|---:|
| committed Revision/Visibility history | 2,048 objects |
| all immutable children per Drop | 4,096 objects |
| immutable ciphertext per Drop | 256 MiB |
| immutable children per Grant | 512 objects |
| immutable ciphertext per Grant | 64 MiB |
| outstanding reservations per Grant | 8 objects |
| delegated controller object reserve | 64 objects |
| delegated controller byte reserve | 8 MiB |
| delegated controller history reserve | 64 objects |

Only a successful semantic Head CAS converts pending history into committed
history. Expired abandoned permits release their quota counters, but their
inventory records are retained until a cross-shard fence is durable. A
controller repair resets committed history accounting to its replacement
snapshot.

These are local Drop/Grant invariants, not global operator capacity management,
fair admission, or a promise of public-service abuse resistance.

## 7. Purge and deletion

Ordinary Purge uses caller-signed bounded target manifests. Whole-Drop Delete
does not trust client traversal: the client sends an empty final trigger, the
Head shard freezes new creates, enumerates the complete anchor-child inventory,
invalidates pending permits and transition reservations, tombstone-fences their
locators against in-flight cross-shard creates, and internally removes every
persisted child class across shards. Finalization requires zero live/pending
object and byte counters and an empty inventory before burying the Head and
retaining its tombstone.

This is honest active-store deletion. It does not prove removal from replicas,
backups, logs, recipient devices, screenshots, or prior database snapshots. The
wire response also does not yet carry a separately signed exact count/status
receipt.

## 8. Local Recovery-Key files

Native keyfile reads are capped at 4 KiB and reject symlink final components,
non-regular files, and unsafe Unix modes. Sensitive passphrase/plaintext buffers
and parsed CLI secret arguments use zeroizing wrappers. Writes create a missing
direct parent as mode 0700 or reject an unsafe existing parent without changing
its permissions, then create a mode-0600 same-directory temporary file without
following symlinks, fsync it, rename atomically, and fsync the directory.

Ancestor ownership is a deployment trust assumption; a process already
compromised with the user's authority remains out of scope.

## 9. Formal correspondence and assurance

`formal/fubix-v7-executable-model.py` covers independent private/public semantic
claims, repair, abandoned reservations, quotas/reserves, dual Grant acceptance,
Invitation time gates and reuse, observed-Head semantic binding, crash-safe
expiry fencing, all attribution modes, and inventory deletion. Its checked-in
output is compared exactly.

`formal/FubixV7.tla` checks the corresponding finite transition system. The
checked configuration completed locally with 339,584,091 generated states,
48,639,900 distinct states, depth 33, and no invariant violation.
`formal/fubix-v7-auth.pv` binds normal child authorization to the observed Head
and expresses Invitation, grantor-offer, scoped-API, and deletion
correspondence goals, but ProVerif was unavailable locally. Independent
executions and retained tool versions/logs remain release requirements.

## 10. Assurance boundary

Passing repository tests and local models is not an independent audit. Public
or sensitive deployment additionally requires independent protocol review,
reproducible artifact evidence, offline trust-root custody, independent witness
operators, reviewed TLS/logging/backup retention, global storage/egress control,
and an explicit source-address privacy design.
