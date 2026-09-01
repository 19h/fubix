# Fubix protocol v5 security transition contract

Protocol v5 is an incompatible hard cutover from v4. A v4 link, object,
request, cryptographic domain, endpoint, local state file, or populated store is
not interpreted as v5. There is no automatic ciphertext migration. A store
shard must contain the v5 schema marker; an unmarked populated shard fails to
open.

## 1. Canonical aggregate Head

Every accepted Head has one canonical Ed25519-signed `HeadManifest`. It binds
the version/suite, Drop scope, generation, exact predecessor manifest, transition
nonce and kind, commitments to all eight ciphertext cells, epoch and lifetime,
witness anchor, and the exact authorizing Grant ID/API key. Each cell also has a
secret-key AEAD binding to that aggregate manifest.

Ordinary transitions replace the generation cell plus exactly one semantic
cell. Rotation is the deliberate exception: `EpochCutover` replaces generation,
revision selection, and epoch/cutover together in one compare-and-swap. The
store checks these exact ciphertext deltas without decrypting them. Readers
decrypt and validate the complete cutover relation.

## 2. Exact command/response idempotency

Every mutation computes a domain-separated 256-bit commitment over its complete
canonical external command, including locator, operation namespace, payload,
authority replacement, signed request and signature, child anchor, purge target
list and manifest, batch index, and finalizer bit. Only the server receipt clock
is excluded.

The shard stores:

```text
nonce claim       = nonce -> request commitment, expiry
phase outcome     = namespace || locator || nonce ->
                    namespace, locator, nonce, commitment, response, expiry
```

An unexpired equal claim may replay only the exact phase outcome. Any changed
command using that nonce receives the uniform unavailable response and cannot
replace the claim. A command on another shard performs fresh authorization; no
accepted result crosses shards. Root create, child authorization, child
persistence, compare-and-swap, and purge authorization have distinct phase
namespaces.

## 3. Immutable child authorization

A child `ChildContext` binds its Head anchor, Drop scope, current manifest and
generation, Grant ID, and Grant/Persona commitment. Authorization is linearized
on the Head shard and yields a durable, typed permit that additionally binds the
child kind, locator, exact ciphertext hash, requested expiry, right, timestamps,
and request commitment. It expires after at most five minutes and never after
the Head. Persistence accepts only the exact permit and uses a distinct
idempotency namespace, so “authorized” cannot be confused with “stored.”

The rights are `APPEND` for Revision/Attachment, `HIDE` for Visibility, and
`DELEGATE` for GrantEnvelope. Revocation is consulted in the same anchor-shard
transaction that creates the permit.

## 4. Authenticated epoch cutover

Rotation first writes a full snapshot Revision under epoch `e+1`, with every
current tip as a parent and the current Head manifest/generation as its child
context. Concurrent branches are deterministically merged without discarding a
version. The Head compare-and-swap then atomically:

- selects that one snapshot;
- advances to epoch `e+1`;
- records the equal snapshot/history-floor digests, exact previous tips,
  visibility floor and resolved visibility state, parent manifest/generation,
  new epoch, and `RootOnly` prior-history policy.

A scoped current-state reader verifies and includes the snapshot, requires every
selected path to reach it, and stops before its old parents. A full-root holder
continues through those parents. A copied read link therefore contains exactly
the current epoch key, not an accumulating list. Epochs are explicitly bounded
to 65,535; rotation compaction prevents the former 64-key capability limit from
being the lifetime bound.

The cutover snapshot may reveal authenticated hashes of prior hidden targets to
a current-state reader. It does not reveal their ciphertext plaintext without
the prior epoch keys.

## 5. Visibility attribution and rotation

Each Visibility body binds version, event ID, target, hide/restore and audience,
actor Persona, Grant ID, Drop scope, content epoch, Grant commitment, exact
parent Head manifest/generation, explicitly client-asserted time source, and the
previous Visibility event.

Opening requires exact `ChildContext` equality, per-object epoch verification,
the configured attribution mode, the retained Grant's exact Persona and stable
commitment, and `HIDE`. There is no rule equating historical event epochs to the
current Head epoch.

The event chain remains continuous across rotations. A current-state reader
starts from the manifest-authenticated resolved state and stops at the recorded
visibility floor. A full-root reader replays the complete chain using each
event's own key and verifies that replay at the floor equals the cutover state.

## 6. Durable purge and delete

Purge authorization records the exact operation, anchor, expected generation
and manifest, purge manifest, batch index/finalizer, target list, request
commitment, authorization time, completion state, and expiry. The facade uses
only this reloaded record for cross-shard removal. A Delete finalizer reloads the
exact durable final record and rechecks the current Head generation and sealed
manifest before burying the Head. Records remain through the nonce window so an
accepted retry reconstructs the same execution.

One chunk contains at most 256 targets; one operation contains at most 256
chunks and 65,536 total targets. Canonical ordering, full-set hashing, completed
chunk accounting, and anchor equality are mandatory. Delete and purge still
cannot retract copies already fetched or retained outside the service.

## 7. Explicit metadata leakage budget

The clear `control_anchor` intentionally lets the service group all immutable
children belonging to one Drop. Current selected revision digests/count,
coarse timestamps and size classes, and authority-parent/depth shape are also
visible. This design does not provide within-Drop unlinkability. Eliminating the
anchor while preserving current server-enforced revocation and destructive
authorization requires a different architecture (for example an external
private index/PIR design), not a documentation claim.

The service does not receive plaintext, decryption keys, or the secret mapping
from revision digests to storage locators. Direct deployments still see source
addresses and access timing.

## 8. Recovery shares

Recovery shares use encoding version 3. Each share has a random 128-bit split
identifier, threshold/total/index, a full 256-bit commitment to the Recovery
Key, and 32 Shamir values. It is rendered as three 89-character Bech32m lines.
The split identifier is repeated across the commitment and value lines; the
metadata line carries a 128-bit domain-separated envelope checksum over all
fields. This intentionally abandons the old single-token presentation rather
than truncating security values to fit Bech32's 90-character limit.

## 9. Admission

Anonymous admission is a stateless, object/body/time-bucket-bound BLAKE3
leading-zero CPU puzzle. It is not memory-hard. The client supplies only a
solution nonce; the server derives policy and challenge, bounds difficulty to 32
bits, and performs one fixed-size verification hash. Argon2id is used only for
local Recovery-Key passphrase wrapping.

`crates/fubix-proto/examples/admission-benchmark.rs` exercises the real solve and
verify functions. `docs/fubix-v5-admission-benchmark-local.txt` records one
non-portable desktop run; it is not a substitute for browser, phone, GPU, ASIC,
or production-fleet measurement.

## 10. Witness and release trust

The UI distinguishes no witness, a local checkpoint, an application-operated
witness, one pinned independent witness, and a threshold of independently
operated pinned witnesses. It must report disagreement, withholding, or outage
as failure rather than silently weakening the state. The repository implements
proof, pin-rotation, quorum, and gossip checks but does not deploy independent
operators or distribute independent pins.

Release manifests cover all staged assets and reject extra/missing bytes,
protocol mismatch, and downgrade. `verify-trusted-release.py` additionally
requires at least two distinct operator identities under an out-of-band JSON
policy and distinct canonical public keys, verifies their offline Ed25519
signatures, invokes complete asset verification, rejects a different manifest
at the same version, and durably advances monotonic local state. CI reproducibility
does not itself create independent builders, key custody, or an update channel;
those remain publication/deployment gates.

## 11. Models and evidence

- `formal/fubix-v5-executable-model.py` covers every command field, nonce
  confusion, durable deletion, scoped/root cutover views, visibility binding,
  revocation, and malicious rollback; committed output is in
  `docs/fubix-v5-executable-model-output.txt`.
- `formal/FubixV5.tla` / `formal/FubixV5.cfg` model the corresponding finite
  state and invariants.
- `formal/fubix-v5-auth.pv` states exact-replay, delete-authorization, cutover,
  and Visibility Grant/Persona correspondence queries.

The Python model is locally executable and compared in CI. A checksum-pinned
local TLC run exhausts the finite config; its result and bounds are recorded in
`docs/fubix-v5-tlc-output.txt`. ProVerif has not been executed here. None of
these local results is presented as an independent audit; independent runners
must publish their tool versions, inputs, and logs before release assurance can
rely on them.
