# Protocol v10.1 source scan

Root: `/mnt/data/fubix_v10_1_submitted`

## Metadata

```json
{
  "root": "/mnt/data/fubix_v10_1_submitted",
  "file_count": 318,
  "rust_files": 76,
  "test_attrs": 508,
  "git_head": null,
  "git_status": null,
  "cargo_metadata_files": [
    "Cargo.toml",
    "crates/fubix-server/Cargo.toml",
    "crates/fubix-web/Cargo.toml",
    "crates/fubix-proto/Cargo.toml",
    "crates/fubix-cli/Cargo.toml",
    "crates/fubix-store/Cargo.toml",
    "crates/fubix-client/Cargo.toml"
  ]
}
```

## `README.md`

### purge

```text
    39: purge authority, but it does not provide within-Drop unlinkability. It also sees
```

### delete

```text
    28: | Deletion | Whole-Drop Delete freezes creates and uses the service's authoritative inventory—not a client traversal—to remove persisted and pending children before burying the Head. Exact signed request bytes survive crashes through the immutable lifetime; the active store returns a request-bound terminal receipt only after its tombstone and terminal record commit. The client retains that receipt as a rollback anchor. This is not a signed third-party proof about replicas, backups, or recipient 
    84: | `crates/fubix-store` | Sharded transactional redb store, current-anchor authorization, tombstones, repair, and collection. |
```

### journal

```text
    23: | Authorization | Every post-genesis Head mutation carries a persisted proof binding exact signed predecessor/successor manifests, both complete authority vectors, typed Grant/revocation evidence, the required right, semantic transition, and monotonic epochs. Store and client use one policy verifier and replay to the capability-pinned genesis key. |
```

### lock

```text
    31: | Browser client | Web Locks serializes participating tabs where available; an authoritative monotonic IndexedDB lease/fence protects every durable mutation in all cases, and acknowledgement waits for transaction completion. It still trusts the origin on every load. No browser setting in fubix removes that trust. |
```

### checkpoint

```text
    27: | Rollback | Every retained checkpoint must match the exact manifest and policy at its generation in the served authorization ancestry; a merely newer alternate fork fails. Rollback-safe repair requires local and independently witnessed ancestors before signing, and readers recheck committed evidence. The no-anchor API is explicitly destructive recovery. |
    83: | `crates/fubix-client` | Drop operations, history validation, conflict reconciliation, Shelf, local checkpoints, and recovery. |
```

### freeze

```text
    28: | Deletion | Whole-Drop Delete freezes creates and uses the service's authoritative inventory—not a client traversal—to remove persisted and pending children before burying the Head. Exact signed request bytes survive crashes through the immutable lifetime; the active store returns a request-bound terminal receipt only after its tombstone and terminal record commit. The client retains that receipt as a rollback anchor. This is not a signed third-party proof about replicas, backups, or recipient 
```

## `scripts/verify-executable-model.sh`

### delete

```text
    25:     protocol_v10_delete_journal_model \
```

### journal

```text
    20:     formal/fubix_v10_false_rejection_journal_model.py \
    21:     docs/fubix-v10-false-rejection-journal-checked-output.txt
    25:     protocol_v10_delete_journal_model \
```

### checkpoint

```text
    26:     protocol_v10_descendant_anchor \
```

## `scripts/browser-test.mjs`

### delete

```text
    67:     waiting.delete(message.id);
   327: /* F10.1-03: a real Delete persists and retires its typed exact-request journal. */
   362: report.deletedShelfCount = await evaluate("document.getElementById('shelf-count').textContent");
   363: report.afterDeletePersistence = await evaluate(`
   428: if (report.deletedShelfCount !== "0") failures.push("the deleted Drop remains on the Shelf");
   429: if (!report.afterDeletePersistence?.shelf) failures.push("the terminal Shelf was not durable");
   430: if (report.afterDeletePersistence?.mutations !== null) {
   431:   failures.push("a Head mutation journal remains after Delete");
   433: if (report.afterDeletePersistence?.destructive !== null) {
   434:   failures.push("the completed Delete journal remains");
   436: if (report.afterDeletePersistence?.fence?.owner !== null) {
   437:   failures.push("the browser writer fence remained owned after Delete");
```

### journal

```text
   327: /* F10.1-03: a real Delete persists and retires its typed exact-request journal. */
   408: if (report.persistence.mutations !== null) failures.push("the completed mutation journal remains");
   409: if (report.persistence.destructive !== null) failures.push("an unexpected destructive journal exists");
   431:   failures.push("a Head mutation journal remains after Delete");
   434:   failures.push("the completed Delete journal remains");
```

### lock

```text
   207:       const fence = store.get('fubix.writer-fence.v10');
   212:         fence: fence.result ?? null,
   221: /* F10.1-04: exclusive writers serialize and a superseded fence cannot write. */
   244: report.malformedFenceRejected = await evaluate(`
   252:     const writeFence = (value) => new Promise((resolve, reject) => {
   254:       transaction.objectStore(storage.STORAGE_OBJECT_STORE).put(value, storage.STORAGE_FENCE);
   260:       const request = transaction.objectStore(storage.STORAGE_OBJECT_STORE).get(storage.STORAGE_FENCE);
   264:     await writeFence({ revision: 'corrupt', owner: null, expiresAt: 0 });
   271:       await writeFence(original);
   289:           storage.STORAGE_FENCE,
   298:         return String(error.message ?? error).includes('fenced out');
   373:       const fence = store.get('fubix.writer-fence.v10');
   378:         fence: fence.result ?? null,
   411:   !Number.isSafeInteger(report.persistence.fence?.revision) ||
   412:   report.persistence.fence.revision < 1 ||
   413:   report.persistence.fence.owner !== null
   415:   failures.push("the browser writer fence was not durably released");
   418: if (!report.malformedFenceRejected) failures.push("a malformed browser fence was not rejected");
   419: if (!report.staleWriterRejected) failures.push("a stale browser writer was not fenced out");
   436: if (report.afterDeletePersistence?.fence?.owner !== null) {
   437:   failures.push("the browser writer fence remained owned after Delete");
```

### batch

```text
    36: chrome.stderr.on("data", (chunk) => chromeErrors.push(String(chunk)));
```

## `scripts/build-web.sh`

### batch

```text
    49:         count, cursor = uleb(data, position)
    51:             length, cursor = uleb(data, cursor)
    52:             module = data[cursor : cursor + length].decode()
    53:             cursor += length
    54:             length, cursor = uleb(data, cursor)
    55:             name = data[cursor : cursor + length].decode()
    56:             cursor += length
    57:             kind = data[cursor]
    58:             cursor += 1
    60:                 _, cursor = uleb(data, cursor)
    62:                 cursor += 2
```

## `scripts/verify-trusted-release.py`

### delete

```text
   208:             mode="w", encoding="ascii", dir=state_path.parent, delete=False
```

### batch

```text
    21:     chunks: list[bytes] = []
    22:     while chunk := os.read(fd, 1024 * 1024):
    23:         chunks.append(chunk)
    24:     return b"".join(chunks)
```

## `docs/fubix-v8-checkpoint-fork-model-output.txt`

### checkpoint

```text
     1: protocol-v8 higher-generation checkpoint bypass model
     2: local checkpoint: generation 10, manifest A10
     4: v8 checkpoint comparison accepts: True
     6: alternate chain contains checkpointed manifest: False
     9: corrected ancestry-aware verifier accepts: False
```

## `docs/fubix-v10-state-regression-model.py`

### purge

```text
     2: """Small executable models for the v10 Shelf-record and purge regressions."""
    25: def old_purge_command(ciphertext_deleted: bool, head_journal_exists: bool) -> str:
    27:         return "purge-failed"
    28:     # Regression: purge unconditionally invoked Head completion.
    34: def fixed_purge_command(ciphertext_deleted: bool) -> str:
    35:     # Purge has its own authorization/idempotency path and does not finalize a
    37:     return "ok" if ciphertext_deleted else "purge-failed"
    49:     print("\npurge completion")
    50:     print("- old path:", old_purge_command(True, False))
    51:     print("- fixed path:", fixed_purge_command(True))
```

### delete

```text
    25: def old_purge_command(ciphertext_deleted: bool, head_journal_exists: bool) -> str:
    26:     if not ciphertext_deleted:
    34: def fixed_purge_command(ciphertext_deleted: bool) -> str:
    37:     return "ok" if ciphertext_deleted else "purge-failed"
```

### journal

```text
    25: def old_purge_command(ciphertext_deleted: bool, head_journal_exists: bool) -> str:
    29:     if not head_journal_exists:
    36:     # nonexistent Head-mutation journal.
```

### checkpoint

```text
     6: class Checkpoint:
    11: def old_record_authenticated(current: Checkpoint, incoming: Checkpoint) -> bool:
    16: def fixed_record_authenticated(current: Checkpoint, incoming: Checkpoint,
    17:                                ancestry_verified: bool) -> bool:
    22:     return ancestry_verified
    41:     a10 = Checkpoint(10, "A10")
    42:     a11 = Checkpoint(11, "A11")
    45:     print("- fixed record accepted after ancestry verification:",
```

### freeze

```text
     5: @dataclass(frozen=True)
```

## `docs/fubix-v10-2da-fixed-repo-tree.txt`

### purge

```text
   208: docs/fubix-v9-catalog-clock-purge-model-output.txt
   209: docs/fubix-v9-catalog-clock-purge-model.py
```

### delete

```text
   230: docs/security-review/reference/delete_reconciliation.rs
   256: formal/executable/protocol_v10_delete_journal_model.py
```

### journal

```text
     2: .github/workflows/fubix-v10-journal-model.yml
   116: docs/fubix-v10-false-rejection-journal-checked-output.txt
   117: docs/fubix-v10-false-rejection-journal-model-output.txt
   118: docs/fubix-v10-false-rejection-journal-model.py
   124: docs/fubix-v10-mutation-journal-model-output.txt
   125: docs/fubix-v10-mutation-journal-model.py
   130: docs/fubix-v10-postremediation-modified-files/.github/workflows/fubix-v10-journal-model.yml
   134: docs/fubix-v10-postremediation-modified-files/formal/fubix_v10_false_rejection_journal_model.py
   232: docs/security-review/reference/prepared_mutation_reconciliation.rs
   256: formal/executable/protocol_v10_delete_journal_model.py
   272: formal/fubix_v10_false_rejection_journal_model.py
```

### lock

```text
   231: docs/security-review/reference/fenced_local_transaction.rs
```

### checkpoint

```text
   198: docs/fubix-v8-checkpoint-fork-model-output.txt
   199: docs/fubix-v8-checkpoint-fork-model.py
   212: docs/fubix-v9-checkpoint-recovery-model-output.txt
   213: docs/fubix-v9-checkpoint-recovery-model.py
   257: formal/executable/protocol_v10_descendant_anchor.py
```

## `docs/FUBIX-v8-SECURITY-DISPOSITION.md`

### journal

```text
    25: | F7-02 — transition-authority laundering | **Resolved in code.** Every Head mutation has a persisted, consumed, operation-authorized `HeadAuthorization` binding exact signed predecessor/successor manifests, both policy commitments, the full predecessor ACL, required right, Grant/key/ancestry/validity/revocation, semantic transition, and monotonic epochs. Every capability and delegated delivery preserves the creator's genesis-authority pin; clients replay to that exact root independently of sema
    40: | Verifiable predecessor-manifest chain | Exact signed predecessor and successor in every linked authorization proof; clean-client replay to the capability-pinned genesis authority |
    52: | Genesis trust root | `Capability.genesis_authority` survives read attenuation and HPKE-protected countersigned Grant delivery; generation-one replay requires that exact signer and the root Grant |
```

### checkpoint

```text
    25: | F7-02 — transition-authority laundering | **Resolved in code.** Every Head mutation has a persisted, consumed, operation-authorized `HeadAuthorization` binding exact signed predecessor/successor manifests, both policy commitments, the full predecessor ACL, required right, Grant/key/ancestry/validity/revocation, semantic transition, and monotonic epochs. Every capability and delegated delivery preserves the creator's genesis-authority pin; clients replay to that exact root independently of sema
    27: | F7-04 — repair can legitimize rollback | **Resolved for the anchored API; explicitly classified otherwise.** Safe repair verifies local, authenticated trusted-device, and independently witnessed checkpoints against the served predecessor before signing and commits the exact evidence/range. A separate API is named unanchored destructive recovery. | `anchored_repair_rejects_a_withheld_newer_checkpoint_before_signing`; `RepairEvidence`; witness consistency verification |
    29: | F7-06 — formal models omit the attacks | **Model scope corrected; independent validation remains open.** The executable model independently varies every adversarial dimension listed by the review. TLA+ covers repair/permit races and checkpoint floors. ProVerif covers proof-carrying authorization correspondence. Python, bounded TLC, and checksum-pinned ProVerif 2.05 completed locally. | v8 Python/TLA+/ProVerif sources and checked outputs |
    41: | Historical rights/policy verification | Full canonical predecessor `ServerAuthority` set plus commitments, validity, revocation, ancestry, attenuation, required right, policy/revocation epochs |
    42: | Highest-known repair floor | `RepairAnchors` verification before safe repair signing; exact classified checkpoints in `RepairEvidence` |
    45: | Compiled regressions for four supplied exploits | Epoch substitution, authority laundering, repair permit invalidation, and withheld-checkpoint repair tests |
    55: | Validity, revocation, and ancestry | Full predecessor authority vector, time-window/revocation checks, parent commitment walk, and rights/time attenuation |
    59: | Witness floor | Retained checkpoint validation on ordinary open; local/device/witness reconciliation is mandatory on rollback-safe repair |
    63: checkpoint remains necessary to distinguish alternate valid signed forks or
    72:   epoch/lineage equality, repair invalidation, and checkpoint reconciliation.
```

### freeze

```text
    24: | F7-01 — stale-child epoch substitution | **Resolved in code.** `ChildSemantic` is the epoch authority; header decoding cross-checks it. Permits, persisted semantics, transition, current manifest, and control state must have the exact current epoch and lineage before CAS. Rotation advances both and atomically quarantines prior-lineage permits. | `v8_rejects_the_pre_v8_child_epoch_substitution_shape`; `honest_store_rejects_a_stale_child_after_epoch_rotation`; executable model |
    26: | F7-03 — repair is not a permit invalidation barrier | **Resolved in code.** Selection lineage exists in every required object and store record. Repair and rotation advance the lineage and quarantine every unconsumed prior-lineage permit and reservation in the same transaction as Head CAS. Persisted old children cannot be ordinarily selected. | `repair_atomically_quarantines_every_prior_lineage_permit`; historical-import integration test; TLA+ model |
    38: | Atomic pre-repair invalidation | `quarantine_prior_lineage_permits` executes inside Repair/Rotation Head transaction |
    43: | Explicit quarantine range/import | Signed interval and quarantined transition; controller-only fresh `HeadHistoricalImport` snapshot |
```

## `docs/PROTOCOL-v6.md`

### purge

```text
    94: ## 6. Exact command, child, purge, and lifetime semantics
    99: absolute lifetime. Purge/delete reload signed bounded operation records and
```

### delete

```text
    99: absolute lifetime. Purge/delete reload signed bounded operation records and
```

### journal

```text
    23: replayed permits, and certificates for merely authorized-but-unwritten children
    97: commitment. A replay returns only the exact phase result. Child authorization and
```

## `docs/fubix-v10-2da-relevant-source-context.md`

### purge

```text
    13:     39: purge authority, but it does not provide within-Drop unlinkability. It also sees
   352:   1894: ## 11. Source evidence: F6-08 incomplete purge/delete enumeration
   377:   1919: `purge_history` and `delete` use that incomplete list.
   383:   1925:   1199      pub async fn purge_history(&mut self) -> Result<()> {
   384:   1926:   1200          self.capability.require(Rights::PURGE)?;
   390:   1932:   1206              .purge(
   391:   1933:   1207                  Operation::Purge,
   419:   1958:   1232              .purge(
   444:   1982:    297      /// Purges or deletes objects.
   451:   1989:    304      pub async fn purge(&self, command: PurgeCommand) -> Result<Outcome> {
   456:   1994:    309          let authorization = primary.authorize_purge(command).await?;
   462:   2000:    315              context: "accepted purge without durable execution state",
   475:   2013:    328              Burial::Purged
   482:   2020:    335                  .purge_targets(execution.anchor, targets, execution.authorized_at, cause)
   486:   2024:    339                      "purge manifest contains a target not bound to its control anchor".into(),
   491:   2029:    344          if !execution.finalize && !primary.complete_purge_batch(execution.clone()).await? {
   493:   2031:    346                  "purge chunk could not be recorded as complete".into(),
   505:   2043:    358          if execution.finalize && !primary.finish_purge(execution).await? {
   507:   2045:    360                  "purge finalizer lost its durable authorization".into(),
   522:   2060:   2118  pub(crate) fn purge_targets(
   547:   2089:   2147  pub(crate) fn finalize_delete(txn: &WriteTransaction, execution: &PurgeExecution) -> Result<bool> {
   548:   2090:   2148      let authorization = load_purge_record(
   585: ## docs/fubix-v9-catalog-clock-purge-model.py
   590:      2: """Executable abstraction of v9 catalog epoch placement and purge-history liveness."""
   615:     39: def purge_case() -> None:
   619:     43:     # v9 purge_history deletes all history locators but not the Head.
   624:     48:     print("purge-history liveness model")
   625:     49:     print("Head remains after purge:", head_present)
   626:     50:     print("required history remains after purge:", required_history_present)
   633:     57:     purge_case()
   675:     89: already persisted ciphertext for explicit purge or offline recovery.
   702:    188:    796:     /// for audit and purge accounting.
   727:   2714:      6: (* the v4 model: exact command/response nonce binding, durable purge          *)
   743:   2730:     15:           nonceClaims, changedRejected, purgeAuthorizations, deletions,
   747:   2734:     19:           nonceClaims, changedRejected, purgeAuthorizations, deletions,
   753:   2740:     19:           nonceClaims, changedRejected, purgeAuthorizations, deletions,
   778:   2771:     52:   /\ purgeAuthorizations = {}
   793:   2786:     63:                     visibilityEvents, changedRejected, purgeAuthorizations,
   807:   2800:     72:                     visibilityEvents, nonceClaims, purgeAuthorizations,
   822:   2815:     87:                     nonceClaims, changedRejected, purgeAuthorizations,
   836:   2829:     95:                     changedRejected, purgeAuthorizations, deletions,
   861:   2856:    117:                     changedRejected, purgeAuthorizations, deletions,
   886:   2884:    148:                     changedRejected, purgeAuthorizations, deletions,
   889:   2887:    151: AuthorizePurge ==
   897:   2895:    153:       operation \in {"purge", "delete"}, final \in BOOLEAN:
   899:   2897:    155:     /\ purgeAuthorizations' = purgeAuthorizations \cup {
   913:   2911:    164:   \E authorization \in purgeAuthorizations:
   941:   2941:    186:                   purgeAuthorizations, deletions>>
   955:   2955:    194:                     purgeAuthorizations, deletions, localCheckpoint>>
   958:   2958:    197:         AppendVisibility \/ Rotate \/ AuthorizePurge \/ FinalizeDelete \/
   970:   2970:    209:   /\ IsFiniteSet(purgeAuthorizations)
   983:   2983:    219:     \E authorization \in purgeAuthorizations:
  1018:   3054:    268: (* One representative instance of each replay/purge class is enough for this *)
  1029:   3065:    273:   /\ Cardinality(purgeAuthorizations) <= 1
  1054:   3198:     57:            purge_digest: bitstring, purge_signature: bitstring));
  1055:   3199:     58:   let (=command(anchor, current_manifest, purge_digest, purge_manifest)) =
  1056:   3200:     59:       checksign(purge_signature, api) in
  1057:   3201:     60:   event PurgeAuthorized(anchor, purge_manifest, purge_digest, current_manifest);
  1058:   3202:     61:   out(durable, (anchor, purge_manifest, purge_digest, current_manifest));
  1060:   3204:     63:   in(durable, (=anchor, =purge_manifest, =purge_digest, =current_manifest));
  1061:   3205:     64:   event DeleteFinalized(anchor, purge_manifest, purge_digest, current_manifest);
  1071:   3215:    108:   event(DeleteFinalized(a, m, d, h)) ==> event(PurgeAuthorized(a, m, d, h)).
  1161:   3787:      6: (* the v4 model: exact command/response nonce binding, durable purge          *)
  1186:   3888:    148:                     changedRejected, purgeAuthorizations, deletions,
  1189:   3891:    151: AuthorizePurge ==
  1203:   3905:    209:   /\ IsFiniteSet(purgeAuthorizations)
  1228:   3961:    268: (* One representative instance of each replay/purge class is enough for this *)
  1234:   3967:     63:   in(durable, (=anchor, =purge_manifest, =purge_digest, =current_manifest));
  1235:   3968:     64:   event DeleteFinalized(anchor, purge_manifest, purge_digest, current_manifest);
  1248:   3981:     94:             sign(command(scope, current_manifest, purge_digest, purge_manifest),
  1618:   5917:     42: use crate::command::{CasCommand, CreateCommand, PurgeCommand};
  1620:   5919:     44:     self, AuthorizedPurge, ChildPermit, CollectReport, ConsistencyReport, InvitationClaim,
  1621:   5920:     45:     PurgeExecution,
  1635:   6034:     15:           nonceClaims, changedRejected, purgeAuthorizations, deletions,
  1639:   6038:     19:           nonceClaims, changedRejected, purgeAuthorizations, deletions,
  1648:   6047:     52:   /\ purgeAuthorizations = {}
  1663:   6062:     63:                     visibilityEvents, changedRejected, purgeAuthorizations,
  1677:   6076:     72:                     visibilityEvents, nonceClaims, purgeAuthorizations,
  1691:   6090:     87:                     nonceClaims, changedRejected, purgeAuthorizations,
  1705:   6104:     95:                     changedRejected, purgeAuthorizations, deletions,
  1719:   6118:    117:                     changedRejected, purgeAuthorizations, deletions,
  1733:   6132:    148:                     changedRejected, purgeAuthorizations, deletions,
  1736:   6135:    151: AuthorizePurge ==
  1738:   6137:    153:       operation \in {"purge", "delete"}, final \in BOOLEAN:
  1751:   6150:    164:   \E authorization \in purgeAuthorizations:
  1762:   6161:    177:                     purgeAuthorizations, localCheckpoint, servedGeneration,
  1779:   6178:    194:                     purgeAuthorizations, deletions, localCheckpoint>>
  1804:   6205:    268: (* One representative instance of each replay/purge class is enough for this *)
  1829:   6856:    155: pub const PURGE_TARGET_SET: &[u8] = b"fubix/purge-target-set-v7";
  1923:   7699:     10: //! drop        revisions, the DAG, visibility, merges, rotation, purge
  1948:   8278:      6: (* the v4 model: exact command/response nonce binding, durable purge          *)
  1962:   8292:     15:           nonceClaims, changedRejected, purgeAuthorizations, deletions,
  1966:   8296:     19:           nonceClaims, changedRejected, purgeAuthorizations, deletions,
  1976:   8306:     52:   /\ purgeAuthorizations = {}
  1990:   8320:     63:                     visibilityEvents, changedRejected, purgeAuthorizations,
  2004:   8334:     72:                     visibilityEvents, nonceClaims, purgeAuthorizations,
  2018:   8348:     87:                     nonceClaims, changedRejected, purgeAuthorizations,
  2032:   8362:     95:                     changedRejected, purgeAuthorizations, deletions,
  2046:   8376:    117:                     changedRejected, purgeAuthorizations, deletions,
  2060:   8390:    148:                     changedRejected, purgeAuthorizations, deletions,
  2063:   8393:    151: AuthorizePurge ==
  2065:   8395:    153:       operation \in {"purge", "delete"}, final \in BOOLEAN:
  2072:   8402:    153:       operation \in {"purge", "delete"}, final \in BOOLEAN:
  2074:   8404:    155:     /\ purgeAuthorizations' = purgeAuthorizations \cup {
  2089:   8419:    164:   \E authorization \in purgeAuthorizations:
  2102:   8432:    177:                     purgeAuthorizations, localCheckpoint, servedGeneration,
  2116:   8446:    186:                   purgeAuthorizations, deletions>>
  2130:   8460:    194:                     purgeAuthorizations, deletions, localCheckpoint>>
  2133:   8463:    197:         AppendVisibility \/ Rotate \/ AuthorizePurge \/ FinalizeDelete \/
  2144:   8474:    209:   /\ IsFiniteSet(purgeAuthorizations)
  2160:   8490:    219:     \E authorization \in purgeAuthorizations:
  2188:   8516:    273:   /\ Cardinality(purgeAuthorizations) <= 1
  2577:   8932:      1: (* Correspondence model for v5 nonce, purge, cutover, revision, and visibility binding. *)
  2602:   8960:     56:   in(net, (anchor: bitstring, purge_manifest: bitstring,
  2603:   8961:     57:            purge_digest: bitstring, purge_signature: bitstring));
  2604:   8962:     58:   let (=command(anchor, current_manifest, purge_digest, purge_manifest)) =
  2605:   8963:     59:       checksign(purge_signature, api) in
  2606:   8964:     60:   event PurgeAuthorized(anchor, purge_manifest, purge_digest, current_manifest);
  2607:   8965:     61:   out(durable, (anchor, purge_manifest, purge_digest, current_manifest));
  2613:   8971:     60:   event PurgeAuthorized(anchor, purge_manifest, purge_digest, current_manifest);
  2614:   8972:     61:   out(durable, (anchor, purge_manifest, purge_digest, current_manifest));
  2616:   8974:     63:   in(durable, (=anchor, =purge_manifest, =purge_digest, =current_manifest));
  2617:   8975:     64:   event DeleteFinalized(anchor, purge_manifest, purge_digest, current_manifest);
  2630:   8988:     91:   new purge_manifest: bitstring;
  2631:   8989:     92:   new purge_digest: bitstring;
  2632:   8990:     93:   out(net, (scope, purge_manifest, purge_digest,
  2633:   8991:     94:             sign(command(scope, current_manifest, purge_digest, purge_manifest),
  2644:   9002:    108:   event(DeleteFinalized(a, m, d, h)) ==> event(PurgeAuthorized(a, m, d, h)).
  2658:   9111:     14: //! * `hide` and `purge` are separate commands with different consequences, and
  2672:   9125:    155:     Purge {
  2673:   9126:    156:         /// A fubix link carrying purge authority.
  2700:   9153:    390:         Command::Purge { link, yes } => purge(&context, &link, yes).await,
  2714:   9167:    683:                  anyone with the key can still read it — `fubix purge` is the command that \
  2728:   9181:    744: async fn purge(context: &Context, link: &str, yes: bool) -> Result<()> {
  2742:   9195:    752:     drop.purge_history().await?;
  2809:   9265:     10: //! * hide and purge are visibly different actions with different consequences;
  2837:   9293:     10: //! drop        revisions, the DAG, visibility, merges, rotation, purge
  2865:   9321:     17: //! POST /v7/object/purge
  2904:   9363:     74: /// Largest number of locators one purge request may name.
  2905:   9364:     75: pub const MAX_PURGE_TARGETS: usize = 256;
  2906:   9365:     76: /// Largest number of chunks one purge operation may register.
  2907:   9366:     77: pub const MAX_PURGE_BATCHES: u32 = 256;
  2908:   9367:     78: /// Largest complete target set one purge operation may register.
  2909:   9368:     79: pub const MAX_PURGE_TOTAL_TARGETS: u32 = 65_536;
  2918:   9377:     89:     /// Purge ciphertext from active storage.
  2919:   9378:     90:     pub const PURGE: &str = "/v7/object/purge";
  2944:   9710:    838:     /// [`Drop::purge`] is the operation that removes ciphertext.
  2969:   9842:      1: //! Drop operations: the revision DAG, visibility, merges, rotation, and purge.
  3009:  10116:     47:     Operation, PurgeManifest, RejectionCode, ServerAuthority, SignedRequest, authority_set_hash,
  3010:  10117:     48:     body_hash, purge_target_set_hash,
  3015:  10122:     53:     CasCommand, CreateCommand, IdempotencyBinding, IdempotencyNamespace, PurgeCommand,
  3032:  10430:    247: fn manifest(targets: &[Locator]) -> PurgeManifest {
  3033:  10431:    248:     PurgeManifest {
  3035:  10433:    250:         target_set_hash: purge_target_set_hash(targets),
  3071:     94: ## 6. Exact command, child, purge, and lifetime semantics
  3076:     99: absolute lifetime. Purge/delete reload signed bounded operation records and
  3103:     73:     39 | purge authority, but it does not provide within-Drop unlinkability. It also sees
  3128:     96:     24 | | One semantic child cannot fund certificate spam | One transactional transition reservation exists per child and is released on success, cancellation, expiry, purge, quarantine, or deletion. | transition reservation and quarantine tests |
  3135:    103:     31 | | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
  3160:    333:    683 |                  anyone with the key can still read it — `fubix purge` is the command that \
  3185:    394:    744 | async fn purge(context: &Context, link: &str, yes: bool) -> Result<()> {
  3193:    402:    752 |     drop.purge_history().await?;
  3283:   1941:   1662 |     pub async fn purge(&mut self, revisions: &[Digest]) -> Result<()> {
  3284:   1942:   1663 |         self.capability.require(Rights::PURGE)?;
  3294:   1952:   1673 |             .purge(
  3295:   1953:   1674 |                 Operation::Purge,
  3312:   1970:   1691 |     pub async fn purge_history(&mut self) -> Result<()> {
  3313:   1971:   1692 |         self.capability.require(Rights::PURGE)?;
  3319:   1977:   1698 |             .purge(
  3320:   1978:   1699 |                 Operation::Purge,
  3347:   2002:   1723 |             .purge(
  3367:   2022:   1544 | /// §13.5: purge and delete are different operations with different consequences.
  3386:   2041:   1563 |     drop.purge_history().await.unwrap();
  3399:   2054:   1576 |             "a revision survived a purge"
  3437:   2158: ### `fubix-v9-catalog-clock-purge-model.py`
  3441:   2162: """Executable abstraction of v9 catalog epoch placement and purge-history liveness."""
  3466:   2199: def purge_case() -> None:
  3470:   2203:     # v9 purge_history deletes all history locators but not the Head.
  3475:   2208:     print("purge-history liveness model")
  3476:   2209:     print("Head remains after purge:", head_present)
  3477:   2210:     print("required history remains after purge:", required_history_present)
  3484:   2217:     purge_case()
  3496:   2229: purge-history liveness model
  3497:   2230: Head remains after purge: True
  3498:   2231: required history remains after purge: False
  3543:    160:     22 |     Admission, CasRequest, CreateRequest, FetchRequest, Operation, PurgeRequest, QuotaRequest,
  3545:    162:     24 |     MAX_PURGE_TARGETS, PurgeManifest, authority_set_hash, body_hash, endpoint, purge_body,
  3546:    163:     25 |     purge_target_set_hash,
  3570:    574:     85 |     /// Purge ciphertext from active storage.
  3571:    575:     86 |     pub const PURGE: &str = "/v3/object/purge";
  3596:    910:    837 |             .purge(
  3597:    911:    838 |                 Operation::Purge,
  3610:    924:    857 |             .purge(
  3611:    925:    858 |                 Operation::Purge,
  3624:    938:    878 |             .purge(
  3649:   1093:    244 |                 self.purge_chunk(
  3663:   1107:    262 |         self.purge_chunk(
  3676:   1120:    277 |     async fn purge_chunk(
  3681:   1125:    282 |         manifest: PurgeManifest,
  3696:   1140:    295 |             body_hash: body_hash(&purge_body(&manifest, batch_index, finalize, &targets)),
  3721:   1410:     37 | //! ciphertext before that boundary, use [`Drop::delete`] or [`Drop::purge`],
  3746:   1488:    577 |     /// [`Drop::purge`] is the operation that removes ciphertext.
  3771:   1758:    199 |     /// Management authority over grants, rotation, expiry, visibility, and purge.
  3796:   2025:    375 |         Command::Purge { link, yes } => purge(&context, &link, yes).await,
  3821:   2111:     37 | //! ciphertext before that boundary, use [`Drop::delete`] or [`Drop::purge`],
  4172:    253: 7. **Operation isolation:** purge and other non-Head operations do not invoke Head-journal completion unless they created that journal.
  4216:    305: ## R10-05 — Purge is not universal erasure
  4218:    307: Server-side ciphertext purge cannot remove plaintext already copied by recipients, screenshots, exports, endpoint caches, undeclared provider snapshots, or forensic captures.
  4301:     37: | **F6-08** | **High/Medium** | Client purge/delete enumeration omits transitions, Grant envelopes, attachments, and abandoned children | A successful delete makes residual objects unavailable through normal fetch but does not remove all anchor-bound ciphertext and metadata from active storage. |
  4362:    611: `purge_history()` and `delete()` use this list:
  4404:    653: - purge;
  4445:    786: | A6-02 | `EDIT`, `HIDE`, `DELETE`, and `PURGE` are intentionally distinct authorities. | Severity of F6-01 and F6-08 | Verify rights masks and product UI; if every editor is intentionally a controller, revise the authorization model rather than retaining false attenuation. |
  4534:    906: - source-level tracing of child permits, transition permits, Head CAS, Grant evidence, attribution modes, Invitation derivation, resource counters, purge/delete, formal models, and keyfiles;
  4563:     56: released on cancellation, successful CAS, Purge of its child, or Drop deletion.
  4615:     73:     75 | /// Durable signed purge chunks, keyed by anchor, operation id, and batch index.
  4616:     74:     76 | pub(crate) const PURGE_BATCH: TableDefinition<'static, &[u8; 52], &[u8]> =
  4617:     75:     77 |     TableDefinition::new("purge_batch");
  4618:     76:     78 | /// Expiry index for abandoned purge operations.
  4619:     77:     79 | pub(crate) const PURGE_BATCH_EXPIRY: TableDefinition<'static, &[u8; 60], ()> =
  4620:     78:     80 |     TableDefinition::new("purge_batch_expiry");
  4640:    312: ### Purge authorization replays before operation/body/signature checks
  4645:    317:   1134 | /// Authorizes one signed purge-manifest chunk against the live Head anchor.
  4650:    322:   1139 | pub(crate) fn authorize_purge(txn: &WriteTransaction, command: &PurgeCommand) -> Result<Outcome> {
  4658:    330:   1147 |     let expected_body = body_hash(&fubix_proto::wire::purge_body(
  4667:    339:   1156 |         .div_ceil(u32::try_from(fubix_proto::wire::MAX_PURGE_TARGETS).unwrap_or(u32::MAX));
  4683:    375:   1192 |             purge_manifest_complete(txn, command)?
  4685:    377:   1194 |             register_purge_batch(txn, command)?
  4705:    426: ### Purge uses current caller fields after accepted authorization result
  4710:    431:    294 |     /// Purges or deletes objects.
  4717:    438:    301 |     pub async fn purge(&self, command: PurgeCommand) -> Result<Outcome> {
  4722:    443:    306 |         let outcome = primary.authorize_purge(command.clone()).await?;
  4740:    458:    321 |             Burial::Purged
  4747:    465:    328 |                 .purge_targets(command.locator, targets, command.now, cause)
  4751:    469:    332 |                     "purge manifest contains a target not bound to its control anchor".into(),
  4758:    476:    339 |                 .complete_purge_batch(command.locator, command.manifest, command.batch_index)
  4762:    480:    343 |                 "purge chunk could not be recorded as complete".into(),
  4782:    500:    363 |                 .finish_purge(command.locator, command.manifest)
  4814:    532: ### Purge API dispatches decoded current fields
  4819:    537:    257 | async fn purge(State(state): State<AppState>, body: Bytes) -> Response {
  4821:    539:    259 |     let Some(request) = parse::<PurgeRequest>(&body) else {
  4828:    546:    266 |         Operation::Purge | Operation::Delete
  4844:    560:    280 |     let answer = match state.store().purge(command).await {
  4847:    563:    283 |             tracing::error!(error = %error, "purge failed");
  4872:   1045:     37 | purge authority, but it does not provide within-Drop unlinkability. It also sees current selected revision
  4892:      2: """Small executable models for the v10 Shelf-record and purge regressions."""
  4915:     25: def old_purge_command(ciphertext_deleted: bool, head_journal_exists: bool) -> str:
  4917:     27:         return "purge-failed"
  4918:     28:     # Regression: purge unconditionally invoked Head completion.
  4924:     34: def fixed_purge_command(ciphertext_deleted: bool) -> str:
  4925:     35:     # Purge has its own authorization/idempotency path and does not finalize a
... 1446 more matches
```

### delete

```text
   125:    283:   await durableTransaction(database, (store) => store.delete(key));
   164:    772:   if (drop.rights.includes("delete")) {
   191:    182:           entry.subs.delete(sub);
   216:   1020:         registry.get(this.__name).subs.delete(this.__sub);
   241:   1119:             registry.get(name).subs.delete(sub);
   266:   1291:           polling.delete(name);
   291:   1798:         since.delete(n);
   300:   1807:         else since.delete(name);
   327:    102: anchor children omitted by client delete: ['attachment-a1', 'grant-envelope-g1', 'transition-t1']
   352:   1894: ## 11. Source evidence: F6-08 incomplete purge/delete enumeration
   377:   1919: `purge_history` and `delete` use that incomplete list.
   410:   1949:   1223      /// Deletes the Drop and every reachable object from active service.
   412:   1951:   1225      /// A tombstone keeps the locator unusable until the original 180-day boundary
   415:   1954:   1228      pub async fn delete(&mut self) -> Result<()> {
   416:   1955:   1229          self.capability.require(Rights::DELETE)?;
   420:   1959:   1233                  Operation::Delete,
   444:   1982:    297      /// Purges or deletes objects.
   450:   1988:    303      /// is never reported as complete, and tombstones make retries idempotent.
   472:   2010:    325          let cause = if execution.operation == fubix_proto::wire::Operation::Delete {
   473:   2011:    326              Burial::Deleted
   498:   2036:    351              && execution.operation == fubix_proto::wire::Operation::Delete
   499:   2037:    352              && !primary.finalize_delete(execution.clone()).await?
   502:   2040:    355                  "delete anchor changed before manifest finalization".into(),
   520:   2058:   2116  /// registered under the authorized Head anchor. Tombstones retain that binding,
   545:   2087:   2145  /// Removes a Delete operation's Head only if it is still the generation that
   547:   2089:   2147  pub(crate) fn finalize_delete(txn: &WriteTransaction, execution: &PurgeExecution) -> Result<bool> {
   554:   2096:   2154      if execution.operation != Operation::Delete
   619:     43:     # v9 purge_history deletes all history locators but not the Head.
   648:     30: p2 = b'operation=delete; capability=SECRET-B; phase=3'.ljust(64, b' ')
   897:   2895:    153:       operation \in {"purge", "delete"}, final \in BOOLEAN:
   912:   2910:    163: FinalizeDelete ==
   916:   2914:    167:     /\ authorization.operation = "delete"
   958:   2958:    197:         AppendVisibility \/ Rotate \/ AuthorizePurge \/ FinalizeDelete \/
   981:   2981:    217: DeleteRequiresExactDurableAuthorization ==
   986:   2986:    222:       /\ authorization.operation = "delete"
   993:   2993:    222:       /\ authorization.operation = "delete"
  1012:   3048:    262: Safety == TypeOK /\ ExactNonceBinding /\ DeleteRequiresExactDurableAuthorization /\
  1061:   3205:     64:   event DeleteFinalized(anchor, purge_manifest, purge_digest, current_manifest);
  1071:   3215:    108:   event(DeleteFinalized(a, m, d, h)) ==> event(PurgeAuthorized(a, m, d, h)).
  1085:   3573:     22: //! | `R-LIFE-03` — locator reuse is blocked through the original lifetime | [`record::Tombstone`] |
  1086:   3574:     23: //! | `R-ERROR-01` — missing, expired, deleted, and unauthorized are one answer | [`record::Outcome::Unavailable`] |
  1111:   3616:     24: //!   expired, deleted, and unauthorized arrive as one answer, and
  1136:   3728:     43: //! §16.3 and `R-ERROR-01`: missing, expired, deleted, and unauthorized must be
  1222:   3955:    262: Safety == TypeOK /\ ExactNonceBinding /\ DeleteRequiresExactDurableAuthorization /\
  1235:   3968:     64:   event DeleteFinalized(anchor, purge_manifest, purge_digest, current_manifest);
  1273:   5078:     19:           deleting, deleted, deleteInventory, fences, rejected
  1278:   5083:     24:           deleting, deleted, deleteInventory, fences, rejected>>
  1303:   5124:     50:     /\ ~deleting /\ ~deleted
  1328:   5152:     64:                     deleting, deleted, deleteInventory, fences, rejected>>
  1353:   5175:     80:                     deleting, deleted, deleteInventory, fences, rejected>>
  1368:   5190:     90:                     deleting, deleted, deleteInventory, fences, rejected>>
  1372:   5194:     94:     /\ ~deleting /\ ~deleted
  1381:   5203:     99:                     deleting, deleted, deleteInventory, fences, rejected>>
  1389:   5211:    107:                     deleting, deleted, deleteInventory, fences, rejected>>
  1395:   5217:    107:                     deleting, deleted, deleteInventory, fences, rejected>>
  1399:   5221:    111:     /\ ~deleting /\ ~deleted
  1424:   5245:    128:                     deleting, deleted, deleteInventory, fences, rejected>>
  1428:   5249:    132:     /\ ~deleting /\ ~deleted
  1453:   5279:    155:                   deleting, deleted, deleteInventory, fences>>
  1467:   5293:    166:                     deleting, deleted, deleteInventory, fences, rejected>>
  1492:   5321:    186:                     deleting, deleted, deleteInventory, fences, rejected>>
  1506:   5335:    194:                     deleting, deleted, deleteInventory, fences, rejected>>
  1520:   5349:    206:                     deleting, deleted, deleteInventory, fences, rejected>>
  1522:   5351:    208: BeginDelete ==
  1528:   5357:    209:   /\ ~deleting /\ ~deleted
  1530:   5359:    211:   /\ deleteInventory' = inventory
  1534:   5363:    215:                   deleted, fences, rejected>>
  1536:   5365:    217: FinishInventoryDelete ==
  1542:   5371:    217: FinishInventoryDelete ==
  1543:   5372:    218:   /\ deleting /\ ~deleted
  1557:   5386:    232:                   deleting, deleteInventory, rejected>>
  1563:   5392:    238:         ClaimInvitation \/ BeginDelete \/ FinishInventoryDelete
  1582:   5416:    282: DeleteComplete == deleted => inventory = {} /\ permits = {} /\ persisted = {}
  1585:   5419:    285:                             /\ deleteInventory \subseteq fences
  1610:   5909:      9: //! reads, writes, deletes, and collection, so unrelated Drops queued behind each
  1738:   6137:    153:       operation \in {"purge", "delete"}, final \in BOOLEAN:
  1750:   6149:    163: FinalizeDelete ==
  1854:   7215:     50:     /\ ~deleting /\ ~deleted
  1864:   7225:    194:                     deleting, deleted, deleteInventory, fences, rejected>>
  1878:   7239:    232:                   deleting, deleteInventory, rejected>>
  1884:   7245:    238:         ClaimInvitation \/ BeginDelete \/ FinishInventoryDelete
  1898:   7259:    282: DeleteComplete == deleted => inventory = {} /\ permits = {} /\ persisted = {}
  1908:   7269:    291:           InvitationOneUse /\ FenceBeforeRetire /\ DeleteComplete
  2065:   8395:    153:       operation \in {"purge", "delete"}, final \in BOOLEAN:
  2072:   8402:    153:       operation \in {"purge", "delete"}, final \in BOOLEAN:
  2088:   8418:    163: FinalizeDelete ==
  2092:   8422:    167:     /\ authorization.operation = "delete"
  2133:   8463:    197:         AppendVisibility \/ Rotate \/ AuthorizePurge \/ FinalizeDelete \/
  2158:   8488:    217: DeleteRequiresExactDurableAuthorization ==
  2163:   8493:    222:       /\ authorization.operation = "delete"
  2172:   8502:    262: Safety == TypeOK /\ ExactNonceBinding /\ DeleteRequiresExactDurableAuthorization /\
  2213:   8547:     19:           deleting, deleted, deleteInventory, fences, rejected
  2224:   8558:     24:           deleting, deleted, deleteInventory, fences, rejected>>
  2249:   8586:     43:   /\ deleted = FALSE
  2250:   8587:     44:   /\ deleteInventory = {}
  2263:   8600:     50:     /\ ~deleting /\ ~deleted
  2288:   8625:     64:                     deleting, deleted, deleteInventory, fences, rejected>>
  2292:   8629:     68:     /\ ~deleting /\ ~deleted
  2317:   8659:     90:                     deleting, deleted, deleteInventory, fences, rejected>>
  2328:   8670:     94:     /\ ~deleting /\ ~deleted
  2333:   8675:     99:                     deleting, deleted, deleteInventory, fences, rejected>>
  2345:   8687:    107:                     deleting, deleted, deleteInventory, fences, rejected>>
  2356:   8698:    111:     /\ ~deleting /\ ~deleted
  2372:   8714:    128:                     deleting, deleted, deleteInventory, fences, rejected>>
  2386:   8728:    148:                     deleting, deleted, deleteInventory, fences, rejected>>
  2398:   8740:    155:                   deleting, deleted, deleteInventory, fences>>
  2415:   8757:    166:                     deleting, deleted, deleteInventory, fences, rejected>>
  2431:   8773:    178:                     deleting, deleted, deleteInventory, rejected>>
  2443:   8785:    186:                     deleting, deleted, deleteInventory, fences, rejected>>
  2457:   8799:    194:                     deleting, deleted, deleteInventory, fences, rejected>>
  2471:   8813:    206:                     deleting, deleted, deleteInventory, fences, rejected>>
  2473:   8815:    208: BeginDelete ==
  2479:   8821:    208: BeginDelete ==
  2480:   8822:    209:   /\ ~deleting /\ ~deleted
  2482:   8824:    211:   /\ deleteInventory' = inventory
  2486:   8828:    215:                   deleted, fences, rejected>>
  2493:   8835:    215:                   deleted, fences, rejected>>
  2495:   8837:    217: FinishInventoryDelete ==
  2496:   8838:    218:   /\ deleting /\ ~deleted
  2510:   8852:    228:   /\ fences' = fences \cup deleteInventory
  2511:   8853:    229:   /\ deleted' = TRUE
  2514:   8856:    232:                   deleting, deleteInventory, rejected>>
  2524:   8866:    238:         ClaimInvitation \/ BeginDelete \/ FinishInventoryDelete
  2539:   8894:    255:   /\ deleting \in BOOLEAN /\ deleted \in BOOLEAN /\ rejected \in BOOLEAN
  2540:   8895:    256:   /\ deleteInventory \subseteq Objects
  2553:   8908:    282: DeleteComplete == deleted => inventory = {} /\ permits = {} /\ persisted = {}
  2556:   8911:    285:                             /\ deleteInventory \subseteq fences
  2567:   8922:    291:           InvitationOneUse /\ FenceBeforeRetire /\ DeleteComplete
  2617:   8975:     64:   event DeleteFinalized(anchor, purge_manifest, purge_digest, current_manifest);
  2644:   9002:    108:   event(DeleteFinalized(a, m, d, h)) ==> event(PurgeAuthorized(a, m, d, h)).
  2661:   9114:     17: //!   unqualified delete;
  2686:   9139:    164:         /// A fubix link carrying delete authority.
  2756:   9209:    767:     drop.delete().await?;
  2770:   9223:   1251:     /// The interface must never present removal as an unqualified delete.
  2783:   9236:     22: //! | `R-LIFE-03` — locator reuse is blocked through the original lifetime | [`record::Tombstone`] |
  2784:   9237:     23: //! | `R-ERROR-01` — missing, expired, deleted, and unauthorized are one answer | [`record::Outcome::Unavailable`] |
  2810:   9266:     11: //! * "delete from the service" is never rendered as "delete";
  2823:   9279:    317:         assert!(!text.contains("delete"));
  2851:   9307:     24: //!   expired, deleted, and unauthorized arrive as one answer, and
  2879:   9335:     43: //! §16.3 and `R-ERROR-01`: missing, expired, deleted, and unauthorized must be
  2994:  10101:     32: //! existed from one that expired, was deleted, or that it simply may not touch.
  3018:  10125:     56: use crate::record::{Burial, NonceClaim, NonceRecord, ObjectRecord, Outcome, Tombstone};
  3044:  10442:    259: async fn a_drop_can_be_created_read_updated_and_deleted() {
  3076:     99: absolute lifetime. Purge/delete reload signed bounded operation records and
  3135:    103:     31 | | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
  3208:    417:    767 |     drop.delete().await?;
  3233:   1597:    276 |             drop.delete().await?;
  3258:   1835:    444 | /// Capacity unavailable to delegated writers so a controller can repair/delete.
  3339:   1994:   1715 |     /// Deletes the Drop and every server-inventoried child from active service.
  3341:   1996:   1717 |     /// A tombstone keeps the locator unusable until the original 180-day boundary
  3344:   1999:   1720 |     pub async fn delete(&mut self) -> Result<()> {
  3345:   2000:   1721 |         self.capability.require(Rights::DELETE)?;
  3348:   2003:   1724 |                 Operation::Delete,
  3367:   2022:   1544 | /// §13.5: purge and delete are different operations with different consequences.
  3412:   2067:   1589 |     drop.delete().await.unwrap();
  3470:   2203:     # v9 purge_history deletes all history locators but not the Head.
  3518:   2251: CONTROL = frozenset({"read", "edit", "delete", "delegate", "rotate", "revoke"})
  3625:    939:    879 |                 Operation::Delete,
  3721:   1410:     37 | //! ciphertext before that boundary, use [`Drop::delete`] or [`Drop::purge`],
  3821:   2111:     37 | //! ciphertext before that boundary, use [`Drop::delete`] or [`Drop::purge`],
  3841:   2330:    869 |     /// Deletes the Drop and every reachable object from active service.
  3843:   2332:    871 |     /// A tombstone keeps the locator unusable until the original 180-day boundary
  3846:   2335:    874 |     pub async fn delete(&mut self) -> Result<()> {
  3847:   2336:    875 |         self.capability.require(Rights::DELETE)?;
  3871:   2444:      5 | //! object is missing, expired, deleted, or beyond the caller's authority, and the
  3885:   2458:     21 |     /// The object is missing, expired, deleted, or beyond this capability.
  3899:   2472:     26 |     #[error("that Drop is not available: it may never have existed, may have expired, may have been deleted, or may be outside this capability")]
  3924:   2542:     24 | //!   expired, deleted, and unauthorized arrive as one answer, and
  3951:     13: Protocol v8 is a material, non-cosmetic improvement over v7. The implementation now carries one authoritative child epoch and selection lineage through the normal server path; repair and rotation quarantine prior-lineage permits transactionally; every Head mutation has an immutable operation-authorized proof; the capability pins a genesis key; current authority graphs are envelope-validated; delete is inventory-driven; and the release verifier snapshots one immutable manifest and asset t
  4076:     78: The vulnerable client interpreted the rejection as proof that no state transition occurred and deleted `Q`.
  4101:    107: - no post-send transport, HTTP, decoding, application, conflict, or service error automatically deletes a prepared mutation;
  4301:     37: | **F6-08** | **High/Medium** | Client purge/delete enumeration omits transitions, Grant envelopes, attachments, and abandoned children | A successful delete makes residual objects unavailable through normal fetch but does not remove all anchor-bound ciphertext and metadata from active storage. |
  4326:    142: - destruction of usable history by an editor lacking delete authority;
  4351:    600: Complexity is O(1) counter maintenance per create/delete, plus O(n) eventual anchor inventory or collection.
  4353:    602: # 11. F6-08 — Delete does not remove every anchor-bound object
  4362:    611: `purge_history()` and `delete()` use this list:
  4381:    630: `finalize_delete()` validates the Head generation/manifest and then buries the Head. It does not assert that the anchor has zero remaining children:
  4387:    636: After the Head is deleted, ordinary `fetch()` refuses anchor-bound child objects because the live Head no longer exists. This prevents normal application retrieval. However:
  4392:    641: - the README claim that delete accounts for “every anchor-bound target” is false;
  4407:    656: Delete flow:
  4422:    671: This costs O(1) index insertion/removal and O(n) delete enumeration for n anchor-bound records.
  4445:    786: | A6-02 | `EDIT`, `HIDE`, `DELETE`, and `PURGE` are intentionally distinct authorities. | Severity of F6-01 and F6-08 | Verify rights masks and product UI; if every editor is intentionally a controller, revise the authorization model rather than retaining false attenuation. |
  4447:    788: | A6-04 | No unreviewed external repair tool or complete anchor-child index exists outside the archive. | Persistence of F6-01 and F6-08 | Search deployment code and operational tooling; execute a recovery/delete drill against a corrupted Drop. |
  4454:    795: | A6-11 | “Delete” is expected to remove active operator-controlled records, while recipient copies/backups have separately qualified semantics. | F6-08 | After delete, inspect every storage table and backup tier for the anchor and child records. |
  4463:    804: | Database attacker | Plaintext remains protected, but public transition/Grant graph, control-anchor groupings, and residual post-delete records are available. |
  4488:    860: - Freeze creates during delete.
  4497:    869: - Model abandoned permits, storage quotas, and incomplete delete sets.
  4515:    887: | Proposed anchor-child index update | O(1) per child insert/delete | O(n) locators for n anchor-bound objects |
  4516:    888: | Complete delete | O(n) | O(batch) client/server working memory |
  4534:    906: - source-level tracing of child permits, transition permits, Head CAS, Grant evidence, attribution modes, Invitation derivation, resource counters, purge/delete, formal models, and keyfiles;
  4561:     54: object at the same adversarially selected locator, so cleanup never deletes the
  4588:     13: CONTROL = frozenset({"read", "edit", "delete", "delegate", "rotate", "revoke"})
  4710:    431:    294 |     /// Purges or deletes objects.
  4716:    437:    300 |     /// is never reported as complete, and tombstones make retries idempotent.
  4734:    455:    318 |         let cause = if command.request.context.operation == fubix_proto::wire::Operation::Delete {
  4767:    485:    348 |             && command.request.context.operation == fubix_proto::wire::Operation::Delete
  4769:    487:    350 |                 .finalize_delete(
  4777:    495:    358 |                 "delete anchor changed before manifest finalization".into(),
  4787:    505: ### Delete finalizer checks only Head kind and expected generation
  4792:    510:   1340 | /// Removes a Delete operation's Head only if it is still the generation that
  4794:    512:   1342 | pub(crate) fn finalize_delete(
  4805:    523:   1353 |         let tombstone: Tombstone = decode(stored.value(), "tombstone")?;
  4806:    524:   1354 |         return Ok(tombstone.cause == Burial::Deleted);
  4811:    529:   1359 |     bury(txn, anchor, &record, now, Burial::Deleted)?;
  4828:    546:    266 |         Operation::Purge | Operation::Delete
  4915:     25: def old_purge_command(ciphertext_deleted: bool, head_journal_exists: bool) -> str:
  4916:     26:     if not ciphertext_deleted:
  4924:     34: def fixed_purge_command(ciphertext_deleted: bool) -> str:
  4927:     37:     return "ok" if ciphertext_deleted else "purge-failed"
  4956:    121:           find crates -maxdepth 2 -type f -name '*.cdx.json' -delete
  4959:    124:           find crates -maxdepth 2 -type f -name '*.cdx.json' -delete
  5009:    301: The vulnerable client interpreted the rejection as proof that no state transition occurred and deleted `Q`.
  5034:    330: - no post-send transport, HTTP, decoding, application, conflict, or service error automatically deletes a prepared mutation;
  5259:     40: foreign delete after accepted nonce: rejected; victim present
  5367:   1801:    141 |     mode="w", encoding="ascii", dir=state_path.parent, delete=False
  5393:   1911:     65 |     /// Delete the entire Drop from the active service.
  5394:   1912:     66 |     DELETE = 10, "delete";
  5420:   2047:    187 |             Self::Delete => "delete",
  5447:     28:     remaining_after_delete_manifest = anchor_children - client_reachable
  5463:     44:     print(f"anchor children omitted by client delete: {sorted(remaining_after_delete_manifest)}")
  5464:     45:     print(f"omitted active-store child count: {len(remaining_after_delete_manifest)}")
  5470:     51:     assert remaining_after_delete_manifest == {
  5566:    172: one-epoch authenticated tombstone. Delete and forget publish removal.
  5641:     35: | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
  5669:    364: | Incomplete delete inventory | **Comprehensive anchor inventory present** |
  5778:    101: ## 6. Durable purge and delete
  5783:    106: only this reloaded record for cross-shard removal. A Delete finalizer reloads the
  5790:    113: chunk accounting, and anchor equality are mandatory. Delete and purge still
  5815:    179: - `formal/fubix-v5-auth.pv` states exact-replay, delete-authorization, cutover,
  5863:   1160: 443 | /// Capacity unavailable to delegated writers so a controller can repair/delete.
  5943:   1677: 28 | | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
  5969:     16: | F9-09 | Closed: prune on every catalog write, live-boundary retention, short empty tombstones, durable published removal. |
  6051:     57: - expiry and tombstone behavior;
  6052:     58: - purge/delete authorization;
  6077:    112: - permanent availability against a server that deletes or withholds all data;
  6152:    450: This is distinct from the unavoidable fact that a recipient may have retained plaintext. The server itself remains willing to deliver a previously unfetched or deleted-local-copy ciphertext after the configured Drop expiry.
  6277:    103:     14  * Delete finalization checks only that the victim Head exists at the caller's
  6302:    128:     87              request.operation in {"Purge", "Delete"}
  6385:    321:     47          self.deleted: set[str] = set()
  6410:    357:    208              mode="w", encoding="ascii", dir=state_path.parent, delete=False
  6438:    403:     17  //!   unqualified delete;
  6464:    429:    164          /// A fubix link carrying delete authority.
  6483:    448:    164          /// A fubix link carrying delete authority.
  6498:    463:     11  //! * "delete from the service" is never rendered as "delete";
  6656:    755:     65      /// Delete the entire Drop from the active service.
  6657:    756:     66      DELETE = 10, "delete";
  6752:    973:     57  use crate::record::{Burial, NonceClaim, NonceRecord, ObjectRecord, Outcome, Tombstone};
  6771:    992:     57  use crate::record::{Burial, NonceClaim, NonceRecord, ObjectRecord, Outcome, Tombstone};
  6786:   1007:     57  use crate::record::{Burial, NonceClaim, NonceRecord, ObjectRecord, Outcome, Tombstone};
  6803:   1128:    355      /// Purges or deletes objects.
... 751 more matches
```

### journal

```text
    40:     21:  *     journal go to transaction-acknowledged IndexedDB, sealed by the engine.
   646:     28: aad = b'fubix/local-journal-v2'
  1018:   3054:    268: (* One representative instance of each replay/purge class is enough for this *)
  1069:   3213:    106:   event(ExactResponseReplayed(n, d)) ==> event(NonceClaimed(n, d)).
  1228:   3961:    268: (* One representative instance of each replay/purge class is enough for this *)
  1804:   6205:    268: (* One representative instance of each replay/purge class is enough for this *)
  1926:   7702:     13: //! local       encrypted device state and the transaction journal
  2642:   9000:    106:   event(ExactResponseReplayed(n, d)) ==> event(NonceClaimed(n, d)).
  2840:   9296:     13: //! local       encrypted device state and the transaction journal
  3074:     97: commitment. A replay returns only the exact phase result. Child authorization and
  3123:     91:     19 | | Every retained checkpoint is an exact ancestor | Open, refresh, Shelf advancement, and repair replay the authorization manifests and match exact generation, manifest digest, and policy hash. A higher alternate fork and conflicting same-generation anchors fail even if witnessed. | checkpoint-fork and dual-witness regressions; v9 model |
  3132:    100:     28 | | Authorization liveness matches store admission | Authorization replay and transactional store admission share `MAX_AUTHORIZATION_PROOFS = 4096`, independently of semantic history. | exact boundary tests and v9 quota model |
  3957:     19: 1. **Historical policy transitions are not independently proven to clean clients.** A `HeadAuthorization` carries the full predecessor authority vector but only a hash commitment to the successor policy. The shared verifier checks only a coarse “grants cell changed and policy epoch advanced” shape for Delegate/Revoke. The honest store applies much stronger policy-delta and Grant-envelope rules, but those rules are absent from the immutable proof replayed by clean clients. A malicious ser
  3987:    165: ## 4.3 Clean-client replay gap
  4016: ## docs/fubix-v10-false-rejection-journal-model.py
  4021:     57:         if server.head == self.journal.predecessor:
  4022:     58:             reply = server.cas(self.journal)  # exact signed bytes, byte-for-byte replay
  4023:     59:             if server.head == self.journal.successor:
  4024:     60:                 self.checkpoint = self.journal.successor
  4025:     61:                 self.journal = None
  4026:     62:                 return "replayed-and-anchored"
  4034:     70: req = Request(pred, succ, b"canonical-signed-CAS-request")
  4051:      5: The submitted `weda.zip` tree materially implements the previously requested durable, byte-for-byte replay mechanism. The exact signed CAS command is persisted and the recovery state machine distinguishes predecessor, successor, authenticated descendant, fork, unavailable, and corrupt observations.
  4055:      9: 1. a service could commit the exact prepared CAS and then return an unauthenticated rejection, causing the client to erase the only recovery journal;
  4056:     10: 2. reconciliation could substitute the journal-associated authority for the capability actually supplied by the caller;
  4057:     11: 3. the browser path could advance in-memory journal state before host persistence had acknowledged durable storage;
  4083:     85: local journal:     absent
  4086:     88: The service may then replay `P`. Because the client discarded the only object committing to `S`, later ancestry verification begins from `P` and cannot prove that the user previously caused `S` to be committed.
  4095:    101: The only safe journal-clearing evidence is an authenticated remote state satisfying one of the protocol’s terminal reconciliation conditions.
  4102:    108: - the exact canonical signed request remains available for byte-for-byte replay;
  4103:    109: - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
  4104:    110: - exact predecessor state triggers replay of the identical signed request;
  4105:    111: - unrelated forks, unavailable state, and corrupt state preserve the journal and fail closed;
  4111:    117: ClearPreparedJournal(Q)
  4120:    172: serialize exact prepared journal
  4126:    178: Host failure leaves the mutation unsent and the in-memory state non-final. Completion similarly requires durable successor checkpoint persistence before journal cleanup.
  4141:    193: The corrected tree updates executable-model paths and labels where a v10 counterpart exists and adds a dedicated false-rejection journal model. The model explicitly distinguishes:
  4145:    197: - exact predecessor replay;
  4166:    247: 1. **Deterministic replay:** the exact signed command can be retransmitted byte-for-byte.
  4171:    252: 6. **Capability preservation:** journal recovery does not change the authority supplied by the current caller.
  4172:    253: 7. **Operation isolation:** purge and other non-Head operations do not invoke Head-journal completion unless they created that journal.
  4190:    279: If the server Head remains at the exact predecessor, replaying the exact signed request is safe under CAS semantics. If the state has advanced through an unrelated path, the client must not infer non-commit from the missing idempotency record.
  4195:    284: - maximum local journal retention, if any;
  4234:    323: | A10R-03 | Service replies are treated as adversarial hints, not commit proofs. | False-rejection resistance | Commit then return every rejection/error variant; verify journal preservation. |
  4237:    326: | A10R-06 | Current caller authority is retained independently from journal replay material. | Capability attenuation | Reconcile Control-authored journals through Read/Edit/Control links in every combination. |
  4238:    327: | A10R-07 | Server request-idempotency records are keyed by a complete canonical-command commitment. | No request confusion | Reuse one request identifier while changing operation, target, generation, body, and signature. |
  4239:    328: | A10R-08 | A monotonic external anchor exists whenever latest-state recovery is claimed. | Clean-device freshness | Replay a complete authentic historical catalog and Head to a clean profile. |
  4240:    329: | A10R-09 | All local writers use the same lock and journal protocol. | No lost local state | Run concurrent CLI/browser/device mutations with controlled interleavings. |
  4247:    336: | Commit then return `Accepted` | Authenticate and durably anchor successor; clear journal afterward. |
  4248:    337: | Commit then return `Rejected(Conflict)` | Preserve journal; next reconciliation anchors exact successor. |
  4249:    338: | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
  4250:    339: | Do not commit; return `Rejected` | Preserve journal; exact predecessor causes byte-identical replay. |
  4251:    340: | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
  4252:    341: | Return corrupt Head | Fail closed; retain journal. |
  4253:    342: | Return unavailable state | Preserve journal; do not report durable success. |
  4254:    343: | Crash after prepare before send | Replay exact request from predecessor. |
  4256:    345: | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
  4257:    346: | Open Control-authored journal through Read Link | Recover request if needed; returned handle remains Read-only. |
  4259:    348: | Browser terminates after host commit acknowledgement | Journal remains recoverable. |
  4272:    367: A digest alone is insufficient because deterministic replay requires the original bytes.
  4622:     80:     82 | /// How long a recorded request outcome is retained for idempotent replay.
  4625:     83: ### Replay and remember omit request binding
  4631:     89:    191 | fn replay(txn: &WriteTransaction, nonce: RequestNonce, now: Timestamp) -> Result<Option<Outcome>> {
  4640:    312: ### Purge authorization replays before operation/body/signature checks
  4653:    325:   1142 |     if let Some(outcome) = replay(txn, context.request_nonce, now)? {
  4915:     25: def old_purge_command(ciphertext_deleted: bool, head_journal_exists: bool) -> str:
  4919:     29:     if not head_journal_exists:
  4926:     36:     # nonexistent Head-mutation journal.
  4984:    228: The submitted `weda.zip` tree materially implements the previously requested durable, byte-for-byte replay mechanism. The exact signed CAS command is persisted and the recovery state machine distinguishes predecessor, successor, authenticated descendant, fork, unavailable, and corrupt observations.
  4988:    232: 1. a service could commit the exact prepared CAS and then return an unauthenticated rejection, causing the client to erase the only recovery journal;
  4989:    233: 2. reconciliation could substitute the journal-associated authority for the capability actually supplied by the caller;
  4990:    234: 3. the browser path could advance in-memory journal state before host persistence had acknowledged durable storage;
  5016:    308: local journal:     absent
  5019:    311: The service may then replay `P`. Because the client discarded the only object committing to `S`, later ancestry verification begins from `P` and cannot prove that the user previously caused `S` to be committed.
  5028:    324: The only safe journal-clearing evidence is an authenticated remote state satisfying one of the protocol’s terminal reconciliation conditions.
  5035:    331: - the exact canonical signed request remains available for byte-for-byte replay;
  5036:    332: - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
  5037:    333: - exact predecessor state triggers replay of the identical signed request;
  5038:    334: - unrelated forks, unavailable state, and corrupt state preserve the journal and fail closed;
  5044:    340: ClearPreparedJournal(Q)
  5053:    395: serialize exact prepared journal
  5059:    401: Host failure leaves the mutation unsent and the in-memory state non-final. Completion similarly requires durable successor checkpoint persistence before journal cleanup.
  5074:    416: The corrected tree updates executable-model paths and labels where a v10 counterpart exists and adds a dedicated false-rejection journal model. The model explicitly distinguishes:
  5078:    420: - exact predecessor replay;
  5099:    470: 1. **Deterministic replay:** the exact signed command can be retransmitted byte-for-byte.
  5104:    475: 6. **Capability preservation:** journal recovery does not change the authority supplied by the current caller.
  5105:    476: 7. **Operation isolation:** purge and other non-Head operations do not invoke Head-journal completion unless they created that journal.
  5123:    502: If the server Head remains at the exact predecessor, replaying the exact signed request is safe under CAS semantics. If the state has advanced through an unrelated path, the client must not infer non-commit from the missing idempotency record.
  5128:    507: - maximum local journal retention, if any;
  5167:    546: | A10R-03 | Service replies are treated as adversarial hints, not commit proofs. | False-rejection resistance | Commit then return every rejection/error variant; verify journal preservation. |
  5170:    549: | A10R-06 | Current caller authority is retained independently from journal replay material. | Capability attenuation | Reconcile Control-authored journals through Read/Edit/Control links in every combination. |
  5171:    550: | A10R-07 | Server request-idempotency records are keyed by a complete canonical-command commitment. | No request confusion | Reuse one request identifier while changing operation, target, generation, body, and signature. |
  5172:    551: | A10R-08 | A monotonic external anchor exists whenever latest-state recovery is claimed. | Clean-device freshness | Replay a complete authentic historical catalog and Head to a clean profile. |
  5173:    552: | A10R-09 | All local writers use the same lock and journal protocol. | No lost local state | Run concurrent CLI/browser/device mutations with controlled interleavings. |
  5180:    559: | Commit then return `Accepted` | Authenticate and durably anchor successor; clear journal afterward. |
  5181:    560: | Commit then return `Rejected(Conflict)` | Preserve journal; next reconciliation anchors exact successor. |
  5182:    561: | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
  5183:    562: | Do not commit; return `Rejected` | Preserve journal; exact predecessor causes byte-identical replay. |
  5184:    563: | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
  5185:    564: | Return corrupt Head | Fail closed; retain journal. |
  5186:    565: | Return unavailable state | Preserve journal; do not report durable success. |
  5187:    566: | Crash after prepare before send | Replay exact request from predecessor. |
  5189:    568: | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
  5190:    569: | Open Control-authored journal through Read Link | Recover request if needed; returned handle remains Read-only. |
  5192:    571: | Browser terminates after host commit acknowledgement | Journal remains recoverable. |
  5205:    590: A digest alone is insufficient because deterministic replay requires the original bytes.
  5225:    724:         if server.head == self.journal.predecessor:
  5226:    725:             reply = server.cas(self.journal)  # exact signed bytes, byte-for-byte replay
  5227:    726:             if server.head == self.journal.successor:
  5228:    727:                 self.checkpoint = self.journal.successor
  5229:    728:                 self.journal = None
  5230:    729:                 return "replayed-and-anchored"
  5238:    737: req = Request(pred, succ, b"canonical-signed-CAS-request")
  5490:     25: responses all leave the journal for authenticated reconciliation. The remote
  5491:     26: Head can also race from predecessor to fork between fetch and replay. After any
  5496:     31: then reports success. Native and browser journals atomically refuse a second
  5502:     37: - exact predecessor: replay the persisted canonical request byte-for-byte;
  5511:     46: newer ancestry-proven checkpoint. A locally anchored journal paired with a served
  5512:     47: predecessor is a rollback error and is never replayed.
  5519:     54: The capability stored in the journal authenticates and replays only the already
  5521:     56: the capability supplied by the current caller. A Control-authored journal may
  5535:    131: Authorization replay uses `MAX_AUTHORIZATION_PROOFS = 4096`. The store checks
  5573:    179: journal completion; its own authenticated purge response is its completion
  5619:     13: | Reported mutation has a durable exact request and successor | Native and browser clients persist an encrypted `PendingMutation` containing the complete canonical signed CAS request, nonce, predecessor, and exact successor before any send. No post-send reply—including `Accepted` or a valid rejection—clears it. An apparent acceptance is followed by an authenticated fetch from the retained predecessor. Recovery validates every binding; replays identical bytes only at the exact predecessor
  5620:     14: | Recovery never substitutes authority | The journal capability validates and replays its immutable signed request; the caller capability independently opens, refreshes, and remains on the returned `Drop`. | Control journal replayed through a Read link, followed by exact capability equality assertion |
  5621:     15: | Browser acknowledgements cross a real transaction boundary | WASM stages pending/Shelf state, awaits the host, then changes memory. The host persists ciphertext in IndexedDB with a strict-durability request where supported and responds only after transaction completion. A shared fail-fast lease prevents concurrent journal persistence rounds. | injected prepare, Shelf, and clear failures; in-memory non-commit assertions; real-browser test |
  5622:     16: | Shelf advancement requires typed ancestry evidence | Public `record`/import is equality-only for a retained checkpoint. `AuthenticatedObservation` is opaque outside the client and carries the exact manifest map produced by authorization-chain replay; only `record_authenticated` can advance a generation. | untrusted-record rejection plus authenticated-record advancement; checkpoint-fork suite |
  5629:     23: | Every retained checkpoint is an exact ancestor | Open, refresh, Shelf advancement, and repair replay the authorization manifests and match exact generation, manifest digest, and policy hash. A higher alternate fork and conflicting same-generation anchors fail even if witnessed. | checkpoint-fork and dual-witness regressions; v10 model |
  5638:     32: | Authorization liveness matches store admission | Authorization replay and transactional store admission share `MAX_AUTHORIZATION_PROOFS = 4096`, independently of semantic history. | exact boundary tests and v10 executable model |
  5749:     39: An unexpired equal claim may replay only the exact phase outcome. Any changed
  5775:     98: visibility floor. A full-root reader replays the complete chain using each
  5776:     99: event's own key and verifies that replay at the floor equals the cutover state.
  5815:    179: - `formal/fubix-v5-auth.pv` states exact-replay, delete-authorization, cutover,
  5983:     30: | F10-01 | Closed: the journal stores the complete canonical signed CAS request before send. Recovery validates its signature and all request/predecessor/successor bindings and replays those identical bytes only when the authenticated service state is the exact predecessor. Exact successor and descendant states finalize without reconstruction or replay; unavailable, malformed, corrupt, and forked states preserve the journal. |
  6003:     50: | F10R-01 | Closed: the response-driven journal deletion API was removed. Every post-send outcome, including apparent acceptance, preserves the exact request until an authenticated follow-up observation proves the successor/descendant and durable anchoring completes. Integration tests cover false acceptance and replace a successfully committed Head CAS response with every protocol rejection code. Automatic edit/rotation retry on an ambiguous `Conflict` was removed. |
  6004:     51: | F10R-02 | Closed: the journal capability validates and replays only its signed request. `open_reconciling_mutation` opens and returns with the current caller capability; a Control journal replayed through a Read link remains exactly Read. |
  6130:    341: - replaying the same request nonce is idempotent or rejected;
  6195:      9: | F4-01 nonce-only Outcome confusion | Implemented | Typed namespaces, full canonical command commitments, shard-local claims, exact durable replay, trusted purge execution records, changed-field and cross-tenant/shard exploit tests. |
  6197:     11: | F4-03 historical epoch/visibility bricking | Implemented | Revision history floor, per-object epoch verification, visibility floor/baseline, and full-root replay across the old chain. |
  6276:    102:     13    Accepted replay;
  6280:    106:     17  The corrected model binds a nonce to a canonical request commitment and replays
  6295:    121:     80          # Concrete flaw: replay happens before operation/body/signature checks.
  6300:    126:     85          # would be rejected without the replay shortcut.
  6981:   1504:     13  //! local       encrypted device state and the transaction journal
  7165:     17: The purge facade then acts on the **later caller's unverified fields**. An attacker can therefore seed an `Accepted` nonce using their own valid Drop and replay that nonce as an unsigned `Delete` finalizer against another Drop on the same shard. The victim Head is tombstoned if the attacker supplies its current generation. This is cross-tenant, requires no victim Control/Edit key, and is practical for anyone holding a victim Read Link.
  7197:    123: Every mutating engine path invokes `replay()` before validating the current request. A cached `Accepted` outcome therefore means only:
  7242:    181: - replay of an accepted pre-revocation outcome after revocation;
  7272:    257: - dispatch targets from the durable authenticated `PurgeBatchRecord`, not from the current caller after a replay result;
  7275:    260: - impose a strict protocol maximum on `batch_count` before every loop, including replay paths.
  7346:    533: - changed-request replay;
  7356:    543: Its `NoReplay` invariant is:
  7366:    553: The ProVerif model emits `ChildStored` immediately after `ChildAuthorized` inside the same server process and does not model the nonce cache, purge/delete, rights bitmap, revocation, expiry, manifest transitions, witness, or malicious server. Its correspondence queries therefore cannot detect the new replay confusion or epoch/visibility failures.
  7375:    562: cross-object and cross-tenant replay
  7396:    732: | F3-02 read-derived child write authority | **Closed on the normal authorization path** | Live Head/Grant/right checks are present, but F4-01 bypasses them through replay confusion. |
  7429:    763: | Revoked former delegate | Can replay an earlier accepted nonce under the current nonce-cache design; exact impact depends on the consuming operation. |
  7484:    825: | Contradiction handling | Passed: the report separates normal-path repairs from replay-path bypasses and separates code mechanisms from deployment facts. |
  7585:    589: The server stores only the corresponding per-Drop or per-grant public key and revocation state. This still permits a malicious server to deny or replay service but does not hand it a reusable private bearer secret during normal operation.
  7610:    616: `store.go:111–134` writes temporary blob and metadata files, renames the blob first, then renames metadata. There is no directory `fsync`, no file `fsync`, and no journal tying the two records together. A crash can leave new ciphertext with old metadata, or an orphaned temporary file.
  7754:   1466: | A-09 | Server may deny, withhold, replay, or fork state. | Availability and consistency limits. | Return older valid Head, split two clients, and withhold witness updates. |
  7759:   1471: | A-14 | Immutable max expiry is enforced by every mutation path. | 180-day maximum. | Update at day 179, replay old requests, restore backups, and attempt resurrection. |
  7784:     12: | C-01 fixed AEAD nonce | Implemented: explicit v3 envelope, fresh serialized nonce, key commitment, hard legacy rejection | AEAD uniqueness, bit-flip, replay-generation, and legacy-version tests |
  7829:    155: +The submitted `weda.zip` tree materially implements the previously requested durable, byte-for-byte replay mechanism. The exact signed CAS command is persisted and the recovery state machine distinguishes predecessor, successor, authenticated descendant, fork, unavailable, and corrupt observations.
  7833:    159: +1. a service could commit the exact prepared CAS and then return an unauthenticated rejection, causing the client to erase the only recovery journal;
  7834:    160: +2. reconciliation could substitute the journal-associated authority for the capability actually supplied by the caller;
  7835:    161: +3. the browser path could advance in-memory journal state before host persistence had acknowledged durable storage;
  7861:    235: +local journal:     absent
  7864:    238: +The service may then replay `P`. Because the client discarded the only object committing to `S`, later ancestry verification begins from `P` and cannot prove that the user previously caused `S` to be committed.
  7873:    251: +The only safe journal-clearing evidence is an authenticated remote state satisfying one of the protocol’s terminal reconciliation conditions.
  7880:    258: +- the exact canonical signed request remains available for byte-for-byte replay;
  7881:    259: +- a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
  7882:    260: +- exact predecessor state triggers replay of the identical signed request;
  7883:    261: +- unrelated forks, unavailable state, and corrupt state preserve the journal and fail closed;
  7889:    267: +ClearPreparedJournal(Q)
  7898:    322: +serialize exact prepared journal
  7904:    328: +Host failure leaves the mutation unsent and the in-memory state non-final. Completion similarly requires durable successor checkpoint persistence before journal cleanup.
  7919:    343: +The corrected tree updates executable-model paths and labels where a v10 counterpart exists and adds a dedicated false-rejection journal model. The model explicitly distinguishes:
  7923:    347: +- exact predecessor replay;
  7944:    397: +1. **Deterministic replay:** the exact signed command can be retransmitted byte-for-byte.
  7949:    402: +6. **Capability preservation:** journal recovery does not change the authority supplied by the current caller.
  7950:    403: +7. **Operation isolation:** purge and other non-Head operations do not invoke Head-journal completion unless they created that journal.
  7968:    429: +If the server Head remains at the exact predecessor, replaying the exact signed request is safe under CAS semantics. If the state has advanced through an unrelated path, the client must not infer non-commit from the missing idempotency record.
  7973:    434: +- maximum local journal retention, if any;
  8012:    473: +| A10R-03 | Service replies are treated as adversarial hints, not commit proofs. | False-rejection resistance | Commit then return every rejection/error variant; verify journal preservation. |
  8015:    476: +| A10R-06 | Current caller authority is retained independently from journal replay material. | Capability attenuation | Reconcile Control-authored journals through Read/Edit/Control links in every combination. |
  8016:    477: +| A10R-07 | Server request-idempotency records are keyed by a complete canonical-command commitment. | No request confusion | Reuse one request identifier while changing operation, target, generation, body, and signature. |
  8017:    478: +| A10R-08 | A monotonic external anchor exists whenever latest-state recovery is claimed. | Clean-device freshness | Replay a complete authentic historical catalog and Head to a clean profile. |
  8018:    479: +| A10R-09 | All local writers use the same lock and journal protocol. | No lost local state | Run concurrent CLI/browser/device mutations with controlled interleavings. |
  8025:    486: +| Commit then return `Accepted` | Authenticate and durably anchor successor; clear journal afterward. |
  8026:    487: +| Commit then return `Rejected(Conflict)` | Preserve journal; next reconciliation anchors exact successor. |
  8027:    488: +| Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
  8028:    489: +| Do not commit; return `Rejected` | Preserve journal; exact predecessor causes byte-identical replay. |
  8029:    490: +| Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
  8030:    491: +| Return corrupt Head | Fail closed; retain journal. |
  8031:    492: +| Return unavailable state | Preserve journal; do not report durable success. |
  8032:    493: +| Crash after prepare before send | Replay exact request from predecessor. |
  8034:    495: +| Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
  8035:    496: +| Open Control-authored journal through Read Link | Recover request if needed; returned handle remains Read-only. |
  8037:    498: +| Browser terminates after host commit acknowledgement | Journal remains recoverable. |
  8050:    517: +A digest alone is insufficient because deterministic replay requires the original bytes.
  8070:    679: +        if server.head == self.journal.predecessor:
  8071:    680: +            reply = server.cas(self.journal)  # exact signed bytes, byte-for-byte replay
  8072:    681: +            if server.head == self.journal.successor:
  8073:    682: +                self.checkpoint = self.journal.successor
  8074:    683: +                self.journal = None
  8075:    684: +                return "replayed-and-anchored"
  8083:    692: +req = Request(pred, succ, b"canonical-signed-CAS-request")
  8095:    710: +journal_authority = "control"
  8097:    712: +vulnerable_returned_authority = journal_authority
  8158:   1047:     13  //! local       encrypted device state and the transaction journal
  8180:   1823:      5  The submitted `weda.zip` tree materially implements the previously requested durable, byte-for-byte replay mechanism. The exact signed CAS command is persisted and the recovery state machine distinguishes predecessor, successor, authenticated descendant, fork, unavailable, and corrupt observations.
  8184:   1827:      9  1. a service could commit the exact prepared CAS and then return an unauthenticated rejection, causing the client to erase the only recovery journal;
  8185:   1828:     10  2. reconciliation could substitute the journal-associated authority for the capability actually supplied by the caller;
  8186:   1829:     11  3. the browser path could advance in-memory journal state before host persistence had acknowledged durable storage;
  8199:   1885:    101  The only safe journal-clearing evidence is an authenticated remote state satisfying one of the protocol’s terminal reconciliation conditions.
  8206:   1892:    108  - the exact canonical signed request remains available for byte-for-byte replay;
  8207:   1893:    109  - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
  8208:   1894:    110  - exact predecessor state triggers replay of the identical signed request;
  8209:   1895:    111  - unrelated forks, unavailable state, and corrupt state preserve the journal and fail closed;
  8215:   1901:    117  ClearPreparedJournal(Q)
  8224:   1957:    172  serialize exact prepared journal
  8230:   1963:    178  Host failure leaves the mutation unsent and the in-memory state non-final. Completion similarly requires durable successor checkpoint persistence before journal cleanup.
  8244:   1977:    193  The corrected tree updates executable-model paths and labels where a v10 counterpart exists and adds a dedicated false-rejection journal model. The model explicitly distinguishes:
  8256:   2008:    252  6. **Capability preservation:** journal recovery does not change the authority supplied by the current caller.
  8257:   2009:    253  7. **Operation isolation:** purge and other non-Head operations do not invoke Head-journal completion unless they created that journal.
  8275:   2027:    279  If the server Head remains at the exact predecessor, replaying the exact signed request is safe under CAS semantics. If the state has advanced through an unrelated path, the client must not infer non-commit from the missing idempotency record.
  8280:   2032:    284  - maximum local journal retention, if any;
  8294:   2046:    323  | A10R-03 | Service replies are treated as adversarial hints, not commit proofs. | False-rejection resistance | Commit then return every rejection/error variant; verify journal preservation. |
  8297:   2049:    326  | A10R-06 | Current caller authority is retained independently from journal replay material. | Capability attenuation | Reconcile Control-authored journals through Read/Edit/Control links in every combination. |
  8298:   2050:    327  | A10R-07 | Server request-idempotency records are keyed by a complete canonical-command commitment. | No request confusion | Reuse one request identifier while changing operation, target, generation, body, and signature. |
  8299:   2051:    328  | A10R-08 | A monotonic external anchor exists whenever latest-state recovery is claimed. | Clean-device freshness | Replay a complete authentic historical catalog and Head to a clean profile. |
  8300:   2052:    329  | A10R-09 | All local writers use the same lock and journal protocol. | No lost local state | Run concurrent CLI/browser/device mutations with controlled interleavings. |
  8307:   2059:    336  | Commit then return `Accepted` | Authenticate and durably anchor successor; clear journal afterward. |
  8308:   2060:    337  | Commit then return `Rejected(Conflict)` | Preserve journal; next reconciliation anchors exact successor. |
  8309:   2061:    338  | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
  8310:   2062:    339  | Do not commit; return `Rejected` | Preserve journal; exact predecessor causes byte-identical replay. |
  8311:   2063:    340  | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
  8312:   2064:    341  | Return corrupt Head | Fail closed; retain journal. |
  8313:   2065:    342  | Return unavailable state | Preserve journal; do not report durable success. |
  8314:   2066:    343  | Crash after prepare before send | Replay exact request from predecessor. |
  8316:   2068:    345  | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
  8317:   2069:    346  | Open Control-authored journal through Read Link | Recover request if needed; returned handle remains Read-only. |
  8319:   2071:    348  | Browser terminates after host commit acknowledgement | Journal remains recoverable. |
  8334:   2139:     30  | F10-01 | Closed: the journal stores the complete canonical signed CAS request before send. Recovery validates its signature and all request/predecessor/successor bindings and replays those identical bytes only when the authenticated service state is the exact predecessor. Exact successor and descendant states finalize without reconstruction or replay; unavailable, malformed, corrupt, and forked states preserve the journal. |
  8351:   2156:     13  | Reported mutation has a durable exact request and successor | Native and browser clients persist an encrypted `PendingMutation` containing the complete canonical signed CAS request, nonce, predecessor, and exact successor before any send. Recovery validates every binding; replays identical bytes only at the exact predecessor; finalizes an exact successor or authenticated descendant; and preserves unavailable, corrupt, or forked intents. Local anchoring is idempotent, one pendin
  8352:   2157:     14  | Shelf advancement requires typed ancestry evidence | Public `record`/import is equality-only for a retained checkpoint. `AuthenticatedObservation` is opaque outside the client and carries the exact manifest map produced by authorization-chain replay; only `record_authenticated` can advance a generation. | untrusted-record rejection plus authenticated-record advancement; checkpoint-fork suite |
  8361:   2166:     30  | Authorization liveness matches store admission | Authorization replay and transactional store admission share `MAX_AUTHORIZATION_PROOFS = 4096`, independently of semantic history. | exact boundary tests and v10 executable model |
  8375:   2180:     19  canonical signed `CasRequest`. The persisted request is decoded and cross-checked
  8392:   2217:    169  journal completion; its own authenticated purge response is its completion
  8444:   2746:    101  The only safe journal-clearing evidence is an authenticated remote state satisfying one of the protocol’s terminal reconciliation conditions.
  8451:   2753:    108  - the exact canonical signed request remains available for byte-for-byte replay;
... 483 more matches
```

### lock

```text
  1273:   5078:     19:           deleting, deleted, deleteInventory, fences, rejected
  1275:   5080:     21: vars == <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  1278:   5083:     24:           deleting, deleted, deleteInventory, fences, rejected>>
  1298:   5119:     45:   /\ fences = {}
  1326:   5150:     62:     /\ UNCHANGED <<head, persisted, expiredFenceOutbox, committedHistory, transitionReservations, transitions,
  1328:   5152:     64:                     deleting, deleted, deleteInventory, fences, rejected>>
  1353:   5175:     80:                     deleting, deleted, deleteInventory, fences, rejected>>
  1356:   5178:     83:   \E object \in permits \ (persisted \cup expiredFenceOutbox):
  1360:   5182:     87:     /\ UNCHANGED <<head, permits, permitHeads, inventory, expiredFenceOutbox,
  1368:   5190:     90:                     deleting, deleted, deleteInventory, fences, rejected>>
  1374:   5196:     96:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  1381:   5203:     99:                     deleting, deleted, deleteInventory, fences, rejected>>
  1386:   5208:    104:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  1389:   5211:    107:                     deleting, deleted, deleteInventory, fences, rejected>>
  1395:   5217:    107:                     deleting, deleted, deleteInventory, fences, rejected>>
  1424:   5245:    128:                     deleting, deleted, deleteInventory, fences, rejected>>
  1450:   5276:    152:   /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  1453:   5279:    155:                   deleting, deleted, deleteInventory, fences>>
  1467:   5293:    166:                     deleting, deleted, deleteInventory, fences, rejected>>
  1469:   5295:    168: FenceExpired ==
  1475:   5301:    168: FenceExpired ==
  1476:   5302:    169:   \E object \in expiredFenceOutbox:
  1477:   5303:    170:     /\ expiredFenceOutbox' = expiredFenceOutbox \ {object}
  1489:   5318:    183:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  1492:   5321:    186:                     deleting, deleted, deleteInventory, fences, rejected>>
  1503:   5332:    191:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  1506:   5335:    194:                     deleting, deleted, deleteInventory, fences, rejected>>
  1517:   5346:    203:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  1520:   5349:    206:                     deleting, deleted, deleteInventory, fences, rejected>>
  1531:   5360:    212:   /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  1534:   5363:    215:                   deleted, fences, rejected>>
  1548:   5377:    223:   /\ expiredFenceOutbox' = {}
  1562:   5391:    237:         ExpireAbandoned \/ FenceExpired \/ AcceptDualEvidenceGrant \/ InstallAcceptedGrant \/
  1583:   5417:    283:                             /\ expiredFenceOutbox = {}
  1585:   5419:    285:                             /\ deleteInventory \subseteq fences
  1587:   5421:    287: FenceBeforeRetire == expiredFenceOutbox \subseteq inventory
  1849:   7210:     45:   /\ fences = {}
  1864:   7225:    194:                     deleting, deleted, deleteInventory, fences, rejected>>
  1883:   7244:    237:         ExpireAbandoned \/ FenceExpired \/ AcceptDualEvidenceGrant \/ InstallAcceptedGrant \/
  1899:   7260:    283:                             /\ expiredFenceOutbox = {}
  1908:   7269:    291:           InvitationOneUse /\ FenceBeforeRetire /\ DeleteComplete
  2210:   8544:     16: VARIABLES head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  2213:   8547:     19:           deleting, deleted, deleteInventory, fences, rejected
  2215:   8549:     21: vars == <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  2221:   8555:     21: vars == <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  2224:   8558:     24:           deleting, deleted, deleteInventory, fences, rejected>>
  2251:   8588:     45:   /\ fences = {}
  2281:   8618:     62:     /\ UNCHANGED <<head, persisted, expiredFenceOutbox, committedHistory, transitionReservations, transitions,
  2288:   8625:     64:                     deleting, deleted, deleteInventory, fences, rejected>>
  2314:   8656:     87:     /\ UNCHANGED <<head, permits, permitHeads, inventory, expiredFenceOutbox,
  2317:   8659:     90:                     deleting, deleted, deleteInventory, fences, rejected>>
  2330:   8672:     96:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  2333:   8675:     99:                     deleting, deleted, deleteInventory, fences, rejected>>
  2342:   8684:    104:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  2345:   8687:    107:                     deleting, deleted, deleteInventory, fences, rejected>>
  2370:   8712:    126:     /\ UNCHANGED <<inventory, expiredFenceOutbox, pendingObjects, pendingBytes,
  2372:   8714:    128:                     deleting, deleted, deleteInventory, fences, rejected>>
  2384:   8726:    146:     /\ UNCHANGED <<inventory, expiredFenceOutbox, pendingObjects, pendingBytes,
  2386:   8728:    148:                     deleting, deleted, deleteInventory, fences, rejected>>
  2395:   8737:    152:   /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  2398:   8740:    155:                   deleting, deleted, deleteInventory, fences>>
  2401:   8743:    158:   \E object \in permits \ (persisted \cup expiredFenceOutbox):
  2402:   8744:    159:     /\ expiredFenceOutbox' = expiredFenceOutbox \cup {object}
  2415:   8757:    166:                     deleting, deleted, deleteInventory, fences, rejected>>
  2417:   8759:    168: FenceExpired ==
  2423:   8765:    170:     /\ expiredFenceOutbox' = expiredFenceOutbox \ {object}
  2427:   8769:    174:     /\ fences' = fences \cup {object}
  2440:   8782:    183:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  2443:   8785:    186:                     deleting, deleted, deleteInventory, fences, rejected>>
  2454:   8796:    191:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  2457:   8799:    194:                     deleting, deleted, deleteInventory, fences, rejected>>
  2468:   8810:    203:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  2471:   8813:    206:                     deleting, deleted, deleteInventory, fences, rejected>>
  2483:   8825:    212:   /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  2486:   8828:    215:                   deleted, fences, rejected>>
  2493:   8835:    215:                   deleted, fences, rejected>>
  2501:   8843:    223:   /\ expiredFenceOutbox' = {}
  2510:   8852:    228:   /\ fences' = fences \cup deleteInventory
  2523:   8865:    237:         ExpireAbandoned \/ FenceExpired \/ AcceptDualEvidenceGrant \/ InstallAcceptedGrant \/
  2541:   8896:    257:   /\ fences \subseteq Objects
  2554:   8909:    283:                             /\ expiredFenceOutbox = {}
  2556:   8911:    285:                             /\ deleteInventory \subseteq fences
  2558:   8913:    287: FenceBeforeRetire == expiredFenceOutbox \subseteq inventory
  2567:   8922:    291:           InvitationOneUse /\ FenceBeforeRetire /\ DeleteComplete
  3135:    103:     31 | | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
  4208:    297: One local writer lock must span the complete sequence. Required tests include process termination while holding the lock and recovery from stale lock metadata.
  4560:     53: anchor-specific expiry fence. Such a fence can coexist with a different Drop's
  5141:    520: One local writer lock must span the complete sequence. Required tests include process termination while holding the lock and recovery from stale lock metadata.
  5545:    141: are fenced and reclaimed even when their payload reached storage before a
  5641:     35: | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
  5943:   1677: 28 | | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
  7986:    447: +One local writer lock must span the complete sequence. Required tests include process termination while holding the lock and recovery from stale lock metadata.
  8364:   2169:     33  | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
  8517:   2879:     31  | F6-08 — client deletion omits active children and permits | **Core defect resolved; receipt assurance remains open.** Delete freezes the Head and uses authoritative inventory for persisted/pending children, removes their permits and transition reservations, and requires zero residual active state before Head burial. Expired unconfirmed cross-shard children receive an anchor-specific target fence before inventory retirement, including foreign-locator collisions; ordinary Purge a
  8518:   2880:     32  | F6-09 — formal models assume missing implementation bindings | **Model correspondence corrected; independent validation incomplete.** v7 models include observed-Head semantic binding, repair, resource/fence states, complete Grant proofs, reuse/time gates, modes, and inventory deletion. TLC and the executable model ran locally; ProVerif was unavailable. | v7 Python/TLA+/ProVerif sources and checked output |
  9176:   7026:     31  | F6-08 — client deletion omits active children and permits | **Core defect resolved; receipt assurance remains open.** Delete freezes the Head and uses authoritative inventory for persisted/pending children, removes their permits and transition reservations, and requires zero residual active state before Head burial. Expired unconfirmed cross-shard children receive an anchor-specific target fence before inventory retirement, including foreign-locator collisions; ordinary Purge a
  9177:   7027:     32  | F6-09 — formal models assume missing implementation bindings | **Model correspondence corrected; independent validation incomplete.** v7 models include observed-Head semantic binding, repair, resource/fence states, complete Grant proofs, reuse/time gates, modes, and inventory deletion. TLC and the executable model ran locally; ProVerif was unavailable. | v7 Python/TLA+/ProVerif sources and checked output |
  9221:   7187:     33  | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
  9547:    108: Atomic rename alone does not serialize two simultaneously running CLI processes. The local Shelf/journal store requires one writer lock spanning read–verify–prepare–anchor–finalize transactions, with stale-lock recovery that does not discard journals. The source evidence section identifies the implemented locking/synchronization primitives; their filesystem semantics must be tested on every supported platform.
  9566:    127: | Concurrent local process | Requires verified writer-lock coverage; otherwise one process can overwrite another’s journal/checkpoint. |
  9574:    135: | A10-02 | The local writer lock excludes every process that can mutate the same Shelf. | No lost local journal/checkpoint updates. | Run two CLI processes with barriers around load, prepare, CAS, anchor, and save. |
  9634:     31: | F6-08 — client deletion omits active children and permits | **Core defect resolved; receipt assurance remains open.** Delete freezes the Head and uses authoritative inventory for persisted/pending children, removes their permits and transition reservations, and requires zero residual active state before Head burial. Expired unconfirmed cross-shard children receive an anchor-specific target fence before inventory retirement, including foreign-locator collisions; ordinary Purge also inva
  9635:     32: | F6-09 — formal models assume missing implementation bindings | **Model correspondence corrected; independent validation incomplete.** v7 models include observed-Head semantic binding, repair, resource/fence states, complete Grant proofs, reuse/time gates, modes, and inventory deletion. TLC and the executable model ran locally; ProVerif was unavailable. | v7 Python/TLA+/ProVerif sources and checked output |
 10496:    297: One local writer lock must span the complete sequence. Required tests include process termination while holding the lock and recovery from stale lock metadata.
 10960:    248:         self.complete_fences()
 10981:    404:     assert deletion.fences == set(deleted)
 10983:    406:     print("deletion: authoritative inventory removed and fenced revisions, visibility, attachments, grants, transitions, and pending permits")
 13104:    416: /// Anchor-specific locator fences for expired or deleted child authorizations.
 13105:    417: pub(crate) const CHILD_FENCE: TableDefinition<'static, &[u8; 64], u64> =
 13106:    418:     TableDefinition::new("child_fence_v10");
 13107:    419: /// Fence expiry index: `u64be(expiry) || anchor || child`.
 13108:    420: pub(crate) const CHILD_FENCE_EXPIRY: TableDefinition<'static, &[u8; 72], ()> =
 13109:    421:     TableDefinition::new("child_fence_expiry_v10");
 13615:   3456:     let fence_absent = matches!(cause, Burial::Deleted | Burial::Expired);
 13617:   3458:         if fence_absent {
 13688:   3704:     /// Internal cross-shard fences. The facade drains these before returning.
 13689:   3705:     pub(crate) expired_child_fences: Vec<ExpiredChildFence>,
 13702:   3718:             && self.expired_child_fences.is_empty()
 13723:   3739:         self.expired_child_fences
 13724:   3740:             .append(&mut other.expired_child_fences);
 13841:   4718:     fn deletion_fences_an_inflight_child_locator() {
 13843:   4720:         let database = Database::create(directory.path().join("delete-fence.redb")).unwrap();
 13862:   4739:     fn an_expired_locator_collision_fences_only_the_authorizing_anchor() {
 13864:   4741:         let database = Database::create(directory.path().join("foreign-child-fence.redb")).unwrap();
 13880:   4757:         assert!(is_child_fenced(&txn, anchor, child, now).unwrap());
 13881:   4758:         assert!(!is_child_fenced(&txn, foreign_anchor, child, now).unwrap());
 13885:   4762:             txn.open_table(CHILD_FENCE)
 14412:    443:             for fence in core::mem::take(&mut partial.expired_child_fences) {
 14414:    445:                     .shard(fence.child)
 14416:    447:                         fence.anchor,
 14417:    448:                         vec![fence.child],
 14420:    451:                         fence.absolute_max_expiry,
 14425:    456:                         "expired child reservation could not fence its target locator".into(),
 14429:    460:                     .shard(fence.anchor)
 14430:    461:                     .account_purged_children(fence.anchor, vec![fence.child])
 15744:    297: One local writer lock must span the complete sequence. Required tests include process termination while holding the lock and recovery from stale lock metadata.
 17003:   5078:     19:           deleting, deleted, deleteInventory, fences, rejected
 17005:   5080:     21: vars == <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
 17008:   5083:     24:           deleting, deleted, deleteInventory, fences, rejected>>
 17028:   5119:     45:   /\ fences = {}
 17056:   5150:     62:     /\ UNCHANGED <<head, persisted, expiredFenceOutbox, committedHistory, transitionReservations, transitions,
 17058:   5152:     64:                     deleting, deleted, deleteInventory, fences, rejected>>
 17083:   5175:     80:                     deleting, deleted, deleteInventory, fences, rejected>>
 17086:   5178:     83:   \E object \in permits \ (persisted \cup expiredFenceOutbox):
 17090:   5182:     87:     /\ UNCHANGED <<head, permits, permitHeads, inventory, expiredFenceOutbox,
 17098:   5190:     90:                     deleting, deleted, deleteInventory, fences, rejected>>
 17104:   5196:     96:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
 17111:   5203:     99:                     deleting, deleted, deleteInventory, fences, rejected>>
 17116:   5208:    104:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
 17119:   5211:    107:                     deleting, deleted, deleteInventory, fences, rejected>>
 17125:   5217:    107:                     deleting, deleted, deleteInventory, fences, rejected>>
 17154:   5245:    128:                     deleting, deleted, deleteInventory, fences, rejected>>
 17180:   5276:    152:   /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
 17183:   5279:    155:                   deleting, deleted, deleteInventory, fences>>
 17197:   5293:    166:                     deleting, deleted, deleteInventory, fences, rejected>>
 17199:   5295:    168: FenceExpired ==
 17205:   5301:    168: FenceExpired ==
 17206:   5302:    169:   \E object \in expiredFenceOutbox:
 17207:   5303:    170:     /\ expiredFenceOutbox' = expiredFenceOutbox \ {object}
 17219:   5318:    183:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
 17222:   5321:    186:                     deleting, deleted, deleteInventory, fences, rejected>>
 17233:   5332:    191:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
 17236:   5335:    194:                     deleting, deleted, deleteInventory, fences, rejected>>
 17247:   5346:    203:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
 17250:   5349:    206:                     deleting, deleted, deleteInventory, fences, rejected>>
 17261:   5360:    212:   /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
 17264:   5363:    215:                   deleted, fences, rejected>>
 17278:   5377:    223:   /\ expiredFenceOutbox' = {}
 17292:   5391:    237:         ExpireAbandoned \/ FenceExpired \/ AcceptDualEvidenceGrant \/ InstallAcceptedGrant \/
 17313:   5417:    283:                             /\ expiredFenceOutbox = {}
 17315:   5419:    285:                             /\ deleteInventory \subseteq fences
 17317:   5421:    287: FenceBeforeRetire == expiredFenceOutbox \subseteq inventory
 17579:   7210:     45:   /\ fences = {}
 17594:   7225:    194:                     deleting, deleted, deleteInventory, fences, rejected>>
 17613:   7244:    237:         ExpireAbandoned \/ FenceExpired \/ AcceptDualEvidenceGrant \/ InstallAcceptedGrant \/
 17629:   7260:    283:                             /\ expiredFenceOutbox = {}
 17638:   7269:    291:           InvitationOneUse /\ FenceBeforeRetire /\ DeleteComplete
 17940:   8544:     16: VARIABLES head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
 17943:   8547:     19:           deleting, deleted, deleteInventory, fences, rejected
 17945:   8549:     21: vars == <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
 17951:   8555:     21: vars == <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
 17954:   8558:     24:           deleting, deleted, deleteInventory, fences, rejected>>
 17981:   8588:     45:   /\ fences = {}
 18011:   8618:     62:     /\ UNCHANGED <<head, persisted, expiredFenceOutbox, committedHistory, transitionReservations, transitions,
 18018:   8625:     64:                     deleting, deleted, deleteInventory, fences, rejected>>
 18044:   8656:     87:     /\ UNCHANGED <<head, permits, permitHeads, inventory, expiredFenceOutbox,
 18047:   8659:     90:                     deleting, deleted, deleteInventory, fences, rejected>>
 18060:   8672:     96:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
 18063:   8675:     99:                     deleting, deleted, deleteInventory, fences, rejected>>
 18072:   8684:    104:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
 18075:   8687:    107:                     deleting, deleted, deleteInventory, fences, rejected>>
 18100:   8712:    126:     /\ UNCHANGED <<inventory, expiredFenceOutbox, pendingObjects, pendingBytes,
 18102:   8714:    128:                     deleting, deleted, deleteInventory, fences, rejected>>
 18114:   8726:    146:     /\ UNCHANGED <<inventory, expiredFenceOutbox, pendingObjects, pendingBytes,
 18116:   8728:    148:                     deleting, deleted, deleteInventory, fences, rejected>>
 18125:   8737:    152:   /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
 18128:   8740:    155:                   deleting, deleted, deleteInventory, fences>>
 18131:   8743:    158:   \E object \in permits \ (persisted \cup expiredFenceOutbox):
 18132:   8744:    159:     /\ expiredFenceOutbox' = expiredFenceOutbox \cup {object}
 18145:   8757:    166:                     deleting, deleted, deleteInventory, fences, rejected>>
 18147:   8759:    168: FenceExpired ==
 18153:   8765:    170:     /\ expiredFenceOutbox' = expiredFenceOutbox \ {object}
 18157:   8769:    174:     /\ fences' = fences \cup {object}
 18170:   8782:    183:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
 18173:   8785:    186:                     deleting, deleted, deleteInventory, fences, rejected>>
 18184:   8796:    191:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
 18187:   8799:    194:                     deleting, deleted, deleteInventory, fences, rejected>>
 18198:   8810:    203:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
 18201:   8813:    206:                     deleting, deleted, deleteInventory, fences, rejected>>
 18213:   8825:    212:   /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
 18216:   8828:    215:                   deleted, fences, rejected>>
 18223:   8835:    215:                   deleted, fences, rejected>>
 18231:   8843:    223:   /\ expiredFenceOutbox' = {}
 18240:   8852:    228:   /\ fences' = fences \cup deleteInventory
 18253:   8865:    237:         ExpireAbandoned \/ FenceExpired \/ AcceptDualEvidenceGrant \/ InstallAcceptedGrant \/
 18271:   8896:    257:   /\ fences \subseteq Objects
 18284:   8909:    283:                             /\ expiredFenceOutbox = {}
 18286:   8911:    285:                             /\ deleteInventory \subseteq fences
 18288:   8913:    287: FenceBeforeRetire == expiredFenceOutbox \subseteq inventory
 18297:   8922:    291:           InvitationOneUse /\ FenceBeforeRetire /\ DeleteComplete
 18865:    103:     31 | | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
 19911:    297: One local writer lock must span the complete sequence. Required tests include process termination while holding the lock and recovery from stale lock metadata.
 20263:     53: anchor-specific expiry fence. Such a fence can coexist with a different Drop's
 20922:    131: are fenced and reclaimed even when their payload reached storage before a
 21016:     33: | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
 21318:   1677: 28 | | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
 23355:    108: Atomic rename alone does not serialize two simultaneously running CLI processes. The local Shelf/journal store requires one writer lock spanning read–verify–prepare–anchor–finalize transactions, with stale-lock recovery that does not discard journals. The source evidence section identifies the implemented locking/synchronization primitives; their filesystem semantics must be tested on every supported platform.
 23374:    127: | Concurrent local process | Requires verified writer-lock coverage; otherwise one process can overwrite another’s journal/checkpoint. |
 23382:    135: | A10-02 | The local writer lock excludes every process that can mutate the same Shelf. | No lost local journal/checkpoint updates. | Run two CLI processes with barriers around load, prepare, CAS, anchor, and save. |
 23442:     31: | F6-08 — client deletion omits active children and permits | **Core defect resolved; receipt assurance remains open.** Delete freezes the Head and uses authoritative inventory for persisted/pending children, removes their permits and transition reservations, and requires zero residual active state before Head burial. Expired unconfirmed cross-shard children receive an anchor-specific target fence before inventory retirement, including foreign-locator collisions; ordinary Purge also inva
 23443:     32: | F6-09 — formal models assume missing implementation bindings | **Model correspondence corrected; independent validation incomplete.** v7 models include observed-Head semantic binding, repair, resource/fence states, complete Grant proofs, reuse/time gates, modes, and inventory deletion. TLC and the executable model ran locally; ProVerif was unavailable. | v7 Python/TLA+/ProVerif sources and checked output |
 24419:    248:         self.complete_fences()
 24440:    404:     assert deletion.fences == set(deleted)
 24442:    406:     print("deletion: authoritative inventory removed and fenced revisions, visibility, attachments, grants, transitions, and pending permits")
 26524:    416: /// Anchor-specific locator fences for expired or deleted child authorizations.
 26525:    417: pub(crate) const CHILD_FENCE: TableDefinition<'static, &[u8; 64], u64> =
 26526:    418:     TableDefinition::new("child_fence_v10");
 26527:    419: /// Fence expiry index: `u64be(expiry) || anchor || child`.
 26528:    420: pub(crate) const CHILD_FENCE_EXPIRY: TableDefinition<'static, &[u8; 72], ()> =
 26529:    421:     TableDefinition::new("child_fence_expiry_v10");
 27035:   3456:     let fence_absent = matches!(cause, Burial::Deleted | Burial::Expired);
 27037:   3458:         if fence_absent {
 27108:   3704:     /// Internal cross-shard fences. The facade drains these before returning.
 27109:   3705:     pub(crate) expired_child_fences: Vec<ExpiredChildFence>,
 27122:   3718:             && self.expired_child_fences.is_empty()
 27143:   3739:         self.expired_child_fences
 27144:   3740:             .append(&mut other.expired_child_fences);
 27261:   4718:     fn deletion_fences_an_inflight_child_locator() {
 27263:   4720:         let database = Database::create(directory.path().join("delete-fence.redb")).unwrap();
 27282:   4739:     fn an_expired_locator_collision_fences_only_the_authorizing_anchor() {
... 12 more matches
```

### checkpoint

```text
   573:   2515: - Revoked/expired ancestor Grants disable the complete descendant subtree.
   683:     97: highest local checkpoint and a checkpoint with independently signed witness
   684:     98: tree heads. Additional trusted-device checkpoints are bounded, sorted, and
   686:    100: Every checkpoint is verified against the served signed Head before any repair
   744:   2731:     16:           localCheckpoint, servedGeneration, rollbackDetected
   754:   2741:     20:           localCheckpoint, servedGeneration, rollbackDetected>>
   780:   2773:     54:   /\ localCheckpoint = 1
   794:   2787:     64:                     deletions, localCheckpoint, servedGeneration,
   808:   2801:     73:                     deletions, localCheckpoint, servedGeneration,
   823:   2816:     88:                     deletions, localCheckpoint, servedGeneration,
   837:   2830:     96:                     localCheckpoint, servedGeneration, rollbackDetected>>
   862:   2857:    118:                     localCheckpoint, servedGeneration, rollbackDetected>>
   887:   2885:    149:                     localCheckpoint, servedGeneration, rollbackDetected>>
   910:   2908:    161:                     localCheckpoint, servedGeneration, rollbackDetected>>
   936:   2936:    181:   /\ localCheckpoint' = head.generation
   952:   2952:    191:     /\ rollbackDetected' = (generation < localCheckpoint)
   955:   2955:    194:                     purgeAuthorizations, deletions, localCheckpoint>>
  1016:   3052:    266:           RollbackAgainstCheckpointIsDetected
  1187:   3889:    149:                     localCheckpoint, servedGeneration, rollbackDetected>>
  1220:   3953:    260:   servedGeneration < localCheckpoint => rollbackDetected
  1226:   3959:    266:           RollbackAgainstCheckpointIsDetected
  1636:   6035:     16:           localCheckpoint, servedGeneration, rollbackDetected
  1640:   6039:     20:           localCheckpoint, servedGeneration, rollbackDetected>>
  1650:   6049:     54:   /\ localCheckpoint = 1
  1664:   6063:     64:                     deletions, localCheckpoint, servedGeneration,
  1678:   6077:     73:                     deletions, localCheckpoint, servedGeneration,
  1692:   6091:     88:                     deletions, localCheckpoint, servedGeneration,
  1706:   6105:     96:                     localCheckpoint, servedGeneration, rollbackDetected>>
  1720:   6119:    118:                     localCheckpoint, servedGeneration, rollbackDetected>>
  1734:   6133:    149:                     localCheckpoint, servedGeneration, rollbackDetected>>
  1748:   6147:    161:                     localCheckpoint, servedGeneration, rollbackDetected>>
  1762:   6161:    177:                     purgeAuthorizations, localCheckpoint, servedGeneration,
  1766:   6165:    181:   /\ localCheckpoint' = head.generation
  1776:   6175:    191:     /\ rollbackDetected' = (generation < localCheckpoint)
  1779:   6178:    194:                     purgeAuthorizations, deletions, localCheckpoint>>
  1790:   6189:    259: RollbackAgainstCheckpointIsDetected ==
  1791:   6190:    260:   servedGeneration < localCheckpoint => rollbackDetected
  1802:   6203:    266:           RollbackAgainstCheckpointIsDetected
  1832:   6859:    158: /// Hash of a complete authenticated Head plaintext for local rollback checkpoints.
  1833:   6860:    159: pub const HEAD_CHECKPOINT: &[u8] = b"fubix/head-checkpoint-v7";
  1963:   8293:     16:           localCheckpoint, servedGeneration, rollbackDetected
  1967:   8297:     20:           localCheckpoint, servedGeneration, rollbackDetected>>
  1978:   8308:     54:   /\ localCheckpoint = 1
  1991:   8321:     64:                     deletions, localCheckpoint, servedGeneration,
  2005:   8335:     73:                     deletions, localCheckpoint, servedGeneration,
  2019:   8349:     88:                     deletions, localCheckpoint, servedGeneration,
  2033:   8363:     96:                     localCheckpoint, servedGeneration, rollbackDetected>>
  2047:   8377:    118:                     localCheckpoint, servedGeneration, rollbackDetected>>
  2061:   8391:    149:                     localCheckpoint, servedGeneration, rollbackDetected>>
  2086:   8416:    161:                     localCheckpoint, servedGeneration, rollbackDetected>>
  2102:   8432:    177:                     purgeAuthorizations, localCheckpoint, servedGeneration,
  2106:   8436:    181:   /\ localCheckpoint' = head.generation
  2121:   8451:    191:     /\ rollbackDetected' = (generation < localCheckpoint)
  2127:   8457:    191:     /\ rollbackDetected' = (generation < localCheckpoint)
  2130:   8460:    194:                     purgeAuthorizations, deletions, localCheckpoint>>
  2169:   8499:    259: RollbackAgainstCheckpointIsDetected ==
  2170:   8500:    260:   servedGeneration < localCheckpoint => rollbackDetected
  3120:     88:     16 | | Every Head mutation proves historical authority | A persisted `HeadAuthorization` binds exact signed predecessor/successor manifests, both full authority vectors, typed policy evidence, operation/right, authorizer, validity/revocation/ancestry, transition, and monotonic epochs. Store verification and consumption are atomic with CAS. | policy-laundering, root-substitution, expired/revoked/ancestor/stale-policy tests |
  3123:     91:     19 | | Every retained checkpoint is an exact ancestor | Open, refresh, Shelf advancement, and repair replay the authorization manifests and match exact generation, manifest digest, and policy hash. A higher alternate fork and conflicting same-generation anchors fail even if witnessed. | checkpoint-fork and dual-witness regressions; v9 model |
  3124:     92:     20 | | Anchored repair cannot sign below known state | `open_for_repair` validates local, trusted-device, and independently witnessed checkpoints against exact authenticated ancestry before yielding the safe repair handle. Future readers repeat that check for committed `RepairEvidence`. | withheld-newer-checkpoint and repair-fork tests |
  3226:   1590:    269 |         let checkpoint = self
  3229:   1593:    272 |             .and_then(|entry| entry.checkpoint.clone());
  3232:   1596:    275 |             let mut drop = Drop::open_checked(&session, capability, persona, checkpoint).await?;
  3507:   2240: """Executable abstract model of v9 catalog authority/checkpoint merge semantics."""
  3523:   2256:     # Shelf::record preserves title/created_at but unconditionally replaces authority/checkpoint.
  3959:     21: 2. **Checkpoint and witness comparison is generation-based rather than ancestry-based.** Any validly signed alternate fork with a generation greater than the retained checkpoint is accepted without proving that the new authorization chain contains the exact checkpointed manifest. A writer valid before an observed revocation can create a longer alternate fork that omits that revocation and later history. The append-only witness proves that both commitments were logged; it does not prove t
  3976:    154: - descendant relationship between revoker and target.
  4001:    855: | **High** | A global transparency witness is not a per-Drop consistency service | Preserve terminology: “logged/witnessed” is not “descendant/fork-free” |
  4002:    856: | **Medium** | Authorization proof compaction can become a new history-erasure primitive | Use append-only accumulators and checkpoint ancestry, not controller-selected truncation |
  4004:    858: | **Medium** | Current proof time is participant-asserted | Backdating remains possible on unseen forks; only exact retained/witnessed ancestry constrains it |
  4024:     60:                 self.checkpoint = self.journal.successor
  4028:     64:         return "fork-or-descendant-requires-proof"
  4051:      5: The submitted `weda.zip` tree materially implements the previously requested durable, byte-for-byte replay mechanism. The exact signed CAS command is persisted and the recovery state machine distinguishes predecessor, successor, authenticated descendant, fork, unavailable, and corrupt observations.
  4082:     84: local checkpoint:  P
  4086:     88: The service may then replay `P`. Because the client discarded the only object committing to `S`, later ancestry verification begins from `P` and cannot prove that the user previously caused `S` to be committed.
  4103:    109: - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
  4106:    112: - user-visible success occurs only after the successor checkpoint crosses the defined local durability boundary.
  4113:    119:        ∧ DurableLocalCheckpointContains(ExpectedSuccessor(Q))
  4126:    178: Host failure leaves the mutation unsent and the in-memory state non-final. Completion similarly requires durable successor checkpoint persistence before journal cleanup.
  4147:    199: - authenticated descendant handling;
  4184:    265: - trusted-device checkpoint gossip;
  4197:    286: - proof requirements for successor descendants;
  4235:    324: | A10R-04 | Successor ancestry verification is complete and fail-closed. | Safe descendant reconciliation | Return sibling forks, omitted proofs, malformed chains, and valid longer alternate forks. |
  4249:    338: | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
  4251:    340: | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
  4256:    345: | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
  4274:    369: Successor/descendant verification requires:
  4465:    806: | Malicious server | Transition chain, aggregate manifests, local checkpoints, and independent witnesses materially reduce rollback/splice attacks. A malicious server still controls availability and browser delivery. |
  4593:     18:     # Shelf::record preserves title/created_at but unconditionally replaces authority/checkpoint.
  4896:      6: class Checkpoint:
  4901:     11: def old_record_authenticated(current: Checkpoint, incoming: Checkpoint) -> bool:
  4906:     16: def fixed_record_authenticated(current: Checkpoint, incoming: Checkpoint,
  4907:     17:                                ancestry_verified: bool) -> bool:
  4912:     22:     return ancestry_verified
  4931:     41:     a10 = Checkpoint(10, "A10")
  4932:     42:     a11 = Checkpoint(11, "A11")
  4935:     45:     print("- fixed record accepted after ancestry verification:",
  4984:    228: The submitted `weda.zip` tree materially implements the previously requested durable, byte-for-byte replay mechanism. The exact signed CAS command is persisted and the recovery state machine distinguishes predecessor, successor, authenticated descendant, fork, unavailable, and corrupt observations.
  5015:    307: local checkpoint:  P
  5019:    311: The service may then replay `P`. Because the client discarded the only object committing to `S`, later ancestry verification begins from `P` and cannot prove that the user previously caused `S` to be committed.
  5036:    332: - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
  5039:    335: - user-visible success occurs only after the successor checkpoint crosses the defined local durability boundary.
  5046:    342:        ∧ DurableLocalCheckpointContains(ExpectedSuccessor(Q))
  5059:    401: Host failure leaves the mutation unsent and the in-memory state non-final. Completion similarly requires durable successor checkpoint persistence before journal cleanup.
  5080:    422: - authenticated descendant handling;
  5117:    488: - trusted-device checkpoint gossip;
  5130:    509: - proof requirements for successor descendants;
  5168:    547: | A10R-04 | Successor ancestry verification is complete and fail-closed. | Safe descendant reconciliation | Return sibling forks, omitted proofs, malformed chains, and valid longer alternate forks. |
  5182:    561: | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
  5184:    563: | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
  5189:    568: | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
  5207:    592: Successor/descendant verification requires:
  5228:    727:                 self.checkpoint = self.journal.successor
  5232:    731:         return "fork-or-descendant-requires-proof"
  5285:   1539:     88 |                     deletions, localCheckpoint, servedGeneration,
  5293:   1547:     96 |                     localCheckpoint, servedGeneration, rollbackDetected>>
  5318:   1569:    118 |                     localCheckpoint, servedGeneration, rollbackDetected>>
  5343:   1600:    149 |                     localCheckpoint, servedGeneration, rollbackDetected>>
  5493:     28: and proves the exact successor or a descendant before atomically advancing the
  5499:     34: On restart, recovery opens against the retained trusted checkpoint and the
  5504:     39: - authenticated descendant: prove the exact successor in its authorization
  5505:     40:   lineage, preserve the newer checkpoint, and finish the intent;
  5511:     46: newer ancestry-proven checkpoint. A locally anchored journal paired with a served
  5527:     62: the existing anchor before exact ancestry is proved. Catalog checkpoints are
  5541:    137: every quota class and every descendant is charged both to its leaf Grant and to
  5543:    139: many descendants therefore cannot multiply capacity. Controller object, byte,
  5570:    176: the current Head, service ACL, authorization ancestry, and every retained
  5571:    177: checkpoint without traversing semantic history, so a purged Drop can still be
  5596:    202: retained exact checkpoints, and unproved recovery rejection. The v10 ProVerif
  5619:     13: | Reported mutation has a durable exact request and successor | Native and browser clients persist an encrypted `PendingMutation` containing the complete canonical signed CAS request, nonce, predecessor, and exact successor before any send. No post-send reply—including `Accepted` or a valid rejection—clears it. An apparent acceptance is followed by an authenticated fetch from the retained predecessor. Recovery validates every binding; replays identical bytes only at the exact predecessor
  5622:     16: | Shelf advancement requires typed ancestry evidence | Public `record`/import is equality-only for a retained checkpoint. `AuthenticatedObservation` is opaque outside the client and carries the exact manifest map produced by authorization-chain replay; only `record_authenticated` can advance a generation. | untrusted-record rejection plus authenticated-record advancement; checkpoint-fork suite |
  5626:     20: | Every Head mutation proves historical authority | A persisted `HeadAuthorization` binds exact signed predecessor/successor manifests, both full authority vectors, typed policy evidence, operation/right, authorizer, validity/revocation/ancestry, transition, and monotonic epochs. Store verification and consumption are atomic with CAS. | policy-laundering, root-substitution, expired/revoked/ancestor/stale-policy tests |
  5629:     23: | Every retained checkpoint is an exact ancestor | Open, refresh, Shelf advancement, and repair replay the authorization manifests and match exact generation, manifest digest, and policy hash. A higher alternate fork and conflicting same-generation anchors fail even if witnessed. | checkpoint-fork and dual-witness regressions; v10 model |
  5630:     24: | Anchored repair cannot sign below known state | `open_for_repair` validates local, trusted-device, and independently witnessed checkpoints against exact authenticated ancestry before yielding the safe repair handle. Future readers repeat that check for committed `RepairEvidence`. | withheld-newer-checkpoint and repair-fork tests |
  5639:     33: | Storage is resource-bounded | Pending permits expire; committed and pending history are separate; Drop/Grant byte/object/permit ceilings and controller reserves are transactional. Per-Grant class ceilings are signed and fair by default; nested quotas attenuate, and descendants are also charged to their top-level delegation-subtree budget. | quota, nested-budget, expiry, collector, large-history, and model tests |
  5708:    422: | A7-06 | Repair is intended to establish a trustworthy cut after corruption | F7-03/F7-04 severity | Attempt repair while pre-repair permits and higher witnessed checkpoints exist |
  5709:    423: | A7-07 | The hardened profile includes an independent witness or equivalent checkpoint source | Rollback-resistance claims | Operate witness and storage under separate keys/operators; test fork and withholding scenarios |
  5710:    424: | A7-08 | Scoped signing keys may be revoked, expire, or have limited rights | F7-02 | Generate histories signed by expired, revoked, descendant-revoked, and underprivileged keys |
  5722:    436: | **High** | Rooted authorization checkpoints | Allows safe compaction without retaining unbounded full policy history |
  5838:    573: 1427 |             && is_descendant_of(old, target, revoker)
  5921:   1628:  97 | highest local checkpoint and a checkpoint with independently signed witness
  5922:   1629:  98 | tree heads. Additional trusted-device checkpoints are bounded, sorted, and
  5924:   1631: 100 | Every checkpoint is verified against the served signed Head before any repair
  5931:   1665: 16 | | Every Head mutation proves historical authority | A persisted `HeadAuthorization` binds exact signed predecessor/successor manifests, full predecessor ACL, both policy commitments, operation/right, authorizer, validity/revocation/ancestry, transition, and monotonic epochs. Store verification and consumption are atomic with CAS. | authority-laundering, expired/revoked/ancestor/stale-policy tests |
  5934:   1668: 19 | | Anchored repair cannot sign below known state | `open_for_repair` validates local, trusted-device, and independently witnessed checkpoints against the served predecessor before yielding the safe repair handle. `RepairEvidence` commits classified anchors and the exact quarantine interval. | withheld-newer-checkpoint integration test |
  5962:      9: | F9-02 | Closed: recovered checkpoints remain candidates; existing anchors and capabilities are retained; all anchors require exact authenticated ancestry before promotion. |
  5983:     30: | F10-01 | Closed: the journal stores the complete canonical signed CAS request before send. Recovery validates its signature and all request/predecessor/successor bindings and replays those identical bytes only when the authenticated service state is the exact predecessor. Exact successor and descendant states finalize without reconstruction or replay; unavailable, malformed, corrupt, and forked states preserve the journal. |
  5984:     31: | F10-02 | Closed: successor anchoring is idempotent. An already anchored exact successor or newer proven descendant is preserved, the mutation phase can advance again safely, and an anchored-predecessor contradiction fails closed. |
  6003:     50: | F10R-01 | Closed: the response-driven journal deletion API was removed. Every post-send outcome, including apparent acceptance, preserves the exact request until an authenticated follow-up observation proves the successor/descendant and durable anchoring completes. Integration tests cover false acceptance and replace a successfully committed Head CAS response with every protocol rejection code. Automatic edit/rotation retry on an ambiguous `Conflict` was removed. |
  6026:     17: - the local rollback checkpoint is checked before replacement;
  6047:     53: - Head-cell creation, retrieval, comparison, and checkpointing;
  6070:    105: | Local-state-loss user | Recovers from the Recovery Key with no trusted current checkpoint except independently retained witness material |
  6322:    152: ## Relevant unchanged file: `docs/fubix-v8-checkpoint-fork-model.py`
  6328:    158:      2  """Executable model of Fubix v8's higher-generation checkpoint bypass.
  6330:    160:      4  Mirrors Shelf::verify_checkpoint():
  6614:    696:    164  /// Hash of a complete authenticated Head plaintext for local rollback checkpoints.
  6615:    697:    165  pub const HEAD_CHECKPOINT: &[u8] = b"fubix/head-checkpoint-v10";
  6633:    715:    164  /// Hash of a complete authenticated Head plaintext for local rollback checkpoints.
  6634:    716:    165  pub const HEAD_CHECKPOINT: &[u8] = b"fubix/head-checkpoint-v10";
  7026:   1717:     69      /// Signed aggregate manifest digest for rollback checkpointing.
  7378:    565: Grant rights, ancestry, revocation, and time
  7492:    123: | **Shelf** | The client-side collection of Drop descriptors, grants, checkpoints, and recovery metadata. | Preferred over *Vault* and *Satchel*. “Vault” suggests one stable server object; “Satchel” is less immediately intelligible. |
  7786:     14: | C-03 rollback/witness non-functional | Implemented in clients: prior checkpoint is loaded before `Drop::open_checked`; complete Head digest and Grant hash are pinned. Witness receipts bind the Head and verify inclusion/signature/consistency | rollback integration test and Merkle proof suite |
  7829:    155: +The submitted `weda.zip` tree materially implements the previously requested durable, byte-for-byte replay mechanism. The exact signed CAS command is persisted and the recovery state machine distinguishes predecessor, successor, authenticated descendant, fork, unavailable, and corrupt observations.
  7860:    234: +local checkpoint:  P
  7864:    238: +The service may then replay `P`. Because the client discarded the only object committing to `S`, later ancestry verification begins from `P` and cannot prove that the user previously caused `S` to be committed.
  7881:    259: +- a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
  7884:    262: +- user-visible success occurs only after the successor checkpoint crosses the defined local durability boundary.
  7891:    269: +       ∧ DurableLocalCheckpointContains(ExpectedSuccessor(Q))
  7904:    328: +Host failure leaves the mutation unsent and the in-memory state non-final. Completion similarly requires durable successor checkpoint persistence before journal cleanup.
  7925:    349: +- authenticated descendant handling;
  7962:    415: +- trusted-device checkpoint gossip;
  7975:    436: +- proof requirements for successor descendants;
  8013:    474: +| A10R-04 | Successor ancestry verification is complete and fail-closed. | Safe descendant reconciliation | Return sibling forks, omitted proofs, malformed chains, and valid longer alternate forks. |
  8027:    488: +| Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
  8029:    490: +| Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
  8034:    495: +| Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
  8052:    519: +Successor/descendant verification requires:
  8073:    682: +                self.checkpoint = self.journal.successor
  8077:    686: +        return "fork-or-descendant-requires-proof"
  8180:   1823:      5  The submitted `weda.zip` tree materially implements the previously requested durable, byte-for-byte replay mechanism. The exact signed CAS command is persisted and the recovery state machine distinguishes predecessor, successor, authenticated descendant, fork, unavailable, and corrupt observations.
  8207:   1893:    109  - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
  8210:   1896:    112  - user-visible success occurs only after the successor checkpoint crosses the defined local durability boundary.
  8217:   1903:    119         ∧ DurableLocalCheckpointContains(ExpectedSuccessor(Q))
  8230:   1963:    178  Host failure leaves the mutation unsent and the in-memory state non-final. Completion similarly requires durable successor checkpoint persistence before journal cleanup.
  8282:   2034:    286  - proof requirements for successor descendants;
  8295:   2047:    324  | A10R-04 | Successor ancestry verification is complete and fail-closed. | Safe descendant reconciliation | Return sibling forks, omitted proofs, malformed chains, and valid longer alternate forks. |
  8309:   2061:    338  | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
  8311:   2063:    340  | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
  8316:   2068:    345  | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
  8334:   2139:     30  | F10-01 | Closed: the journal stores the complete canonical signed CAS request before send. Recovery validates its signature and all request/predecessor/successor bindings and replays those identical bytes only when the authenticated service state is the exact predecessor. Exact successor and descendant states finalize without reconstruction or replay; unavailable, malformed, corrupt, and forked states preserve the journal. |
  8335:   2140:     31  | F10-02 | Closed: successor anchoring is idempotent. An already anchored exact successor or newer proven descendant is preserved, the mutation phase can advance again safely, and an anchored-predecessor contradiction fails closed. |
  8351:   2156:     13  | Reported mutation has a durable exact request and successor | Native and browser clients persist an encrypted `PendingMutation` containing the complete canonical signed CAS request, nonce, predecessor, and exact successor before any send. Recovery validates every binding; replays identical bytes only at the exact predecessor; finalizes an exact successor or authenticated descendant; and preserves unavailable, corrupt, or forked intents. Local anchoring is idempotent, one pendin
  8352:   2157:     14  | Shelf advancement requires typed ancestry evidence | Public `record`/import is equality-only for a retained checkpoint. `AuthenticatedObservation` is opaque outside the client and carries the exact manifest map produced by authorization-chain replay; only `record_authenticated` can advance a generation. | untrusted-record rejection plus authenticated-record advancement; checkpoint-fork suite |
  8362:   2167:     31  | Storage is resource-bounded | Pending permits expire; committed and pending history are separate; Drop/Grant byte/object/permit ceilings and controller reserves are transactional. Per-Grant class ceilings are signed and fair by default; nested quotas attenuate, and descendants are also charged to their top-level delegation-subtree budget. | quota, nested-budget, expiry, collector, large-history, and model tests |
  8389:   2214:    166  the current Head, service ACL, authorization ancestry, and every retained
  8390:   2215:    167  checkpoint without traversing semantic history, so a purged Drop can still be
  8407:   2232:    192  retained exact checkpoints, and unproved recovery rejection. The v10 ProVerif
  8452:   2754:    109  - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
  8467:   2769:    199  - authenticated descendant handling;
  8492:   2795:    338  | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
  8494:   2797:    340  | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
  8568:   3113:   1539      88 |                     deletions, localCheckpoint, servedGeneration,
  8576:   3121:   1547      96 |                     localCheckpoint, servedGeneration, rollbackDetected>>
  8590:   3135:   1569     118 |                     localCheckpoint, servedGeneration, rollbackDetected>>
  8604:   3149:   1600     149 |                     localCheckpoint, servedGeneration, rollbackDetected>>
  8629:   3235:   2731      16:           localCheckpoint, servedGeneration, rollbackDetected
  8639:   3245:   2741      20:           localCheckpoint, servedGeneration, rollbackDetected>>
  8655:   3261:   2773      54:   /\ localCheckpoint = 1
  8667:   3273:   2787      64:                     deletions, localCheckpoint, servedGeneration,
  8683:   3289:   2801      73:                     deletions, localCheckpoint, servedGeneration,
  8695:   3301:   2816      88:                     deletions, localCheckpoint, servedGeneration,
  8709:   3315:   2830      96:                     localCheckpoint, servedGeneration, rollbackDetected>>
  8723:   3329:   2857     118:                     localCheckpoint, servedGeneration, rollbackDetected>>
  8737:   3343:   2885     149:                     localCheckpoint, servedGeneration, rollbackDetected>>
  8756:   3376:   2936     181:   /\ localCheckpoint' = head.generation
  8772:   3392:   2952     191:     /\ rollbackDetected' = (generation < localCheckpoint)
  8775:   3395:   2955     194:                     purgeAuthorizations, deletions, localCheckpoint>>
  8829:   3465:   3889     149:                     localCheckpoint, servedGeneration, rollbackDetected>>
  8862:   3636:    242  /// `trusted_devices` contains the highest checkpoint obtained from each other
  8870:   3838:    529              checkpoint.into_iter().collect(),
  8878:   3846:    534      /// Opens only after proving the served Head is an exact descendant of every
  8884:   3852:    540          mut checkpoints: Vec<Checkpoint>,
  8886:   3854:    542          checkpoints.sort_unstable_by_key(|checkpoint| checkpoint.generation);
  8887:   3855:    543          for pair in checkpoints.windows(2) {
  9006:   5346:    242  /// `trusted_devices` contains the highest checkpoint obtained from each other
  9051:   6747:      5  The submitted `weda.zip` tree materially implements the previously requested durable, byte-for-byte replay mechanism. The exact signed CAS command is persisted and the recovery state machine distinguishes predecessor, successor, authenticated descendant, fork, unavailable, and corrupt observations.
  9074:   6787:    178  Host failure leaves the mutation unsent and the in-memory state non-final. Completion similarly requires durable successor checkpoint persistence before journal cleanup.
  9201:   7167:     13  | Reported mutation has a durable exact request and successor | Native and browser clients persist an encrypted `PendingMutation` containing the complete canonical signed CAS request, nonce, predecessor, and exact successor before any send. Recovery validates every binding; replays identical bytes only at the exact predecessor; finalizes an exact successor or authenticated descendant; and preserves unavailable, corrupt, or forked intents. Local anchoring is idempotent, one pendin
  9202:   7168:     14  | Shelf advancement requires typed ancestry evidence | Public `record`/import is equality-only for a retained checkpoint. `AuthenticatedObservation` is opaque outside the client and carries the exact manifest map produced by authorization-chain replay; only `record_authenticated` can advance a generation. | untrusted-record rejection plus authenticated-record advancement; checkpoint-fork suite |
  9206:   7172:     18  | Every Head mutation proves historical authority | A persisted `HeadAuthorization` binds exact signed predecessor/successor manifests, both full authority vectors, typed policy evidence, operation/right, authorizer, validity/revocation/ancestry, transition, and monotonic epochs. Store verification and consumption are atomic with CAS. | policy-laundering, root-substitution, expired/revoked/ancestor/stale-policy tests |
  9209:   7175:     21  | Every retained checkpoint is an exact ancestor | Open, refresh, Shelf advancement, and repair replay the authorization manifests and match exact generation, manifest digest, and policy hash. A higher alternate fork and conflicting same-generation anchors fail even if witnessed. | checkpoint-fork and dual-witness regressions; v10 model |
  9210:   7176:     22  | Anchored repair cannot sign below known state | `open_for_repair` validates local, trusted-device, and independently witnessed checkpoints against exact authenticated ancestry before yielding the safe repair handle. Future readers repeat that check for committed `RepairEvidence`. | withheld-newer-checkpoint and repair-fork tests |
  9219:   7185:     31  | Storage is resource-bounded | Pending permits expire; committed and pending history are separate; Drop/Grant byte/object/permit ceilings and controller reserves are transactional. Per-Grant class ceilings are signed and fair by default; nested quotas attenuate, and descendants are also charged to their top-level delegation-subtree budget. | quota, nested-budget, expiry, collector, large-history, and model tests |
  9249:   7270:    192  retained exact checkpoints, and unproved recovery rejection. The v10 ProVerif
  9349:     14:   proved descendants, forks, authority attenuation, and the browser durability
  9476:     14: | F10-02 | **Critical** | A crash after the successor checkpoint is durably anchored but before journal cleanup is not recognized as a completed mutation. | Restart can reject the already committed local state or leave the Drop blocked by a stale journal. |
  9477:     15: | F10-03 | **High** | The authenticated checkpoint-recording path rejects a legitimate higher-generation Head. | Successful mutations can fail during local anchoring and be reported inconsistently despite authenticated ancestry. |
  9480:     18: Dynamic source-evidence anchors: mutation journal — `docs/colleague-review-integrated-architecture-v2.md:424`; `crates/fubix-cli/src/main.rs:857`; `crates/fubix-cli/src/main.rs:1285`; `crates/fubix-cli/src/app.rs:10`; `crates/fubix-cli/src/app.rs:126`; `crates/fubix-cli/src/app.rs:135`; `crates/fubix-cli/src/app.rs:177`; `crates/fubix-proto/src/wire.rs:1253`; Shelf/checkpoint recording — `docs/asd2-v3-static-evidence.md:845`; `docs/asd2-v3-static-evidence.md:1267`; `docs/asd2-v3-static-e
  9492:     30: | Authenticated descendant of successor | Verify exact ancestry from successor before advancing the local anchor. |
  9506:     44: 5. durably anchor the successor checkpoint;
  9513:     51: local checkpoint == journal.expected_successor
  9517:     55: must verify that remote state is the exact successor or an authenticated descendant and then complete cleanup. Treating that state as contradictory makes the journal itself a denial-of-service primitive.
  9521:     59: A checkpoint writer must distinguish two APIs:
  9524:     62: - authenticated recording, whose caller has already proven exact ancestry against the retained checkpoint.
  9526:     64: The submitted implementation conflates those paths and rejects the authenticated successor. The correction admits a higher generation only through the ancestry-verified path, while preserving hard failure for same-generation manifest disagreement and unverified replacement.
  9540:     78: 3. A local checkpoint is never advanced before full Head and ancestry authentication.
  9564:    125: | Malicious server replaying predecessor | Retained checkpoint and exact ancestry verification reject rollback after the successor was anchored. |
  9565:    126: | Malicious server serving unrelated higher generation | Generation alone is insufficient; exact ancestry remains mandatory. |
  9566:    127: | Concurrent local process | Requires verified writer-lock coverage; otherwise one process can overwrite another’s journal/checkpoint. |
... 385 more matches
```

### batch

```text
   491:   2029:    344          if !execution.finalize && !primary.complete_purge_batch(execution.clone()).await? {
   493:   2031:    346                  "purge chunk could not be recorded as complete".into(),
   519:   2057:   2115  /// Removes an already-authorized chunk, accepting only objects cryptographically
   552:   2094:   2152          execution.batch_index,
  2906:   9365:     76: /// Largest number of chunks one purge operation may register.
  2907:   9366:     77: pub const MAX_PURGE_BATCHES: u32 = 256;
  3037:  10435:    252:         batch_count: u32::from(!targets.is_empty()),
  3649:   1093:    244 |                 self.purge_chunk(
  3654:   1098:    249 |                     batch_index,
  3656:   1100:    251 |                     chunk.to_vec(),
  3663:   1107:    262 |         self.purge_chunk(
  3668:   1112:    267 |             batch_count,
  3676:   1120:    277 |     async fn purge_chunk(
  3682:   1126:    283 |         batch_index: u32,
  3696:   1140:    295 |             body_hash: body_hash(&purge_body(&manifest, batch_index, finalize, &targets)),
  4511:    883: | Revision/content sealing | O(m) for m bytes | O(m), or O(chunk) with streaming redesign |
  4516:    888: | Complete delete | O(n) | O(batch) client/server working memory |
  4615:     73:     75 | /// Durable signed purge chunks, keyed by anchor, operation id, and batch index.
  4616:     74:     76 | pub(crate) const PURGE_BATCH: TableDefinition<'static, &[u8; 52], &[u8]> =
  4617:     75:     77 |     TableDefinition::new("purge_batch");
  4619:     77:     79 | pub(crate) const PURGE_BATCH_EXPIRY: TableDefinition<'static, &[u8; 60], ()> =
  4620:     78:     80 |     TableDefinition::new("purge_batch_expiry");
  4645:    317:   1134 | /// Authorizes one signed purge-manifest chunk against the live Head anchor.
  4660:    332:   1149 |         command.batch_index,
  4664:    336:   1153 |     let expected_batches = command
  4669:    341:   1158 |     let chunk_shape = if command.finalize {
  4670:    342:   1159 |         command.targets.is_empty() && command.batch_index == command.manifest.batch_count
  4685:    377:   1194 |             register_purge_batch(txn, command)?
  4758:    476:    339 |                 .complete_purge_batch(command.locator, command.manifest, command.batch_index)
  4762:    480:    343 |                 "purge chunk could not be recorded as complete".into(),
  4841:    557:    277 |         batch_index: request.batch_index,
  5642:     36: | Purge cannot finalize Head state | Purge uses its own signed multi-chunk operation and never calls Head mutation completion. Pending Head intents are reconciled while opening, before purge begins. | CLI purge boundary regression; executable model |
  5738:     28: list and manifest, batch index, and finalizer bit. Only the server receipt clock
  5781:    104: and manifest, purge manifest, batch index/finalizer, target list, request
  5788:    111: One chunk contains at most 256 targets; one operation contains at most 256
  5789:    112: chunks and 65,536 total targets. Canonical ordering, full-set hashing, completed
  5790:    113: chunk accounting, and anchor equality are mandatory. Delete and purge still
  6275:    101:     12    expected_generation, manifest, batch_index, and finalize fields after an
  6365:    301:     30      batch: int
  6570:    652:     76  /// Largest number of chunks one purge operation may register.
  6571:    653:     77  pub const MAX_PURGE_BATCHES: u32 = 256;
  6589:    671:     76  /// Largest number of chunks one purge operation may register.
  6590:    672:     77  pub const MAX_PURGE_BATCHES: u32 = 256;
  6895:   1253:     13  //! applies **a batch of mutations inside one transaction, with one fsync**. This
  6900:   1258:     18  //!   flight. Under load the batch grows on its own, so the system gets more
  7098:   1828:    262          batch_count: u32::from(!targets.is_empty()),
  7115:   1845:     44                  purge_batches = report.purge_batches_reclaimed,
  7192:    118: - batch index;
  7228:    167:    - `batch_count = 0`;
  7245:    184: - caller-controlled `batch_count` execution in `finish_purge()` after deletion, allowing severe shard-writer CPU/database exhaustion with a very large `u32` value.
  7272:    257: - dispatch targets from the durable authenticated `PurgeBatchRecord`, not from the current caller after a replay result;
  7275:    260: - impose a strict protocol maximum on `batch_count` before every loop, including replay paths.
  7287:    272: Changed fields must independently include operation, locator, object kind, body, authority set, Grant, signature, generation, expected manifest, expiry, anchor, target list, purge manifest, batch index, and `finalize`. Repeat on one-shard and multi-shard configurations, before and after revocation, and across two unrelated Drops.
  7348:    535: - purge batches/finalization;
  7377:    564: purge batches and delete finalizer
  7606:    612: A metadata claim must include the underlying storage layer. Possible controls include append-only packed segments with bucketed flushes, explicit timestamp normalization where supported, encrypted object stores whose visible object mutation cadence is batched, and strict backup-retention policy. None removes live timing from the process itself.
  7766:   1478: | A-21 | Anonymous quota roles do not trivially correlate. | Token unlinkability. | Correlate issuance and redemption by IP, timing, batch, token class, and payment event. |
  8365:   2170:     34  | Purge cannot finalize Head state | Purge uses its own signed multi-chunk operation and never calls Head mutation completion. Pending Head intents are reconciled while opening, before purge begins. | CLI purge boundary regression; executable model |
  8976:   5130:    471              body_hash: body_hash(&purge_body(&manifest, batch_index, finalize, &targets)),
  9222:   7188:     34  | Purge cannot finalize Head state | Purge uses its own signed multi-chunk operation and never calls Head mutation completion. Pending Head intents are reconciled while opening, before purge begins. | CLI purge boundary regression; executable model |
  9425:    466: 4. **Complete command commitments.** Locator, payload, authority replacement, signed request, child anchor, purge targets, batch index, and finalizer are covered.
  9590:    151: - Purging \(p\) server inventory records is \(O(p)\), preferably in bounded idempotent batches.
 10218:    653: A purge request accepts at most 256 target locators. Revision traversal permits up to 4096 objects. `purge_history()` and `delete()` collect all reachable locators and issue one request; there is no chunking or transaction manifest.
 10222:    657: **Required fix:** Introduce a signed, idempotent multi-part purge manifest with an operation ID and target-set commitment. Process bounded chunks, verify completion, and delete the current control anchor only after all intended children have been accounted for.
 10590:     12:   expected_generation, manifest, batch_index, and finalize fields after an
 10641:    106:         # finish_purge would additionally loop over caller-controlled batch_count.
 10718:    212:         batch_count=0,
 11256:     30:     batch: int
 11343:    185:         "purge_manifest": "manifest-B", "batch": 1, "finalize": True,
 11624:    398:         let batch_count = u32::try_from(targets.len().div_ceil(MAX_PURGE_TARGETS))
 11625:    399:             .map_err(|_| ClientError::Verification("purge has too many chunks".into()))?;
 11630:    404:             batch_count,
 11634:    408:         for (index, chunk) in targets.chunks(MAX_PURGE_TARGETS).enumerate() {
 11635:    409:             let batch_index = u32::try_from(index)
 11636:    410:                 .map_err(|_| ClientError::Verification("purge has too many chunks".into()))?;
 11638:    412:                 self.purge_chunk(
 11644:    418:                     batch_index,
 11646:    420:                     chunk.to_vec(),
 11659:    433:         self.purge_chunk(
 11665:    439:             batch_count,
 11676:    450:         reason = "a purge chunk binds its full manifest"
 11678:    452:     async fn purge_chunk(
 11685:    459:         batch_index: u32,
 11697:    471:             body_hash: body_hash(&purge_body(&manifest, batch_index, finalize, &targets)),
 12253:   2427: /// Histories larger than one wire chunk are committed and accounted under one
 12672:    278:         batch_index: request.batch_index,
 12732:     44:                 purge_batches = report.purge_batches_reclaimed,
 12813:    262:         batch_count: u32::from(!targets.is_empty()),
 12867:    540:         batch_index: 0,
 12937:    679:                 batch_index: 0,
 13121:    433: /// Durable signed purge chunks, keyed by anchor, operation id, and batch index.
 13122:    434: pub(crate) const PURGE_BATCH: TableDefinition<'static, &[u8; 52], &[u8]> =
 13123:    435:     TableDefinition::new("purge_batch");
 13125:    437: pub(crate) const PURGE_BATCH_EXPIRY: TableDefinition<'static, &[u8; 60], ()> =
 13126:    438:     TableDefinition::new("purge_batch_expiry");
 13146:    458: struct PurgeBatchRecord {
 13157:    500: impl Decode for PurgeBatchRecord {
 13168:    511:         let batch_index = map.key(5)?.u32()?;
 13197:    549:     pub(crate) batch_index: u32,
 13213:    585: fn purge_batch_key(anchor: Locator, operation_id: RequestNonce, batch_index: u32) -> [u8; 52] {
 13217:    589:     key[48..].copy_from_slice(&batch_index.to_be_bytes());
 13221:    593: fn purge_batch_expiry_key(expiry: Timestamp, batch_key: [u8; 52]) -> [u8; 60] {
 13224:    596:     key[8..].copy_from_slice(&batch_key);
 13296:   3134: /// Authorizes one signed purge-manifest chunk against the live Head anchor.
 13315:   3153:                 load_purge_record(txn, command.locator, command.manifest, command.batch_index)?
 13340:   3178:         command.batch_index,
 13344:   3182:     let expected_batches = command
 13349:   3187:     let chunk_shape = if command.finalize {
 13350:   3188:         command.targets.is_empty() && command.batch_index == command.manifest.batch_count
 13352:   3190:         !command.targets.is_empty() && command.batch_index < command.manifest.batch_count
 13357:   3195:             && command.batch_index == 0
 13359:   3197:             && command.manifest.batch_count == 0);
 13368:   3206:         || command.manifest.batch_count > fubix_proto::wire::MAX_PURGE_BATCHES
 13369:   3207:         || command.manifest.batch_count != expected_batches
 13372:   3210:         || !chunk_shape
 13435:   3273:                 let key = purge_batch_key(
 13438:   3276:                     command.batch_index,
 13440:   3278:                 txn.open_table(PURGE_BATCH)?
 13473:   3315:     batch_index: u32,
 13474:   3316: ) -> Result<Option<PurgeBatchRecord>> {
 13475:   3317:     let key = purge_batch_key(anchor, manifest.operation_id, batch_index);
 13476:   3318:     txn.open_table(PURGE_BATCH)?
 13478:   3320:         .map(|stored| decode(stored.value(), "purge batch"))
 13488:   3330: ) -> Result<Option<PurgeBatchRecord>> {
 13489:   3331:     let key = purge_batch_key(
 13492:   3334:         command.batch_index,
 13497:   3339:     let expected = PurgeBatchRecord {
 13512:   3353:     let mut table = txn.open_table(PURGE_BATCH)?;
 13514:   3355:         let existing: PurgeBatchRecord = decode(stored.value(), "purge batch")?;
 13519:   3360:             && existing.batch_index == expected.batch_index
 13528:   3369:     txn.open_table(PURGE_BATCH_EXPIRY)?
 13529:   3370:         .insert(&purge_batch_expiry_key(expected.expires_at, key), ())?;
 13534:   3375:     let table = txn.open_table(PURGE_BATCH)?;
 13536:   3377:     for batch_index in 0..command.manifest.batch_count {
 13537:   3378:         let key = purge_batch_key(command.locator, command.manifest.operation_id, batch_index);
 13541:   3382:         let batch: PurgeBatchRecord = decode(stored.value(), "purge batch")?;
 13542:   3383:         if !batch.completed
 13543:   3384:             || batch.operation != command.request.context.operation
 13544:   3385:             || batch.expected_generation != command.request.context.expected_generation
 13545:   3386:             || Some(batch.expected_manifest) != command.request.context.expected_manifest
 13546:   3387:             || batch.manifest != command.manifest
 13547:   3388:             || batch.batch_index != batch_index
 13548:   3389:             || batch.finalize
 13552:   3393:         all_targets.extend(batch.targets);
 13559:   3400: /// Marks a fully accounted child chunk durable on the anchor shard.
 13560:   3401: pub(crate) fn complete_purge_batch(
 13567:   3408:     let key = purge_batch_key(
 13570:   3411:         execution.batch_index,
 13572:   3413:     let mut table = txn.open_table(PURGE_BATCH)?;
 13573:   3414:     let mut batch: PurgeBatchRecord = {
 13577:   3418:         decode(stored.value(), "purge batch")?
 13579:   3420:     if !batch.matches_execution(execution) {
 13582:   3423:     batch.completed = true;
 13583:   3424:     table.insert(&key, batch.to_canonical().as_slice())?;
 13598:   3439:         execution.batch_index,
 13603:   3444: /// Removes an already-authorized chunk, accepting only objects cryptographically
 13663:   3629:         execution.batch_index,
 13684:   3700:     /// Abandoned purge-manifest batches that were reclaimed.
 13685:   3701:     pub purge_batches_reclaimed: usize,
 13701:   3717:             && self.purge_batches_reclaimed == 0
 13720:   3736:         self.purge_batches_reclaimed = self
 13721:   3737:             .purge_batches_reclaimed
 13722:   3738:             .saturating_add(other.purge_batches_reclaimed);
 13801:   4066:         let index = txn.open_table(PURGE_BATCH_EXPIRY)?;
 13810:   4075:         let batch_key = <[u8; 52]>::try_from(key.get(8..).ok_or(StoreError::Corrupt {
 13816:   4081:         txn.open_table(PURGE_BATCH)?.remove(&batch_key)?;
 13817:   4082:         txn.open_table(PURGE_BATCH_EXPIRY)?.remove(&key)?;
 13818:   4083:         report.purge_batches_reclaimed = report.purge_batches_reclaimed.saturating_add(1);
 13965:    192:     /// Exact command identity for one purge chunk or finalizer.
 13977:    204:             map.key(5).uint(u64::from(self.batch_index));
 13999:    384:                 batch_count: 1,
 14001:    386:             batch_index: 0,
 14041:    426:                     batch_count: 2,
 14047:    432:                 batch_index: 1,
 14166:      1: //! One storage shard: a database, a writer thread, and a batching commit loop.
 14178:     13: //! applies **a batch of mutations inside one transaction, with one fsync**. This
 14183:     18: //!   flight. Under load the batch grows on its own, so the system gets more
 14241:    386:     pub(crate) async fn complete_purge_batch(&self, execution: PurgeExecution) -> Result<bool> {
 14242:    387:         self.submit(|reply| Job::CompletePurgeBatch { execution, reply })
 14293:    570:             Job::CompletePurgeBatch { execution, reply } => {
 14294:    571:                 engine::complete_purge_batch(&txn, &execution)
 14385:    416:         if !execution.finalize && !primary.complete_purge_batch(execution.clone()).await? {
 14387:    418:                 "purge chunk could not be recorded as complete".into(),
 14504:    639:     config.max_batch = 64;
 14516:    651:         batch_count: u32::from(!targets.is_empty()),
 14553:    962:             batch_index: 0,
 14631:   1165:             batch_index: 0,
 14703:   1415:             batch_index: 0,
 14731:   1443:             batch_index: 0,
 14771:   1606:             batch_index: 0,
 14833:   2549:             batch_index: 0,
 14870:   2616:                 batch_index: 0,
 14885:   2631:     assert_eq!(report.purge_batches_reclaimed, 1);
 14957:   2792:             batch_index: 0,
 14999:   2841:             batch_index: 0,
 15126:     76: /// Largest number of chunks one purge operation may register.
 15127:     77: pub const MAX_PURGE_BATCHES: u32 = 256;
 15207:    415: /// Signed identity and full-set commitment shared by every purge chunk.
 15214:    422:     /// Number of targets across all chunks.
 15216:    424:     /// Number of bounded target chunks.
 15217:    425:     pub batch_count: u32,
 15229:    445:         let batch_count = map.key(4)?.u32()?;
 15231:    447:         if total_targets > MAX_PURGE_TOTAL_TARGETS || batch_count > MAX_PURGE_BATCHES {
 15238:    454:             batch_count,
 15243:    459: /// Canonical body covered by one purge-chunk request signature.
 15246:    462:     batch_index: u32,
 15253:    469:     map.key(2).uint(u64::from(batch_index));
 15282:    922:     /// Zero-based index of this bounded chunk.
 15283:    923:     pub batch_index: u32,
 15331:   1304:             batch_count: 1,
 15390:   1424:                 batch_count: 1,
 15392:   1426:             batch_index: 0,
 16221:   2029:    344          if !execution.finalize && !primary.complete_purge_batch(execution.clone()).await? {
 16223:   2031:    346                  "purge chunk could not be recorded as complete".into(),
 16249:   2057:   2115  /// Removes an already-authorized chunk, accepting only objects cryptographically
 16282:   2094:   2152          execution.batch_index,
 18636:   9365:     76: /// Largest number of chunks one purge operation may register.
 18637:   9366:     77: pub const MAX_PURGE_BATCHES: u32 = 256;
 18767:  10435:    252:         batch_count: u32::from(!targets.is_empty()),
 19379:   1093:    244 |                 self.purge_chunk(
 19384:   1098:    249 |                     batch_index,
 19386:   1100:    251 |                     chunk.to_vec(),
 19393:   1107:    262 |         self.purge_chunk(
 19398:   1112:    267 |             batch_count,
 19406:   1120:    277 |     async fn purge_chunk(
 19412:   1126:    283 |         batch_index: u32,
 19426:   1140:    295 |             body_hash: body_hash(&purge_body(&manifest, batch_index, finalize, &targets)),
 20214:    883: | Revision/content sealing | O(m) for m bytes | O(m), or O(chunk) with streaming redesign |
 20219:    888: | Complete delete | O(n) | O(batch) client/server working memory |
 20318:     73:     75 | /// Durable signed purge chunks, keyed by anchor, operation id, and batch index.
 20319:     74:     76 | pub(crate) const PURGE_BATCH: TableDefinition<'static, &[u8; 52], &[u8]> =
 20320:     75:     77 |     TableDefinition::new("purge_batch");
 20322:     77:     79 | pub(crate) const PURGE_BATCH_EXPIRY: TableDefinition<'static, &[u8; 60], ()> =
 20323:     78:     80 |     TableDefinition::new("purge_batch_expiry");
 20348:    317:   1134 | /// Authorizes one signed purge-manifest chunk against the live Head anchor.
 20363:    332:   1149 |         command.batch_index,
 20367:    336:   1153 |     let expected_batches = command
 20372:    341:   1158 |     let chunk_shape = if command.finalize {
 20373:    342:   1159 |         command.targets.is_empty() && command.batch_index == command.manifest.batch_count
 20388:    377:   1194 |             register_purge_batch(txn, command)?
 20461:    476:    339 |                 .complete_purge_batch(command.locator, command.manifest, command.batch_index)
 20465:    480:    343 |                 "purge chunk could not be recorded as complete".into(),
 20544:    557:    277 |         batch_index: request.batch_index,
 21017:     34: | Purge cannot finalize Head state | Purge uses its own signed multi-chunk operation and never calls Head mutation completion. Pending Head intents are reconciled while opening, before purge begins. | CLI purge boundary regression; executable model |
 21113:     28: list and manifest, batch index, and finalizer bit. Only the server receipt clock
 21156:    104: and manifest, purge manifest, batch index/finalizer, target list, request
 21163:    111: One chunk contains at most 256 targets; one operation contains at most 256
 21164:    112: chunks and 65,536 total targets. Canonical ordering, full-set hashing, completed
 21165:    113: chunk accounting, and anchor equality are mandatory. Delete and purge still
 21630:    101:     12    expected_generation, manifest, batch_index, and finalize fields after an
... 171 more matches
```

### freeze

```text
   673:     87: the authoritative inventory and quarantines every unconsumed prior-lineage
   677:     91: A quarantined pending or persisted child cannot fund an ordinary Head
   697:    183:    791:     /// snapshot and quarantines the exact prior transition chain.
   701:    187:    795:     /// repair certificate, while the certificate retains the quarantined tip
   711:    197:    819:             prior_history: PriorHistoryPolicy::Quarantined,
  3126:     94:     22 | | Quarantined material needs fresh import | `HeadHistoricalImport` is controller-only and creates a new parentless snapshot in the current epoch/lineage; it never revives an old permit or ciphertext. | `quarantined_history_requires_a_fresh_controller_import` |
  3128:     96:     24 | | One semantic child cannot fund certificate spam | One transactional transition reservation exists per child and is released on success, cancellation, expiry, purge, quarantine, or deletion. | transition reservation and quarantine tests |
  3135:    103:     31 | | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
  3510:   2243: @dataclass(frozen=True)
  3515:   2248:     rights: frozenset[str]
  3518:   2251: CONTROL = frozenset({"read", "edit", "delete", "delegate", "rotate", "revoke"})
  3519:   2252: READ = frozenset({"read"})
  3951:     13: Protocol v8 is a material, non-cosmetic improvement over v7. The implementation now carries one authoritative child epoch and selection lineage through the normal server path; repair and rotation quarantine prior-lineage permits transactionally; every Head mutation has an immutable operation-authorized proof; the capability pins a genesis key; current authority graphs are envelope-validated; delete is inventory-driven; and the release verifier snapshots one immutable manifest and asset t
  4304:     40: | **F6-11** | **Low** | Visibility object hashing reuses the visibility-signature domain label | Domain separation is weaker than intended and should be corrected before protocol freeze. No practical cross-primitive collision exploit was established. |
  4409:    658: 1. Freeze new child authorization for the anchor.
  4488:    860: - Freeze creates during delete.
  4569:     62: visibility tip, and replaces any rotation cutover with a `Quarantined` floor.
  4580:      5: @dataclass(frozen=True)
  4585:     10:     rights: frozenset[str]
  4588:     13: CONTROL = frozenset({"read", "edit", "delete", "delegate", "rotate", "revoke"})
  4589:     14: READ = frozenset({"read"})
  4895:      5: @dataclass(frozen=True)
  5625:     19: | Repair/rotation is a linearization barrier | The Head transaction calls `quarantine_prior_lineage_permits`, releases prior reservations/accounting, and marks persisted prior-lineage children quarantined. | `repair_atomically_quarantines_every_prior_lineage_permit` |
  5632:     26: | Quarantined material needs fresh import | `HeadHistoricalImport` is controller-only and creates a new parentless snapshot in the current epoch/lineage; it never revives an old permit or ciphertext. | `quarantined_history_requires_a_fresh_controller_import` |
  5634:     28: | One semantic child cannot fund certificate spam | One transactional transition reservation exists per child and is released on success, cancellation, expiry, purge, quarantine, or deletion. | transition reservation and quarantine tests |
  5641:     35: | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
  5642:     36: | Purge cannot finalize Head state | Purge uses its own signed multi-chunk operation and never calls Head mutation completion. Pending Head intents are reconciled while opening, before purge begins. | CLI purge boundary regression; executable model |
  5670:    365: | No repair path after semantic failure | **Repair/quarantine exists, but F7-03 and F7-04 block reliance on it** |
  5691:    386: - explicit repair/quarantine operation rather than silent history rewriting;
  5721:    435: | **High** | Repair-lineage epoch | Makes quarantine a true linearization barrier rather than a UI/state convention |
  5911:   1618:  87 | the authoritative inventory and quarantines every unconsumed prior-lineage
  5915:   1622:  91 | A quarantined pending or persisted child cannot fund an ordinary Head
  5930:   1664: 15 | | Repair/rotation is a linearization barrier | The Head transaction calls `quarantine_prior_lineage_permits`, releases prior reservations/accounting, and marks persisted prior-lineage children quarantined. | `repair_atomically_quarantines_every_prior_lineage_permit` |
  5934:   1668: 19 | | Anchored repair cannot sign below known state | `open_for_repair` validates local, trusted-device, and independently witnessed checkpoints against the served predecessor before yielding the safe repair handle. `RepairEvidence` commits classified anchors and the exact quarantine interval. | withheld-newer-checkpoint integration test |
  5936:   1670: 21 | | Quarantined material needs fresh import | `HeadHistoricalImport` is controller-only and creates a new parentless snapshot in the current epoch/lineage; it never revives an old permit or ciphertext. | `quarantined_history_requires_a_fresh_controller_import` |
  5938:   1672: 23 | | One semantic child cannot fund certificate spam | One transactional transition reservation exists per child and is released on success, cancellation, expiry, purge, quarantine, or deletion. | transition reservation and quarantine tests |
  5943:   1677: 28 | | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
  6353:    289:     11  @dataclass(frozen=True)
  8355:   2160:     17  | Repair/rotation is a linearization barrier | The Head transaction calls `quarantine_prior_lineage_permits`, releases prior reservations/accounting, and marks persisted prior-lineage children quarantined. | `repair_atomically_quarantines_every_prior_lineage_permit` |
  8364:   2169:     33  | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
  8365:   2170:     34  | Purge cannot finalize Head state | Purge uses its own signed multi-chunk operation and never calls Head mutation completion. Pending Head intents are reconciled while opening, before purge begins. | CLI purge boundary regression; executable model |
  8510:   2872:     24  | F6-01 — encrypted/public transition semantics can disagree | **Resolved in v7.** There is one authoritative public `ChildSemantic` envelope; private history wire forms omit independent topology. Transitions bind its digest and the full sealed object, while non-Repair parents/predecessors must equal the Head state observed at permit issue. Restricted `open_for_repair` plus `HeadRepair` provides a controller-only quarantined floor. | semantic mismatch, impossible-parent, exact re
  8517:   2879:     31  | F6-08 — client deletion omits active children and permits | **Core defect resolved; receipt assurance remains open.** Delete freezes the Head and uses authoritative inventory for persisted/pending children, removes their permits and transition reservations, and requires zero residual active state before Head burial. Expired unconfirmed cross-shard children receive an anchor-specific target fence before inventory retirement, including foreign-locator collisions; ordinary Purge a
  8529:   2891:     26  | F7-03 — repair is not a permit invalidation barrier | **Resolved in code.** Selection lineage exists in every required object and store record. Repair and rotation advance the lineage and quarantine every unconsumed prior-lineage permit and reservation in the same transaction as Head CAS. Persisted old children cannot be ordinarily selected. | `repair_atomically_quarantines_every_prior_lineage_permit`; historical-import integration test; TLA+ model |
  9169:   7019:     24  | F6-01 — encrypted/public transition semantics can disagree | **Resolved in v7.** There is one authoritative public `ChildSemantic` envelope; private history wire forms omit independent topology. Transitions bind its digest and the full sealed object, while non-Repair parents/predecessors must equal the Head state observed at permit issue. Restricted `open_for_repair` plus `HeadRepair` provides a controller-only quarantined floor. | semantic mismatch, impossible-parent, exact re
  9176:   7026:     31  | F6-08 — client deletion omits active children and permits | **Core defect resolved; receipt assurance remains open.** Delete freezes the Head and uses authoritative inventory for persisted/pending children, removes their permits and transition reservations, and requires zero residual active state before Head burial. Expired unconfirmed cross-shard children receive an anchor-specific target fence before inventory retirement, including foreign-locator collisions; ordinary Purge a
  9205:   7171:     17  | Repair/rotation is a linearization barrier | The Head transaction calls `quarantine_prior_lineage_permits`, releases prior reservations/accounting, and marks persisted prior-lineage children quarantined. | `repair_atomically_quarantines_every_prior_lineage_permit` |
  9212:   7178:     24  | Quarantined material needs fresh import | `HeadHistoricalImport` is controller-only and creates a new parentless snapshot in the current epoch/lineage; it never revives an old permit or ciphertext. | `quarantined_history_requires_a_fresh_controller_import` |
  9214:   7180:     26  | One semantic child cannot fund certificate spam | One transactional transition reservation exists per child and is released on success, cancellation, expiry, purge, quarantine, or deletion. | transition reservation and quarantine tests |
  9221:   7187:     33  | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
  9222:   7188:     34  | Purge cannot finalize Head state | Purge uses its own signed multi-chunk operation and never calls Head mutation completion. Pending Head intents are reconciled while opening, before purge begins. | CLI purge boundary regression; executable model |
  9627:     24: | F6-01 — encrypted/public transition semantics can disagree | **Resolved in v7.** There is one authoritative public `ChildSemantic` envelope; private history wire forms omit independent topology. Transitions bind its digest and the full sealed object, while non-Repair parents/predecessors must equal the Head state observed at permit issue. Restricted `open_for_repair` plus `HeadRepair` provides a controller-only quarantined floor. | semantic mismatch, impossible-parent, exact relation, 
  9634:     31: | F6-08 — client deletion omits active children and permits | **Core defect resolved; receipt assurance remains open.** Delete freezes the Head and uses authoritative inventory for persisted/pending children, removes their permits and transition reservations, and requires zero residual active state before Head burial. Expired unconfirmed cross-shard children receive an anchor-specific target fence before inventory retirement, including foreign-locator collisions; ordinary Purge also inva
 10201:    474: **Required fix:** Verify the attestation mode and signature/MAC before accepting an object into the revision DAG or visibility log. Invalid audit-mode objects must block or enter a quarantined tampered state. Implement a real keyed group tag for visibility events or state that visibility events are unattributed in group-ambiguous mode.
 10301:    817: 7. Commission independent protocol and implementation audits after the v3 design is frozen, not before.
 10645:    110: @dataclass(frozen=True)
 11239:     11: @dataclass(frozen=True)
 11311:     85: @dataclass(frozen=True)
 11377:    219:         "s1", "s1", ("r0",), "v0", frozenset({"r0"}), "head-1", 1, 1
 11800:   1118:     /// snapshot and quarantines the exact prior transition chain.
 11804:   1122:     /// repair certificate, while the certificate retains the quarantined tip
 13248:    842: fn quarantine_prior_lineage_permits(
 13837:   4714:         assert_eq!(indexed[0].1.state, ChildPersistence::QuarantinedPersisted);
 16403:     87: the authoritative inventory and quarantines every unconsumed prior-lineage
 16407:     91: A quarantined pending or persisted child cannot fund an ordinary Head
 16427:    183:    791:     /// snapshot and quarantines the exact prior transition chain.
 16431:    187:    795:     /// repair certificate, while the certificate retains the quarantined tip
 16441:    197:    819:             prior_history: PriorHistoryPolicy::Quarantined,
 18856:     94:     22 | | Quarantined material needs fresh import | `HeadHistoricalImport` is controller-only and creates a new parentless snapshot in the current epoch/lineage; it never revives an old permit or ciphertext. | `quarantined_history_requires_a_fresh_controller_import` |
 18858:     96:     24 | | One semantic child cannot fund certificate spam | One transactional transition reservation exists per child and is released on success, cancellation, expiry, purge, quarantine, or deletion. | transition reservation and quarantine tests |
 18865:    103:     31 | | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
 19240:   2243: @dataclass(frozen=True)
 19245:   2248:     rights: frozenset[str]
 19248:   2251: CONTROL = frozenset({"read", "edit", "delete", "delegate", "rotate", "revoke"})
 19249:   2252: READ = frozenset({"read"})
 19681:     13: Protocol v8 is a material, non-cosmetic improvement over v7. The implementation now carries one authoritative child epoch and selection lineage through the normal server path; repair and rotation quarantine prior-lineage permits transactionally; every Head mutation has an immutable operation-authorized proof; the capability pins a genesis key; current authority graphs are envelope-validated; delete is inventory-driven; and the release verifier snapshots one immutable manifest and asset t
 20007:     40: | **F6-11** | **Low** | Visibility object hashing reuses the visibility-signature domain label | Domain separation is weaker than intended and should be corrected before protocol freeze. No practical cross-primitive collision exploit was established. |
 20112:    658: 1. Freeze new child authorization for the anchor.
 20191:    860: - Freeze creates during delete.
 20272:     62: visibility tip, and replaces any rotation cutover with a `Quarantined` floor.
 20283:      5: @dataclass(frozen=True)
 20288:     10:     rights: frozenset[str]
 20291:     13: CONTROL = frozenset({"read", "edit", "delete", "delegate", "rotate", "revoke"})
 20292:     14: READ = frozenset({"read"})
 20598:      5: @dataclass(frozen=True)
 21000:     17: | Repair/rotation is a linearization barrier | The Head transaction calls `quarantine_prior_lineage_permits`, releases prior reservations/accounting, and marks persisted prior-lineage children quarantined. | `repair_atomically_quarantines_every_prior_lineage_permit` |
 21007:     24: | Quarantined material needs fresh import | `HeadHistoricalImport` is controller-only and creates a new parentless snapshot in the current epoch/lineage; it never revives an old permit or ciphertext. | `quarantined_history_requires_a_fresh_controller_import` |
 21009:     26: | One semantic child cannot fund certificate spam | One transactional transition reservation exists per child and is released on success, cancellation, expiry, purge, quarantine, or deletion. | transition reservation and quarantine tests |
 21016:     33: | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
 21017:     34: | Purge cannot finalize Head state | Purge uses its own signed multi-chunk operation and never calls Head mutation completion. Pending Head intents are reconciled while opening, before purge begins. | CLI purge boundary regression; executable model |
 21045:    365: | No repair path after semantic failure | **Repair/quarantine exists, but F7-03 and F7-04 block reliance on it** |
 21066:    386: - explicit repair/quarantine operation rather than silent history rewriting;
 21096:    435: | **High** | Repair-lineage epoch | Makes quarantine a true linearization barrier rather than a UI/state convention |
 21286:   1618:  87 | the authoritative inventory and quarantines every unconsumed prior-lineage
 21290:   1622:  91 | A quarantined pending or persisted child cannot fund an ordinary Head
 21305:   1664: 15 | | Repair/rotation is a linearization barrier | The Head transaction calls `quarantine_prior_lineage_permits`, releases prior reservations/accounting, and marks persisted prior-lineage children quarantined. | `repair_atomically_quarantines_every_prior_lineage_permit` |
 21309:   1668: 19 | | Anchored repair cannot sign below known state | `open_for_repair` validates local, trusted-device, and independently witnessed checkpoints against the served predecessor before yielding the safe repair handle. `RepairEvidence` commits classified anchors and the exact quarantine interval. | withheld-newer-checkpoint integration test |
 21311:   1670: 21 | | Quarantined material needs fresh import | `HeadHistoricalImport` is controller-only and creates a new parentless snapshot in the current epoch/lineage; it never revives an old permit or ciphertext. | `quarantined_history_requires_a_fresh_controller_import` |
 21313:   1672: 23 | | One semantic child cannot fund certificate spam | One transactional transition reservation exists per child and is released on success, cancellation, expiry, purge, quarantine, or deletion. | transition reservation and quarantine tests |
 21318:   1677: 28 | | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
 21708:    289:     11  @dataclass(frozen=True)
 23435:     24: | F6-01 — encrypted/public transition semantics can disagree | **Resolved in v7.** There is one authoritative public `ChildSemantic` envelope; private history wire forms omit independent topology. Transitions bind its digest and the full sealed object, while non-Repair parents/predecessors must equal the Head state observed at permit issue. Restricted `open_for_repair` plus `HeadRepair` provides a controller-only quarantined floor. | semantic mismatch, impossible-parent, exact relation, 
 23442:     31: | F6-08 — client deletion omits active children and permits | **Core defect resolved; receipt assurance remains open.** Delete freezes the Head and uses authoritative inventory for persisted/pending children, removes their permits and transition reservations, and requires zero residual active state before Head burial. Expired unconfirmed cross-shard children receive an anchor-specific target fence before inventory retirement, including foreign-locator collisions; ordinary Purge also inva
 24009:    474: **Required fix:** Verify the attestation mode and signature/MAC before accepting an object into the revision DAG or visibility log. Invalid audit-mode objects must block or enter a quarantined tampered state. Implement a real keyed group tag for visibility events or state that visibility events are unattributed in group-ambiguous mode.
 24109:    817: 7. Commission independent protocol and implementation audits after the v3 design is frozen, not before.
 24207:    110: @dataclass(frozen=True)
 24684:     11: @dataclass(frozen=True)
 24756:     85: @dataclass(frozen=True)
 24822:    219:         "s1", "s1", ("r0",), "v0", frozenset({"r0"}), "head-1", 1, 1
 25245:   1148:     /// snapshot and quarantines the exact prior transition chain.
 25249:   1152:     /// repair certificate, while the certificate retains the quarantined tip
 26668:    842: fn quarantine_prior_lineage_permits(
 27257:   4714:         assert_eq!(indexed[0].1.state, ChildPersistence::QuarantinedPersisted);
```

## `docs/fubix-v9-clean-recovery-freshness-model.py`

### journal

```text
    20:     replayed = history[4]
    21:     accepted = clean_recovery(replayed, replayed, history[:5])
    23:     print("malicious service replays catalog and Head:", replayed.manifest)
    25:     print("clean-device recovery accepts replay:", accepted)
```

### checkpoint

```text
    11: def clean_recovery(catalog_checkpoint: State, served_head: State, served_chain: list[State]) -> bool:
    12:     # The encrypted catalog is authentic but mutable. The recovered checkpoint
    14:     return catalog_checkpoint == served_head and catalog_checkpoint in served_chain
    27:     print("required external monotonic evidence:", "witness/latest-root, replica quorum, or offline checkpoint")
```

### freeze

```text
     5: @dataclass(frozen=True)
```

## `docs/fubix-v9-security-review.md`

### purge

```text
    52: | F9-10 | **Medium** | `purge` deliberately strands a live but unreopenable Head, and the normal CLI delete path then cannot start | Controller invoking the documented purge command | Zombie Drop that remains allocated but cannot be reopened or normally removed |
   108: - durable child permits and purge records;
   680: # 11. F9-10 — Purge creates a stranded live Drop
   682: `purge_history()` removes every client-observed revision, visibility, transition, authorization, and attachment locator while leaving the Head. Source: `crates/fubix-client/src/drop.rs:1621–1713`.
   693: The CLI then exits. A later `fubix remove` starts by calling `open_drop()`, which cannot reconstruct the purged Drop. Therefore the normal command cannot reach `drop.delete()`.
   695: The library test succeeds in deleting only because it retains the already-open in-memory `Drop` object across purge and delete. The CLI does not.
   700: Head remains after purge: True
   701: required history remains after purge: False
   709: - combine purge with an authenticated cutover Head containing a minimal live snapshot and compact authorization accumulator;
   711: - retain a local signed deletion token before purge;
   786: | Recoverable state after selective history purge | F9-10 |
   816: | A9-12 | Purge users retain an in-memory deletion path | Post-purge cleanup | Run CLI purge, exit, then attempt ordinary CLI remove from a fresh process |
   837: - source-level tracing of authorization replay, Shelf recording/recovery, catalog location, Grants, quotas, purge/delete, and release handling;
   903: ### Catalog clock and purge liveness
   909: Head remains after purge: True
   931: 14. **Redesign purge so the Drop remains administratively recoverable/deletable.**
   962: - Purge is distinguished from whole-Drop delete and from recipient-copy erasure.
   977: - F9-10: a fresh-process deletion path exists that does not require reopening purged history.
```

### delete

```text
    52: | F9-10 | **Medium** | `purge` deliberately strands a live but unreopenable Head, and the normal CLI delete path then cannot start | Controller invoking the documented purge command | Zombie Drop that remains allocated but cannot be reopened or normally removed |
   486: During migration or conflict repair, enumerate all old candidate locations for that scope, merge them deterministically, write the canonical slot, and remove/tombstone obsolete duplicates.
   674: 3. delete or tombstone empty slots;
   675: 4. publish catalog deletion when a Drop is deleted or forgotten;
   693: The CLI then exits. A later `fubix remove` starts by calling `open_drop()`, which cannot reconstruct the purged Drop. Therefore the normal command cannot reach `drop.delete()`.
   695: The library test succeeds in deleting only because it retains the already-open in-memory `Drop` object across purge and delete. The CLI does not.
   837: - source-level tracing of authorization replay, Shelf recording/recovery, catalog location, Grants, quotas, purge/delete, and release handling;
   962: - Purge is distinguished from whole-Drop delete and from recipient-copy erasure.
```

### journal

```text
    31: > A successful CLI edit, revocation, rotation, visibility operation, merge, or expiry change advances the remote Head but does not persist the resulting authenticated checkpoint. A malicious service can immediately replay the pre-operation Head and the same client accepts it as the latest state.
    35: > `fubix shelf recover` replaces the existing local Shelf with server-recovered catalog state before establishing that its checkpoints descend from the device’s previously trusted checkpoints. Recovery can therefore erase the very rollback anchor needed to reject the replay.
    37: A clean device has an unavoidable additional limitation: a Recovery Key plus one mutable Byzantine catalog service cannot prove that the returned encrypted catalog and Heads are the latest versions. The repository documents that independent witnesses are not deployed, but the current recovery UI and state model still treat replayable recovered checkpoints as usable trust anchors.
    44: | F9-02 | **Critical** | Recovery can replace or outrank an existing trusted checkpoint before ancestry verification | Malicious service replaying an older catalog; or conflicting valid multi-device catalog state | Local rollback protection is erased or displaced by untrusted recovery data |
    62: `HeadAuthorization` now binds exact signed predecessor and successor Head manifests, exact predecessor and successor `ServerAuthority` vectors, operation, required right, authorizer, policy evidence, epochs, lineage, and predecessor proof. `policy_transition_valid()` is shared by the store and clean-client replay path.
    79: The v9 client distinguishes a numeric checkpoint floor from ancestry. During authorization-chain replay, retained checkpoints are required to match the exact manifest and authority commitment at their generation. A merely higher alternate branch no longer suffices.
    97: The store checks the same boundary at immutable authorization-proof admission that clean clients use during replay. This closes the specific v8 2,049-proof honest-store/client contradiction.
   158: No command subsequently calls `Shelf::observe_authenticated()`, `Shelf::record()`, or `Context::save_shelf()` with the successor Head. The local operation journal is used for Drop creation only.
   218: That still leaves a crash window between remote CAS and local checkpoint persistence. Close it with a durable transition journal:
   232: The journal must be written before CAS. On restart, the client fetches the Head and accepts only one of:
   238: The browser has a narrower but still real crash boundary between remote completion, `engine.apply()`, and local-storage persistence. The same journal or an independently durable witness receipt is required for the strong malicious-server claim.
   255: Therefore a replayed but authentic old catalog descriptor can replace a newer device checkpoint.
   261: catalog service replays:  descriptor with A5
   263: next Head replay:          A5
   270: checkpoint after replayed recovery: A5
   320: The server can replay:
   328: On a clean device there is no local A10 checkpoint against which to reject A5. A replayed witness receipt proves that A5 was once logged; it does not prove that A5 is the latest application state.
   334: malicious service replays catalog and Head: A5
   336: clean-device recovery accepts replay: True
   768: | Historical policy replay when supplied the correct checkpoint | Materially improved |
   808: | A9-04 | A retained checkpoint is durable and cannot be silently replaced | Rollback and revocation integrity | Crash and restart between CAS and local save; run `shelf recover` against replayed catalog |
   809: | A9-05 | Clean recovery has an independent freshness source | Latest-state recovery | Replay a complete old catalog, old Head, and old valid witness receipt to a clean device |
   812: | A9-08 | A successful mutation is durably recorded before success is exposed | Revocation/rotation/edit durability | Kill process immediately after server CAS at every instruction boundary and replay predecessor |
   837: - source-level tracing of authorization replay, Shelf recording/recovery, catalog location, Grants, quotas, purge/delete, and release handling;
   866: checkpoint after replayed recovery: A5
   887: malicious service replays catalog and Head: A5
   889: clean-device recovery accepts replay: True
   919: 2. **Journal the expected successor before CAS and reconcile it after restart.**
   959: - Clean recovery replay is not presented as an AEAD/signature failure. All replayed objects can be authentic.
```

### checkpoint

```text
    22: 2. a higher-generation Head is accepted only when retained checkpoints occur at the exact manifest and policy commitments in the served authorization ancestry;
    31: > A successful CLI edit, revocation, rotation, visibility operation, merge, or expiry change advances the remote Head but does not persist the resulting authenticated checkpoint. A malicious service can immediately replay the pre-operation Head and the same client accepts it as the latest state.
    35: > `fubix shelf recover` replaces the existing local Shelf with server-recovered catalog state before establishing that its checkpoints descend from the device’s previously trusted checkpoints. Recovery can therefore erase the very rollback anchor needed to reject the replay.
    37: A clean device has an unavoidable additional limitation: a Recovery Key plus one mutable Byzantine catalog service cannot prove that the returned encrypted catalog and Heads are the latest versions. The repository documents that independent witnesses are not deployed, but the current recovery UI and state model still treat replayable recovered checkpoints as usable trust anchors.
    43: | F9-01 | **Critical** | Successful CLI mutations are not durably checkpointed after CAS | Malicious or equivocating service after one legitimate mutation | Immediate undetectable rollback of the user’s own edit, revocation, rotation, expiry, merge, or visibility change |
    44: | F9-02 | **Critical** | Recovery can replace or outrank an existing trusted checkpoint before ancestry verification | Malicious service replaying an older catalog; or conflicting valid multi-device catalog state | Local rollback protection is erased or displaced by untrusted recovery data |
    77: ## 1.2 Exact checkpoint ancestry
    79: The v9 client distinguishes a numeric checkpoint floor from ancestry. During authorization-chain replay, retained checkpoints are required to match the exact manifest and authority commitment at their generation. A merely higher alternate branch no longer suffices.
    87: This closes the isolated v8 higher-generation fork exploit **when the correct retained checkpoint is actually supplied and preserved**. Findings F9-01 through F9-03 concern the lifecycle and provenance of that checkpoint, not the ancestry predicate itself.
   121: # 2. F9-01 — Successful CLI mutations are not durably checkpointed
   129:   load persisted Shelf checkpoint A_n
   164: Let the last durable local checkpoint be:
   179: 4. Process exits with the Shelf still checkpointed at A10.
   181: 6. `Drop::open_checked(..., checkpoint=A10)` finds exact ancestry at A10 and accepts it.
   198: persisted Shelf checkpoint: A10
   200: successful mutation omitted from accepted ancestry: True
   218: That still leaves a crash window between remote CAS and local checkpoint persistence. Close it with a durable transition journal:
   224:     predecessor checkpoint,
   235: - the exact expected successor or a descendant containing it;
   242: # 3. F9-02 — Recovery can destroy a stronger trusted checkpoint
   255: Therefore a replayed but authentic old catalog descriptor can replace a newer device checkpoint.
   260: local trusted checkpoint: A10
   264: ancestry check:            succeeds relative to A5
   270: checkpoint after replayed recovery: A5
   288: - a higher-generation incoming checkpoint replaces the local descriptor before ancestry against the local checkpoint is proved;
   290: - an incoming descriptor with no checkpoint can replace one with a checkpoint because the `zip()` predicate evaluates to false;
   295: Catalog recovery must produce **untrusted observations**, not trusted checkpoints.
   301: 3. classify a recovered checkpoint as `server_recovered_unanchored`;
   303: 5. require the incoming checkpoint and current Head to lie in the same exact authenticated ancestry;
   304: 6. only then promote and persist the newer checkpoint;
   328: On a clean device there is no local A10 checkpoint against which to reject A5. A replayed witness receipt proves that A5 was once logged; it does not prove that A5 is the latest application state.
   349: RFC 9162-style Merkle consistency proves append-only log evolution, not application-object ancestry or latest-value semantics.
   359: - an offline signed recovery checkpoint carried with the Recovery Key backup.
   370: It must not treat a checkpoint recovered from the same mutable service as independently trusted evidence against that service.
   390: ## 5.2 Higher generation replaces authority, annotations, and checkpoint as one unit
   392: `merge_entry()` decides solely by checkpoint generation. It does not define a capability lattice or preserve incomparable authorities. A higher-generation Read descriptor can replace a lower-generation Control descriptor.
   419: checkpoint anchors: exact-ancestry merge, conflict on equal generation mismatch
   554: 4. checkpoint and publish the successor Head before reporting success.
   611: - an authenticated policy-compaction/checkpoint mechanism preserving historical proof commitments while freeing current-policy slots;
   637: - explicit documentation that malicious-server expiry requires retained checkpoints preventing alternate forks.
   660: - exact rollback checkpoint;
   768: | Historical policy replay when supplied the correct checkpoint | Materially improved |
   808: | A9-04 | A retained checkpoint is durable and cannot be silently replaced | Rollback and revocation integrity | Crash and restart between CAS and local save; run `shelf recover` against replayed catalog |
   859: ### Checkpoint persistence and recovery
   863: persisted Shelf checkpoint: A10
   865: successful mutation omitted from accepted ancestry: True
   866: checkpoint after replayed recovery: A5
   918: 1. **Add durable post-mutation checkpointing to every client operation.**
   920: 3. **Never let recovery replace a retained trust anchor before exact ancestry verification.**
   921: 4. **Define clean recovery as unanchored unless an independent fresh witness/quorum/offline checkpoint is available.**
   926: 9. **Ship Grant installation in CLI and browser, with post-install checkpoint durability.**
   932: 15. **Extend formal models to checkpoint persistence, recovery replacement, duplicate catalog slots, authority lattices, clock skew, and quota monopolization.**
   949:        until exact authenticated ancestry is proved
   958: - The v9 exact-ancestry verifier is not described as broken. The defect is that clients fail to persist or preserve the correct anchors supplied to it.
   960: - The witness limitation distinguishes append-only log consistency from application-state freshness and ancestry.
   970: - F9-01: a post-mutation path, not identified in the reviewed source, atomically persists the exact successor checkpoint before CLI success;
   971: - F9-02: recovery merges against retained checkpoints using exact ancestry before any local overwrite;
   993: - RFC 9162, *Certificate Transparency Version 2.0*. Used only for the distinction between append-only Merkle-log consistency and application-object freshness/ancestry. https://www.rfc-editor.org/rfc/rfc9162
```

## `docs/s2-v9-static-evidence.md`

### purge

```text
    73:     39 | purge authority, but it does not provide within-Drop unlinkability. It also sees
    96:     24 | | One semantic child cannot fund certificate spam | One transactional transition reservation exists per child and is released on success, cancellation, expiry, purge, quarantine, or deletion. | transition reservation and quarantine tests |
   103:     31 | | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
   333:    683 |                  anyone with the key can still read it — `fubix purge` is the command that \
   394:    744 | async fn purge(context: &Context, link: &str, yes: bool) -> Result<()> {
   402:    752 |     drop.purge_history().await?;
  1941:   1662 |     pub async fn purge(&mut self, revisions: &[Digest]) -> Result<()> {
  1942:   1663 |         self.capability.require(Rights::PURGE)?;
  1952:   1673 |             .purge(
  1953:   1674 |                 Operation::Purge,
  1970:   1691 |     pub async fn purge_history(&mut self) -> Result<()> {
  1971:   1692 |         self.capability.require(Rights::PURGE)?;
  1977:   1698 |             .purge(
  1978:   1699 |                 Operation::Purge,
  2002:   1723 |             .purge(
  2022:   1544 | /// §13.5: purge and delete are different operations with different consequences.
  2041:   1563 |     drop.purge_history().await.unwrap();
  2054:   1576 |             "a revision survived a purge"
  2158: ### `fubix-v9-catalog-clock-purge-model.py`
  2162: """Executable abstraction of v9 catalog epoch placement and purge-history liveness."""
  2199: def purge_case() -> None:
  2203:     # v9 purge_history deletes all history locators but not the Head.
  2208:     print("purge-history liveness model")
  2209:     print("Head remains after purge:", head_present)
  2210:     print("required history remains after purge:", required_history_present)
  2217:     purge_case()
  2229: purge-history liveness model
  2230: Head remains after purge: True
  2231: required history remains after purge: False
```

### delete

```text
    62:     28 | | Deletion | Whole-Drop Delete freezes creates and uses the service's authoritative inventory—not a client traversal—to remove persisted and pending children before burying the Head. Cross-shard pending children receive anchor-specific target fences before inventory retirement. No signed status receipt or proof about backups/copies is provided. |
   103:     31 | | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
   120:     48 | - Delete proves completion only to the honest active store. Signed exact
   417:    767 |     drop.delete().await?;
  1597:    276 |             drop.delete().await?;
  1835:    444 | /// Capacity unavailable to delegated writers so a controller can repair/delete.
  1994:   1715 |     /// Deletes the Drop and every server-inventoried child from active service.
  1996:   1717 |     /// A tombstone keeps the locator unusable until the original 180-day boundary
  1999:   1720 |     pub async fn delete(&mut self) -> Result<()> {
  2000:   1721 |         self.capability.require(Rights::DELETE)?;
  2003:   1724 |                 Operation::Delete,
  2022:   1544 | /// §13.5: purge and delete are different operations with different consequences.
  2067:   1589 |     drop.delete().await.unwrap();
  2203:     # v9 purge_history deletes all history locators but not the Head.
  2251: CONTROL = frozenset({"read", "edit", "delete", "delegate", "rotate", "revoke"})
```

### journal

```text
    57:     23 | | Authorization | Every post-genesis Head mutation carries a persisted proof binding exact signed predecessor/successor manifests, both complete authority vectors, typed Grant/revocation evidence, the required right, semantic transition, and monotonic epochs. Store and client use one policy verifier and replay to the capability-pinned genesis key. |
    91:     19 | | Every retained checkpoint is an exact ancestor | Open, refresh, Shelf advancement, and repair replay the authorization manifests and match exact generation, manifest digest, and policy hash. A higher alternate fork and conflicting same-generation anchors fail even if witnessed. | checkpoint-fork and dual-witness regressions; v9 model |
   100:     28 | | Authorization liveness matches store admission | Authorization replay and transactional store admission share `MAX_AUTHORIZATION_PROOFS = 4096`, independently of semantic history. | exact boundary tests and v9 quota model |
   160:     30 | require byte-for-byte equal authority vectors. Clean replay carries the exact
   171:     41 | Open, refresh, Shelf advancement, and anchored repair replay the authorization
   187:     57 | Authorization replay uses `MAX_AUTHORIZATION_PROOFS = 4096`. The store checks
   238:    546 |     // orphan the journal exists to prevent.
   470:    898 |         ShelfAction::Journal => {
   692:    146 |             // Persist the post-publish dirty journal. If publishing failed, the
  1821:    430 | /// How long a recorded request outcome is retained for idempotent replay.
  2354:     replayed_chain = chain[:10]  # malicious service rolls the Head back to A10
  2355:     accepted = v9_open(a10, replayed_chain, disk)
  2357:     print("successful mutation omitted from accepted ancestry:", a11 not in replayed_chain)
  2364:     print("checkpoint after replayed recovery:", disk.checkpoint.manifest)
  2372:     print("corrected rollback accepted:", v9_open(a10, replayed_chain, corrected))
  2390: checkpoint after replayed recovery: A5
  2419:     replayed = history[4]
  2420:     accepted = clean_recovery(replayed, replayed, history[:5])
  2422:     print("malicious service replays catalog and Head:", replayed.manifest)
  2424:     print("clean-device recovery accepts replay:", accepted)
  2436: malicious service replays catalog and Head: A5
  2438: clean-device recovery accepts replay: True
```

### lock

```text
    62:     28 | | Deletion | Whole-Drop Delete freezes creates and uses the service's authoritative inventory—not a client traversal—to remove persisted and pending children before burying the Head. Cross-shard pending children receive anchor-specific target fences before inventory retirement. No signed status receipt or proof about backups/copies is provided. |
   103:     31 | | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
```

### checkpoint

```text
    61:     27 | | Rollback | Every retained checkpoint must match the exact manifest and policy at its generation in the served authorization ancestry; a merely newer alternate fork fails. Rollback-safe repair requires local and independently witnessed ancestors before signing, and readers recheck committed evidence. The no-anchor API is explicitly destructive recovery. |
    88:     16 | | Every Head mutation proves historical authority | A persisted `HeadAuthorization` binds exact signed predecessor/successor manifests, both full authority vectors, typed policy evidence, operation/right, authorizer, validity/revocation/ancestry, transition, and monotonic epochs. Store verification and consumption are atomic with CAS. | policy-laundering, root-substitution, expired/revoked/ancestor/stale-policy tests |
    91:     19 | | Every retained checkpoint is an exact ancestor | Open, refresh, Shelf advancement, and repair replay the authorization manifests and match exact generation, manifest digest, and policy hash. A higher alternate fork and conflicting same-generation anchors fail even if witnessed. | checkpoint-fork and dual-witness regressions; v9 model |
    92:     20 | | Anchored repair cannot sign below known state | `open_for_repair` validates local, trusted-device, and independently witnessed checkpoints against exact authenticated ancestry before yielding the safe repair handle. Future readers repeat that check for committed `RepairEvidence`. | withheld-newer-checkpoint and repair-fork tests |
   116:     44 |   signed forks require independent checkpoints or witnesses to distinguish.
   164:     34 | ## Checkpoint ancestry and repair
   166:     36 | A checkpoint commits to an exact generation, signed manifest digest,
   169:     39 | is not ancestry evidence.
   172:     42 | chain and require every retained local, device, and witnessed checkpoint to
   177:     47 | manifest ancestry.
   179:     49 | `RepairEvidence` checkpoints are checked before signing and again by future
   180:     50 | readers against the authenticated authorization-manifest map. If ancestry
   211:     81 | policy/root replacement, explicit manifest forks, exact checkpoints, a witness
   649:   1098 |     let checkpoint = shelf
   651:   1100 |         .and_then(|entry| entry.checkpoint.clone());
   652:   1101 |     let drop = Drop::open_checked(&context.session, capability, persona, checkpoint)
   655:   1104 |     // The old checkpoint was enforced before `open_checked` traversed history;
   787:    202 |         let checkpoint = Some(Self::checkpoint(head, manifest, now));
   810:    225 |                 checkpoint,
   831:    246 |                 checkpoint,
   840:    255 |     /// Updates the local checkpoint after observing a Head.
   857:    272 |         entry.checkpoint = Some(Self::checkpoint(head, manifest, now));
   875:    288 |             .and_then(|entry| entry.checkpoint.clone())
   879:    292 |         Self::verify_checkpoint(head, manifest, &previous)
   882:    295 |     /// Checks a freshly authenticated Head against a checkpoint before any
   884:    297 |     pub fn verify_checkpoint(
   887:    300 |         previous: &Checkpoint,
   889:    302 |         Self::verify_checkpoint_floor(head, manifest, previous)?;
   892:    305 |                 "a newer Head requires an authenticated authorization-chain ancestry proof".into(),
   899:    312 |     /// ancestry through the authorization chain.
   900:    313 |     pub(crate) fn verify_checkpoint_floor(
   903:    316 |         previous: &Checkpoint,
   952:    365 |     /// Advances a Shelf checkpoint from a fully authenticated open Drop.
   963:    376 |             .and_then(|entry| entry.checkpoint.as_ref())
   965:    378 |             Self::verify_checkpoint_floor(drop.head(), manifest, previous)?;
   966:    379 |             drop.authenticates_checkpoint(previous)?;
   972:    385 |         entry.checkpoint = Some(Self::checkpoint(drop.head(), manifest, now));
   978:    391 |     fn checkpoint(head: &HeadState, manifest: Digest, now: Timestamp) -> Checkpoint {
   979:    392 |         Checkpoint {
  1003:    416 |     /// Folds a descriptor in without overwriting a newer local checkpoint.
  1006:    419 |     /// may be older than what this device has already seen, and a checkpoint that
  1012:    425 |             .and_then(|existing| existing.checkpoint.clone())
  1013:    426 |             .zip(incoming.checkpoint.clone())
  1423:    324 |         match &self.checkpoint {
  1425:    326 |             Some(checkpoint) => checkpoint.encode(map.key(9)),
  1447:    348 |         let checkpoint = map.key(9)?.option(Checkpoint::decode)?;
  1463:    364 |             checkpoint,
  1558:    237 |         let checkpoint = self
  1561:    240 |             .and_then(|entry| entry.checkpoint.clone());
  1564:    243 |             let drop = Drop::open_checked(&session, capability, persona, checkpoint).await?;
  1573:    252 |         let checkpoint = self
  1576:    255 |             .and_then(|entry| entry.checkpoint.clone());
  1579:    258 |             let mut drop = Drop::open_checked(&session, capability, persona, checkpoint).await?;
  1590:    269 |         let checkpoint = self
  1593:    272 |             .and_then(|entry| entry.checkpoint.clone());
  1596:    275 |             let mut drop = Drop::open_checked(&session, capability, persona, checkpoint).await?;
  2240: """Executable abstract model of v9 catalog authority/checkpoint merge semantics."""
  2256:     # Shelf::record preserves title/created_at but unconditionally replaces authority/checkpoint.
  2313: ### `fubix-v9-checkpoint-recovery-model.py`
  2317: """Executable abstract model of v9 checkpoint persistence and catalog recovery rollback."""
  2321: class Checkpoint:
  2328:     checkpoint: Checkpoint | None
  2331: def is_ancestor(anchor: Checkpoint, chain: list[Checkpoint]) -> bool:
  2335: def v9_open(served: Checkpoint, served_chain: list[Checkpoint], persisted: Shelf) -> bool:
  2336:     """Models open_checked: exact ancestry is enforced only for the persisted anchor."""
  2337:     anchor = persisted.checkpoint
  2344:     chain = [Checkpoint(i, f"A{i}", "P0") for i in range(1, 12)]
  2348:     # edit/rotate/revoke/expiry do not persist the successor checkpoint.
  2352:     print("persisted Shelf checkpoint:", disk.checkpoint.manifest)
  2357:     print("successful mutation omitted from accepted ancestry:", a11 not in replayed_chain)
  2364:     print("checkpoint after replayed recovery:", disk.checkpoint.manifest)
  2370:     # exact ancestry has been verified against all retained anchors.
  2374:     merge_allowed = recovered_candidate.generation >= corrected.checkpoint.generation and is_ancestor(
  2375:         corrected.checkpoint, old_chain
  2387: persisted Shelf checkpoint: A10
  2389: successful mutation omitted from accepted ancestry: True
  2390: checkpoint after replayed recovery: A5
  2410: def clean_recovery(catalog_checkpoint: State, served_head: State, served_chain: list[State]) -> bool:
  2411:     # The encrypted catalog is authentic but mutable. The recovered checkpoint
  2413:     return catalog_checkpoint == served_head and catalog_checkpoint in served_chain
  2426:     print("required external monotonic evidence:", "witness/latest-root, replica quorum, or offline checkpoint")
  2440: required external monotonic evidence: witness/latest-root, replica quorum, or offline checkpoint
```

### batch

```text
  1177:    621 |             for window in addresses.chunks(RECOVERY_CONCURRENCY) {
  1229:    673 |             // bounded batch together, so the host issues that many requests at
  1233:    677 |             for window in addresses.chunks(RECOVERY_CONCURRENCY) {
```

### freeze

```text
    62:     28 | | Deletion | Whole-Drop Delete freezes creates and uses the service's authoritative inventory—not a client traversal—to remove persisted and pending children before burying the Head. Cross-shard pending children receive anchor-specific target fences before inventory retirement. No signed status receipt or proof about backups/copies is provided. |
    87:     15 | | Repair/rotation is a linearization barrier | The Head transaction calls `quarantine_prior_lineage_permits`, releases prior reservations/accounting, and marks persisted prior-lineage children quarantined. | `repair_atomically_quarantines_every_prior_lineage_permit` |
    94:     22 | | Quarantined material needs fresh import | `HeadHistoricalImport` is controller-only and creates a new parentless snapshot in the current epoch/lineage; it never revives an old permit or ciphertext. | `quarantined_history_requires_a_fresh_controller_import` |
    96:     24 | | One semantic child cannot fund certificate spam | One transactional transition reservation exists per child and is released on success, cancellation, expiry, purge, quarantine, or deletion. | transition reservation and quarantine tests |
   103:     31 | | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
  2243: @dataclass(frozen=True)
  2248:     rights: frozenset[str]
  2251: CONTROL = frozenset({"read", "edit", "delete", "delegate", "rotate", "revoke"})
  2252: READ = frozenset({"read"})
  2320: @dataclass(frozen=True)
  2404: @dataclass(frozen=True)
```

## `docs/fubix-v9-executable-model-output.txt`

### journal

```text
     4: multi-step Delegate/Revoke policy replay accepted: True
```

### checkpoint

```text
     1: protocol-v9 policy, checkpoint, and proof-quota model
     8: all exact local/device/witness checkpoints accepted on their branch: True
    10: dual-branch witness cannot override ancestry: True
```

## `docs/asd2-v7-static-evidence.md`

### purge

```text
   188:    796:     /// for audit and purge accounting.
  2714:      6: (* the v4 model: exact command/response nonce binding, durable purge          *)
  2730:     15:           nonceClaims, changedRejected, purgeAuthorizations, deletions,
  2734:     19:           nonceClaims, changedRejected, purgeAuthorizations, deletions,
  2740:     19:           nonceClaims, changedRejected, purgeAuthorizations, deletions,
  2771:     52:   /\ purgeAuthorizations = {}
  2786:     63:                     visibilityEvents, changedRejected, purgeAuthorizations,
  2800:     72:                     visibilityEvents, nonceClaims, purgeAuthorizations,
  2815:     87:                     nonceClaims, changedRejected, purgeAuthorizations,
  2829:     95:                     changedRejected, purgeAuthorizations, deletions,
  2856:    117:                     changedRejected, purgeAuthorizations, deletions,
  2884:    148:                     changedRejected, purgeAuthorizations, deletions,
  2887:    151: AuthorizePurge ==
  2895:    153:       operation \in {"purge", "delete"}, final \in BOOLEAN:
  2897:    155:     /\ purgeAuthorizations' = purgeAuthorizations \cup {
  2911:    164:   \E authorization \in purgeAuthorizations:
  2941:    186:                   purgeAuthorizations, deletions>>
  2955:    194:                     purgeAuthorizations, deletions, localCheckpoint>>
  2958:    197:         AppendVisibility \/ Rotate \/ AuthorizePurge \/ FinalizeDelete \/
  2970:    209:   /\ IsFiniteSet(purgeAuthorizations)
  2983:    219:     \E authorization \in purgeAuthorizations:
  3054:    268: (* One representative instance of each replay/purge class is enough for this *)
  3065:    273:   /\ Cardinality(purgeAuthorizations) <= 1
  3173:     17: event PurgeAuthorized(bitstring, bitstring, bitstring, bitstring).
  3198:     57:            purge_digest: bitstring, purge_signature: bitstring));
  3199:     58:   let (=command(anchor, current_manifest, purge_digest, purge_manifest)) =
  3200:     59:       checksign(purge_signature, api) in
  3201:     60:   event PurgeAuthorized(anchor, purge_manifest, purge_digest, current_manifest);
  3202:     61:   out(durable, (anchor, purge_manifest, purge_digest, current_manifest));
  3204:     63:   in(durable, (=anchor, =purge_manifest, =purge_digest, =current_manifest));
  3205:     64:   event DeleteFinalized(anchor, purge_manifest, purge_digest, current_manifest);
  3215:    108:   event(DeleteFinalized(a, m, d, h)) ==> event(PurgeAuthorized(a, m, d, h)).
  3787:      6: (* the v4 model: exact command/response nonce binding, durable purge          *)
  3888:    148:                     changedRejected, purgeAuthorizations, deletions,
  3891:    151: AuthorizePurge ==
  3905:    209:   /\ IsFiniteSet(purgeAuthorizations)
  3961:    268: (* One representative instance of each replay/purge class is enough for this *)
  3967:     63:   in(durable, (=anchor, =purge_manifest, =purge_digest, =current_manifest));
  3968:     64:   event DeleteFinalized(anchor, purge_manifest, purge_digest, current_manifest);
  3981:     94:             sign(command(scope, current_manifest, purge_digest, purge_manifest),
  5917:     42: use crate::command::{CasCommand, CreateCommand, PurgeCommand};
  5919:     44:     self, AuthorizedPurge, ChildPermit, CollectReport, ConsistencyReport, InvitationClaim,
  5920:     45:     PurgeExecution,
  5951:    124:     AuthorizePurge(Box<PurgeCommand>, oneshot::Sender<Result<AuthorizedPurge>>),
  5952:    125:     PurgeTargets {
  5965:    169:     AuthorizedPurge(oneshot::Sender<Result<AuthorizedPurge>>, AuthorizedPurge),
  5976:    185:             Self::AuthorizedPurge(reply, authorization) => {
  5990:    201:             Self::AuthorizedPurge(reply, _) => {
  6034:     15:           nonceClaims, changedRejected, purgeAuthorizations, deletions,
  6038:     19:           nonceClaims, changedRejected, purgeAuthorizations, deletions,
  6047:     52:   /\ purgeAuthorizations = {}
  6062:     63:                     visibilityEvents, changedRejected, purgeAuthorizations,
  6076:     72:                     visibilityEvents, nonceClaims, purgeAuthorizations,
  6090:     87:                     nonceClaims, changedRejected, purgeAuthorizations,
  6104:     95:                     changedRejected, purgeAuthorizations, deletions,
  6118:    117:                     changedRejected, purgeAuthorizations, deletions,
  6132:    148:                     changedRejected, purgeAuthorizations, deletions,
  6135:    151: AuthorizePurge ==
  6137:    153:       operation \in {"purge", "delete"}, final \in BOOLEAN:
  6150:    164:   \E authorization \in purgeAuthorizations:
  6161:    177:                     purgeAuthorizations, localCheckpoint, servedGeneration,
  6178:    194:                     purgeAuthorizations, deletions, localCheckpoint>>
  6205:    268: (* One representative instance of each replay/purge class is enough for this *)
  6856:    155: pub const PURGE_TARGET_SET: &[u8] = b"fubix/purge-target-set-v7";
  6913:    268:         super::PURGE_TARGET_SET,
  7699:     10: //! drop        revisions, the DAG, visibility, merges, rotation, purge
  7870:   1334:         assert_eq!(Operation::Purge.required_rights(), Rights::PURGE);
  8202:     42: use crate::command::{CasCommand, CreateCommand, PurgeCommand};
  8204:     44:     self, AuthorizedPurge, ChildPermit, CollectReport, ConsistencyReport, InvitationClaim,
  8205:     45:     PurgeExecution,
  8243:    497:                 Job::PurgeTargets { reply, .. }
  8244:    498:                 | Job::AccountPurgedChildren { reply, .. }
  8249:    503:                 | Job::CompletePurgeBatch { reply, .. }
  8250:    504:                 | Job::FinishPurge { reply, .. } => Pending::Bool(reply, false),
  8278:      6: (* the v4 model: exact command/response nonce binding, durable purge          *)
  8292:     15:           nonceClaims, changedRejected, purgeAuthorizations, deletions,
  8296:     19:           nonceClaims, changedRejected, purgeAuthorizations, deletions,
  8306:     52:   /\ purgeAuthorizations = {}
  8320:     63:                     visibilityEvents, changedRejected, purgeAuthorizations,
  8334:     72:                     visibilityEvents, nonceClaims, purgeAuthorizations,
  8348:     87:                     nonceClaims, changedRejected, purgeAuthorizations,
  8362:     95:                     changedRejected, purgeAuthorizations, deletions,
  8376:    117:                     changedRejected, purgeAuthorizations, deletions,
  8390:    148:                     changedRejected, purgeAuthorizations, deletions,
  8393:    151: AuthorizePurge ==
  8395:    153:       operation \in {"purge", "delete"}, final \in BOOLEAN:
  8402:    153:       operation \in {"purge", "delete"}, final \in BOOLEAN:
  8404:    155:     /\ purgeAuthorizations' = purgeAuthorizations \cup {
  8419:    164:   \E authorization \in purgeAuthorizations:
  8432:    177:                     purgeAuthorizations, localCheckpoint, servedGeneration,
  8446:    186:                   purgeAuthorizations, deletions>>
  8460:    194:                     purgeAuthorizations, deletions, localCheckpoint>>
  8463:    197:         AppendVisibility \/ Rotate \/ AuthorizePurge \/ FinalizeDelete \/
  8474:    209:   /\ IsFiniteSet(purgeAuthorizations)
  8490:    219:     \E authorization \in purgeAuthorizations:
  8516:    273:   /\ Cardinality(purgeAuthorizations) <= 1
  8932:      1: (* Correspondence model for v5 nonce, purge, cutover, revision, and visibility binding. *)
  8946:     17: event PurgeAuthorized(bitstring, bitstring, bitstring, bitstring).
  8960:     56:   in(net, (anchor: bitstring, purge_manifest: bitstring,
  8961:     57:            purge_digest: bitstring, purge_signature: bitstring));
  8962:     58:   let (=command(anchor, current_manifest, purge_digest, purge_manifest)) =
  8963:     59:       checksign(purge_signature, api) in
  8964:     60:   event PurgeAuthorized(anchor, purge_manifest, purge_digest, current_manifest);
  8965:     61:   out(durable, (anchor, purge_manifest, purge_digest, current_manifest));
  8971:     60:   event PurgeAuthorized(anchor, purge_manifest, purge_digest, current_manifest);
  8972:     61:   out(durable, (anchor, purge_manifest, purge_digest, current_manifest));
  8974:     63:   in(durable, (=anchor, =purge_manifest, =purge_digest, =current_manifest));
  8975:     64:   event DeleteFinalized(anchor, purge_manifest, purge_digest, current_manifest);
  8988:     91:   new purge_manifest: bitstring;
  8989:     92:   new purge_digest: bitstring;
  8990:     93:   out(net, (scope, purge_manifest, purge_digest,
  8991:     94:             sign(command(scope, current_manifest, purge_digest, purge_manifest),
  9002:    108:   event(DeleteFinalized(a, m, d, h)) ==> event(PurgeAuthorized(a, m, d, h)).
  9111:     14: //! * `hide` and `purge` are separate commands with different consequences, and
  9125:    155:     Purge {
  9126:    156:         /// A fubix link carrying purge authority.
  9153:    390:         Command::Purge { link, yes } => purge(&context, &link, yes).await,
  9167:    683:                  anyone with the key can still read it — `fubix purge` is the command that \
  9181:    744: async fn purge(context: &Context, link: &str, yes: bool) -> Result<()> {
  9195:    752:     drop.purge_history().await?;
  9251:     49: pub use command::{CasCommand, CreateCommand, PurgeCommand};
  9265:     10: //! * hide and purge are visibly different actions with different consequences;
  9293:     10: //! drop        revisions, the DAG, visibility, merges, rotation, purge
  9321:     17: //! POST /v7/object/purge
  9363:     74: /// Largest number of locators one purge request may name.
  9364:     75: pub const MAX_PURGE_TARGETS: usize = 256;
  9365:     76: /// Largest number of chunks one purge operation may register.
  9366:     77: pub const MAX_PURGE_BATCHES: u32 = 256;
  9367:     78: /// Largest complete target set one purge operation may register.
  9368:     79: pub const MAX_PURGE_TOTAL_TARGETS: u32 = 65_536;
  9377:     89:     /// Purge ciphertext from active storage.
  9378:     90:     pub const PURGE: &str = "/v7/object/purge";
  9532:    149:             Self::Purge => Rights::PURGE,
  9710:    838:     /// [`Drop::purge`] is the operation that removes ciphertext.
  9842:      1: //! Drop operations: the revision DAG, visibility, merges, rotation, and purge.
 10116:     47:     Operation, PurgeManifest, RejectionCode, ServerAuthority, SignedRequest, authority_set_hash,
 10117:     48:     body_hash, purge_target_set_hash,
 10122:     53:     CasCommand, CreateCommand, IdempotencyBinding, IdempotencyNamespace, PurgeCommand,
 10430:    247: fn manifest(targets: &[Locator]) -> PurgeManifest {
 10431:    248:     PurgeManifest {
 10433:    250:         target_set_hash: purge_target_set_hash(targets),
```

### delete

```text
  1463:    731: DeletedHead ==> NoLiveAnchorChild
  2895:    153:       operation \in {"purge", "delete"}, final \in BOOLEAN:
  2910:    163: FinalizeDelete ==
  2914:    167:     /\ authorization.operation = "delete"
  2958:    197:         AppendVisibility \/ Rotate \/ AuthorizePurge \/ FinalizeDelete \/
  2981:    217: DeleteRequiresExactDurableAuthorization ==
  2986:    222:       /\ authorization.operation = "delete"
  2993:    222:       /\ authorization.operation = "delete"
  3042:    262: Safety == TypeOK /\ ExactNonceBinding /\ DeleteRequiresExactDurableAuthorization /\
  3048:    262: Safety == TypeOK /\ ExactNonceBinding /\ DeleteRequiresExactDurableAuthorization /\
  3174:     18: event DeleteFinalized(bitstring, bitstring, bitstring, bitstring).
  3205:     64:   event DeleteFinalized(anchor, purge_manifest, purge_digest, current_manifest);
  3215:    108:   event(DeleteFinalized(a, m, d, h)) ==> event(PurgeAuthorized(a, m, d, h)).
  3573:     22: //! | `R-LIFE-03` — locator reuse is blocked through the original lifetime | [`record::Tombstone`] |
  3574:     23: //! | `R-ERROR-01` — missing, expired, deleted, and unauthorized are one answer | [`record::Outcome::Unavailable`] |
  3616:     24: //!   expired, deleted, and unauthorized arrive as one answer, and
  3728:     43: //! §16.3 and `R-ERROR-01`: missing, expired, deleted, and unauthorized must be
  3955:    262: Safety == TypeOK /\ ExactNonceBinding /\ DeleteRequiresExactDurableAuthorization /\
  3968:     64:   event DeleteFinalized(anchor, purge_manifest, purge_digest, current_manifest);
  5078:     19:           deleting, deleted, deleteInventory, fences, rejected
  5083:     24:           deleting, deleted, deleteInventory, fences, rejected>>
  5124:     50:     /\ ~deleting /\ ~deleted
  5152:     64:                     deleting, deleted, deleteInventory, fences, rejected>>
  5175:     80:                     deleting, deleted, deleteInventory, fences, rejected>>
  5190:     90:                     deleting, deleted, deleteInventory, fences, rejected>>
  5194:     94:     /\ ~deleting /\ ~deleted
  5203:     99:                     deleting, deleted, deleteInventory, fences, rejected>>
  5211:    107:                     deleting, deleted, deleteInventory, fences, rejected>>
  5217:    107:                     deleting, deleted, deleteInventory, fences, rejected>>
  5221:    111:     /\ ~deleting /\ ~deleted
  5245:    128:                     deleting, deleted, deleteInventory, fences, rejected>>
  5249:    132:     /\ ~deleting /\ ~deleted
  5279:    155:                   deleting, deleted, deleteInventory, fences>>
  5293:    166:                     deleting, deleted, deleteInventory, fences, rejected>>
  5321:    186:                     deleting, deleted, deleteInventory, fences, rejected>>
  5335:    194:                     deleting, deleted, deleteInventory, fences, rejected>>
  5349:    206:                     deleting, deleted, deleteInventory, fences, rejected>>
  5351:    208: BeginDelete ==
  5357:    209:   /\ ~deleting /\ ~deleted
  5359:    211:   /\ deleteInventory' = inventory
  5363:    215:                   deleted, fences, rejected>>
  5365:    217: FinishInventoryDelete ==
  5371:    217: FinishInventoryDelete ==
  5372:    218:   /\ deleting /\ ~deleted
  5386:    232:                   deleting, deleteInventory, rejected>>
  5392:    238:         ClaimInvitation \/ BeginDelete \/ FinishInventoryDelete
  5416:    282: DeleteComplete == deleted => inventory = {} /\ permits = {} /\ persisted = {}
  5419:    285:                             /\ deleteInventory \subseteq fences
  5724:   1355:         assert!(!authority.permits(Rights::DELETE, NOW));
  5909:      9: //! reads, writes, deletes, and collection, so unrelated Drops queued behind each
  6137:    153:       operation \in {"purge", "delete"}, final \in BOOLEAN:
  6149:    163: FinalizeDelete ==
  6192:    262: Safety == TypeOK /\ ExactNonceBinding /\ DeleteRequiresExactDurableAuthorization /\
  7215:     50:     /\ ~deleting /\ ~deleted
  7225:    194:                     deleting, deleted, deleteInventory, fences, rejected>>
  7239:    232:                   deleting, deleteInventory, rejected>>
  7245:    238:         ClaimInvitation \/ BeginDelete \/ FinishInventoryDelete
  7259:    282: DeleteComplete == deleted => inventory = {} /\ permits = {} /\ persisted = {}
  7269:    291:           InvitationOneUse /\ FenceBeforeRetire /\ DeleteComplete
  7369:     29: event InventoryDeleted(bitstring).
  7451:    119:   event(DropDeleted(d)) ==> event(InventoryDeleted(d)).
  7871:   1335:         assert_eq!(Operation::Delete.required_rights(), Rights::DELETE);
  8248:    502:                 | Job::FinalizeDelete { reply, .. }
  8395:    153:       operation \in {"purge", "delete"}, final \in BOOLEAN:
  8402:    153:       operation \in {"purge", "delete"}, final \in BOOLEAN:
  8418:    163: FinalizeDelete ==
  8422:    167:     /\ authorization.operation = "delete"
  8463:    197:         AppendVisibility \/ Rotate \/ AuthorizePurge \/ FinalizeDelete \/
  8488:    217: DeleteRequiresExactDurableAuthorization ==
  8493:    222:       /\ authorization.operation = "delete"
  8502:    262: Safety == TypeOK /\ ExactNonceBinding /\ DeleteRequiresExactDurableAuthorization /\
  8547:     19:           deleting, deleted, deleteInventory, fences, rejected
  8558:     24:           deleting, deleted, deleteInventory, fences, rejected>>
  8586:     43:   /\ deleted = FALSE
  8587:     44:   /\ deleteInventory = {}
  8600:     50:     /\ ~deleting /\ ~deleted
  8625:     64:                     deleting, deleted, deleteInventory, fences, rejected>>
  8629:     68:     /\ ~deleting /\ ~deleted
  8659:     90:                     deleting, deleted, deleteInventory, fences, rejected>>
  8670:     94:     /\ ~deleting /\ ~deleted
  8675:     99:                     deleting, deleted, deleteInventory, fences, rejected>>
  8687:    107:                     deleting, deleted, deleteInventory, fences, rejected>>
  8698:    111:     /\ ~deleting /\ ~deleted
  8714:    128:                     deleting, deleted, deleteInventory, fences, rejected>>
  8728:    148:                     deleting, deleted, deleteInventory, fences, rejected>>
  8740:    155:                   deleting, deleted, deleteInventory, fences>>
  8757:    166:                     deleting, deleted, deleteInventory, fences, rejected>>
  8773:    178:                     deleting, deleted, deleteInventory, rejected>>
  8785:    186:                     deleting, deleted, deleteInventory, fences, rejected>>
  8799:    194:                     deleting, deleted, deleteInventory, fences, rejected>>
  8813:    206:                     deleting, deleted, deleteInventory, fences, rejected>>
  8815:    208: BeginDelete ==
  8821:    208: BeginDelete ==
  8822:    209:   /\ ~deleting /\ ~deleted
  8824:    211:   /\ deleteInventory' = inventory
  8828:    215:                   deleted, fences, rejected>>
  8835:    215:                   deleted, fences, rejected>>
  8837:    217: FinishInventoryDelete ==
  8838:    218:   /\ deleting /\ ~deleted
  8852:    228:   /\ fences' = fences \cup deleteInventory
  8853:    229:   /\ deleted' = TRUE
  8856:    232:                   deleting, deleteInventory, rejected>>
  8866:    238:         ClaimInvitation \/ BeginDelete \/ FinishInventoryDelete
  8894:    255:   /\ deleting \in BOOLEAN /\ deleted \in BOOLEAN /\ rejected \in BOOLEAN
  8895:    256:   /\ deleteInventory \subseteq Objects
  8908:    282: DeleteComplete == deleted => inventory = {} /\ permits = {} /\ persisted = {}
  8911:    285:                             /\ deleteInventory \subseteq fences
  8922:    291:           InvitationOneUse /\ FenceBeforeRetire /\ DeleteComplete
  8947:     18: event DeleteFinalized(bitstring, bitstring, bitstring, bitstring).
  8975:     64:   event DeleteFinalized(anchor, purge_manifest, purge_digest, current_manifest);
  9002:    108:   event(DeleteFinalized(a, m, d, h)) ==> event(PurgeAuthorized(a, m, d, h)).
  9045:     29: event InventoryDeleted(bitstring).
  9046:     30: event DropDeleted(bitstring).
  9075:     79:   event InventoryDeleted(scope);
  9076:     80:   event DropDeleted(scope).
  9100:    119:   event(DropDeleted(d)) ==> event(InventoryDeleted(d)).
  9114:     17: //!   unqualified delete;
  9139:    164:         /// A fubix link carrying delete authority.
  9209:    767:     drop.delete().await?;
  9223:   1251:     /// The interface must never present removal as an unqualified delete.
  9236:     22: //! | `R-LIFE-03` — locator reuse is blocked through the original lifetime | [`record::Tombstone`] |
  9237:     23: //! | `R-ERROR-01` — missing, expired, deleted, and unauthorized are one answer | [`record::Outcome::Unavailable`] |
  9254:     52: pub use record::{Burial, ObjectRecord, Outcome, Tombstone};
  9266:     11: //! * "delete from the service" is never rendered as "delete";
  9279:    317:         assert!(!text.contains("delete"));
  9307:     24: //!   expired, deleted, and unauthorized arrive as one answer, and
  9335:     43: //! §16.3 and `R-ERROR-01`: missing, expired, deleted, and unauthorized must be
  9533:    150:             Self::Delete => Rights::DELETE,
 10101:     32: //! existed from one that expired, was deleted, or that it simply may not touch.
 10125:     56: use crate::record::{Burial, NonceClaim, NonceRecord, ObjectRecord, Outcome, Tombstone};
 10170:   1705:     // A locator that is occupied, or that a tombstone still guards, is refused
 10172:   1707:     if is_tombstoned(txn, command.locator, now)? || load(txn, command.locator)?.is_some() {
 10442:    259: async fn a_drop_can_be_created_read_updated_and_deleted() {
```

### journal

```text
   932:     61:     Audience, VisibilityBody, VisibilityEvent, VisibilityTimeSource, replay as replay_visibility,
  3054:    268: (* One representative instance of each replay/purge class is enough for this *)
  3172:     16: event ExactResponseReplayed(bitstring, bitstring).
  3213:    106:   event(ExactResponseReplayed(n, d)) ==> event(NonceClaimed(n, d)).
  3961:    268: (* One representative instance of each replay/purge class is enough for this *)
  6205:    268: (* One representative instance of each replay/purge class is enough for this *)
  6312:     62: pub use local::{JournalEntry, LocalStore, Phase};
  7663:    153:     /// A single-use request nonce, providing replay detection and idempotency.
  7702:     13: //! local       encrypted device state and the transaction journal
  7716:     62: pub use local::{JournalEntry, LocalStore, Phase};
  8945:     16: event ExactResponseReplayed(bitstring, bitstring).
  9000:    106:   event(ExactResponseReplayed(n, d)) ==> event(NonceClaimed(n, d)).
  9296:     13: //! local       encrypted device state and the transaction journal
  9546:    222:     /// Single-use nonce, providing replay detection and idempotency.
 10155:   1690:     match replay(txn, &idempotency, now)? {
 10156:   1691:         Replay::Exact(outcome) => return Ok(outcome),
 10157:   1692:         Replay::Mismatch => return Ok(Outcome::Unavailable),
 10158:   1693:         Replay::Miss => {}
 10529:     61:     Audience, VisibilityBody, VisibilityEvent, VisibilityTimeSource, replay as replay_visibility,
 10893:    125:     /// Opaque Drop scope, preventing cross-Drop replay of an attributed body.
 11095:    135:     /// Opaque Drop scope, preventing cross-Drop event replay.
```

### lock

```text
   549:     17: | History and child storage are resource-bounded | Pending permits expire after 10 minutes. Committed and pending history are separate. Drop, Grant, byte, object, and pending-permit ceilings are enforced before persistence. Delegates cannot consume controller reserves. A refused target write is cancelled immediately; after a crash, an expired cross-shard create remains in a durable outbox/inventory state until its target has an anchor-specific fence, even when another Drop occupies the l
  1213:     17: | History and child storage are resource-bounded | Pending permits expire after 10 minutes. Committed and pending history are separate. Drop, Grant, byte, object, and pending-permit ceilings are enforced before persistence. Delegates cannot consume controller reserves. A refused target write is cancelled immediately; after a crash, an expired cross-shard create remains in a durable outbox/inventory state until its target has an anchor-specific fence, even when another Drop occupies the l
  5053:      7: (* fence-before-retire expiry path; repair is controller-only; Grant install *)
  5069:     16: VARIABLES head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  5078:     19:           deleting, deleted, deleteInventory, fences, rejected
  5080:     21: vars == <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  5083:     24:           deleting, deleted, deleteInventory, fences, rejected>>
  5098:     32:   /\ expiredFenceOutbox = {}
  5119:     45:   /\ fences = {}
  5150:     62:     /\ UNCHANGED <<head, persisted, expiredFenceOutbox, committedHistory, transitionReservations, transitions,
  5152:     64:                     deleting, deleted, deleteInventory, fences, rejected>>
  5175:     80:                     deleting, deleted, deleteInventory, fences, rejected>>
  5178:     83:   \E object \in permits \ (persisted \cup expiredFenceOutbox):
  5182:     87:     /\ UNCHANGED <<head, permits, permitHeads, inventory, expiredFenceOutbox,
  5190:     90:                     deleting, deleted, deleteInventory, fences, rejected>>
  5196:     96:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  5203:     99:                     deleting, deleted, deleteInventory, fences, rejected>>
  5208:    104:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  5211:    107:                     deleting, deleted, deleteInventory, fences, rejected>>
  5217:    107:                     deleting, deleted, deleteInventory, fences, rejected>>
  5245:    128:                     deleting, deleted, deleteInventory, fences, rejected>>
  5276:    152:   /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  5279:    155:                   deleting, deleted, deleteInventory, fences>>
  5293:    166:                     deleting, deleted, deleteInventory, fences, rejected>>
  5295:    168: FenceExpired ==
  5301:    168: FenceExpired ==
  5302:    169:   \E object \in expiredFenceOutbox:
  5303:    170:     /\ expiredFenceOutbox' = expiredFenceOutbox \ {object}
  5307:    174:     /\ fences' = fences \cup {object}
  5318:    183:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  5321:    186:                     deleting, deleted, deleteInventory, fences, rejected>>
  5332:    191:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  5335:    194:                     deleting, deleted, deleteInventory, fences, rejected>>
  5346:    203:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  5349:    206:                     deleting, deleted, deleteInventory, fences, rejected>>
  5360:    212:   /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  5363:    215:                   deleted, fences, rejected>>
  5377:    223:   /\ expiredFenceOutbox' = {}
  5391:    237:         ExpireAbandoned \/ FenceExpired \/ AcceptDualEvidenceGrant \/ InstallAcceptedGrant \/
  5405:    246:   /\ expiredFenceOutbox \subseteq (permits \ persisted)
  5417:    283:                             /\ expiredFenceOutbox = {}
  5419:    285:                             /\ deleteInventory \subseteq fences
  5421:    287: FenceBeforeRetire == expiredFenceOutbox \subseteq inventory
  7198:      7: (* fence-before-retire expiry path; repair is controller-only; Grant install *)
  7210:     45:   /\ fences = {}
  7225:    194:                     deleting, deleted, deleteInventory, fences, rejected>>
  7244:    237:         ExpireAbandoned \/ FenceExpired \/ AcceptDualEvidenceGrant \/ InstallAcceptedGrant \/
  7260:    283:                             /\ expiredFenceOutbox = {}
  7269:    291:           InvitationOneUse /\ FenceBeforeRetire /\ DeleteComplete
  8529:      7: (* fence-before-retire expiry path; repair is controller-only; Grant install *)
  8544:     16: VARIABLES head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  8547:     19:           deleting, deleted, deleteInventory, fences, rejected
  8549:     21: vars == <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  8555:     21: vars == <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  8558:     24:           deleting, deleted, deleteInventory, fences, rejected>>
  8573:     32:   /\ expiredFenceOutbox = {}
  8588:     45:   /\ fences = {}
  8618:     62:     /\ UNCHANGED <<head, persisted, expiredFenceOutbox, committedHistory, transitionReservations, transitions,
  8625:     64:                     deleting, deleted, deleteInventory, fences, rejected>>
  8646:     78:     /\ UNCHANGED <<head, persisted, expiredFenceOutbox, committedHistory, transitionReservations, transitions,
  8656:     87:     /\ UNCHANGED <<head, permits, permitHeads, inventory, expiredFenceOutbox,
  8659:     90:                     deleting, deleted, deleteInventory, fences, rejected>>
  8672:     96:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  8675:     99:                     deleting, deleted, deleteInventory, fences, rejected>>
  8684:    104:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  8687:    107:                     deleting, deleted, deleteInventory, fences, rejected>>
  8712:    126:     /\ UNCHANGED <<inventory, expiredFenceOutbox, pendingObjects, pendingBytes,
  8714:    128:                     deleting, deleted, deleteInventory, fences, rejected>>
  8726:    146:     /\ UNCHANGED <<inventory, expiredFenceOutbox, pendingObjects, pendingBytes,
  8728:    148:                     deleting, deleted, deleteInventory, fences, rejected>>
  8737:    152:   /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  8740:    155:                   deleting, deleted, deleteInventory, fences>>
  8743:    158:   \E object \in permits \ (persisted \cup expiredFenceOutbox):
  8744:    159:     /\ expiredFenceOutbox' = expiredFenceOutbox \cup {object}
  8757:    166:                     deleting, deleted, deleteInventory, fences, rejected>>
  8759:    168: FenceExpired ==
  8765:    170:     /\ expiredFenceOutbox' = expiredFenceOutbox \ {object}
  8769:    174:     /\ fences' = fences \cup {object}
  8782:    183:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  8785:    186:                     deleting, deleted, deleteInventory, fences, rejected>>
  8796:    191:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  8799:    194:                     deleting, deleted, deleteInventory, fences, rejected>>
  8810:    203:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  8813:    206:                     deleting, deleted, deleteInventory, fences, rejected>>
  8825:    212:   /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
  8828:    215:                   deleted, fences, rejected>>
  8835:    215:                   deleted, fences, rejected>>
  8843:    223:   /\ expiredFenceOutbox' = {}
  8852:    228:   /\ fences' = fences \cup deleteInventory
  8865:    237:         ExpireAbandoned \/ FenceExpired \/ AcceptDualEvidenceGrant \/ InstallAcceptedGrant \/
  8878:    246:   /\ expiredFenceOutbox \subseteq (permits \ persisted)
  8896:    257:   /\ fences \subseteq Objects
  8909:    283:                             /\ expiredFenceOutbox = {}
  8911:    285:                             /\ deleteInventory \subseteq fences
  8913:    287: FenceBeforeRetire == expiredFenceOutbox \subseteq inventory
  8922:    291:           InvitationOneUse /\ FenceBeforeRetire /\ DeleteComplete
```

### checkpoint

```text
   648:     46:     AttributionMode, Audience, Checkpoint, ChildContext, Discriminator, Document, DocumentPatch,
  2731:     16:           localCheckpoint, servedGeneration, rollbackDetected
  2741:     20:           localCheckpoint, servedGeneration, rollbackDetected>>
  2773:     54:   /\ localCheckpoint = 1
  2787:     64:                     deletions, localCheckpoint, servedGeneration,
  2801:     73:                     deletions, localCheckpoint, servedGeneration,
  2816:     88:                     deletions, localCheckpoint, servedGeneration,
  2830:     96:                     localCheckpoint, servedGeneration, rollbackDetected>>
  2857:    118:                     localCheckpoint, servedGeneration, rollbackDetected>>
  2885:    149:                     localCheckpoint, servedGeneration, rollbackDetected>>
  2908:    161:                     localCheckpoint, servedGeneration, rollbackDetected>>
  2936:    181:   /\ localCheckpoint' = head.generation
  2952:    191:     /\ rollbackDetected' = (generation < localCheckpoint)
  2955:    194:                     purgeAuthorizations, deletions, localCheckpoint>>
  3039:    259: RollbackAgainstCheckpointIsDetected ==
  3040:    260:   servedGeneration < localCheckpoint => rollbackDetected
  3052:    266:           RollbackAgainstCheckpointIsDetected
  3889:    149:                     localCheckpoint, servedGeneration, rollbackDetected>>
  3953:    260:   servedGeneration < localCheckpoint => rollbackDetected
  3959:    266:           RollbackAgainstCheckpointIsDetected
  4403:     46:     AttributionMode, Audience, Checkpoint, ChildContext, Discriminator, Document, DocumentPatch,
  6025: ### witness and checkpoints
  6035:     16:           localCheckpoint, servedGeneration, rollbackDetected
  6039:     20:           localCheckpoint, servedGeneration, rollbackDetected>>
  6049:     54:   /\ localCheckpoint = 1
  6063:     64:                     deletions, localCheckpoint, servedGeneration,
  6077:     73:                     deletions, localCheckpoint, servedGeneration,
  6091:     88:                     deletions, localCheckpoint, servedGeneration,
  6105:     96:                     localCheckpoint, servedGeneration, rollbackDetected>>
  6119:    118:                     localCheckpoint, servedGeneration, rollbackDetected>>
  6133:    149:                     localCheckpoint, servedGeneration, rollbackDetected>>
  6147:    161:                     localCheckpoint, servedGeneration, rollbackDetected>>
  6161:    177:                     purgeAuthorizations, localCheckpoint, servedGeneration,
  6165:    181:   /\ localCheckpoint' = head.generation
  6175:    191:     /\ rollbackDetected' = (generation < localCheckpoint)
  6178:    194:                     purgeAuthorizations, deletions, localCheckpoint>>
  6189:    259: RollbackAgainstCheckpointIsDetected ==
  6190:    260:   servedGeneration < localCheckpoint => rollbackDetected
  6203:    266:           RollbackAgainstCheckpointIsDetected
  6231:    811:     // witness deployment. This client has a local checkpoint but no configured
  6233:    813:     let witness = WitnessState::LocalCheckpoint {
  6259:   1098:     let checkpoint = shelf
  6261:   1100:         .and_then(|entry| entry.checkpoint.clone());
  6262:   1101:     let drop = Drop::open_checked(&context.session, capability, persona, checkpoint)
  6301:     39: //! Drop before (§5.2.3) — for that it needs a local checkpoint, which the Shelf
  6397:     27: //! that Head reveals it. Detection needs a local checkpoint — which the Shelf
  6411:     46:     AttributionMode, Audience, Checkpoint, ChildContext, Discriminator, Document, DocumentPatch,
  6425:     75: pub const DEFAULT_CHECKPOINT_INTERVAL: usize = 16;
  6439:     89:     pub checkpoint_interval: usize,
  6453:     99:             checkpoint_interval: DEFAULT_CHECKPOINT_INTERVAL,
  6467:    326:             checkpoint_interval: DEFAULT_CHECKPOINT_INTERVAL,
  6481:    346:     /// checkpoint. The check happens before following any history links.
  6486:    351:         checkpoint: Option<Checkpoint>,
  6492:    351:         checkpoint: Option<Checkpoint>,
  6495:    354:         if let Some(previous) = checkpoint {
  6509:    367:             checkpoint_interval: DEFAULT_CHECKPOINT_INTERVAL,
  6523:    560:                 if self.patch_chain_length(parents[0]) < self.options.checkpoint_interval =>
  6551:     40:     CatalogAuthority, CatalogDescriptor, CatalogSlot, Checkpoint, Discriminator, HeadState,
  6565:    202:         let checkpoint = Some(Self::checkpoint(head, manifest, now));
  6579:    225:                 checkpoint,
  6593:    246:                 checkpoint,
  6607:    255:     /// Updates the local checkpoint after observing a Head.
  6621:    272:         entry.checkpoint = Some(Self::checkpoint(head, manifest, now));
  6635:    288:             .and_then(|entry| entry.checkpoint.clone())
  6639:    292:         Self::verify_checkpoint(head, manifest, &previous)
  6646:    292:         Self::verify_checkpoint(head, manifest, &previous)
  6649:    295:     /// Checks a freshly authenticated Head against a checkpoint before any
  6651:    297:     pub fn verify_checkpoint(
  6654:    300:         previous: &Checkpoint,
  6705:    349:     fn checkpoint(head: &HeadState, manifest: Digest, now: Timestamp) -> Checkpoint {
  6706:    350:         Checkpoint {
  6733:    374:     /// Folds a descriptor in without overwriting a newer local checkpoint.
  6736:    377:     /// may be older than what this device has already seen, and a checkpoint that
  6747:    383:             .and_then(|existing| existing.checkpoint.clone())
  6748:    384:             .zip(incoming.checkpoint.clone())
  6761:    848:             .record(&capability, &head, head.checkpoint_digest(), NOW)
  6775:    878:             .record(&reader, &head, head.checkpoint_digest(), NOW)
  6789:    917:             .record(&capability, &head, head.checkpoint_digest(), later)
  6803:    926:     /// §5.2.3: a local checkpoint is what makes a rollback detectable.
  6805:    928:     fn an_older_generation_than_the_local_checkpoint_is_refused() {
  6817:    934:         let manifest = head.checkpoint_digest();
  6831:    944:                 rolled_back.checkpoint_digest(),
  6845:    960:                 .checkpoint
  6859:    158: /// Hash of a complete authenticated Head plaintext for local rollback checkpoints.
  6860:    159: pub const HEAD_CHECKPOINT: &[u8] = b"fubix/head-checkpoint-v7";
  6915:    270:         super::HEAD_CHECKPOINT,
  7130:    120:     /// checkpoint, and only for state this device has seen before.
  7137:    120:     /// checkpoint, and only for state this device has seen before.
  7139:    122:     /// A local checkpoint exists from a previous visit.
  7140:    123:     LocalCheckpoint {
  8293:     16:           localCheckpoint, servedGeneration, rollbackDetected
  8297:     20:           localCheckpoint, servedGeneration, rollbackDetected>>
  8308:     54:   /\ localCheckpoint = 1
  8321:     64:                     deletions, localCheckpoint, servedGeneration,
  8335:     73:                     deletions, localCheckpoint, servedGeneration,
  8349:     88:                     deletions, localCheckpoint, servedGeneration,
  8363:     96:                     localCheckpoint, servedGeneration, rollbackDetected>>
  8377:    118:                     localCheckpoint, servedGeneration, rollbackDetected>>
  8391:    149:                     localCheckpoint, servedGeneration, rollbackDetected>>
  8416:    161:                     localCheckpoint, servedGeneration, rollbackDetected>>
  8432:    177:                     purgeAuthorizations, localCheckpoint, servedGeneration,
  8436:    181:   /\ localCheckpoint' = head.generation
  8451:    191:     /\ rollbackDetected' = (generation < localCheckpoint)
  8457:    191:     /\ rollbackDetected' = (generation < localCheckpoint)
  8460:    194:                     purgeAuthorizations, deletions, localCheckpoint>>
  8499:    259: RollbackAgainstCheckpointIsDetected ==
  8500:    260:   servedGeneration < localCheckpoint => rollbackDetected
  8506:    266:           RollbackAgainstCheckpointIsDetected
  9421:    811:     // witness deployment. This client has a local checkpoint but no configured
  9423:    813:     let witness = WitnessState::LocalCheckpoint {
  9749:     46:     AttributionMode, Audience, Checkpoint, ChildContext, Discriminator, Document, DocumentPatch,
  9778:     75: pub const DEFAULT_CHECKPOINT_INTERVAL: usize = 16;
  9868:     27: //! that Head reveals it. Detection needs a local checkpoint — which the Shelf
 10520:     52:     EpochCutover, HeadManifest, HeadState, PriorHistoryPolicy, VisibilityMark, WitnessCheckpoint,
 10679:    275:     /// ancestry anchor in every later manifest.
```

### batch

```text
   720:   1848:         let Some(mut cursor) = self.head.transition else {
  1280:    511:   1665          let Some(mut cursor) = self.head.transition else {
  8249:    503:                 | Job::CompletePurgeBatch { reply, .. }
  9365:     76: /// Largest number of chunks one purge operation may register.
  9366:     77: pub const MAX_PURGE_BATCHES: u32 = 256;
 10435:    252:         batch_count: u32::from(!targets.is_empty()),
```

### freeze

```text
    75: ### repair and quarantine
    85:    122:     /// Install a controller-authorized snapshot and quarantine prior history.
   169:    178:     /// The authenticated Head whose selected history will be quarantined.
   183:    791:     /// snapshot and quarantines the exact prior transition chain.
   187:    795:     /// repair certificate, while the certificate retains the quarantined tip
   197:    819:             prior_history: PriorHistoryPolicy::Quarantined,
   281:   1662:                     PriorHistoryPolicy::Quarantined => revision.body.parents.is_empty(),
   379:    330:     print("repair: controller snapshot quarantines prior history and resets the verification floor")
   393:    743: /// rotation state inherited from the quarantined chain, and remains unavailable
   396:    746: async fn controller_repair_quarantines_prior_history() {
   407:    784:         PriorHistoryPolicy::Quarantined
   421:    800:         PriorHistoryPolicy::Quarantined
   435:    624:     /// Controller snapshot that quarantines the prior semantic chain.
   449:   1309:                 || cutover.prior_history != PriorHistoryPolicy::Quarantined
   463:     68:     /// replacement snapshot no parent edge into the quarantined graph.
   464:     69:     Quarantined = 2,
   477:     82:             2 => Ok(Self::Quarantined),
   491:    158:                 PriorHistoryPolicy::Quarantined => {
   505:     76:     /// Replace the current tips with a controller snapshot and quarantine the
   521:     62: visibility tip, and replaces any rotation cutover with a `Quarantined` floor.
   533:     67: Editor or Reader. It is recovery/compaction, not proof that quarantined history
   547:     15: | A controller can recover without endorsing corrupt history | `Drop::open_for_repair` authenticates the Head, ACL, and controller authority without traversing selected history and exposes only the Head plus a consuming repair operation. `HeadRepair` then installs a parentless snapshot, resets visibility, replaces rotation state with an explicit quarantined floor, and stops subsequent verification at that certificate. | damaged-history repair/reopen; repair after visibility plus rotation
   561:    474: **Required fix:** Verify the attestation mode and signature/MAC before accepting an object into the revision DAG or visibility log. Invalid audit-mode objects must block or enter a quarantined tampered state. Implement a real keyed group tag for visibility events or state that visibility events are unattributed in group-ambiguous mode.
   589:    201: Repair must be explicit, visible, and incapable of silently rewriting a valid history. It should quarantine the invalid forward state and permit migration to a fresh epoch/snapshot.
   603:    934: The owner can sign a newer Head, but the transition chain still contains the invalid certificate/child relation. Clean full-history verification follows that chain and rejects it. No shipped quarantine/repair operation cuts over from a last-known-good manifest while preserving an explicit corruption record.
   617:     24: | F6-01 — encrypted/public transition semantics can disagree | **Resolved in v7.** There is one authoritative public `ChildSemantic` envelope; private history wire forms omit independent topology. Transitions bind its digest and the full sealed object, while non-Repair parents/predecessors must equal the Head state observed at permit issue. Restricted `open_for_repair` plus `HeadRepair` provides a controller-only quarantined floor. | semantic mismatch, impossible-parent, exact relation, 
  1211:     15: | A controller can recover without endorsing corrupt history | `Drop::open_for_repair` authenticates the Head, ACL, and controller authority without traversing selected history and exposes only the Head plus a consuming repair operation. `HeadRepair` then installs a parentless snapshot, resets visibility, replaces rotation state with an explicit quarantined floor, and stops subsequent verification at that certificate. | damaged-history repair/reopen; repair after visibility plus rotation
  1474:     42: @dataclass(frozen=True)
  1566:    819:             prior_history: PriorHistoryPolicy::Quarantined,
  1889:     95: @dataclass(frozen=True)
  1898:    101:     visibility_snapshot: frozenset[str]
  1904:    107: @dataclass(frozen=True)
  2056:   1309:                 || cutover.prior_history != PriorHistoryPolicy::Quarantined
  2254:    158:                 PriorHistoryPolicy::Quarantined => {
  4545:    819:             prior_history: PriorHistoryPolicy::Quarantined,
  6331:    122:     /// Install a controller-authorized snapshot and quarantine prior history.
  9505:    122:     /// Install a controller-authorized snapshot and quarantine prior history.
  9691:    819:             prior_history: PriorHistoryPolicy::Quarantined,
  9817:   1662:                     PriorHistoryPolicy::Quarantined => revision.body.parents.is_empty(),
 10490:    784:         PriorHistoryPolicy::Quarantined
 10506:    800:         PriorHistoryPolicy::Quarantined
```

## `docs/FUBIX-v4-SECURITY-DISPOSITION.md`

### delete

```text
    14: | F3-04 child expiry divergence | Closed in v4 | all child fetches gate on the current live Head; create expiry cannot exceed current effective expiry; shorten/create authorization serializes on the Head shard; expiry/tombstone rules forbid resurrection |
```

## `docs/FUBIX-v10-POSTREVIEW-CI-CORRECTIONS.md`

### journal

```text
    10: - `.github/workflows/fubix-v10-journal-model.yml` independently runs the focused
    11:   journal model with an immutable checkout action.
    12: - `formal/fubix_v10_false_rejection_journal_model.py` covers false `Conflict`,
    13:   false `Accepted`, every other post-send outcome, exact predecessor replay,
    17:   protocol rejection code, then require the exact journal to reconcile it.
    18: - Reconciliation authenticates the journal request with its retained authority
    21:   failed prepare, Shelf, and journal-clear acknowledgements are regression-tested.
```

### checkpoint

```text
    14:   proved descendants, forks, authority attenuation, and the browser durability
```

## `docs/fubix-v10-postremediation-verification-output.txt`

### purge

```text
   366: purge cannot finalize a Head mutation journal: True
   376: catalog writes prune and purged Drop remains deletable: True
```

### journal

```text
    68: ?? .github/workflows/fubix-v10-journal-model.yml
    77: ?? docs/fubix-v10-mutation-journal-model-output.txt
    78: ?? docs/fubix-v10-mutation-journal-model.py
    90: ?? formal/fubix_v10_false_rejection_journal_model.py
   243: ## py_compile formal/fubix_v10_false_rejection_journal_model.py
   247: - Command: `/opt/pyvenv/bin/python3 -m py_compile /mnt/data/weda_review_fixed/formal/fubix_v10_false_rejection_journal_model.py`
   362: predecessor recovery replays exact canonical request: True
   363: successor/descendant recovery finalizes without replay: True
   364: fork, unavailable, corrupt, and anchored-predecessor recovery preserve journal: True
   366: purge cannot finalize a Head mutation journal: True
   379: ## execute v10 model formal/fubix_v10_false_rejection_journal_model.py
   383: - Command: `/opt/pyvenv/bin/python3 /mnt/data/weda_review_fixed/formal/fubix_v10_false_rejection_journal_model.py`
   388: vulnerable journal retained: False
   391: fixed journal retained after rejection: True
   398: ## false-rejection journal model
   402: - Command: `/opt/pyvenv/bin/python3 /mnt/data/fubix-v10-false-rejection-journal-model.py`
   407: vulnerable journal retained: False
   410: fixed journal retained after rejection: True
   456: - PASS: py_compile formal/fubix_v10_false_rejection_journal_model.py
   468: - PASS: execute v10 model formal/fubix_v10_false_rejection_journal_model.py
   469: - PASS: false-rejection journal model
```

### checkpoint

```text
   363: successor/descendant recovery finalizes without replay: True
```

## `docs/fubix-v10-2da-security-review.md`

### purge

```text
    75: Delete and purge must not inherit the Head-CAS journal accidentally. Each irreversible operation needs a typed journal whose canonical command commitment includes operation, Drop scope, current manifest, targets, finalization flag, request identity, and signature. The journal is cleared only after an authenticated terminal receipt or tombstone is durably recorded.
```

### delete

```text
    19: | F10.1-03 | **High** | Delete requires its own durable exact-request journal and authenticated terminal-state/tombstone reconciliation | No recognized delete journal found by static scan |
    75: Delete and purge must not inherit the Head-CAS journal accidentally. Each irreversible operation needs a typed journal whose canonical command commitment includes operation, Drop scope, current manifest, targets, finalization flag, request identity, and signature. The journal is cleared only after an authenticated terminal receipt or tombstone is durably recorded.
    96: | A10.1-04 | IndexedDB acknowledgement means transaction `complete`, not request queued | Browser crash consistency | Abort/terminate around `put`, transaction completion, fetch, anchor, and delete |
    97: | A10.1-05 | Delete idempotency outlives every locally retained delete journal | Deterministic destructive reconciliation | Restart before/after commit across the full retention boundary |
   136: 8. delete commits but its response is lost or falsified.
```

### journal

```text
     9: The false-acknowledgement and byte-for-byte signed-CAS replay remediation is materially present. The remaining load-bearing defect is the reconciliation boundary: when a prepared successor is followed by an already authenticated later descendant, the submitted flow can durably retain only the original expected successor before clearing the prepared journal. This permits rollback to a state older than one the client has already authenticated.
    19: | F10.1-03 | **High** | Delete requires its own durable exact-request journal and authenticated terminal-state/tombstone reconciliation | No recognized delete journal found by static scan |
    22: | R10.1-02 | **High, operational** | Local prepared-journal lifetime can exceed server idempotency retention | Requires explicit retention and ambiguous-state policy |
    27: Let `P` be the authenticated predecessor, `S` the exact expected successor recorded in the durable journal, and `D` a later state whose authorization chain contains `S`:
    33: The client may observe and authenticate `D` while reconciling the journal for `P → S`. Clearing that journal is safe only after the durable local rollback anchor records `D`, not merely `S`. Otherwise the service can later replay `S`, and the client has erased the only evidence that it already authenticated `D`.
    38: ClearPreparedJournal(Q)
    48: | Exact predecessor `P` | Replay the exact persisted signed request bytes |
    49: | Exact successor `S` | Durably anchor `S`; then clear journal |
    50: | Authenticated descendant `D` containing `S` | Durably anchor exact `D`; then clear journal |
    51: | Unrelated fork | Fail closed and retain journal |
    52: | Unavailable, corrupt, incomplete | Retain journal |
    53: | Local anchor already equals/descends from `S`, stale journal remains | Reauthenticate remote state; anchor highest exact observation; then clear |
    67: → durably remove the journal
    75: Delete and purge must not inherit the Head-CAS journal accidentally. Each irreversible operation needs a typed journal whose canonical command commitment includes operation, Drop scope, current manifest, targets, finalization flag, request identity, and signature. The journal is cleared only after an authenticated terminal receipt or tombstone is durably recorded.
    93: | A10.1-01 | Persisted request bytes exactly equal transmitted bytes | Request-bound replay | Hash both byte sequences and perturb every canonical field independently |
    97: | A10.1-05 | Delete idempotency outlives every locally retained delete journal | Deterministic destructive reconciliation | Restart before/after commit across the full retention boundary |
    98: | A10.1-06 | An independent monotonic anchor exists whenever recovery freshness is claimed | Latest-state recovery | Replay a complete authentic historical snapshot to a clean device |
   104: Let `j` be the canonical signed request size, `h` the authorization ancestry length, and `n` the number of Shelf descriptors.
   107: journal prepare/replay:  time O(j), durable space O(j)
   113: Storing only a request digest would reduce durable journal space but would make exact replay impossible; the complete canonical signed bytes are required.
   132: 4. client anchors `D`, crashes before journal removal;
```

### lock

```text
    18: | F10.1-02 | **High** | Native read-modify-write Shelf operations require one cross-process lock and revision fence across prepare, transmit, authenticate, anchor, and finalize | Lock primitives detected; full transaction-span validation still required |
    20: | F10.1-04 | **High** | Browser transmission must await actual IndexedDB transaction completion while holding a cross-tab exclusive lock | No recognized Web Locks integration found by static scan |
    60: acquire exclusive writer lock and fencing token
    71: For native clients, the lock must be process-wide for the Shelf and use a monotonic local revision/fencing value. For browsers, `BroadcastChannel` is notification only; mutual exclusion should use the Web Locks API where available and an IndexedDB compare-and-swap/fencing record as the authoritative backstop.
    95: | A10.1-03 | Every local writer participates in the same lock/fence protocol | No stale Shelf overwrite | Interleave two processes/tabs at every transaction boundary and terminate each participant |
   110: fenced descriptor merge: expected O(1) indexed lookup, O(n) serialized persistence
   151: - W3C Web Locks API — cross-context coordination semantics.
```

### checkpoint

```text
     9: The false-acknowledgement and byte-for-byte signed-CAS replay remediation is materially present. The remaining load-bearing defect is the reconciliation boundary: when a prepared successor is followed by an already authenticated later descendant, the submitted flow can durably retain only the original expected successor before clearing the prepared journal. This permits rollback to a state older than one the client has already authenticated.
    17: | F10.1-01 | **Critical** | Authenticated descendant can be discarded in favor of the original expected successor when finalizing a prepared mutation | Open; exact integration required |
    25: ## F10.1-01 — authenticated descendant downgrade
    39:   ⇒ DurableCheckpoint == HighestAuthenticatedRemoteStateObserved(Q)
    42: A generation comparison alone is insufficient. The persisted checkpoint must identify the exact manifest and policy/authorization commitment of the observed state.
    50: | Authenticated descendant `D` containing `S` | Durably anchor exact `D`; then clear journal |
    65: → authenticate predecessor/successor/descendant/fork/terminal state
    94: | A10.1-02 | The durable local checkpoint records the highest authenticated observation | No descendant downgrade | Return `S`, `D`, a longer valid descendant, and an unrelated longer fork after one prepared mutation |
   104: Let `j` be the canonical signed request size, `h` the authorization ancestry length, and `n` the number of Shelf descriptors.
   108: ancestry verification:   time O(h), working space O(h) or streaming O(1) plus proof cache
   127: The descendant fix must survive all of these adversarial interleavings:
   133: 5. stale local writer attempts to restore a checkpoint older than `D`;
   146: - RFC 9162 — append-only Merkle consistency; not by itself an application-state freshness or ancestry oracle.
```

## `docs/fubix-v8-verification-command-output.txt`

### checkpoint

```text
    85: ### fubix-v8-checkpoint-fork-model.py
    86: protocol-v8 higher-generation checkpoint bypass model
    87: local checkpoint: generation 10, manifest A10
    89: v8 checkpoint comparison accepts: True
    91: alternate chain contains checkpointed manifest: False
    94: corrected ancestry-aware verifier accepts: False
```

## `docs/fubix-v10-executable-model-output.txt`

### purge

```text
     8: purge cannot finalize a Head mutation journal: True
    18: catalog writes prune and purged Drop remains deletable: True
```

### journal

```text
     3: every post-send reply preserves the prepared journal: True
     4: predecessor recovery replays exact canonical request: True
     5: successor/descendant recovery finalizes without replay: True
     6: fork, unavailable, corrupt, and anchored-predecessor recovery preserve journal: True
     8: purge cannot finalize a Head mutation journal: True
```

### checkpoint

```text
     5: successor/descendant recovery finalizes without replay: True
```

## `docs/xcy-v8-static-evidence.md`

### purge

```text
  1553: 39 | purge authority, but it does not provide within-Drop unlinkability. It also sees
  1620:  89 | already persisted ciphertext for explicit purge or offline recovery.
  1672: 23 | | One semantic child cannot fund certificate spam | One transactional transition reservation exists per child and is released on success, cancellation, expiry, purge, quarantine, or deletion. | transition reservation and quarantine tests |
  1677: 28 | | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
  2123:     "DELEGATE", "REVOKE", "ROTATE", "PURGE", "DELETE",
```

### delete

```text
  1160: 443 | /// Capacity unavailable to delegated writers so a controller can repair/delete.
  1542: 28 | | Deletion | Whole-Drop Delete freezes creates and uses the service's authoritative inventory—not a client traversal—to remove persisted and pending children before burying the Head. Cross-shard pending children receive anchor-specific target fences before inventory retirement. No signed status receipt or proof about backups/copies is provided. |
  1677: 28 | | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
  2123:     "DELEGATE", "REVOKE", "ROTATE", "PURGE", "DELETE",
```

### journal

```text
   617: ## Clean authorization-chain replay
   622: 2358 |     /// Replays every operation-authorization proof back to the capability-pinned
  1146: 429 | /// How long a recorded request outcome is retained for idempotent replay.
  1388:  91 |         (False, True),  # replay terminates at capability-pinned genesis authority
  1537: 23 | | Authorization | Every post-genesis Head mutation carries a persisted operation-authorized proof binding exact signed predecessor/successor manifests, complete predecessor policy, Grant ancestry/validity/revocation, required right, semantic transition, and monotonic epochs. Every capability pins the creator's genesis authority; clean clients replay the chain to that exact key. |
  1590:  59 | clients replay the authorization chain independently from the latest signed
  1691: 25 | | F7-02 — transition-authority laundering | **Resolved in code.** Every Head mutation has a persisted, consumed, operation-authorized `HeadAuthorization` binding exact signed predecessor/successor manifests, both policy commitments, the full predecessor ACL, required right, Grant/key/ancestry/validity/revocation, semantic transition, and monotonic epochs. Every capability and delegated delivery preserves the creator's genesis-authority pin; clients replay to that exact root independently of
  1706: 40 | | Verifiable predecessor-manifest chain | Exact signed predecessor and successor in every linked authorization proof; clean-client replay to the capability-pinned genesis authority |
  1718: 52 | | Genesis trust root | `Capability.genesis_authority` survives read attenuation and HPKE-protected countersigned Grant delivery; generation-one replay requires that exact signer and the root Grant |
```

### lock

```text
  1542: 28 | | Deletion | Whole-Drop Delete freezes creates and uses the service's authoritative inventory—not a client traversal—to remove persisted and pending children before burying the Head. Cross-shard pending children receive anchor-specific target fences before inventory retirement. No signed status receipt or proof about backups/copies is provided. |
  1677: 28 | | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
```

### checkpoint

```text
   107: 397 |     /// revocation, scope, ancestry, epoch, and selection-lineage monotonicity.
   303: ## Historical root and ancestry check
   573: 1427 |             && is_descendant_of(old, target, revoker)
   805: ## Checkpoint comparison
   810: 295 |     /// Checks a freshly authenticated Head against a checkpoint before any
   812: 297 |     pub fn verify_checkpoint(
   815: 300 |         previous: &Checkpoint,
   865: ## Open and refresh checkpoint paths
   871: 412 |     /// checkpoint. The check happens before following any history links.
   876: 417 |         checkpoint: Option<Checkpoint>,
   879: 420 |         if let Some(previous) = checkpoint {
   885: 426 |             crate::shelf::Shelf::verify_checkpoint(&head, manifest, &previous)?;
   892: 433 |             checkpoint_interval: DEFAULT_CHECKPOINT_INTERVAL,
   950: 904 |                 "rollback-safe repair requires an independently witnessed checkpoint".into(),
   956: 910 |             .sort_by_key(|checkpoint| (checkpoint.generation, checkpoint.manifest_digest));
   962: 916 |                 "repair checkpoints contain duplicates".into(),
   965: 919 |         for checkpoint in core::iter::once(&anchors.local)
   969: 923 |             crate::shelf::Shelf::verify_checkpoint(&self.head, predecessor, checkpoint)?;
   972: 926 |             local_checkpoint: Some(anchors.local.clone()),
   973: 927 |             trusted_device_checkpoints: trusted_devices,
   974: 928 |             witnessed_checkpoint: Some(anchors.witnessed.clone()),
   987: 941 |                 "repair checkpoint evidence is not canonical".into(),
   998: 29 | /// Checkpoint floor and exact quarantine interval committed by a repair.
  1001: 32 |     /// Highest checkpoint retained by the repairing device.
  1002: 33 |     pub local_checkpoint: Option<Checkpoint>,
  1003: 34 |     /// Highest checkpoint supplied by each additional trusted device.
  1004: 35 |     pub trusted_device_checkpoints: Vec<Checkpoint>,
  1005: 36 |     /// Highest independently witnessed checkpoint.
  1006: 37 |     pub witnessed_checkpoint: Option<Checkpoint>,
  1015: 46 |     /// Semantic transition tip whose ancestry is quarantined.
  1023: 54 |         self.local_checkpoint.is_some() && self.witnessed_checkpoint.is_some()
  1028: 59 |         let checkpoint_count = usize::from(self.local_checkpoint.is_some())
  1029: 60 |             .saturating_add(self.trusted_device_checkpoints.len())
  1030: 61 |             .saturating_add(usize::from(self.witnessed_checkpoint.is_some()));
  1032: 63 |             .local_checkpoint
  1034: 65 |             .chain(self.trusted_device_checkpoints.iter())
  1035: 66 |             .chain(self.witnessed_checkpoint.iter())
  1036: 67 |             .all(|checkpoint| checkpoint.generation <= generation);
  1037: 68 |         let anchored_shape = match (&self.local_checkpoint, &self.witnessed_checkpoint) {
  1039: 70 |             (None, None) => self.trusted_device_checkpoints.is_empty(),
  1047: 78 |             && checkpoint_count <= MAX_REPAIR_CHECKPOINTS
  1048: 79 |             && self.trusted_device_checkpoints.windows(2).all(|pair| {
  1064: 502 | pub struct WitnessCheckpoint {
  1079: 517 | impl WitnessCheckpoint {
  1237: 79 | pub const DEFAULT_CHECKPOINT_INTERVAL: usize = 16;
  1252: 26 | /// Maximum reconciled local/device checkpoints committed by one repair.
  1253: 27 | pub const MAX_REPAIR_CHECKPOINTS: usize = 16;
  1417: ## TLA+ server/client predicates and numeric checkpoint
  1425: 13 | VARIABLES head, permits, evaluations, repairs, highestCheckpoint
  1427: 15 | vars == <<head, permits, evaluations, repairs, highestCheckpoint>>
  1481: 69 |   /\ highestCheckpoint = 1
  1498: 35 |            grant: bitstring, requiredRight: bitstring, ancestry: bitstring,
  1513: 50 |   let (=grantproof(grant, api, requiredRight, ancestry, validity,
  1537: 23 | | Authorization | Every post-genesis Head mutation carries a persisted operation-authorized proof binding exact signed predecessor/successor manifests, complete predecessor policy, Grant ancestry/validity/revocation, required right, semantic transition, and monotonic epochs. Every capability pins the creator's genesis authority; clean clients replay the chain to that exact key. |
  1541: 27 | | Rollback | Exact signed-manifest checkpoints are checked before history opens. Rollback-safe repair additionally requires local and independently witnessed checkpoints before signing; the no-anchor API is explicitly destructive recovery. Multi-witness verification exists, but no independent operators ship here. |
  1573:  42 | - authorizing Grant, API public key, validity, revocation state, ancestry, and
  1611:  80 | retained or independently witnessed checkpoint.
  1628:  97 | highest local checkpoint and a checkpoint with independently signed witness
  1629:  98 | tree heads. Additional trusted-device checkpoints are bounded, sorted, and
  1631: 100 | Every checkpoint is verified against the served signed Head before any repair
  1638: 107 | - the local checkpoint;
  1639: 108 | - checkpoints from other trusted devices;
  1640: 109 | - the independently witnessed checkpoint;
  1665: 16 | | Every Head mutation proves historical authority | A persisted `HeadAuthorization` binds exact signed predecessor/successor manifests, full predecessor ACL, both policy commitments, operation/right, authorizer, validity/revocation/ancestry, transition, and monotonic epochs. Store verification and consumption are atomic with CAS. | authority-laundering, expired/revoked/ancestor/stale-policy tests |
  1668: 19 | | Anchored repair cannot sign below known state | `open_for_repair` validates local, trusted-device, and independently witnessed checkpoints against the served predecessor before yielding the safe repair handle. `RepairEvidence` commits classified anchors and the exact quarantine interval. | withheld-newer-checkpoint integration test |
  1691: 25 | | F7-02 — transition-authority laundering | **Resolved in code.** Every Head mutation has a persisted, consumed, operation-authorized `HeadAuthorization` binding exact signed predecessor/successor manifests, both policy commitments, the full predecessor ACL, required right, Grant/key/ancestry/validity/revocation, semantic transition, and monotonic epochs. Every capability and delegated delivery preserves the creator's genesis-authority pin; clients replay to that exact root independently of
  1693: 27 | | F7-04 — repair can legitimize rollback | **Resolved for the anchored API; explicitly classified otherwise.** Safe repair verifies local, authenticated trusted-device, and independently witnessed checkpoints against the served predecessor before signing and commits the exact evidence/range. A separate API is named unanchored destructive recovery. | `anchored_repair_rejects_a_withheld_newer_checkpoint_before_signing`; `RepairEvidence`; witness consistency verification |
  1695: 29 | | F7-06 — formal models omit the attacks | **Model scope corrected; independent validation remains open.** The executable model independently varies every adversarial dimension listed by the review. TLA+ covers repair/permit races and checkpoint floors. ProVerif covers proof-carrying authorization correspondence. Python, bounded TLC, and checksum-pinned ProVerif 2.05 completed locally. | v8 Python/TLA+/ProVerif sources and checked outputs |
  1707: 41 | | Historical rights/policy verification | Full canonical predecessor `ServerAuthority` set plus commitments, validity, revocation, ancestry, attenuation, required right, policy/revocation epochs |
  1708: 42 | | Highest-known repair floor | `RepairAnchors` verification before safe repair signing; exact classified checkpoints in `RepairEvidence` |
  1711: 45 | | Compiled regressions for four supplied exploits | Epoch substitution, authority laundering, repair permit invalidation, and withheld-checkpoint repair tests |
  1721: 55 | | Validity, revocation, and ancestry | Full predecessor authority vector, time-window/revocation checks, parent commitment walk, and rights/time attenuation |
  1725: 59 | | Witness floor | Retained checkpoint validation on ordinary open; local/device/witness reconciliation is mandatory on rollback-safe repair |
  1729: 63 | checkpoint remains necessary to distinguish alternate valid signed forks or
  1738: 72 |   epoch/lineage equality, repair invalidation, and checkpoint reconciliation.
  2069: ### fubix-v8-checkpoint-fork-model.py
  2070: protocol-v8 higher-generation checkpoint bypass model
  2071: local checkpoint: generation 10, manifest A10
  2073: v8 checkpoint comparison accepts: True
  2075: alternate chain contains checkpointed manifest: False
  2078: corrected ancestry-aware verifier accepts: False
  2351: ## Higher-generation checkpoint-fork model
  2357: """Executable model of Fubix v8's higher-generation checkpoint bypass.
  2359: Mirrors Shelf::verify_checkpoint():
  2363:   * higher generation is accepted without proving ancestry.
  2366: while omitting the locally checkpointed manifest.
  2379: class Checkpoint:
  2386: def verify_checkpoint_v8(current: Manifest, current_grants: str,
  2387:                          absolute_max_expiry: int, previous: Checkpoint) -> bool:
  2394:     return True  # No ancestry check for a higher-generation Head.
  2409: def contains_checkpoint(tip: Manifest, by_digest: dict[str, Manifest], checkpoint: Checkpoint) -> bool:
  2411:     while cursor.generation > checkpoint.generation:
  2415:     return cursor.generation == checkpoint.generation and cursor.digest == checkpoint.manifest_digest
  2425: checkpoint = Checkpoint(10, observed.digest, "P-A10", 9999)
  2428: # from generation 5 and extend it one generation beyond the local checkpoint.
  2436: print("protocol-v8 higher-generation checkpoint bypass model")
  2437: print(f"local checkpoint: generation {checkpoint.generation}, manifest {checkpoint.manifest_digest}")
  2439: print(f"v8 checkpoint comparison accepts: {verify_checkpoint_v8(served, 'P-B11', 9999, checkpoint)}")
  2441: print(f"alternate chain contains checkpointed manifest: {contains_checkpoint(served, all_manifests, checkpoint)}")
  2445: assert verify_checkpoint_v8(served, "P-B11", 9999, checkpoint)
  2447: assert not contains_checkpoint(served, all_manifests, checkpoint)
  2450: # through the exact checkpoint digest at the exact checkpoint generation.
  2451: corrected = verify_checkpoint_v8(served, "P-B11", 9999, checkpoint) and contains_checkpoint(
  2452:     served, all_manifests, checkpoint
  2454: print(f"corrected ancestry-aware verifier accepts: {corrected}")
  2462: protocol-v8 higher-generation checkpoint bypass model
  2463: local checkpoint: generation 10, manifest A10
  2465: v8 checkpoint comparison accepts: True
  2467: alternate chain contains checkpointed manifest: False
  2470: corrected ancestry-aware verifier accepts: False
```

### batch

```text
  2398:     cursor = tip
  2399:     while cursor.generation > 1:
  2400:         if not cursor.signed or cursor.previous not in by_digest:
  2402:         parent = by_digest[cursor.previous]
  2403:         if parent.generation + 1 != cursor.generation:
  2405:         cursor = parent
  2406:     return cursor.digest == "M1" and cursor.signed
  2410:     cursor = tip
  2411:     while cursor.generation > checkpoint.generation:
  2412:         if cursor.previous not in by_digest:
  2414:         cursor = by_digest[cursor.previous]
  2415:     return cursor.generation == checkpoint.generation and cursor.digest == checkpoint.manifest_digest
```

### freeze

```text
   977: 931 |             quarantine_start: self
   982: 936 |             quarantine_end: self.head.generation,
   983: 937 |             quarantined_transition: self.head.transition.ok_or(ClientError::IncompleteHistory)?,
   998: 29 | /// Checkpoint floor and exact quarantine interval committed by a repair.
  1011: 42 |     /// First quarantined generation.
  1012: 43 |     pub quarantine_start: u64,
  1013: 44 |     /// Last quarantined generation.
  1014: 45 |     pub quarantine_end: u64,
  1015: 46 |     /// Semantic transition tip whose ancestry is quarantined.
  1016: 47 |     pub quarantined_transition: TransitionRef,
  1044: 75 |             && self.quarantine_start > 0
  1045: 76 |             && self.quarantine_start <= self.quarantine_end
  1046: 77 |             && self.quarantine_end == generation
  1308:  11 |     "controller": frozenset({"EDIT", "REPAIR", "ROTATE"}),
  1309:  12 |     "editor": frozenset({"EDIT"}),
  1310:  13 |     "revoked": frozenset(),
  1315:  18 | @dataclass(frozen=True)
  1542: 28 | | Deletion | Whole-Drop Delete freezes creates and uses the service's authoritative inventory—not a client traversal—to remove persisted and pending children before burying the Head. Cross-shard pending children receive anchor-specific target fences before inventory retirement. No signed status receipt or proof about backups/copies is provided. |
  1618:  87 | the authoritative inventory and quarantines every unconsumed prior-lineage
  1622:  91 | A quarantined pending or persisted child cannot fund an ordinary Head
  1642: 111 | - the exact quarantined generation interval; and
  1643: 112 | - the quarantined semantic-transition tip.
  1664: 15 | | Repair/rotation is a linearization barrier | The Head transaction calls `quarantine_prior_lineage_permits`, releases prior reservations/accounting, and marks persisted prior-lineage children quarantined. | `repair_atomically_quarantines_every_prior_lineage_permit` |
  1668: 19 | | Anchored repair cannot sign below known state | `open_for_repair` validates local, trusted-device, and independently witnessed checkpoints against the served predecessor before yielding the safe repair handle. `RepairEvidence` commits classified anchors and the exact quarantine interval. | withheld-newer-checkpoint integration test |
  1670: 21 | | Quarantined material needs fresh import | `HeadHistoricalImport` is controller-only and creates a new parentless snapshot in the current epoch/lineage; it never revives an old permit or ciphertext. | `quarantined_history_requires_a_fresh_controller_import` |
  1672: 23 | | One semantic child cannot fund certificate spam | One transactional transition reservation exists per child and is released on success, cancellation, expiry, purge, quarantine, or deletion. | transition reservation and quarantine tests |
  1677: 28 | | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
  1690: 24 | | F7-01 — stale-child epoch substitution | **Resolved in code.** `ChildSemantic` is the epoch authority; header decoding cross-checks it. Permits, persisted semantics, transition, current manifest, and control state must have the exact current epoch and lineage before CAS. Rotation advances both and atomically quarantines prior-lineage permits. | `v8_rejects_the_pre_v8_child_epoch_substitution_shape`; `honest_store_rejects_a_stale_child_after_epoch_rotation`; executable model |
  1692: 26 | | F7-03 — repair is not a permit invalidation barrier | **Resolved in code.** Selection lineage exists in every required object and store record. Repair and rotation advance the lineage and quarantine every unconsumed prior-lineage permit and reservation in the same transaction as Head CAS. Persisted old children cannot be ordinarily selected. | `repair_atomically_quarantines_every_prior_lineage_permit`; historical-import integration test; TLA+ model |
  1704: 38 | | Atomic pre-repair invalidation | `quarantine_prior_lineage_permits` executes inside Repair/Rotation Head transaction |
  1709: 43 | | Explicit quarantine range/import | Signed interval and quarantined transition; controller-only fresh `HeadHistoricalImport` snapshot |
  2125: CONTROLLER = frozenset(RIGHTS)
  2127: @dataclass(frozen=True)
  2131:     rights: frozenset[str]
  2153: def permits(a: Authority, required: frozenset[str], at: int) -> bool:
  2162:                        required: frozenset[str], at: int) -> bool:
  2181:         if not permits(parent, frozenset({"READ", "DELEGATE"}), at):
  2193: @dataclass(frozen=True)
  2203: @dataclass(frozen=True)
  2208:     required: frozenset[str]
  2243:     "1-delegator", "K_D", frozenset({"READ", "DELEGATE", "EXPIRY"}),
  2262: p1 = Proof(m0, m1, valid_policy, frozenset({"READ", "DELEGATE"}), 10, "K_D")
  2272: p3 = Proof(m2, m3, malformed_policy, frozenset({"READ", "DELEGATE"}), 30, "K_A")
  2277: p4 = Proof(m3, m4, valid_policy, frozenset({"EXPIRY"}), 40, "K_D")
  2319: rp1 = Proof(m0, r1, valid_policy, frozenset({"READ", "DELEGATE"}), 10, "K_D")
  2323: rp3 = Proof(r2, r3, root_replaced_policy, frozenset({"READ", "DELEGATE"}), 30, "K_FAKE_ROOT")
  2325: rp4 = Proof(r3, r4, valid_policy, frozenset({"EXPIRY"}), 40, "K_D")
  2371: @dataclass(frozen=True)
  2378: @dataclass(frozen=True)
```

## `docs/fubix-v7-verification-command-output.txt`

### delete

```text
   106: forged Delete signature valid: False
   107: forged Delete replay returned accepted: True
   198: anchor children omitted by client delete: ['attachment-a1', 'grant-envelope-g1', 'transition-t1']
   215: foreign delete after accepted nonce: rejected; victim present
```

### journal

```text
   107: forged Delete replay returned accepted: True
```

### lock

```text
   233: cross-shard expiry: an unconfirmed physical child is durably fenced before its inventory record is retired
   236: deletion: authoritative inventory removed and fenced revisions, visibility, attachments, grants, transitions, and pending permits
```

### freeze

```text
   231: repair: controller snapshot quarantines prior history and resets the verification floor
```

## `docs/fubix-v10-false-rejection-journal-model-output.txt`

### journal

```text
     3: vulnerable journal retained: False
     6: fixed journal retained after rejection: True
```

## `docs/fubix-v10-security-review.md`

### purge

```text
    16: | F10-04 | **High** | The CLI purge success path unconditionally invokes Head-mutation completion although purge creates no Head mutation journal. | Ciphertext is deleted, then the command reports failure; retries and operator decisions are based on a false outcome after a destructive operation. |
    18: Dynamic source-evidence anchors: mutation journal — `docs/colleague-review-integrated-architecture-v2.md:424`; `crates/fubix-cli/src/main.rs:857`; `crates/fubix-cli/src/main.rs:1285`; `crates/fubix-cli/src/app.rs:10`; `crates/fubix-cli/src/app.rs:126`; `crates/fubix-cli/src/app.rs:135`; `crates/fubix-cli/src/app.rs:177`; `crates/fubix-proto/src/wire.rs:1253`; Shelf/checkpoint recording — `docs/asd2-v3-static-evidence.md:845`; `docs/asd2-v3-static-evidence.md:1267`; `docs/asd2-v3-static-evidence.
    66: ## F10-04 — purge completion mismatch
    68: Purge and Head mutation have different state machines. Purge uses its own authorization/idempotency record and does not necessarily create a new Head. Calling Head-mutation completion after purge therefore searches for a journal that was never prepared.
    83: 8. Purge cannot finalize a nonexistent Head journal.
   114: ### Purge and deletion semantics
   116: Server purge can remove active ciphertext under an honest-infrastructure assumption. It cannot erase copies already obtained by recipients, provider snapshots outside the declared retention policy, screenshots, or exported plaintext. These states must remain distinct in the UI and receipts.
   141: | A10-08 | Purge authorization and result replay are transactionally durable. | Accurate destructive-operation reporting. | Terminate before and after each purge target, receipt write, and client acknowledgement. |
   186: - **QG3 — requirement coverage:** journal preparation, remote ambiguity, local anchoring, cleanup, recovery merge, purge, concurrency, and freshness are covered.
   188: - **QG5 — contradictions:** “exactly once,” “clean recovery freshness,” and “purge means erasure” are explicitly rejected as unsupported claims.
```

### delete

```text
    16: | F10-04 | **High** | The CLI purge success path unconditionally invokes Head-mutation completion although purge creates no Head mutation journal. | Ciphertext is deleted, then the command reports failure; retries and operator decisions are based on a false outcome after a destructive operation. |
```

### journal

```text
    13: | F10-01 | **Critical** | A prepared CAS journal retains the expected state but not the exact canonical signed request required for deterministic retry. | After a lost response, the client cannot distinguish “never received” from “accepted,” and can remain permanently fail-closed or require an unsafe reconstructed command. |
    14: | F10-02 | **Critical** | A crash after the successor checkpoint is durably anchored but before journal cleanup is not recognized as a completed mutation. | Restart can reject the already committed local state or leave the Drop blocked by a stale journal. |
    16: | F10-04 | **High** | The CLI purge success path unconditionally invokes Head-mutation completion although purge creates no Head mutation journal. | Ciphertext is deleted, then the command reports failure; retries and operator decisions are based on a false outcome after a destructive operation. |
    18: Dynamic source-evidence anchors: mutation journal — `docs/colleague-review-integrated-architecture-v2.md:424`; `crates/fubix-cli/src/main.rs:857`; `crates/fubix-cli/src/main.rs:1285`; `crates/fubix-cli/src/app.rs:10`; `crates/fubix-cli/src/app.rs:126`; `crates/fubix-cli/src/app.rs:135`; `crates/fubix-cli/src/app.rs:177`; `crates/fubix-proto/src/wire.rs:1253`; Shelf/checkpoint recording — `docs/asd2-v3-static-evidence.md:845`; `docs/asd2-v3-static-evidence.md:1267`; `docs/asd2-v3-static-evidence.
    22: A durable mutation journal must preserve the exact versioned canonical request bytes—including operation, predecessor, expected successor, nonce/idempotency identity, signature, and any admission material required by replay. Storing only the expected successor is not enough.
    28: | Exact predecessor | Replay the **identical signed request**; never synthesize a semantically similar request. |
    29: | Exact expected successor | Authenticate it, durably anchor it, then clear the journal. |
    31: | Unrelated fork | Fail closed and preserve the journal and evidence. |
    32: | Unavailable/ambiguous | Preserve the journal; do not claim success or discard the recoverable command. |
    34: The request must be written and synchronized before the first network send. Idempotent replay must be request-bound: reuse of the same nonce with changed command bytes must reject without side effects.
    40: 1. write exact prepared journal;
    41: 2. synchronize journal storage;
    43: 4. authenticate the returned successor or exact replay result;
    45: 6. mark/finalize the journal;
    46: 7. remove the journal.
    51: local checkpoint == journal.expected_successor
    52: journal still present
    55: must verify that remote state is the exact successor or an authenticated descendant and then complete cleanup. Treating that state as contradictory makes the journal itself a denial-of-service primitive.
    68: Purge and Head mutation have different state machines. Purge uses its own authorization/idempotency record and does not necessarily create a new Head. Calling Head-mutation completion after purge therefore searches for a journal that was never prepared.
    77: 2. Exact command replay is safe and idempotent; changed-command nonce reuse is rejected.
    79: 4. A successful successor anchor survives a crash before journal cleanup.
    80: 5. A stale journal is not discarded when remote state is unavailable or forked.
    83: 8. Purge cannot finalize a nonexistent Head journal.
    85: 10. Corrupt journal data fails closed and is preserved for diagnosis rather than silently reset.
   104: The protocol can provide request-bound idempotent **at-least-once retry with one logical effect**, not proof that a request was never transmitted. The journal and server idempotency retention periods must be coordinated. If a server discards an idempotency record while a client may still retain the corresponding prepared journal, recovery semantics must be explicitly defined.
   108: Atomic rename alone does not serialize two simultaneously running CLI processes. The local Shelf/journal store requires one writer lock spanning read–verify–prepare–anchor–finalize transactions, with stale-lock recovery that does not discard journals. The source evidence section identifies the implemented locking/synchronization primitives; their filesystem semantics must be tested on every supported platform.
   122: | Crash/power loss | Journal is intended to recover every enumerated local transition state. |
   123: | Lost HTTP response | Exact signed command can be replayed without reconstructing authority. |
   125: | Malicious server replaying predecessor | Retained checkpoint and exact ancestry verification reject rollback after the successor was anchored. |
   127: | Concurrent local process | Requires verified writer-lock coverage; otherwise one process can overwrite another’s journal/checkpoint. |
   135: | A10-02 | The local writer lock excludes every process that can mutate the same Shelf. | No lost local journal/checkpoint updates. | Run two CLI processes with barriers around load, prepare, CAS, anchor, and save. |
   136: | A10-03 | Server idempotency records outlive all replayable local prepared journals, or expired-record behavior is safe. | Exact logical single effect. | Advance server retention past the record lifetime while preserving a client journal, then retry. |
   137: | A10-04 | A server replay response is bound to the complete canonical command commitment. | No nonce/operation confusion. | Reuse one request identity with every field changed individually and jointly. |
   139: | A10-06 | Journal encryption/authentication keys remain available whenever recovery is required. | Recoverability rather than permanent fail-closed state. | Rotate device/local wrapping state while a prepared journal exists. |
   140: | A10-07 | Clean recovery has an independent freshness anchor when freshness is claimed. | Latest-state assurance. | Replay a complete historical server snapshot to a device holding only the Recovery Key. |
   141: | A10-08 | Purge authorization and result replay are transactionally durable. | Accurate destructive-operation reporting. | Terminate before and after each purge target, receipt write, and client acknowledgement. |
   147: - Preparing or replaying one journal entry is \(O(j)\) time and \(O(j)\) durable space.
   150: - Full-file atomic replacement requires \(O(n)\) write amplification; a transactional database can reduce ordinary updates while preserving a write-ahead journal.
   176: | `python3 /mnt/data/fubix-v10-mutation-journal-model.py` | 0 |
   186: - **QG3 — requirement coverage:** journal preparation, remote ambiguity, local anchoring, cleanup, recovery merge, purge, concurrency, and freshness are covered.
   198: 3. crash-injection testing at every journal and checkpoint durability boundary;
```

### lock

```text
   108: Atomic rename alone does not serialize two simultaneously running CLI processes. The local Shelf/journal store requires one writer lock spanning read–verify–prepare–anchor–finalize transactions, with stale-lock recovery that does not discard journals. The source evidence section identifies the implemented locking/synchronization primitives; their filesystem semantics must be tested on every supported platform.
   127: | Concurrent local process | Requires verified writer-lock coverage; otherwise one process can overwrite another’s journal/checkpoint. |
   135: | A10-02 | The local writer lock excludes every process that can mutate the same Shelf. | No lost local journal/checkpoint updates. | Run two CLI processes with barriers around load, prepare, CAS, anchor, and save. |
```

### checkpoint

```text
    14: | F10-02 | **Critical** | A crash after the successor checkpoint is durably anchored but before journal cleanup is not recognized as a completed mutation. | Restart can reject the already committed local state or leave the Drop blocked by a stale journal. |
    15: | F10-03 | **High** | The authenticated checkpoint-recording path rejects a legitimate higher-generation Head. | Successful mutations can fail during local anchoring and be reported inconsistently despite authenticated ancestry. |
    18: Dynamic source-evidence anchors: mutation journal — `docs/colleague-review-integrated-architecture-v2.md:424`; `crates/fubix-cli/src/main.rs:857`; `crates/fubix-cli/src/main.rs:1285`; `crates/fubix-cli/src/app.rs:10`; `crates/fubix-cli/src/app.rs:126`; `crates/fubix-cli/src/app.rs:135`; `crates/fubix-cli/src/app.rs:177`; `crates/fubix-proto/src/wire.rs:1253`; Shelf/checkpoint recording — `docs/asd2-v3-static-evidence.md:845`; `docs/asd2-v3-static-evidence.md:1267`; `docs/asd2-v3-static-evidence.
    30: | Authenticated descendant of successor | Verify exact ancestry from successor before advancing the local anchor. |
    44: 5. durably anchor the successor checkpoint;
    51: local checkpoint == journal.expected_successor
    55: must verify that remote state is the exact successor or an authenticated descendant and then complete cleanup. Treating that state as contradictory makes the journal itself a denial-of-service primitive.
    59: A checkpoint writer must distinguish two APIs:
    62: - authenticated recording, whose caller has already proven exact ancestry against the retained checkpoint.
    64: The submitted implementation conflates those paths and rejects the authenticated successor. The correction admits a higher generation only through the ancestry-verified path, while preserving hard failure for same-generation manifest disagreement and unverified replacement.
    78: 3. A local checkpoint is never advanced before full Head and ancestry authentication.
    81: 6. Untrusted catalog/recovery input cannot replace a retained checkpoint without exact ancestry proof.
    96: - trusted-device checkpoint gossip;
    98: - an offline signed recovery checkpoint stored with the Recovery Key.
   125: | Malicious server replaying predecessor | Retained checkpoint and exact ancestry verification reject rollback after the successor was anchored. |
   126: | Malicious server serving unrelated higher generation | Generation alone is insufficient; exact ancestry remains mandatory. |
   127: | Concurrent local process | Requires verified writer-lock coverage; otherwise one process can overwrite another’s journal/checkpoint. |
   135: | A10-02 | The local writer lock excludes every process that can mutate the same Shelf. | No lost local journal/checkpoint updates. | Run two CLI processes with barriers around load, prepare, CAS, anchor, and save. |
   138: | A10-05 | Higher-generation state is accepted only after exact ancestry proof. | Rollback/fork protection. | Serve a numerically higher alternate fork from every retained checkpoint. |
   145: Let \(h\) be authorization/Head ancestry length, \(j\) the serialized mutation request size, and \(n\) the number of local Drop descriptors.
   148: - Authenticating a successor and exact ancestry is \(O(h)\) verification time unless an independently authenticated checkpoint permits bounded compaction.
   198: 3. crash-injection testing at every journal and checkpoint durability boundary;
   213: - RFC 9162 — Certificate Transparency Version 2.0, for append-only Merkle consistency concepts; it does not itself prove application-Head ancestry or latest-state freshness.
```

### batch

```text
   151: - Purging \(p\) server inventory records is \(O(p)\), preferably in bounded idempotent batches.
```

## `docs/fubix-v8-security-review.md`

### delete

```text
    13: Protocol v8 is a material, non-cosmetic improvement over v7. The implementation now carries one authoritative child epoch and selection lineage through the normal server path; repair and rotation quarantine prior-lineage permits transactionally; every Head mutation has an immutable operation-authorized proof; the capability pins a genesis key; current authority graphs are envelope-validated; delete is inventory-driven; and the release verifier snapshots one immutable manifest and asset tree.
   787: | A8-11 | Generated redb files contain no user data. | Archive-hygiene severity | Decode or inspect the database schema and inventory; fail release packaging if any live or tombstoned object exists. |
```

### journal

```text
    19: 1. **Historical policy transitions are not independently proven to clean clients.** A `HeadAuthorization` carries the full predecessor authority vector but only a hash commitment to the successor policy. The shared verifier checks only a coarse “grants cell changed and policy epoch advanced” shape for Delegate/Revoke. The honest store applies much stronger policy-delta and Grant-envelope rules, but those rules are absent from the immutable proof replayed by clean clients. A malicious service coo
    52: - authorization-chain replay;
   165: ## 4.3 Clean-client replay gap
   304: 8. While replaying backward, the verifier carries the exact expected successor policy state into the next proof; a hash alone is insufficient.
   371: B11 chain reaches pinned A1    => authorization-chain replay passes
   375: The service has converted an observed revocation and later history into a valid longer fork. This is not a signature replay or a lower-generation rollback.
   485: for authorization-chain replay:
   814: 6. **Carry exact expected policy state through authorization-chain replay.**
```

### checkpoint

```text
    21: 2. **Checkpoint and witness comparison is generation-based rather than ancestry-based.** Any validly signed alternate fork with a generation greater than the retained checkpoint is accepted without proving that the new authorization chain contains the exact checkpointed manifest. A writer valid before an observed revocation can create a longer alternate fork that omits that revocation and later history. The append-only witness proves that both commitments were logged; it does not prove that one 
    34: | **F8-02** | **Critical** | Higher-generation Heads are not required to descend from retained local/device/witness checkpoints | Malicious server plus a key valid at the chosen fork point | Observed history and revocations can be removed by a longer alternate valid fork; rollback-safe repair can anchor the fork |
    53: - local Shelf checkpoints, refresh, repair anchors, and witness receipts;
   116: - predecessor-side authorizer rights, time, and ancestry;
   154: - descendant relationship between revoker and target.
   312: # 5. F8-02 — Higher-generation alternate forks bypass checkpoints
   316: `Shelf::verify_checkpoint()` enforces:
   323: For a higher generation, it does **not** require the served authorization chain to contain the exact checkpointed manifest:
   330: served_generation > checkpoint_generation
   335: ## 5.2 The authorization-chain verifier does not receive checkpoints
   337: `Drop::open_checked()` performs the numeric checkpoint comparison before history loading:
   341: `load_history()` later invokes authorization-chain verification, but `verify_authorization_chain()` has no checkpoint parameter and no ancestry requirement:
   357: A writer key was valid at A5 and was revoked at A6. The local device retains checkpoint `(10, digest(A10))`.
   365: Branch B omits the A6 revocation and all A6–A10 history. It advances one generation beyond the local checkpoint.
   370: B11.generation = 11 > 10       => numeric checkpoint passes
   377: ## 5.4 Witnesses do not provide Head ancestry
   379: A `WitnessCheckpoint` proves inclusion of the pair:
   391: `Shelf::verify_checkpoint()` validates that the current witness tree extends the previous tree head, then accepts. It never ties the application authorization chain to the checkpointed Head.
   395: `Drop::repair_evidence()` calls `Shelf::verify_checkpoint()` for local, trusted-device, and witnessed checkpoints:
   399: `RepairEvidence::validate()` requires only that each checkpoint generation be at or below the served generation:
   403: It does not prove that the served predecessor descends from those exact checkpoint manifests. A controller can therefore sign an “anchored” repair from the higher alternate fork and convert the fork into a new controller-authorized cutover.
   434: - `fubix-v8-checkpoint-fork-model.py`
   435: - `fubix-v8-checkpoint-fork-model-output.txt`
   440: v8 checkpoint comparison accepts: True
   442: alternate chain contains checkpointed manifest: False
   445: corrected ancestry-aware verifier accepts: False
   450: The authorization-chain walk already visits every predecessor manifest. It must accept required checkpoint anchors and enforce exact ancestry:
   453: for every trusted checkpoint C:
   461: 1. `open_checked()` passes the retained checkpoint to `verify_authorization_chain()`.
   463: 3. repair validates every local/device/witness checkpoint as an exact ancestor before producing a repair signature.
   464: 4. `RepairEvidence::validate()` includes an authenticated ancestry result, not only generation inequalities.
   465: 5. a conflicting set of exact checkpoints is reported as a fork; it must not be silently sorted into one numeric floor.
   466: 6. witness consistency remains supplemental. It cannot replace application-chain ancestry.
   467: 7. an unanchored or ancestry-unprovable state must remain classified as destructive recovery.
   595: A more scalable design should add authenticated authorization checkpoints or an append-only policy/authorization accumulator. Any compaction mechanism must preserve:
   599: - exact checkpoint ancestry;
   634: - represents `highestCheckpoint` as a generation integer rather than `(generation, manifest commitment)`;
   658: - local/device/witness checkpoints as exact manifest commitments;
   667: CleanClientAccepts(current Head, proof chain, capability, checkpoints)
   672:     and every retained checkpoint is an ancestor of the current Head.
   741: | F7-04 — repair can legitimize rollback | **Still open** | Anchors are compared by generation, not exact manifest ancestry |
   743: | F7-06 — formal models omit attacks | **Still open** | Models assume policy equality and numeric checkpoint floors; ProVerif models direct genesis signatures rather than delegated historical policy |
   781: | A8-05 | The local checkpoint at A10 is authentic and retained. | F8-02 | Open A10, save Shelf, fork from A5 in a malicious store, then serve B11 to `open_checked()` and `refresh()`. |
   783: | A8-07 | The witness is append-only but does not enforce per-Drop single-head ancestry. | Witness insufficiency in F8-02 | Append both A10 and B11 to one valid witness log and generate consistency/inclusion proofs for B11 relative to A10’s prior tree head. |
   788: | A8-12 | Rust tests may reveal implementation details but cannot repair a protocol proof that omits successor policy or checkpoint ancestry. | Critical finding independence from unexecuted tests | Add integration regressions matching the supplied attack traces; expected current result is clean-client acceptance. |
   815: 7. **Make retained checkpoints mandatory exact ancestors of higher Heads.**
   816: 8. **Apply the same ancestry rule to refresh, trusted-device anchors, witnessed anchors, and repair.**
   836: CleanClientAccepts(new_head, checkpoint)
   837:     => checkpoint.manifest is an ancestor of new_head.manifest
   855: | **High** | A global transparency witness is not a per-Drop consistency service | Preserve terminology: “logged/witnessed” is not “descendant/fork-free” |
   856: | **Medium** | Authorization proof compaction can become a new history-erasure primitive | Use append-only accumulators and checkpoint ancestry, not controller-selected truncation |
   858: | **Medium** | Current proof time is participant-asserted | Backdating remains possible on unseen forks; only exact retained/witnessed ancestry constrains it |
   886: - witness append-only consistency is not application Head ancestry;
   916: The witness proves global append-only inclusion. It can include both branches. The current leaf has no predecessor relation, and the client never requires the new Head chain to contain the checkpointed manifest.
   924: A test cannot make omitted successor-policy evidence or omitted checkpoint ancestry available to the verifier. The source-level data model and call graph are sufficient to establish the proof gap. Binary integration tests remain required to confirm exploitability in the full implementation.
   941: - **a greater generation is not a proof of descent from a retained checkpoint.**
   972: - `fubix-v8-checkpoint-fork-model.py`
```

### freeze

```text
    13: Protocol v8 is a material, non-cosmetic improvement over v7. The implementation now carries one authoritative child epoch and selection lineage through the normal server path; repair and rotation quarantine prior-lineage permits transactionally; every Head mutation has an immutable operation-authorized proof; the capability pins a genesis key; current authority graphs are envelope-validated; delete is inventory-driven; and the release verifier snapshots one immutable manifest and asset tree.
    54: - child permits, selection lineage, epoch binding, and repair quarantine;
   223: Depending on the chosen operation and whether the malicious policy is later restored, this supports:
   740: | F7-03 — repair fails to invalidate outstanding permits | **Closed against honest transactional store** | Repair/rotation advances lineage and quarantines prior-lineage permits transactionally |
   760: - transactional repair/rotation lineage advancement and permit quarantine;
```

## `docs/fubix-v10-mutation-journal-model-output.txt`

### journal

```text
     3: - anchored-journal-uncleared: already-anchored successor not recognized
```

### checkpoint

```text
     9: - authenticated-descendant: authenticated-descendant
```

## `docs/fubix-v4-security-review.md`

### purge

```text
    17: The purge facade then acts on the **later caller's unverified fields**. An attacker can therefore seed an `Accepted` nonce using their own valid Drop and replay that nonce as an unsigned `Delete` finalizer against another Drop on the same shard. The victim Head is tombstoned if the attacker supplies its current generation. This is cross-tenant, requires no victim Control/Edit key, and is practical for anyone holding a victim Read Link.
   116: - purge operation ID;
   117: - purge target-set commitment;
   131: `Store::purge()` treats any accepted result as authorization, then consumes the current caller's `targets`, `operation`, `finalize`, `expected_generation`, and purge manifest. For `Delete`, `finalize_delete()` checks only that the target locator currently contains a Head at the supplied generation; it does not recheck the signature, Grant, operation body, manifest, or nonce binding.
   169: 5. `authorize_purge()` returns the unrelated cached `Accepted` before validation.
   170: 6. `Store::purge()` observes `Delete + finalize` from the current request and invokes `finalize_delete()`.
   179: - target substitution between two purge requests;
   180: - `Purge` to `Delete` operation substitution;
   184: - caller-controlled `batch_count` execution in `finish_purge()` after deletion, allowing severe shard-writer CPU/database exhaustion with a very large `u32` value.
   255: For purge/delete:
   257: - dispatch targets from the durable authenticated `PurgeBatchRecord`, not from the current caller after a replay result;
   272: Changed fields must independently include operation, locator, object kind, body, authority set, Grant, signature, generation, expected manifest, expiry, anchor, target list, purge manifest, batch index, and `finalize`. Repeat on one-shard and multi-shard configurations, before and after revocation, and across two unrelated Drops.
   486: - purge membership;
   496: 2. current-policy authorization for child creation and purge;
   534: - purge or delete;
   535: - purge batches/finalization;
   553: The ProVerif model emits `ChildStored` immediately after `ChildAuthorized` inside the same server process and does not model the nonce cache, purge/delete, rights bitmap, revocation, expiry, manifest transitions, witness, or malicious server. Its correspondence queries therefore cannot detect the new replay confusion or epoch/visibility failures.
   564: purge batches and delete finalizer
   738: | F3-08 distributed/formal semantics | **Partially addressed** | Models exist but omit nonce confusion, purge/delete, epochs, visibility, and malicious-server state. |
   793: 2. **Make purge/delete consume authenticated durable state only.** No caller field may influence side effects solely because an unrelated cached outcome was accepted.
   798: 7. **Expand formal models to contain idempotency records, purge/delete, revocation, rotation cutovers, visibility, and malicious-server behavior.**
   814: - [ ] The TLA+/symbolic models contain the real idempotency, purge, epoch, and visibility state.
```

### delete

```text
    17: The purge facade then acts on the **later caller's unverified fields**. An attacker can therefore seed an `Accepted` nonce using their own valid Drop and replay that nonce as an unsigned `Delete` finalizer against another Drop on the same shard. The victim Head is tombstoned if the attacker supplies its current generation. This is cross-tenant, requires no victim Control/Edit key, and is practical for anyone holding a victim Read Link.
   131: `Store::purge()` treats any accepted result as authorization, then consumes the current caller's `targets`, `operation`, `finalize`, `expected_generation`, and purge manifest. For `Delete`, `finalize_delete()` checks only that the target locator currently contains a Head at the supplied generation; it does not recheck the signature, Grant, operation body, manifest, or nonce binding.
   163:    - `operation = Delete`;
   170: 6. `Store::purge()` observes `Delete + finalize` from the current request and invokes `finalize_delete()`.
   171: 7. The victim Head is buried and tombstoned. Child fetches subsequently fail because their clear control anchor no longer resolves to a live Head.
   173: No victim mutation key is required. The victim's content remains cryptographically confidential, but the Drop becomes unavailable and cannot be recreated at the tombstoned locator until its original maximum-lifetime boundary lapses.
   180: - `Purge` to `Delete` operation substitution;
   196: forged Delete signature valid: False
   197: forged Delete replay returned accepted: True
   255: For purge/delete:
   259: - delete the Head only after retrieving and validating that durable finalization state;
   534: - purge or delete;
   553: The ProVerif model emits `ChildStored` immediately after `ChildAuthorized` inside the same server process and does not model the nonce cache, purge/delete, rights bitmap, revocation, expiry, manifest transitions, witness, or malicious server. Its correspondence queries therefore cannot detect the new replay confusion or epoch/visibility failures.
   564: purge batches and delete finalizer
   738: | F3-08 distributed/formal semantics | **Partially addressed** | Models exist but omit nonce confusion, purge/delete, epochs, visibility, and malicious-server state. |
   761: | Read-Link holder | Can derive Head locator/generation and exploit F4-01 to delete the Drop after shard seeding. |
   793: 2. **Make purge/delete consume authenticated durable state only.** No caller field may influence side effects solely because an unrelated cached outcome was accepted.
   798: 7. **Expand formal models to contain idempotency records, purge/delete, revocation, rotation cutovers, visibility, and malicious-server behavior.**
   809: - [ ] Delete finalization is impossible without exact current management authorization and durable target-accounting state.
```

### journal

```text
    17: The purge facade then acts on the **later caller's unverified fields**. An attacker can therefore seed an `Accepted` nonce using their own valid Drop and replay that nonce as an unsigned `Delete` finalizer against another Drop on the same shard. The victim Head is tombstoned if the attacker supplies its current generation. This is cross-tenant, requires no victim Control/Edit key, and is practical for anyone holding a victim Read Link.
    31: | F4-01 | **Critical** | Nonce-only outcome replay permits cross-operation, cross-object, and cross-tenant unauthorized deletion | Authorization, integrity, availability, tenant isolation |
    71: ## F4-01 — Critical: nonce-only replay permits unauthenticated cross-tenant deletion
   123: Every mutating engine path invokes `replay()` before validating the current request. A cached `Accepted` outcome therefore means only:
   181: - replay of an accepted pre-revocation outcome after revocation;
   197: forged Delete replay returned accepted: True
   223:     canonical_complete_mutation_request
   257: - dispatch targets from the durable authenticated `PurgeBatchRecord`, not from the current caller after a replay result;
   260: - impose a strict protocol maximum on `batch_count` before every loop, including replay paths.
   533: - changed-request replay;
   543: Its `NoReplay` invariant is:
   553: The ProVerif model emits `ChildStored` immediately after `ChildAuthorized` inside the same server process and does not model the nonce cache, purge/delete, rights bitmap, revocation, expiry, manifest transitions, witness, or malicious server. Its correspondence queries therefore cannot detect the new replay confusion or epoch/visibility failures.
   562: cross-object and cross-tenant replay
   732: | F3-02 read-derived child write authority | **Closed on the normal authorization path** | Live Head/Grant/right checks are present, but F4-01 bypasses them through replay confusion. |
   763: | Revoked former delegate | Can replay an earlier accepted nonce under the current nonce-cache design; exact impact depends on the consuming operation. |
   776: | A4-01 | A remote client can choose request nonces and construct canonical protocol requests rather than using only the official UI. | F4-01 | Build a request with a caller-selected 16-byte nonce through the protocol types or raw canonical encoder. |
   779: | A4-04 | The nonce tables are separate per shard but global to every object in that shard. | Cross-tenant aspect of F4-01 | Create two unrelated Drops on the same shard with one nonce and inspect replay behavior. |
   825: | Contradiction handling | Passed: the report separates normal-path repairs from replay-path bypasses and separates code mechanisms from deployment facts. |
   827: | Edge cases | Passed for identified classes: cross-operation, cross-locator, cross-tenant, shard grinding, revocation replay, empty finalizer, huge batch count, epoch patches/snapshots, visibility chains, and >64 rotations considered. |
```

### checkpoint

```text
   565: Grant rights, ancestry, revocation, and time
   679: local checkpoint
```

### batch

```text
   118: - batch index;
   167:    - `batch_count = 0`;
   184: - caller-controlled `batch_count` execution in `finish_purge()` after deletion, allowing severe shard-writer CPU/database exhaustion with a very large `u32` value.
   231: 3. Same nonce + any different operation, locator, generation, manifest, body, Grant, target, batch, or finalization field: reject uniformly and perform no effect.
   257: - dispatch targets from the durable authenticated `PurgeBatchRecord`, not from the current caller after a replay result;
   260: - impose a strict protocol maximum on `batch_count` before every loop, including replay paths.
   272: Changed fields must independently include operation, locator, object kind, body, authority set, Grant, signature, generation, expected manifest, expiry, anchor, target list, purge manifest, batch index, and `finalize`. Repeat on one-shard and multi-shard configurations, before and after revocation, and across two unrelated Drops.
   535: - purge batches/finalization;
   564: purge batches and delete finalizer
   827: | Edge cases | Passed for identified classes: cross-operation, cross-locator, cross-tenant, shard grinding, revocation replay, empty finalizer, huge batch count, epoch patches/snapshots, visibility chains, and >64 rotations considered. |
```

## `docs/fubix-v7-security-review.md`

### purge

```text
   380: - durable child and purge authorization records;
```

### delete

```text
   364: | Incomplete delete inventory | **Comprehensive anchor inventory present** |
```

### journal

```text
   237: Once signed by a controller, the result appears as an authorized forward transition rather than an ordinary server replay. Generation monotonicity alone does not expose the omitted states.
```

### checkpoint

```text
    15: 2. **A clean client does not possess or verify a complete operation-authorized Head history.** Transition certificates are not themselves operation-authorized signatures, predecessor signed Head manifests are not retained as a verifiable chain, and client verification does not independently establish the signer’s rights, validity, revocation status, and Grant ancestry at each transition. A malicious server and a scoped editor can therefore launder a fabricated controller-only repair beneath a la
    17: The repair system also lacks a complete linearization barrier: outstanding pre-repair child permits remain capable of reattaching quarantined lineage, and a controller can be induced to sign a destructive repair from a stale server view without first reconciling local and independent-witness checkpoints.
    30: | F7-04 | **High** | Repair signing is not required to reconcile the highest local/witness checkpoint | Malicious or equivocating server interacting with a controller |
   115: - revocation, validity interval, Grant ancestry, key epoch, and repair/controller status are not all proven at the point where each transition occurred.
   164:     Grant ancestry proof or authenticated ancestry commitment,
   175: Clean clients must verify, starting from a pinned genesis authority or an independently witnessed authenticated checkpoint:
   181: 5. active, valid, unrevoked Grant ancestry at that predecessor;
   185: A current Head signature may checkpoint this chain, but it cannot replace it.
   244: highest local checkpoint
   245: highest checkpoint from every other trusted local device
   254: If no independent checkpoint exists, the interface must label the operation as an **unanchored destructive recovery**, not as cryptographically rollback-safe repair. A threshold of controller devices or independent witnesses is preferable for this mode.
   275: | Ancestry | Grant descends from a valid management root |
   280: | Witness | Latest accepted checkpoint is not below known consistency state |
   312: AcceptedRepairPredecessor >= HighestKnownCheckpoint
   403: 6. Make clean clients validate rights, revocation, validity, ancestry, scope, and epoch at each historical transition.
   404: 7. Anchor repair to the highest local and independently witnessed checkpoint before signing.
   422: | A7-06 | Repair is intended to establish a trustworthy cut after corruption | F7-03/F7-04 severity | Attempt repair while pre-repair permits and higher witnessed checkpoints exist |
   423: | A7-07 | The hardened profile includes an independent witness or equivalent checkpoint source | Rollback-resistance claims | Operate witness and storage under separate keys/operators; test fork and withholding scenarios |
   424: | A7-08 | Scoped signing keys may be revoked, expire, or have limited rights | F7-02 | Generate histories signed by expired, revoked, descendant-revoked, and underprivileged keys |
   436: | **High** | Rooted authorization checkpoints | Allows safe compaction without retaining unbounded full policy history |
```

### freeze

```text
    10: Protocol v7 closes a large fraction of the protocol-v6 findings. In particular, the code now has an authoritative public child-semantic representation for revision topology, dedicated repair/quarantine transitions, stronger two-party Grant evidence, mode-neutral API authorization, expiring reservations, and a substantially more complete anchor inventory and deletion design.
    17: The repair system also lacks a complete linearization barrier: outstanding pre-repair child permits remain capable of reattaching quarantined lineage, and a controller can be induced to sign a destructive repair from a stale server view without first reconciling local and independent-witness checkpoints.
    29: | F7-03 | **High** | Repair does not invalidate all outstanding permits from the quarantined lineage | Active editor holding a pre-repair permit; honest server |
   197: A repair/quarantine transition changes which lineage is considered trustworthy, but outstanding child permits issued before repair are not uniformly invalidated by a server-enforced lineage token.
   199: An editor can therefore retain a valid pre-repair permit and exact persisted child, wait until a controller repairs the Drop, then use the still-recognized permit to reattach material from the quarantined lineage. The server can accept the new state while a clean client rejects the child because its authenticated predecessor/lineage no longer matches the repaired Head.
   218: 3. quarantine already persisted, unselected children from prior lineages;
   219: 4. prevent any ordinary transition from selecting a quarantined child;
   221: 6. record the quarantined range in the signed repair transition and witness commitment.
   235: A controller repair is security-sensitive because it can intentionally supersede or quarantine state. If the controller signs a repair based solely on the state currently supplied by the server, an equivocating server can withhold later valid manifests and induce the controller to sign a replacement based on a stale predecessor.
   252: The repair object must commit to those inputs and to the exact quarantined interval.
   277: | Repair lineage | Permit and child belong to current non-quarantined lineage |
   365: | No repair path after semantic failure | **Repair/quarantine exists, but F7-03 and F7-04 block reliance on it** |
   386: - explicit repair/quarantine operation rather than silent history rewriting;
   405: 8. Add an explicit witnessed quarantine range and explicit controller-only historical-import operation.
   435: | **High** | Repair-lineage epoch | Makes quarantine a true linearization barrier rather than a UI/state convention |
   512: Freeze protocol v7 as **experimental / cryptographic preview**. Do not migrate real secrets into it. Preserve the v7 semantic-envelope, Grant, quota, inventory, and release-verification improvements, but redesign the transition layer around:
```

## `docs/fubix-v6-resource-deletion-model.py`

### delete

```text
    28:     remaining_after_delete_manifest = anchor_children - client_reachable
    44:     print(f"anchor children omitted by client delete: {sorted(remaining_after_delete_manifest)}")
    45:     print(f"omitted active-store child count: {len(remaining_after_delete_manifest)}")
    51:     assert remaining_after_delete_manifest == {
```

## `docs/fubix-v10-2da-modified-files-full.md`

### purge

```text
   317: 28: | One semantic child cannot fund certificate spam | One transactional transition reservation exists per child and is released on success, cancellation, expiry, purge, quarantine, or deletion. | transition reservation and quarantine tests |
   338: 33: | F10-04 | Closed: CLI purge no longer calls Head mutation finalization. Purge completion is confined to its signed purge state machine; any prior Head intent is reconciled during open. |
   344: 39: purge cannot erase reader copies, operator backups, or other replicas.
   357: 39: purge cannot erase reader copies, operator backups, or other replicas.
   530: 2142:     33  | F10-04 | Closed: CLI purge no longer calls Head mutation finalization. Purge completion is confined to its signed purge state machine; any prior Head intent is reconciled during open. |
   573: 2169:     33  | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
   574: 2170:     34  | Purge cannot finalize Head state | Purge uses its own signed multi-chunk operation and never calls Head mutation completion. Pending Head intents are reconciled while opening, before purge begins. | CLI purge boundary regression; executable model |
   672: 7180:     26  | One semantic child cannot fund certificate spam | One transactional transition reservation exists per child and is released on success, cancellation, expiry, purge, quarantine, or deletion. | transition reservation and quarantine tests |
   707: 66: ## F10-04 — purge completion mismatch
   736: 66: ## F10-04 — purge completion mismatch
   738: 68: Purge and Head mutation have different state machines. Purge uses its own authorization/idempotency record and does not necessarily create a new Head. Calling Head-mutation completion after purge therefore searches for a journal that was never prepared.
  1002: 26: | One semantic child cannot fund certificate spam | One transactional transition reservation exists per child and is released on success, cancellation, expiry, purge, quarantine, or deletion. | transition reservation and quarantine tests |
  1025: 33: | F10-04 | Closed: CLI purge no longer calls Head mutation finalization. Purge completion is confined to its signed purge state machine; any prior Head intent is reconciled during open. |
  1031: 39: purge cannot erase reader copies, operator backups, or other replicas.
  1064: 66: ## F10-04 — purge completion mismatch
  1093: 66: ## F10-04 — purge completion mismatch
  1095: 68: Purge and Head mutation have different state machines. Purge uses its own authorization/idempotency record and does not necessarily create a new Head. Calling Head-mutation completion after purge therefore searches for a journal that was never prepared.
  1211: Delete and purge must not inherit the Head-CAS journal accidentally. Each irreversible operation needs a typed journal whose canonical command commitment includes operation, Drop scope, current manifest, targets, finalization flag, request identity, and signature. The journal is cleared only after an authenticated terminal receipt or tombstone is durably recorded.
```

### delete

```text
    90: ## delete_journal_terms
   168: 107: - no post-send transport, HTTP, decoding, application, conflict, or service error automatically deletes a prepared mutation;
   234: 330: - no post-send transport, HTTP, decoding, application, conflict, or service error automatically deletes a prepared mutation;
   393: 257: +- no post-send transport, HTTP, decoding, application, conflict, or service error automatically deletes a prepared mutation;
   459: 1891:    107  - no post-send transport, HTTP, decoding, application, conflict, or service error automatically deletes a prepared mutation;
   573: 2169:     33  | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
   591: 2752:    107  - no post-send transport, HTTP, decoding, application, conflict, or service error automatically deletes a prepared mutation;
   756: 107: - no post-send transport, HTTP, decoding, application, conflict, or service error automatically deletes a prepared mutation;
   855: 107: - no post-send transport, HTTP, decoding, application, conflict, or service error automatically deletes a prepared mutation;
   921: 107: - no post-send transport, HTTP, decoding, application, conflict, or service error automatically deletes a prepared mutation;
  1155: | F10.1-03 | **High** | Delete requires its own durable exact-request journal and authenticated terminal-state/tombstone reconciliation | No recognized delete journal found by static scan |
  1211: Delete and purge must not inherit the Head-CAS journal accidentally. Each irreversible operation needs a typed journal whose canonical command commitment includes operation, Drop scope, current manifest, targets, finalization flag, request identity, and signature. The journal is cleared only after an authenticated terminal receipt or tombstone is durably recorded.
  1232: | A10.1-04 | IndexedDB acknowledgement means transaction `complete`, not request queued | Browser crash consistency | Abort/terminate around `put`, transaction completion, fetch, anchor, and delete |
  1233: | A10.1-05 | Delete idempotency outlives every locally retained delete journal | Deterministic destructive reconciliation | Restart before/after commit across the full retention boundary |
  1272: 8. delete commits but its response is lost or falsified.
  1355: ## ADDED: `docs/security-review/reference/delete_reconciliation.rs`
  1361: pub struct PreparedDelete {
  1365:     pub expected_tombstone: [u8; 32],
  1369: pub enum DeleteObservation {
  1371:     AuthenticatedTombstone([u8; 32]),
  1377: pub enum DeleteAction {
  1379:     AnchorTombstoneThenClear([u8; 32]),
  1383: pub fn reconcile_delete(
  1384:     prepared: &PreparedDelete,
  1385:     observation: DeleteObservation,
  1386: ) -> DeleteAction {
  1388:         DeleteObservation::LivePredecessor => DeleteAction::ReplayExactRequest,
  1389:         DeleteObservation::AuthenticatedTombstone(t)
  1390:             if t == prepared.expected_tombstone =>
  1392:             DeleteAction::AnchorTombstoneThenClear(t)
  1394:         DeleteObservation::AuthenticatedTombstone(_)
  1395:         | DeleteObservation::UnrelatedState
  1396:         | DeleteObservation::Unavailable => DeleteAction::RetainJournal,
  1605: ## ADDED: `formal/executable/protocol_v10_delete_journal_model.py`
  1614:     delete_journal: bool
  1615:     tombstone_anchored: bool
  1619:     deleted: bool
  1623:     server.deleted = True
  1625:     client.delete_journal = False
  1629:     client.delete_journal = True
  1630:     server.deleted = True
  1631:     # Reconciliation authenticates the terminal tombstone/absence receipt.
  1632:     client.tombstone_anchored = server.deleted
  1633:     if client.tombstone_anchored:
  1634:         client.delete_journal = False
  1640:     print("vulnerable server deleted:", sa.deleted)
  1641:     print("vulnerable terminal state anchored:", a.tombstone_anchored)
  1645:     print("corrected server deleted:", sb.deleted)
  1646:     print("corrected terminal state anchored:", b.tombstone_anchored)
  1647:     print("corrected journal cleared after anchor:", not b.delete_journal)
  1648:     assert sa.deleted and not a.tombstone_anchored
  1649:     assert sb.deleted and b.tombstone_anchored and not b.delete_journal
```

### journal

```text
    34: ## prepared_mutation_files
    46:   "docs/fubix-v10-false-rejection-journal-model.py",
    57:   "docs/fubix-v10-mutation-journal-model.py",
    60:   "formal/fubix_v10_false_rejection_journal_model.py",
    68:   "docs/fubix-v10-postremediation-modified-files/formal/fubix_v10_false_rejection_journal_model.py",
    78:   "docs/fubix-v10-postremediation-fixed-source-tree/docs/fubix-v10-mutation-journal-model.py",
    80:   "docs/fubix-v10-postremediation-fixed-source-tree/formal/fubix_v10_false_rejection_journal_model.py",
    90: ## delete_journal_terms
   162: 101: The only safe journal-clearing evidence is an authenticated remote state satisfying one of the protocol’s terminal reconciliation conditions.
   169: 108: - the exact canonical signed request remains available for byte-for-byte replay;
   170: 109: - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   171: 110: - exact predecessor state triggers replay of the identical signed request;
   172: 111: - unrelated forks, unavailable state, and corrupt state preserve the journal and fail closed;
   178: 117: ClearPreparedJournal(Q)
   185: 124: ## F10R-02 — Reconciliation could substitute journal authority for caller authority
   191: 326: | A10R-06 | Current caller authority is retained independently from journal replay material. | Capability attenuation | Reconcile Control-authored journals through Read/Edit/Control links in every combination. |
   192: 327: | A10R-07 | Server request-idempotency records are keyed by a complete canonical-command commitment. | No request confusion | Reuse one request identifier while changing operation, target, generation, body, and signature. |
   193: 328: | A10R-08 | A monotonic external anchor exists whenever latest-state recovery is claimed. | Clean-device freshness | Replay a complete authentic historical catalog and Head to a clean profile. |
   194: 329: | A10R-09 | All local writers use the same lock and journal protocol. | No lost local state | Run concurrent CLI/browser/device mutations with controlled interleavings. |
   201: 336: | Commit then return `Accepted` | Authenticate and durably anchor successor; clear journal afterward. |
   202: 337: | Commit then return `Rejected(Conflict)` | Preserve journal; next reconciliation anchors exact successor. |
   203: 338: | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   204: 339: | Do not commit; return `Rejected` | Preserve journal; exact predecessor causes byte-identical replay. |
   205: 340: | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   206: 341: | Return corrupt Head | Fail closed; retain journal. |
   207: 342: | Return unavailable state | Preserve journal; do not report durable success. |
   208: 343: | Crash after prepare before send | Replay exact request from predecessor. |
   210: 345: | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   211: 346: | Open Control-authored journal through Read Link | Recover request if needed; returned handle remains Read-only. |
   213: 348: | Browser terminates after host commit acknowledgement | Journal remains recoverable. |
   228: 324: The only safe journal-clearing evidence is an authenticated remote state satisfying one of the protocol’s terminal reconciliation conditions.
   235: 331: - the exact canonical signed request remains available for byte-for-byte replay;
   236: 332: - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   237: 333: - exact predecessor state triggers replay of the identical signed request;
   238: 334: - unrelated forks, unavailable state, and corrupt state preserve the journal and fail closed;
   244: 340: ClearPreparedJournal(Q)
   251: 347: ## F10R-02 — Reconciliation could substitute journal authority for caller authority
   257: 549: | A10R-06 | Current caller authority is retained independently from journal replay material. | Capability attenuation | Reconcile Control-authored journals through Read/Edit/Control links in every combination. |
   258: 550: | A10R-07 | Server request-idempotency records are keyed by a complete canonical-command commitment. | No request confusion | Reuse one request identifier while changing operation, target, generation, body, and signature. |
   259: 551: | A10R-08 | A monotonic external anchor exists whenever latest-state recovery is claimed. | Clean-device freshness | Replay a complete authentic historical catalog and Head to a clean profile. |
   260: 552: | A10R-09 | All local writers use the same lock and journal protocol. | No lost local state | Run concurrent CLI/browser/device mutations with controlled interleavings. |
   267: 559: | Commit then return `Accepted` | Authenticate and durably anchor successor; clear journal afterward. |
   268: 560: | Commit then return `Rejected(Conflict)` | Preserve journal; next reconciliation anchors exact successor. |
   269: 561: | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   270: 562: | Do not commit; return `Rejected` | Preserve journal; exact predecessor causes byte-identical replay. |
   271: 563: | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   272: 564: | Return corrupt Head | Fail closed; retain journal. |
   273: 565: | Return unavailable state | Preserve journal; do not report durable success. |
   274: 566: | Crash after prepare before send | Replay exact request from predecessor. |
   276: 568: | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   277: 569: | Open Control-authored journal through Read Link | Recover request if needed; returned handle remains Read-only. |
   279: 571: | Browser terminates after host commit acknowledgement | Journal remains recoverable. |
   302: 13: | Reported mutation has a durable exact request and successor | Native and browser clients persist an encrypted `PendingMutation` containing the complete canonical signed CAS request, nonce, predecessor, and exact successor before any send. No post-send reply—including `Accepted` or a valid rejection—clears it. An apparent acceptance is followed by an authenticated fetch from the retained predecessor. Recovery validates every binding; replays identical bytes only at the exact predecessor; fi
   303: 14: | Recovery never substitutes authority | The journal capability validates and replays its immutable signed request; the caller capability independently opens, refreshes, and remains on the returned `Drop`. | Control journal replayed through a Read link, followed by exact capability equality assertion |
   304: 15: | Browser acknowledgements cross a real transaction boundary | WASM stages pending/Shelf state, awaits the host, then changes memory. The host persists ciphertext in IndexedDB with a strict-durability request where supported and responds only after transaction completion. A shared fail-fast lease prevents concurrent journal persistence rounds. | injected prepare, Shelf, and clear failures; in-memory non-commit assertions; real-browser test |
   305: 16: | Shelf advancement requires typed ancestry evidence | Public `record`/import is equality-only for a retained checkpoint. `AuthenticatedObservation` is opaque outside the client and carries the exact manifest map produced by authorization-chain replay; only `record_authenticated` can advance a generation. | untrusted-record rejection plus authenticated-record advancement; checkpoint-fork suite |
   312: 23: | Every retained checkpoint is an exact ancestor | Open, refresh, Shelf advancement, and repair replay the authorization manifests and match exact generation, manifest digest, and policy hash. A higher alternate fork and conflicting same-generation anchors fail even if witnessed. | checkpoint-fork and dual-witness regressions; v10 model |
   335: 30: | F10-01 | Closed: the journal stores the complete canonical signed CAS request before send. Recovery validates its signature and all request/predecessor/successor bindings and replays those identical bytes only when the authenticated service state is the exact predecessor. Exact successor and descendant states finalize without reconstruction or replay; unavailable, malformed, corrupt, and forked states preserve the journal. |
   368: 50: | F10R-01 | Closed: the response-driven journal deletion API was removed. Every post-send outcome, including apparent acceptance, preserves the exact request until an authenticated follow-up observation proves the successor/descendant and durable anchoring completes. Integration tests cover false acceptance and replace a successfully committed Head CAS response with every protocol rejection code. Automatic edit/rotation retry on an ambiguous `Conflict` was removed. |
   369: 51: | F10R-02 | Closed: the journal capability validates and replays only its signed request. `open_reconciling_mutation` opens and returns with the current caller capability; a Control journal replayed through a Read link remains exactly Read. |
   387: 251: +The only safe journal-clearing evidence is an authenticated remote state satisfying one of the protocol’s terminal reconciliation conditions.
   394: 258: +- the exact canonical signed request remains available for byte-for-byte replay;
   395: 259: +- a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   396: 260: +- exact predecessor state triggers replay of the identical signed request;
   397: 261: +- unrelated forks, unavailable state, and corrupt state preserve the journal and fail closed;
   403: 267: +ClearPreparedJournal(Q)
   410: 274: +## F10R-02 — Reconciliation could substitute journal authority for caller authority
   416: 476: +| A10R-06 | Current caller authority is retained independently from journal replay material. | Capability attenuation | Reconcile Control-authored journals through Read/Edit/Control links in every combination. |
   417: 477: +| A10R-07 | Server request-idempotency records are keyed by a complete canonical-command commitment. | No request confusion | Reuse one request identifier while changing operation, target, generation, body, and signature. |
   418: 478: +| A10R-08 | A monotonic external anchor exists whenever latest-state recovery is claimed. | Clean-device freshness | Replay a complete authentic historical catalog and Head to a clean profile. |
   419: 479: +| A10R-09 | All local writers use the same lock and journal protocol. | No lost local state | Run concurrent CLI/browser/device mutations with controlled interleavings. |
   426: 486: +| Commit then return `Accepted` | Authenticate and durably anchor successor; clear journal afterward. |
   427: 487: +| Commit then return `Rejected(Conflict)` | Preserve journal; next reconciliation anchors exact successor. |
   428: 488: +| Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   429: 489: +| Do not commit; return `Rejected` | Preserve journal; exact predecessor causes byte-identical replay. |
   430: 490: +| Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   431: 491: +| Return corrupt Head | Fail closed; retain journal. |
   432: 492: +| Return unavailable state | Preserve journal; do not report durable success. |
   433: 493: +| Crash after prepare before send | Replay exact request from predecessor. |
   435: 495: +| Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   436: 496: +| Open Control-authored journal through Read Link | Recover request if needed; returned handle remains Read-only. |
   438: 498: +| Browser terminates after host commit acknowledgement | Journal remains recoverable. |
   453: 1885:    101  The only safe journal-clearing evidence is an authenticated remote state satisfying one of the protocol’s terminal reconciliation conditions.
   460: 1892:    108  - the exact canonical signed request remains available for byte-for-byte replay;
   461: 1893:    109  - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   462: 1894:    110  - exact predecessor state triggers replay of the identical signed request;
   463: 1895:    111  - unrelated forks, unavailable state, and corrupt state preserve the journal and fail closed;
   469: 1901:    117  ClearPreparedJournal(Q)
   476: 1908:    124  ## F10R-02 — Reconciliation could substitute journal authority for caller authority
   482: 2049:    326  | A10R-06 | Current caller authority is retained independently from journal replay material. | Capability attenuation | Reconcile Control-authored journals through Read/Edit/Control links in every combination. |
   483: 2050:    327  | A10R-07 | Server request-idempotency records are keyed by a complete canonical-command commitment. | No request confusion | Reuse one request identifier while changing operation, target, generation, body, and signature. |
   484: 2051:    328  | A10R-08 | A monotonic external anchor exists whenever latest-state recovery is claimed. | Clean-device freshness | Replay a complete authentic historical catalog and Head to a clean profile. |
   485: 2052:    329  | A10R-09 | All local writers use the same lock and journal protocol. | No lost local state | Run concurrent CLI/browser/device mutations with controlled interleavings. |
   492: 2059:    336  | Commit then return `Accepted` | Authenticate and durably anchor successor; clear journal afterward. |
   493: 2060:    337  | Commit then return `Rejected(Conflict)` | Preserve journal; next reconciliation anchors exact successor. |
   494: 2061:    338  | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   495: 2062:    339  | Do not commit; return `Rejected` | Preserve journal; exact predecessor causes byte-identical replay. |
   496: 2063:    340  | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   497: 2064:    341  | Return corrupt Head | Fail closed; retain journal. |
   498: 2065:    342  | Return unavailable state | Preserve journal; do not report durable success. |
   499: 2066:    343  | Crash after prepare before send | Replay exact request from predecessor. |
   501: 2068:    345  | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   502: 2069:    346  | Open Control-authored journal through Read Link | Recover request if needed; returned handle remains Read-only. |
   504: 2071:    348  | Browser terminates after host commit acknowledgement | Journal remains recoverable. |
   527: 2139:     30  | F10-01 | Closed: the journal stores the complete canonical signed CAS request before send. Recovery validates its signature and all request/predecessor/successor bindings and replays those identical bytes only when the authenticated service state is the exact predecessor. Exact successor and descendant states finalize without reconstruction or replay; unavailable, malformed, corrupt, and forked states preserve the journal. |
   560: 2156:     13  | Reported mutation has a durable exact request and successor | Native and browser clients persist an encrypted `PendingMutation` containing the complete canonical signed CAS request, nonce, predecessor, and exact successor before any send. Recovery validates every binding; replays identical bytes only at the exact predecessor; finalizes an exact successor or authenticated descendant; and preserves unavailable, corrupt, or forked intents. Local anchoring is idempotent, one pending 
   561: 2157:     14  | Shelf advancement requires typed ancestry evidence | Public `record`/import is equality-only for a retained checkpoint. `AuthenticatedObservation` is opaque outside the client and carries the exact manifest map produced by authorization-chain replay; only `record_authenticated` can advance a generation. | untrusted-record rejection plus authenticated-record advancement; checkpoint-fork suite |
   570: 2166:     30  | Authorization liveness matches store admission | Authorization replay and transactional store admission share `MAX_AUTHORIZATION_PROOFS = 4096`, independently of semantic history. | exact boundary tests and v10 executable model |
   585: 2746:    101  The only safe journal-clearing evidence is an authenticated remote state satisfying one of the protocol’s terminal reconciliation conditions.
   592: 2753:    108  - the exact canonical signed request remains available for byte-for-byte replay;
   593: 2754:    109  - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   594: 2755:    110  - exact predecessor state triggers replay of the identical signed request;
   595: 2756:    111  - unrelated forks, unavailable state, and corrupt state preserve the journal and fail closed;
   602: 2763:    193  The corrected tree updates executable-model paths and labels where a v10 counterpart exists and adds a dedicated false-rejection journal model. The model explicitly distinguishes:
   606: 2767:    197  - exact predecessor replay;
   614: 2783:    228    -- remote == P --> replay exact Q
   624: 2793:    336  | Commit then return `Accepted` | Authenticate and durably anchor successor; clear journal afterward. |
   625: 2794:    337  | Commit then return `Rejected(Conflict)` | Preserve journal; next reconciliation anchors exact successor. |
   626: 2795:    338  | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   627: 2796:    339  | Do not commit; return `Rejected` | Preserve journal; exact predecessor causes byte-identical replay. |
   628: 2797:    340  | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   629: 2798:    341  | Return corrupt Head | Fail closed; retain journal. |
   630: 2799:    342  | Return unavailable state | Preserve journal; do not report durable success. |
   631: 2800:    343  | Crash after prepare before send | Replay exact request from predecessor. |
   659: 7167:     13  | Reported mutation has a durable exact request and successor | Native and browser clients persist an encrypted `PendingMutation` containing the complete canonical signed CAS request, nonce, predecessor, and exact successor before any send. Recovery validates every binding; replays identical bytes only at the exact predecessor; finalizes an exact successor or authenticated descendant; and preserves unavailable, corrupt, or forked intents. Local anchoring is idempotent, one pending 
   660: 7168:     14  | Shelf advancement requires typed ancestry evidence | Public `record`/import is equality-only for a retained checkpoint. `AuthenticatedObservation` is opaque outside the client and carries the exact manifest map produced by authorization-chain replay; only `record_authenticated` can advance a generation. | untrusted-record rejection plus authenticated-record advancement; checkpoint-fork suite |
   667: 7175:     21  | Every retained checkpoint is an exact ancestor | Open, refresh, Shelf advancement, and repair replay the authorization manifests and match exact generation, manifest digest, and policy hash. A higher alternate fork and conflicting same-generation anchors fail even if witnessed. | checkpoint-fork and dual-witness regressions; v10 model |
   681: 40: 1. write exact prepared journal;
   682: 41: 2. synchronize journal storage;
   684: 43: 4. authenticate the returned successor or exact replay result;
   686: 45: 6. mark/finalize the journal;
   687: 46: 7. remove the journal.
   692: 51: local checkpoint == journal.expected_successor
   693: 52: journal still present
   696: 55: must verify that remote state is the exact successor or an authenticated descendant and then complete cleanup. Treating that state as contradictory makes the journal itself a denial-of-service primitive.
   713: 43: 4. authenticate the returned successor or exact replay result;
   715: 45: 6. mark/finalize the journal;
   716: 46: 7. remove the journal.
   721: 51: local checkpoint == journal.expected_successor
   722: 52: journal still present
   725: 55: must verify that remote state is the exact successor or an authenticated descendant and then complete cleanup. Treating that state as contradictory makes the journal itself a denial-of-service primitive.
   738: 68: Purge and Head mutation have different state machines. Purge uses its own authorization/idempotency record and does not necessarily create a new Head. Calling Head-mutation completion after purge therefore searches for a journal that was never prepared.
   750: 101: The only safe journal-clearing evidence is an authenticated remote state satisfying one of the protocol’s terminal reconciliation conditions.
   757: 108: - the exact canonical signed request remains available for byte-for-byte replay;
   758: 109: - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   759: 110: - exact predecessor state triggers replay of the identical signed request;
   760: 111: - unrelated forks, unavailable state, and corrupt state preserve the journal and fail closed;
   766: 117: ClearPreparedJournal(Q)
   773: 124: ## F10R-02 — Reconciliation could substitute journal authority for caller authority
   779: 326: | A10R-06 | Current caller authority is retained independently from journal replay material. | Capability attenuation | Reconcile Control-authored journals through Read/Edit/Control links in every combination. |
   780: 327: | A10R-07 | Server request-idempotency records are keyed by a complete canonical-command commitment. | No request confusion | Reuse one request identifier while changing operation, target, generation, body, and signature. |
   781: 328: | A10R-08 | A monotonic external anchor exists whenever latest-state recovery is claimed. | Clean-device freshness | Replay a complete authentic historical catalog and Head to a clean profile. |
   782: 329: | A10R-09 | All local writers use the same lock and journal protocol. | No lost local state | Run concurrent CLI/browser/device mutations with controlled interleavings. |
   789: 336: | Commit then return `Accepted` | Authenticate and durably anchor successor; clear journal afterward. |
   790: 337: | Commit then return `Rejected(Conflict)` | Preserve journal; next reconciliation anchors exact successor. |
   791: 338: | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   792: 339: | Do not commit; return `Rejected` | Preserve journal; exact predecessor causes byte-identical replay. |
   793: 340: | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   794: 341: | Return corrupt Head | Fail closed; retain journal. |
   795: 342: | Return unavailable state | Preserve journal; do not report durable success. |
   796: 343: | Crash after prepare before send | Replay exact request from predecessor. |
   798: 345: | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   799: 346: | Open Control-authored journal through Read Link | Recover request if needed; returned handle remains Read-only. |
   801: 348: | Browser terminates after host commit acknowledgement | Journal remains recoverable. |
   820: 89: exact_request = b"canonical-signed-cas-request"
   849: 101: The only safe journal-clearing evidence is an authenticated remote state satisfying one of the protocol’s terminal reconciliation conditions.
   856: 108: - the exact canonical signed request remains available for byte-for-byte replay;
   857: 109: - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   858: 110: - exact predecessor state triggers replay of the identical signed request;
   859: 111: - unrelated forks, unavailable state, and corrupt state preserve the journal and fail closed;
   865: 117: ClearPreparedJournal(Q)
   872: 124: ## F10R-02 — Reconciliation could substitute journal authority for caller authority
   878: 326: | A10R-06 | Current caller authority is retained independently from journal replay material. | Capability attenuation | Reconcile Control-authored journals through Read/Edit/Control links in every combination. |
   879: 327: | A10R-07 | Server request-idempotency records are keyed by a complete canonical-command commitment. | No request confusion | Reuse one request identifier while changing operation, target, generation, body, and signature. |
   880: 328: | A10R-08 | A monotonic external anchor exists whenever latest-state recovery is claimed. | Clean-device freshness | Replay a complete authentic historical catalog and Head to a clean profile. |
   881: 329: | A10R-09 | All local writers use the same lock and journal protocol. | No lost local state | Run concurrent CLI/browser/device mutations with controlled interleavings. |
   888: 336: | Commit then return `Accepted` | Authenticate and durably anchor successor; clear journal afterward. |
   889: 337: | Commit then return `Rejected(Conflict)` | Preserve journal; next reconciliation anchors exact successor. |
   890: 338: | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   891: 339: | Do not commit; return `Rejected` | Preserve journal; exact predecessor causes byte-identical replay. |
   892: 340: | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   893: 341: | Return corrupt Head | Fail closed; retain journal. |
   894: 342: | Return unavailable state | Preserve journal; do not report durable success. |
   895: 343: | Crash after prepare before send | Replay exact request from predecessor. |
   897: 345: | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   898: 346: | Open Control-authored journal through Read Link | Recover request if needed; returned handle remains Read-only. |
   900: 348: | Browser terminates after host commit acknowledgement | Journal remains recoverable. |
   915: 101: The only safe journal-clearing evidence is an authenticated remote state satisfying one of the protocol’s terminal reconciliation conditions.
   922: 108: - the exact canonical signed request remains available for byte-for-byte replay;
   923: 109: - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   924: 110: - exact predecessor state triggers replay of the identical signed request;
   925: 111: - unrelated forks, unavailable state, and corrupt state preserve the journal and fail closed;
   931: 117: ClearPreparedJournal(Q)
   938: 124: ## F10R-02 — Reconciliation could substitute journal authority for caller authority
   944: 326: | A10R-06 | Current caller authority is retained independently from journal replay material. | Capability attenuation | Reconcile Control-authored journals through Read/Edit/Control links in every combination. |
   945: 327: | A10R-07 | Server request-idempotency records are keyed by a complete canonical-command commitment. | No request confusion | Reuse one request identifier while changing operation, target, generation, body, and signature. |
   946: 328: | A10R-08 | A monotonic external anchor exists whenever latest-state recovery is claimed. | Clean-device freshness | Replay a complete authentic historical catalog and Head to a clean profile. |
   947: 329: | A10R-09 | All local writers use the same lock and journal protocol. | No lost local state | Run concurrent CLI/browser/device mutations with controlled interleavings. |
   954: 336: | Commit then return `Accepted` | Authenticate and durably anchor successor; clear journal afterward. |
   955: 337: | Commit then return `Rejected(Conflict)` | Preserve journal; next reconciliation anchors exact successor. |
   956: 338: | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   957: 339: | Do not commit; return `Rejected` | Preserve journal; exact predecessor causes byte-identical replay. |
   958: 340: | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   959: 341: | Return corrupt Head | Fail closed; retain journal. |
   960: 342: | Return unavailable state | Preserve journal; do not report durable success. |
   961: 343: | Crash after prepare before send | Replay exact request from predecessor. |
   963: 345: | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   964: 346: | Open Control-authored journal through Read Link | Recover request if needed; returned handle remains Read-only. |
   966: 348: | Browser terminates after host commit acknowledgement | Journal remains recoverable. |
   989: 13: | Reported mutation has a durable exact request and successor | Native and browser clients persist an encrypted `PendingMutation` containing the complete canonical signed CAS request, nonce, predecessor, and exact successor before any send. Recovery validates every binding; replays identical bytes only at the exact predecessor; finalizes an exact successor or authenticated descendant; and preserves unavailable, corrupt, or forked intents. Local anchoring is idempotent, one pending Head mutat
   990: 14: | Shelf advancement requires typed ancestry evidence | Public `record`/import is equality-only for a retained checkpoint. `AuthenticatedObservation` is opaque outside the client and carries the exact manifest map produced by authorization-chain replay; only `record_authenticated` can advance a generation. | untrusted-record rejection plus authenticated-record advancement; checkpoint-fork suite |
   997: 21: | Every retained checkpoint is an exact ancestor | Open, refresh, Shelf advancement, and repair replay the authorization manifests and match exact generation, manifest digest, and policy hash. A higher alternate fork and conflicting same-generation anchors fail even if witnessed. | checkpoint-fork and dual-witness regressions; v10 model |
  1022: 30: | F10-01 | Closed: the journal stores the complete canonical signed CAS request before send. Recovery validates its signature and all request/predecessor/successor bindings and replays those identical bytes only when the authenticated service state is the exact predecessor. Exact successor and descendant states finalize without reconstruction or replay; unavailable, malformed, corrupt, and forked states preserve the journal. |
  1038: 40: 1. write exact prepared journal;
  1039: 41: 2. synchronize journal storage;
  1041: 43: 4. authenticate the returned successor or exact replay result;
  1043: 45: 6. mark/finalize the journal;
  1044: 46: 7. remove the journal.
  1049: 51: local checkpoint == journal.expected_successor
  1050: 52: journal still present
  1053: 55: must verify that remote state is the exact successor or an authenticated descendant and then complete cleanup. Treating that state as contradictory makes the journal itself a denial-of-service primitive.
  1070: 43: 4. authenticate the returned successor or exact replay result;
  1072: 45: 6. mark/finalize the journal;
  1073: 46: 7. remove the journal.
  1078: 51: local checkpoint == journal.expected_successor
  1079: 52: journal still present
  1082: 55: must verify that remote state is the exact successor or an authenticated descendant and then complete cleanup. Treating that state as contradictory makes the journal itself a denial-of-service primitive.
  1095: 68: Purge and Head mutation have different state machines. Purge uses its own authorization/idempotency record and does not necessarily create a new Head. Calling Head-mutation completion after purge therefore searches for a journal that was never prepared.
  1111: 89: exact_request = b"canonical-signed-cas-request"
  1145: The false-acknowledgement and byte-for-byte signed-CAS replay remediation is materially present. The remaining load-bearing defect is the reconciliation boundary: when a prepared successor is followed by an already authenticated later descendant, the submitted flow can durably retain only the original expected successor before clearing the prepared journal. This permits rollback to a state older than one the client has already authenticated.
  1155: | F10.1-03 | **High** | Delete requires its own durable exact-request journal and authenticated terminal-state/tombstone reconciliation | No recognized delete journal found by static scan |
  1158: | R10.1-02 | **High, operational** | Local prepared-journal lifetime can exceed server idempotency retention | Requires explicit retention and ambiguous-state policy |
  1163: Let `P` be the authenticated predecessor, `S` the exact expected successor recorded in the durable journal, and `D` a later state whose authorization chain contains `S`:
  1169: The client may observe and authenticate `D` while reconciling the journal for `P → S`. Clearing that journal is safe only after the durable local rollback anchor records `D`, not merely `S`. Otherwise the service can later replay `S`, and the client has erased the only evidence that it already authenticated `D`.
  1174: ClearPreparedJournal(Q)
  1184: | Exact predecessor `P` | Replay the exact persisted signed request bytes |
  1185: | Exact successor `S` | Durably anchor `S`; then clear journal |
  1186: | Authenticated descendant `D` containing `S` | Durably anchor exact `D`; then clear journal |
  1187: | Unrelated fork | Fail closed and retain journal |
  1188: | Unavailable, corrupt, incomplete | Retain journal |
  1189: | Local anchor already equals/descends from `S`, stale journal remains | Reauthenticate remote state; anchor highest exact observation; then clear |
  1203: → durably remove the journal
  1211: Delete and purge must not inherit the Head-CAS journal accidentally. Each irreversible operation needs a typed journal whose canonical command commitment includes operation, Drop scope, current manifest, targets, finalization flag, request identity, and signature. The journal is cleared only after an authenticated terminal receipt or tombstone is durably recorded.
  1229: | A10.1-01 | Persisted request bytes exactly equal transmitted bytes | Request-bound replay | Hash both byte sequences and perturb every canonical field independently |
  1233: | A10.1-05 | Delete idempotency outlives every locally retained delete journal | Deterministic destructive reconciliation | Restart before/after commit across the full retention boundary |
  1234: | A10.1-06 | An independent monotonic anchor exists whenever recovery freshness is claimed | Latest-state recovery | Replay a complete authentic historical snapshot to a clean device |
  1240: Let `j` be the canonical signed request size, `h` the authorization ancestry length, and `n` the number of Shelf descriptors.
  1243: journal prepare/replay:  time O(j), durable space O(j)
  1249: Storing only a request digest would reduce durable journal space but would make exact replay impossible; the complete canonical signed bytes are required.
  1268: 4. client anchors `D`, crashes before journal removal;
... 38 more matches
```

### lock

```text
   573: 2169:     33  | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
  1154: | F10.1-02 | **High** | Native read-modify-write Shelf operations require one cross-process lock and revision fence across prepare, transmit, authenticate, anchor, and finalize | Lock primitives detected; full transaction-span validation still required |
  1156: | F10.1-04 | **High** | Browser transmission must await actual IndexedDB transaction completion while holding a cross-tab exclusive lock | No recognized Web Locks integration found by static scan |
  1196: acquire exclusive writer lock and fencing token
  1207: For native clients, the lock must be process-wide for the Shelf and use a monotonic local revision/fencing value. For browsers, `BroadcastChannel` is notification only; mutual exclusion should use the Web Locks API where available and an IndexedDB compare-and-swap/fencing record as the authoritative backstop.
  1231: | A10.1-03 | Every local writer participates in the same lock/fence protocol | No stale Shelf overwrite | Interleave two processes/tabs at every transaction boundary and terminate each participant |
  1246: fenced descriptor merge: expected O(1) indexed lookup, O(n) serialized persistence
  1287: - W3C Web Locks API — cross-context coordination semantics.
  1303:   loadFencedState,
  1312:     throw new Error("Web Locks API unavailable; use an IndexedDB lease/fence fallback");
  1315:   return navigator.locks.request(lockName, { mode: "exclusive" }, async () => {
  1316:     const local = await loadFencedState();
  1333:         loadFencedState,
  1348:     await persistCheckpoint(observed.checkpoint, local.fence);
  1349:     await removePrepared(prepared.id, local.fence);
  1401: ## ADDED: `docs/security-review/reference/fenced_local_transaction.rs`
  1410: pub enum FenceError {
  1415: /// This check must run while the exclusive Shelf writer lock is held and in the
  1417: pub fn validate_fenced_write(
  1422: ) -> Result<LocalRevision, FenceError> {
  1424:         return Err(FenceError::StaleWriter);
  1427:         return Err(FenceError::CheckpointRegression);
  1439:             validate_fenced_write(LocalRevision(7), LocalRevision(8), 101, 100),
  1440:             Err(FenceError::StaleWriter)
  1745: def fenced_save(store: Store, loaded_revision: int, new_checkpoint: int) -> bool:
  1766:     assert fenced_save(corrected, a_loaded, 101)
  1767:     stale_accepted = fenced_save(corrected, b_loaded, 100)
  1768:     print("fenced stale writer accepted:", stale_accepted)
```

### checkpoint

```text
    40: ## descendant_files
   170: 109: - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   173: 112: - user-visible success occurs only after the successor checkpoint crosses the defined local durability boundary.
   180: 119:        ∧ DurableLocalCheckpointContains(ExpectedSuccessor(Q))
   203: 338: | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   205: 340: | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   210: 345: | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   236: 332: - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   239: 335: - user-visible success occurs only after the successor checkpoint crosses the defined local durability boundary.
   246: 342:        ∧ DurableLocalCheckpointContains(ExpectedSuccessor(Q))
   269: 561: | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   271: 563: | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   276: 568: | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   302: 13: | Reported mutation has a durable exact request and successor | Native and browser clients persist an encrypted `PendingMutation` containing the complete canonical signed CAS request, nonce, predecessor, and exact successor before any send. No post-send reply—including `Accepted` or a valid rejection—clears it. An apparent acceptance is followed by an authenticated fetch from the retained predecessor. Recovery validates every binding; replays identical bytes only at the exact predecessor; fi
   305: 16: | Shelf advancement requires typed ancestry evidence | Public `record`/import is equality-only for a retained checkpoint. `AuthenticatedObservation` is opaque outside the client and carries the exact manifest map produced by authorization-chain replay; only `record_authenticated` can advance a generation. | untrusted-record rejection plus authenticated-record advancement; checkpoint-fork suite |
   309: 20: | Every Head mutation proves historical authority | A persisted `HeadAuthorization` binds exact signed predecessor/successor manifests, both full authority vectors, typed policy evidence, operation/right, authorizer, validity/revocation/ancestry, transition, and monotonic epochs. Store verification and consumption are atomic with CAS. | policy-laundering, root-substitution, expired/revoked/ancestor/stale-policy tests |
   312: 23: | Every retained checkpoint is an exact ancestor | Open, refresh, Shelf advancement, and repair replay the authorization manifests and match exact generation, manifest digest, and policy hash. A higher alternate fork and conflicting same-generation anchors fail even if witnessed. | checkpoint-fork and dual-witness regressions; v10 model |
   313: 24: | Anchored repair cannot sign below known state | `open_for_repair` validates local, trusted-device, and independently witnessed checkpoints against exact authenticated ancestry before yielding the safe repair handle. Future readers repeat that check for committed `RepairEvidence`. | withheld-newer-checkpoint and repair-fork tests |
   335: 30: | F10-01 | Closed: the journal stores the complete canonical signed CAS request before send. Recovery validates its signature and all request/predecessor/successor bindings and replays those identical bytes only when the authenticated service state is the exact predecessor. Exact successor and descendant states finalize without reconstruction or replay; unavailable, malformed, corrupt, and forked states preserve the journal. |
   336: 31: | F10-02 | Closed: successor anchoring is idempotent. An already anchored exact successor or newer proven descendant is preserved, the mutation phase can advance again safely, and an anchored-predecessor contradiction fails closed. |
   368: 50: | F10R-01 | Closed: the response-driven journal deletion API was removed. Every post-send outcome, including apparent acceptance, preserves the exact request until an authenticated follow-up observation proves the successor/descendant and durable anchoring completes. Integration tests cover false acceptance and replace a successfully committed Head CAS response with every protocol rejection code. Automatic edit/rotation retry on an ambiguous `Conflict` was removed. |
   395: 259: +- a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   398: 262: +- user-visible success occurs only after the successor checkpoint crosses the defined local durability boundary.
   405: 269: +       ∧ DurableLocalCheckpointContains(ExpectedSuccessor(Q))
   428: 488: +| Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   430: 490: +| Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   435: 495: +| Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   461: 1893:    109  - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   464: 1896:    112  - user-visible success occurs only after the successor checkpoint crosses the defined local durability boundary.
   471: 1903:    119         ∧ DurableLocalCheckpointContains(ExpectedSuccessor(Q))
   494: 2061:    338  | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   496: 2063:    340  | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   501: 2068:    345  | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   527: 2139:     30  | F10-01 | Closed: the journal stores the complete canonical signed CAS request before send. Recovery validates its signature and all request/predecessor/successor bindings and replays those identical bytes only when the authenticated service state is the exact predecessor. Exact successor and descendant states finalize without reconstruction or replay; unavailable, malformed, corrupt, and forked states preserve the journal. |
   528: 2140:     31  | F10-02 | Closed: successor anchoring is idempotent. An already anchored exact successor or newer proven descendant is preserved, the mutation phase can advance again safely, and an anchored-predecessor contradiction fails closed. |
   560: 2156:     13  | Reported mutation has a durable exact request and successor | Native and browser clients persist an encrypted `PendingMutation` containing the complete canonical signed CAS request, nonce, predecessor, and exact successor before any send. Recovery validates every binding; replays identical bytes only at the exact predecessor; finalizes an exact successor or authenticated descendant; and preserves unavailable, corrupt, or forked intents. Local anchoring is idempotent, one pending 
   561: 2157:     14  | Shelf advancement requires typed ancestry evidence | Public `record`/import is equality-only for a retained checkpoint. `AuthenticatedObservation` is opaque outside the client and carries the exact manifest map produced by authorization-chain replay; only `record_authenticated` can advance a generation. | untrusted-record rejection plus authenticated-record advancement; checkpoint-fork suite |
   571: 2167:     31  | Storage is resource-bounded | Pending permits expire; committed and pending history are separate; Drop/Grant byte/object/permit ceilings and controller reserves are transactional. Per-Grant class ceilings are signed and fair by default; nested quotas attenuate, and descendants are also charged to their top-level delegation-subtree budget. | quota, nested-budget, expiry, collector, large-history, and model tests |
   593: 2754:    109  - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   608: 2769:    199  - authenticated descendant handling;
   626: 2795:    338  | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   628: 2797:    340  | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   659: 7167:     13  | Reported mutation has a durable exact request and successor | Native and browser clients persist an encrypted `PendingMutation` containing the complete canonical signed CAS request, nonce, predecessor, and exact successor before any send. Recovery validates every binding; replays identical bytes only at the exact predecessor; finalizes an exact successor or authenticated descendant; and preserves unavailable, corrupt, or forked intents. Local anchoring is idempotent, one pending 
   660: 7168:     14  | Shelf advancement requires typed ancestry evidence | Public `record`/import is equality-only for a retained checkpoint. `AuthenticatedObservation` is opaque outside the client and carries the exact manifest map produced by authorization-chain replay; only `record_authenticated` can advance a generation. | untrusted-record rejection plus authenticated-record advancement; checkpoint-fork suite |
   664: 7172:     18  | Every Head mutation proves historical authority | A persisted `HeadAuthorization` binds exact signed predecessor/successor manifests, both full authority vectors, typed policy evidence, operation/right, authorizer, validity/revocation/ancestry, transition, and monotonic epochs. Store verification and consumption are atomic with CAS. | policy-laundering, root-substitution, expired/revoked/ancestor/stale-policy tests |
   667: 7175:     21  | Every retained checkpoint is an exact ancestor | Open, refresh, Shelf advancement, and repair replay the authorization manifests and match exact generation, manifest digest, and policy hash. A higher alternate fork and conflicting same-generation anchors fail even if witnessed. | checkpoint-fork and dual-witness regressions; v10 model |
   668: 7176:     22  | Anchored repair cannot sign below known state | `open_for_repair` validates local, trusted-device, and independently witnessed checkpoints against exact authenticated ancestry before yielding the safe repair handle. Future readers repeat that check for committed `RepairEvidence`. | withheld-newer-checkpoint and repair-fork tests |
   685: 44: 5. durably anchor the successor checkpoint;
   692: 51: local checkpoint == journal.expected_successor
   696: 55: must verify that remote state is the exact successor or an authenticated descendant and then complete cleanup. Treating that state as contradictory makes the journal itself a denial-of-service primitive.
   700: 59: A checkpoint writer must distinguish two APIs:
   703: 62: - authenticated recording, whose caller has already proven exact ancestry against the retained checkpoint.
   705: 64: The submitted implementation conflates those paths and rejects the authenticated successor. The correction admits a higher generation only through the ancestry-verified path, while preserving hard failure for same-generation manifest disagreement and unverified replacement.
   714: 44: 5. durably anchor the successor checkpoint;
   721: 51: local checkpoint == journal.expected_successor
   725: 55: must verify that remote state is the exact successor or an authenticated descendant and then complete cleanup. Treating that state as contradictory makes the journal itself a denial-of-service primitive.
   729: 59: A checkpoint writer must distinguish two APIs:
   732: 62: - authenticated recording, whose caller has already proven exact ancestry against the retained checkpoint.
   734: 64: The submitted implementation conflates those paths and rejects the authenticated successor. The correction admits a higher generation only through the ancestry-verified path, while preserving hard failure for same-generation manifest disagreement and unverified replacement.
   758: 109: - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   761: 112: - user-visible success occurs only after the successor checkpoint crosses the defined local durability boundary.
   768: 119:        ∧ DurableLocalCheckpointContains(ExpectedSuccessor(Q))
   791: 338: | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   793: 340: | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   798: 345: | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   824: 93: descendant_chain = (*CHAIN, Checkpoint(12, "A12", "P12"))
   825: 94: descendant_recovery = reconcile_mutation(descendant_chain[-1], descendant_chain, intent)
   857: 109: - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   860: 112: - user-visible success occurs only after the successor checkpoint crosses the defined local durability boundary.
   867: 119:        ∧ DurableLocalCheckpointContains(ExpectedSuccessor(Q))
   890: 338: | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   892: 340: | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   897: 345: | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   923: 109: - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   926: 112: - user-visible success occurs only after the successor checkpoint crosses the defined local durability boundary.
   933: 119:        ∧ DurableLocalCheckpointContains(ExpectedSuccessor(Q))
   956: 338: | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   958: 340: | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   963: 345: | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   989: 13: | Reported mutation has a durable exact request and successor | Native and browser clients persist an encrypted `PendingMutation` containing the complete canonical signed CAS request, nonce, predecessor, and exact successor before any send. Recovery validates every binding; replays identical bytes only at the exact predecessor; finalizes an exact successor or authenticated descendant; and preserves unavailable, corrupt, or forked intents. Local anchoring is idempotent, one pending Head mutat
   990: 14: | Shelf advancement requires typed ancestry evidence | Public `record`/import is equality-only for a retained checkpoint. `AuthenticatedObservation` is opaque outside the client and carries the exact manifest map produced by authorization-chain replay; only `record_authenticated` can advance a generation. | untrusted-record rejection plus authenticated-record advancement; checkpoint-fork suite |
   994: 18: | Every Head mutation proves historical authority | A persisted `HeadAuthorization` binds exact signed predecessor/successor manifests, both full authority vectors, typed policy evidence, operation/right, authorizer, validity/revocation/ancestry, transition, and monotonic epochs. Store verification and consumption are atomic with CAS. | policy-laundering, root-substitution, expired/revoked/ancestor/stale-policy tests |
   997: 21: | Every retained checkpoint is an exact ancestor | Open, refresh, Shelf advancement, and repair replay the authorization manifests and match exact generation, manifest digest, and policy hash. A higher alternate fork and conflicting same-generation anchors fail even if witnessed. | checkpoint-fork and dual-witness regressions; v10 model |
   998: 22: | Anchored repair cannot sign below known state | `open_for_repair` validates local, trusted-device, and independently witnessed checkpoints against exact authenticated ancestry before yielding the safe repair handle. Future readers repeat that check for committed `RepairEvidence`. | withheld-newer-checkpoint and repair-fork tests |
  1022: 30: | F10-01 | Closed: the journal stores the complete canonical signed CAS request before send. Recovery validates its signature and all request/predecessor/successor bindings and replays those identical bytes only when the authenticated service state is the exact predecessor. Exact successor and descendant states finalize without reconstruction or replay; unavailable, malformed, corrupt, and forked states preserve the journal. |
  1023: 31: | F10-02 | Closed: successor anchoring is idempotent. An already anchored exact successor or newer proven descendant is preserved, the mutation phase can advance again safely, and an anchored-predecessor contradiction fails closed. |
  1042: 44: 5. durably anchor the successor checkpoint;
  1049: 51: local checkpoint == journal.expected_successor
  1053: 55: must verify that remote state is the exact successor or an authenticated descendant and then complete cleanup. Treating that state as contradictory makes the journal itself a denial-of-service primitive.
  1057: 59: A checkpoint writer must distinguish two APIs:
  1060: 62: - authenticated recording, whose caller has already proven exact ancestry against the retained checkpoint.
  1062: 64: The submitted implementation conflates those paths and rejects the authenticated successor. The correction admits a higher generation only through the ancestry-verified path, while preserving hard failure for same-generation manifest disagreement and unverified replacement.
  1071: 44: 5. durably anchor the successor checkpoint;
  1078: 51: local checkpoint == journal.expected_successor
  1082: 55: must verify that remote state is the exact successor or an authenticated descendant and then complete cleanup. Treating that state as contradictory makes the journal itself a denial-of-service primitive.
  1086: 59: A checkpoint writer must distinguish two APIs:
  1089: 62: - authenticated recording, whose caller has already proven exact ancestry against the retained checkpoint.
  1091: 64: The submitted implementation conflates those paths and rejects the authenticated successor. The correction admits a higher generation only through the ancestry-verified path, while preserving hard failure for same-generation manifest disagreement and unverified replacement.
  1115: 93: descendant_chain = (*CHAIN, Checkpoint(12, "A12", "P12"))
  1116: 94: descendant_recovery = reconcile_mutation(descendant_chain[-1], descendant_chain, intent)
  1145: The false-acknowledgement and byte-for-byte signed-CAS replay remediation is materially present. The remaining load-bearing defect is the reconciliation boundary: when a prepared successor is followed by an already authenticated later descendant, the submitted flow can durably retain only the original expected successor before clearing the prepared journal. This permits rollback to a state older than one the client has already authenticated.
  1153: | F10.1-01 | **Critical** | Authenticated descendant can be discarded in favor of the original expected successor when finalizing a prepared mutation | Open; exact integration required |
  1161: ## F10.1-01 — authenticated descendant downgrade
  1175:   ⇒ DurableCheckpoint == HighestAuthenticatedRemoteStateObserved(Q)
  1178: A generation comparison alone is insufficient. The persisted checkpoint must identify the exact manifest and policy/authorization commitment of the observed state.
  1186: | Authenticated descendant `D` containing `S` | Durably anchor exact `D`; then clear journal |
  1201: → authenticate predecessor/successor/descendant/fork/terminal state
  1230: | A10.1-02 | The durable local checkpoint records the highest authenticated observation | No descendant downgrade | Return `S`, `D`, a longer valid descendant, and an unrelated longer fork after one prepared mutation |
  1240: Let `j` be the canonical signed request size, `h` the authorization ancestry length, and `n` the number of Shelf descriptors.
  1244: ancestry verification:   time O(h), working space O(h) or streaming O(1) plus proof cache
  1263: The descendant fix must survive all of these adversarial interleavings:
  1269: 5. stale local writer attempts to restore a checkpoint older than `D`;
  1282: - RFC 9162 — append-only Merkle consistency; not by itself an application-state freshness or ancestry oracle.
  1298:  * `persistPrepared`, `persistCheckpoint`, and `removePrepared` must resolve only
  1308:   persistCheckpoint,
  1338:         persistCheckpoint,
  1342:     if (observed.kind !== "successor" && observed.kind !== "descendant") {
  1346:     // For a descendant, this is the descendant's exact checkpoint—not the
  1348:     await persistCheckpoint(observed.checkpoint, local.fence);
  1412:     CheckpointRegression,
  1427:         return Err(FenceError::CheckpointRegression);
  1455: pub struct Checkpoint {
  1463:     pub predecessor: Checkpoint,
  1464:     pub expected_successor: Checkpoint,
  1473:     AuthenticatedDescendant(Checkpoint),
  1482:     AnchorThenClear(Checkpoint),
  1486: /// Selects a safe action after the remote state and complete ancestry have been
  1487: /// authenticated. In particular, a descendant is anchored exactly; it is never
  1498:         RemoteRelation::AuthenticatedDescendant(observed) => {
  1510: /// commit boundary between `persist_checkpoint` and `remove_journal`.
  1511: pub fn may_clear_journal(chosen: Checkpoint, durable: Checkpoint) -> bool {
  1519:     fn cp(generation: u64, byte: u8) -> Checkpoint {
  1520:         Checkpoint {
  1528:     fn authenticated_descendant_is_not_downgraded_to_expected_successor() {
  1534:         let descendant = cp(12, 12);
  1538:                 RemoteRelation::AuthenticatedDescendant(descendant)
  1540:             ReconcileAction::AnchorThenClear(descendant)
  1656: ## ADDED: `formal/executable/protocol_v10_descendant_anchor.py`
  1663: authenticated descendant D.  Clearing the journal is safe only after the
  1709:     print("remote authenticated descendant:", D.digest)
  1736:     checkpoint: int
  1739: def vulnerable_save(store: Store, loaded_revision: int, new_checkpoint: int) -> None:
  1742:     store.checkpoint = new_checkpoint
  1745: def fenced_save(store: Store, loaded_revision: int, new_checkpoint: int) -> bool:
  1748:     if new_checkpoint < store.checkpoint:
  1751:     store.checkpoint = new_checkpoint
  1761:     print("vulnerable stale writer erased checkpoint 101:", vulnerable.checkpoint == 100)
  1769:     print("corrected checkpoint retained:", corrected.checkpoint)
  1770:     assert not stale_accepted and corrected.checkpoint == 101
```

### batch

```text
   574: 2170:     34  | Purge cannot finalize Head state | Purge uses its own signed multi-chunk operation and never calls Head mutation completion. Pending Head intents are reconciled while opening, before purge begins. | CLI purge boundary regression; executable model |
```

### freeze

```text
   308: 19: | Repair/rotation is a linearization barrier | The Head transaction calls `quarantine_prior_lineage_permits`, releases prior reservations/accounting, and marks persisted prior-lineage children quarantined. | `repair_atomically_quarantines_every_prior_lineage_permit` |
   315: 26: | Quarantined material needs fresh import | `HeadHistoricalImport` is controller-only and creates a new parentless snapshot in the current epoch/lineage; it never revives an old permit or ciphertext. | `quarantined_history_requires_a_fresh_controller_import` |
   317: 28: | One semantic child cannot fund certificate spam | One transactional transition reservation exists per child and is released on success, cancellation, expiry, purge, quarantine, or deletion. | transition reservation and quarantine tests |
   564: 2160:     17  | Repair/rotation is a linearization barrier | The Head transaction calls `quarantine_prior_lineage_permits`, releases prior reservations/accounting, and marks persisted prior-lineage children quarantined. | `repair_atomically_quarantines_every_prior_lineage_permit` |
   573: 2169:     33  | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
   574: 2170:     34  | Purge cannot finalize Head state | Purge uses its own signed multi-chunk operation and never calls Head mutation completion. Pending Head intents are reconciled while opening, before purge begins. | CLI purge boundary regression; executable model |
   663: 7171:     17  | Repair/rotation is a linearization barrier | The Head transaction calls `quarantine_prior_lineage_permits`, releases prior reservations/accounting, and marks persisted prior-lineage children quarantined. | `repair_atomically_quarantines_every_prior_lineage_permit` |
   670: 7178:     24  | Quarantined material needs fresh import | `HeadHistoricalImport` is controller-only and creates a new parentless snapshot in the current epoch/lineage; it never revives an old permit or ciphertext. | `quarantined_history_requires_a_fresh_controller_import` |
   672: 7180:     26  | One semantic child cannot fund certificate spam | One transactional transition reservation exists per child and is released on success, cancellation, expiry, purge, quarantine, or deletion. | transition reservation and quarantine tests |
   993: 17: | Repair/rotation is a linearization barrier | The Head transaction calls `quarantine_prior_lineage_permits`, releases prior reservations/accounting, and marks persisted prior-lineage children quarantined. | `repair_atomically_quarantines_every_prior_lineage_permit` |
  1000: 24: | Quarantined material needs fresh import | `HeadHistoricalImport` is controller-only and creates a new parentless snapshot in the current epoch/lineage; it never revives an old permit or ciphertext. | `quarantined_history_requires_a_fresh_controller_import` |
  1002: 26: | One semantic child cannot fund certificate spam | One transactional transition reservation exists per child and is released on success, cancellation, expiry, purge, quarantine, or deletion. | transition reservation and quarantine tests |
  1668: @dataclass(frozen=True)
```

## `docs/fubix-v4-state-model.py`

### freeze

```text
    15: RIGHTS = {"root": frozenset({"append", "expiry"}), "reader": frozenset({"read"})}
    27: @dataclass(frozen=True)
   110: @dataclass(frozen=True)
```

## `docs/fubix-v10-postremediation-verification-summary.json`

### journal

```text
   105:     "name": "py_compile formal/fubix_v10_false_rejection_journal_model.py",
   108:     "command": "/opt/pyvenv/bin/python3 -m py_compile /mnt/data/weda_review_fixed/formal/fubix_v10_false_rejection_journal_model.py"
   177:     "name": "execute v10 model formal/fubix_v10_false_rejection_journal_model.py",
   180:     "command": "/opt/pyvenv/bin/python3 /mnt/data/weda_review_fixed/formal/fubix_v10_false_rejection_journal_model.py"
   183:     "name": "false-rejection journal model",
   186:     "command": "/opt/pyvenv/bin/python3 /mnt/data/fubix-v10-false-rejection-journal-model.py"
```

## `docs/fubix-v7-repair-lineage-model.py`

### freeze

```text
     2: """Abstract model of a pre-repair child permit reattached after quarantine."""
    14: @dataclass(frozen=True)
    24: @dataclass(frozen=True)
    42:     # Vulnerable protocol advances state/quarantines history without creating a
```

## `docs/PROTOCOL-v10.md`

### purge

```text
   186: History purge is explicitly cryptographic shredding on this service: normal
   189: checkpoint without traversing semantic history, so a purged Drop can still be
   190: removed cleanly. Purge has no Head CAS and therefore never invokes Head mutation
   193: Purge and Delete use a distinct encrypted `PendingDestructiveOperation`. Before
   204: commitment and the finalizer's terminal record. Purge commits the terminal record
   236: post-purge deletion rules. `FubixV10.tla` exhausts a branchable manifest graph
```

### delete

```text
   184: one-epoch authenticated tombstone. Delete and forget publish removal.
   193: Purge and Delete use a distinct encrypted `PendingDestructiveOperation`. Before
   203: targets are accounted, Delete atomically commits the Head tombstone's terminal
   210: exactly replayable journal; a retained Delete receipt rejects resurrection of a
```

### journal

```text
    19: canonical signed `CasRequest`. The persisted request is decoded and cross-checked
    25: responses all leave the journal for authenticated reconciliation. The remote
    26: Head can also race from predecessor to fork between fetch and replay. After any
    31: then reports success. Native and browser journals atomically refuse a second
    37: - exact predecessor: replay the persisted canonical request byte-for-byte;
    46: newer ancestry-proven checkpoint. A locally anchored journal paired with a served
    47: predecessor is a rollback error and is never replayed.
    66: The capability stored in the journal authenticates and replays only the already
    68: the capability supplied by the current caller. A Control-authored journal may
    76: anchor, opens the corresponding Drop using all of them, replays exact
    82: created by the completed Head-authorization replay; callers cannot manufacture
   116: require byte-for-byte equal authority vectors. Clean replay carries the exact
   127: Open, refresh, Shelf advancement, and anchored repair replay the authorization
   143: Authorization replay uses `MAX_AUTHORIZATION_PROOFS = 4096`. The store checks
   191: journal completion.
   196: manifest, every canonical signed chunk and finalizer, unique request nonces, and
   198: set and every signature again before replay. A Head mutation and a destructive
   207: immutable lifetime. The client replays that same finalizer and requires the same
   209: retiring the request journal. A crash before retirement therefore leaves an
   210: exactly replayable journal; a retained Delete receipt rejects resurrection of a
```

### lock

```text
    54: In every browser, an IndexedDB fence is authoritative: acquisition increments a
    62: increments a monotonic redb revision in the same transaction. This is a fence in
   153: are fenced and reclaimed even when their payload reached storage before a
```

### checkpoint

```text
    28: and proves the exact successor or a descendant before atomically advancing the
    34: On restart, recovery opens against the retained trusted checkpoint and the
    39: - authenticated descendant: prove the exact successor in its authorization
    40:   lineage, preserve the newer checkpoint, and finish the intent;
    46: newer ancestry-proven checkpoint. A locally anchored journal paired with a served
    64: an anchored checkpoint in place, or substitute an equal-generation fork.
    74: the existing anchor before exact ancestry is proved. Catalog checkpoints are
    77: authorization ancestry, and only then records the current Head. Equal-generation
    80: Untrusted record/import remains equality-only when a Shelf checkpoint already
    93: A checkpoint recovered from the same mutable service is explicitly classified
    94: `unanchored; freshness unknown`. It proves only internal ancestry. The other
   120: ## Checkpoint ancestry and repair
   122: A checkpoint commits to an exact generation, signed manifest digest,
   125: is not ancestry evidence.
   128: chain and require every retained local, device, and witnessed checkpoint to
   133: manifest ancestry.
   135: `RepairEvidence` checkpoints are checked before signing and again by future
   136: readers against the authenticated authorization-manifest map. If ancestry
   149: every quota class and every descendant is charged both to its leaf Grant and to
   151: many descendants therefore cannot multiply capacity. Controller object, byte,
   188: the current Head, service ACL, authorization ancestry, and every retained
   189: checkpoint without traversing semantic history, so a purged Drop can still be
   238: retained exact checkpoints, and unproved recovery rejection. The v10 ProVerif
```

### batch

```text
    58: later protocol batch.
   196: manifest, every canonical signed chunk and finalizer, unique request nonces, and
   201: The store retains every authorized chunk through the Drop's immutable
```

### freeze

```text
   193: Purge and Delete use a distinct encrypted `PendingDestructiveOperation`. Before
```

## `docs/fubix-v6-resource-deletion-model-output.txt`

### delete

```text
     7: anchor children omitted by client delete: ['attachment-a1', 'grant-envelope-g1', 'transition-t1']
```

## `docs/fubix-v7-transition-authority-laundering-model.py`

### freeze

```text
    24: @dataclass(frozen=True)
    32: @dataclass(frozen=True)
```

## `docs/fubix-nonce-reuse-probe.py`

### delete

```text
    30: p2 = b'operation=delete; capability=SECRET-B; phase=3'.ljust(64, b' ')
```

### journal

```text
    28: aad = b'fubix/local-journal-v2'
```

## `docs/fubix-v7-executable-model-output.txt`

### lock

```text
     5: cross-shard expiry: an unconfirmed physical child is durably fenced before its inventory record is retired
     8: deletion: authoritative inventory removed and fenced revisions, visibility, attachments, grants, transitions, and pending permits
```

### freeze

```text
     3: repair: controller snapshot quarantines prior history and resets the verification floor
```

## `docs/fubix-v10-postremediation-security-review.md`

### purge

```text
   253: 7. **Operation isolation:** purge and other non-Head operations do not invoke Head-journal completion unless they created that journal.
   305: ## R10-05 — Purge is not universal erasure
   307: Server-side ciphertext purge cannot remove plaintext already copied by recipients, screenshots, exports, endpoint caches, undeclared provider snapshots, or forensic captures.
```

### delete

```text
    78: The vulnerable client interpreted the rejection as proof that no state transition occurred and deleted `Q`.
   107: - no post-send transport, HTTP, decoding, application, conflict, or service error automatically deletes a prepared mutation;
```

### journal

```text
     5: The submitted `weda.zip` tree materially implements the previously requested durable, byte-for-byte replay mechanism. The exact signed CAS command is persisted and the recovery state machine distinguishes predecessor, successor, authenticated descendant, fork, unavailable, and corrupt observations.
     9: 1. a service could commit the exact prepared CAS and then return an unauthenticated rejection, causing the client to erase the only recovery journal;
    10: 2. reconciliation could substitute the journal-associated authority for the capability actually supplied by the caller;
    11: 3. the browser path could advance in-memory journal state before host persistence had acknowledged durable storage;
    29: No primitive break was established in XChaCha20-Poly1305, Ed25519, HPKE, HKDF, BLAKE3, or the canonical request encoding.
    38: - replaying older authentic state;
    50: ## F10R-01 — Post-commit false rejection erased the only prepared mutation journal
    61: - `Q` be the canonical signed CAS request persisted in the local journal.
    85: local journal:     absent
    88: The service may then replay `P`. Because the client discarded the only object committing to `S`, later ancestry verification begins from `P` and cannot prove that the user previously caused `S` to be committed.
   101: The only safe journal-clearing evidence is an authenticated remote state satisfying one of the protocol’s terminal reconciliation conditions.
   108: - the exact canonical signed request remains available for byte-for-byte replay;
   109: - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   110: - exact predecessor state triggers replay of the identical signed request;
   111: - unrelated forks, unavailable state, and corrupt state preserve the journal and fail closed;
   117: ClearPreparedJournal(Q)
   124: ## F10R-02 — Reconciliation could substitute journal authority for caller authority
   129: The journal contains enough material to replay the already signed mutation. That does not authorize the client to replace the capability through which the caller opened the Drop.
   131: A reconciliation path returning the journal-associated authority creates an authority-substitution hazard. For example:
   138: Recovery may need to replay the previously signed Control operation, but the returned live `Drop` handle must still have only Read authority.
   144: 1. authority needed to replay the immutable signed request already in the journal; and
   149: ## F10R-03 — Browser journal state could precede durable host persistence
   159: WASM marks journal prepared
   165: The remote successor can then exist without a recoverable local journal.
   172: serialize exact prepared journal
   178: Host failure leaves the mutation unsent and the in-memory state non-final. Completion similarly requires durable successor checkpoint persistence before journal cleanup.
   193: The corrected tree updates executable-model paths and labels where a v10 counterpart exists and adds a dedicated false-rejection journal model. The model explicitly distinguishes:
   197: - exact predecessor replay;
   228:   -- remote == P --> replay exact Q
   238:   -- durable journal removal --> COMPLETE
   241: A stale journal found with an already anchored successor is a recoverable crash state, not automatic corruption.
   247: 1. **Deterministic replay:** the exact signed command can be retransmitted byte-for-byte.
   252: 6. **Capability preservation:** journal recovery does not change the authority supplied by the current caller.
   253: 7. **Operation isolation:** purge and other non-Head operations do not invoke Head-journal completion unless they created that journal.
   275: ## R10-02 — Idempotency retention and journal lifetime must be reconciled
   279: If the server Head remains at the exact predecessor, replaying the exact signed request is safe under CAS semantics. If the state has advanced through an unrelated path, the client must not infer non-commit from the missing idempotency record.
   284: - maximum local journal retention, if any;
   323: | A10R-03 | Service replies are treated as adversarial hints, not commit proofs. | False-rejection resistance | Commit then return every rejection/error variant; verify journal preservation. |
   326: | A10R-06 | Current caller authority is retained independently from journal replay material. | Capability attenuation | Reconcile Control-authored journals through Read/Edit/Control links in every combination. |
   327: | A10R-07 | Server request-idempotency records are keyed by a complete canonical-command commitment. | No request confusion | Reuse one request identifier while changing operation, target, generation, body, and signature. |
   328: | A10R-08 | A monotonic external anchor exists whenever latest-state recovery is claimed. | Clean-device freshness | Replay a complete authentic historical catalog and Head to a clean profile. |
   329: | A10R-09 | All local writers use the same lock and journal protocol. | No lost local state | Run concurrent CLI/browser/device mutations with controlled interleavings. |
   336: | Commit then return `Accepted` | Authenticate and durably anchor successor; clear journal afterward. |
   337: | Commit then return `Rejected(Conflict)` | Preserve journal; next reconciliation anchors exact successor. |
   338: | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   339: | Do not commit; return `Rejected` | Preserve journal; exact predecessor causes byte-identical replay. |
   340: | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   341: | Return corrupt Head | Fail closed; retain journal. |
   342: | Return unavailable state | Preserve journal; do not report durable success. |
   343: | Crash after prepare before send | Replay exact request from predecessor. |
   345: | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   346: | Open Control-authored journal through Read Link | Recover request if needed; returned handle remains Read-only. |
   348: | Browser terminates after host commit acknowledgement | Journal remains recoverable. |
   367: A digest alone is insufficient because deterministic replay requires the original bytes.
   383: A transactional local database can reduce routine write amplification without changing the journal invariants.
   394: - exact-request and journal-lifecycle review;
   404: The corrected tree closes the newly identified false-rejection journal-loss path without weakening request-bound idempotency or exact-ancestry verification.
   406: The correction deliberately does **not** treat ordinary rejection as a terminal state. This can retain a journal longer after a genuine non-commit, but that is the correct fail-closed result under a malicious-service model. Availability inconvenience is preferable to silently discarding the only evidence of a possibly committed successor.
```

### lock

```text
   297: One local writer lock must span the complete sequence. Required tests include process termination while holding the lock and recovery from stale lock metadata.
```

### checkpoint

```text
     5: The submitted `weda.zip` tree materially implements the previously requested durable, byte-for-byte replay mechanism. The exact signed CAS command is persisted and the recovery state machine distinguishes predecessor, successor, authenticated descendant, fork, unavailable, and corrupt observations.
    21: - local Shelf checkpoint advancement;
    84: local checkpoint:  P
    88: The service may then replay `P`. Because the client discarded the only object committing to `S`, later ancestry verification begins from `P` and cannot prove that the user previously caused `S` to be committed.
   109: - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   112: - user-visible success occurs only after the successor checkpoint crosses the defined local durability boundary.
   119:        ∧ DurableLocalCheckpointContains(ExpectedSuccessor(Q))
   178: Host failure leaves the mutation unsent and the in-memory state non-final. Completion similarly requires durable successor checkpoint persistence before journal cleanup.
   199: - authenticated descendant handling;
   235:   -- durable local checkpoint(S) --> SUCCESSOR_DURABLY_ANCHORED
   265: - trusted-device checkpoint gossip;
   267: - or an offline signed recovery checkpoint stored with the Recovery Key.
   286: - proof requirements for successor descendants;
   324: | A10R-04 | Successor ancestry verification is complete and fail-closed. | Safe descendant reconciliation | Return sibling forks, omitted proofs, malformed chains, and valid longer alternate forks. |
   338: | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   340: | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   345: | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   357: - `h` be the authorization/Head ancestry length inspected during reconciliation;
   369: Successor/descendant verification requires:
   404: The corrected tree closes the newly identified false-rejection journal-loss path without weakening request-bound idempotency or exact-ancestry verification.
   423: - RFC 9162 — Certificate Transparency Version 2.0; append-only consistency does not by itself prove application-object latest-state freshness or Head ancestry.
```

## `docs/fubix-v6-grant-evidence-model.py`

### freeze

```text
    19: @dataclass(frozen=True)
    27: @dataclass(frozen=True)
    36: @dataclass(frozen=True)
```

## `docs/FUBIX-v10-POSTREMEDIATION-SECURITY-REVIEW.md`

### purge

```text
   253: 7. **Operation isolation:** purge and other non-Head operations do not invoke Head-journal completion unless they created that journal.
   305: ## R10-05 — Purge is not universal erasure
   307: Server-side ciphertext purge cannot remove plaintext already copied by recipients, screenshots, exports, endpoint caches, undeclared provider snapshots, or forensic captures.
```

### delete

```text
    78: The vulnerable client interpreted the rejection as proof that no state transition occurred and deleted `Q`.
   107: - no post-send transport, HTTP, decoding, application, conflict, or service error automatically deletes a prepared mutation;
```

### journal

```text
     5: The submitted `weda.zip` tree materially implements the previously requested durable, byte-for-byte replay mechanism. The exact signed CAS command is persisted and the recovery state machine distinguishes predecessor, successor, authenticated descendant, fork, unavailable, and corrupt observations.
     9: 1. a service could commit the exact prepared CAS and then return an unauthenticated rejection, causing the client to erase the only recovery journal;
    10: 2. reconciliation could substitute the journal-associated authority for the capability actually supplied by the caller;
    11: 3. the browser path could advance in-memory journal state before host persistence had acknowledged durable storage;
    29: No primitive break was established in XChaCha20-Poly1305, Ed25519, HPKE, HKDF, BLAKE3, or the canonical request encoding.
    38: - replaying older authentic state;
    50: ## F10R-01 — Post-commit false rejection erased the only prepared mutation journal
    61: - `Q` be the canonical signed CAS request persisted in the local journal.
    85: local journal:     absent
    88: The service may then replay `P`. Because the client discarded the only object committing to `S`, later ancestry verification begins from `P` and cannot prove that the user previously caused `S` to be committed.
   101: The only safe journal-clearing evidence is an authenticated remote state satisfying one of the protocol’s terminal reconciliation conditions.
   108: - the exact canonical signed request remains available for byte-for-byte replay;
   109: - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   110: - exact predecessor state triggers replay of the identical signed request;
   111: - unrelated forks, unavailable state, and corrupt state preserve the journal and fail closed;
   117: ClearPreparedJournal(Q)
   124: ## F10R-02 — Reconciliation could substitute journal authority for caller authority
   129: The journal contains enough material to replay the already signed mutation. That does not authorize the client to replace the capability through which the caller opened the Drop.
   131: A reconciliation path returning the journal-associated authority creates an authority-substitution hazard. For example:
   138: Recovery may need to replay the previously signed Control operation, but the returned live `Drop` handle must still have only Read authority.
   144: 1. authority needed to replay the immutable signed request already in the journal; and
   149: ## F10R-03 — Browser journal state could precede durable host persistence
   159: WASM marks journal prepared
   165: The remote successor can then exist without a recoverable local journal.
   172: serialize exact prepared journal
   178: Host failure leaves the mutation unsent and the in-memory state non-final. Completion similarly requires durable successor checkpoint persistence before journal cleanup.
   193: The corrected tree updates executable-model paths and labels where a v10 counterpart exists and adds a dedicated false-rejection journal model. The model explicitly distinguishes:
   197: - exact predecessor replay;
   228:   -- remote == P --> replay exact Q
   238:   -- durable journal removal --> COMPLETE
   241: A stale journal found with an already anchored successor is a recoverable crash state, not automatic corruption.
   247: 1. **Deterministic replay:** the exact signed command can be retransmitted byte-for-byte.
   252: 6. **Capability preservation:** journal recovery does not change the authority supplied by the current caller.
   253: 7. **Operation isolation:** purge and other non-Head operations do not invoke Head-journal completion unless they created that journal.
   275: ## R10-02 — Idempotency retention and journal lifetime must be reconciled
   279: If the server Head remains at the exact predecessor, replaying the exact signed request is safe under CAS semantics. If the state has advanced through an unrelated path, the client must not infer non-commit from the missing idempotency record.
   284: - maximum local journal retention, if any;
   323: | A10R-03 | Service replies are treated as adversarial hints, not commit proofs. | False-rejection resistance | Commit then return every rejection/error variant; verify journal preservation. |
   326: | A10R-06 | Current caller authority is retained independently from journal replay material. | Capability attenuation | Reconcile Control-authored journals through Read/Edit/Control links in every combination. |
   327: | A10R-07 | Server request-idempotency records are keyed by a complete canonical-command commitment. | No request confusion | Reuse one request identifier while changing operation, target, generation, body, and signature. |
   328: | A10R-08 | A monotonic external anchor exists whenever latest-state recovery is claimed. | Clean-device freshness | Replay a complete authentic historical catalog and Head to a clean profile. |
   329: | A10R-09 | All local writers use the same lock and journal protocol. | No lost local state | Run concurrent CLI/browser/device mutations with controlled interleavings. |
   336: | Commit then return `Accepted` | Authenticate and durably anchor successor; clear journal afterward. |
   337: | Commit then return `Rejected(Conflict)` | Preserve journal; next reconciliation anchors exact successor. |
   338: | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   339: | Do not commit; return `Rejected` | Preserve journal; exact predecessor causes byte-identical replay. |
   340: | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   341: | Return corrupt Head | Fail closed; retain journal. |
   342: | Return unavailable state | Preserve journal; do not report durable success. |
   343: | Crash after prepare before send | Replay exact request from predecessor. |
   345: | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   346: | Open Control-authored journal through Read Link | Recover request if needed; returned handle remains Read-only. |
   348: | Browser terminates after host commit acknowledgement | Journal remains recoverable. |
   367: A digest alone is insufficient because deterministic replay requires the original bytes.
   383: A transactional local database can reduce routine write amplification without changing the journal invariants.
   394: - exact-request and journal-lifecycle review;
   404: The corrected tree closes the newly identified false-rejection journal-loss path without weakening request-bound idempotency or exact-ancestry verification.
   406: The correction deliberately does **not** treat ordinary rejection as a terminal state. This can retain a journal longer after a genuine non-commit, but that is the correct fail-closed result under a malicious-service model. Availability inconvenience is preferable to silently discarding the only evidence of a possibly committed successor.
```

### lock

```text
   297: One local writer lock must span the complete sequence. Required tests include process termination while holding the lock and recovery from stale lock metadata.
```

### checkpoint

```text
     5: The submitted `weda.zip` tree materially implements the previously requested durable, byte-for-byte replay mechanism. The exact signed CAS command is persisted and the recovery state machine distinguishes predecessor, successor, authenticated descendant, fork, unavailable, and corrupt observations.
    21: - local Shelf checkpoint advancement;
    84: local checkpoint:  P
    88: The service may then replay `P`. Because the client discarded the only object committing to `S`, later ancestry verification begins from `P` and cannot prove that the user previously caused `S` to be committed.
   109: - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   112: - user-visible success occurs only after the successor checkpoint crosses the defined local durability boundary.
   119:        ∧ DurableLocalCheckpointContains(ExpectedSuccessor(Q))
   178: Host failure leaves the mutation unsent and the in-memory state non-final. Completion similarly requires durable successor checkpoint persistence before journal cleanup.
   199: - authenticated descendant handling;
   235:   -- durable local checkpoint(S) --> SUCCESSOR_DURABLY_ANCHORED
   265: - trusted-device checkpoint gossip;
   267: - or an offline signed recovery checkpoint stored with the Recovery Key.
   286: - proof requirements for successor descendants;
   324: | A10R-04 | Successor ancestry verification is complete and fail-closed. | Safe descendant reconciliation | Return sibling forks, omitted proofs, malformed chains, and valid longer alternate forks. |
   338: | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   340: | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   345: | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   357: - `h` be the authorization/Head ancestry length inspected during reconciliation;
   369: Successor/descendant verification requires:
   404: The corrected tree closes the newly identified false-rejection journal-loss path without weakening request-bound idempotency or exact-ancestry verification.
   423: - RFC 9162 — Certificate Transparency Version 2.0; append-only consistency does not by itself prove application-object latest-state freshness or Head ancestry.
```

## `docs/fubix-v10-2da-static-evidence.md`

### purge

```text
   299: 28: | One semantic child cannot fund certificate spam | One transactional transition reservation exists per child and is released on success, cancellation, expiry, purge, quarantine, or deletion. | transition reservation and quarantine tests |
   320: 33: | F10-04 | Closed: CLI purge no longer calls Head mutation finalization. Purge completion is confined to its signed purge state machine; any prior Head intent is reconciled during open. |
   326: 39: purge cannot erase reader copies, operator backups, or other replicas.
   339: 39: purge cannot erase reader copies, operator backups, or other replicas.
   512: 2142:     33  | F10-04 | Closed: CLI purge no longer calls Head mutation finalization. Purge completion is confined to its signed purge state machine; any prior Head intent is reconciled during open. |
   555: 2169:     33  | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
   556: 2170:     34  | Purge cannot finalize Head state | Purge uses its own signed multi-chunk operation and never calls Head mutation completion. Pending Head intents are reconciled while opening, before purge begins. | CLI purge boundary regression; executable model |
   654: 7180:     26  | One semantic child cannot fund certificate spam | One transactional transition reservation exists per child and is released on success, cancellation, expiry, purge, quarantine, or deletion. | transition reservation and quarantine tests |
   689: 66: ## F10-04 — purge completion mismatch
   718: 66: ## F10-04 — purge completion mismatch
   720: 68: Purge and Head mutation have different state machines. Purge uses its own authorization/idempotency record and does not necessarily create a new Head. Calling Head-mutation completion after purge therefore searches for a journal that was never prepared.
   984: 26: | One semantic child cannot fund certificate spam | One transactional transition reservation exists per child and is released on success, cancellation, expiry, purge, quarantine, or deletion. | transition reservation and quarantine tests |
  1007: 33: | F10-04 | Closed: CLI purge no longer calls Head mutation finalization. Purge completion is confined to its signed purge state machine; any prior Head intent is reconciled during open. |
  1013: 39: purge cannot erase reader copies, operator backups, or other replicas.
  1046: 66: ## F10-04 — purge completion mismatch
  1075: 66: ## F10-04 — purge completion mismatch
  1077: 68: Purge and Head mutation have different state machines. Purge uses its own authorization/idempotency record and does not necessarily create a new Head. Calling Head-mutation completion after purge therefore searches for a journal that was never prepared.
```

### delete

```text
    72: ## delete_journal_terms
   150: 107: - no post-send transport, HTTP, decoding, application, conflict, or service error automatically deletes a prepared mutation;
   216: 330: - no post-send transport, HTTP, decoding, application, conflict, or service error automatically deletes a prepared mutation;
   375: 257: +- no post-send transport, HTTP, decoding, application, conflict, or service error automatically deletes a prepared mutation;
   441: 1891:    107  - no post-send transport, HTTP, decoding, application, conflict, or service error automatically deletes a prepared mutation;
   555: 2169:     33  | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
   573: 2752:    107  - no post-send transport, HTTP, decoding, application, conflict, or service error automatically deletes a prepared mutation;
   738: 107: - no post-send transport, HTTP, decoding, application, conflict, or service error automatically deletes a prepared mutation;
   837: 107: - no post-send transport, HTTP, decoding, application, conflict, or service error automatically deletes a prepared mutation;
   903: 107: - no post-send transport, HTTP, decoding, application, conflict, or service error automatically deletes a prepared mutation;
```

### journal

```text
    16: ## prepared_mutation_files
    28:   "docs/fubix-v10-false-rejection-journal-model.py",
    39:   "docs/fubix-v10-mutation-journal-model.py",
    42:   "formal/fubix_v10_false_rejection_journal_model.py",
    50:   "docs/fubix-v10-postremediation-modified-files/formal/fubix_v10_false_rejection_journal_model.py",
    60:   "docs/fubix-v10-postremediation-fixed-source-tree/docs/fubix-v10-mutation-journal-model.py",
    62:   "docs/fubix-v10-postremediation-fixed-source-tree/formal/fubix_v10_false_rejection_journal_model.py",
    72: ## delete_journal_terms
   144: 101: The only safe journal-clearing evidence is an authenticated remote state satisfying one of the protocol’s terminal reconciliation conditions.
   151: 108: - the exact canonical signed request remains available for byte-for-byte replay;
   152: 109: - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   153: 110: - exact predecessor state triggers replay of the identical signed request;
   154: 111: - unrelated forks, unavailable state, and corrupt state preserve the journal and fail closed;
   160: 117: ClearPreparedJournal(Q)
   167: 124: ## F10R-02 — Reconciliation could substitute journal authority for caller authority
   173: 326: | A10R-06 | Current caller authority is retained independently from journal replay material. | Capability attenuation | Reconcile Control-authored journals through Read/Edit/Control links in every combination. |
   174: 327: | A10R-07 | Server request-idempotency records are keyed by a complete canonical-command commitment. | No request confusion | Reuse one request identifier while changing operation, target, generation, body, and signature. |
   175: 328: | A10R-08 | A monotonic external anchor exists whenever latest-state recovery is claimed. | Clean-device freshness | Replay a complete authentic historical catalog and Head to a clean profile. |
   176: 329: | A10R-09 | All local writers use the same lock and journal protocol. | No lost local state | Run concurrent CLI/browser/device mutations with controlled interleavings. |
   183: 336: | Commit then return `Accepted` | Authenticate and durably anchor successor; clear journal afterward. |
   184: 337: | Commit then return `Rejected(Conflict)` | Preserve journal; next reconciliation anchors exact successor. |
   185: 338: | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   186: 339: | Do not commit; return `Rejected` | Preserve journal; exact predecessor causes byte-identical replay. |
   187: 340: | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   188: 341: | Return corrupt Head | Fail closed; retain journal. |
   189: 342: | Return unavailable state | Preserve journal; do not report durable success. |
   190: 343: | Crash after prepare before send | Replay exact request from predecessor. |
   192: 345: | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   193: 346: | Open Control-authored journal through Read Link | Recover request if needed; returned handle remains Read-only. |
   195: 348: | Browser terminates after host commit acknowledgement | Journal remains recoverable. |
   210: 324: The only safe journal-clearing evidence is an authenticated remote state satisfying one of the protocol’s terminal reconciliation conditions.
   217: 331: - the exact canonical signed request remains available for byte-for-byte replay;
   218: 332: - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   219: 333: - exact predecessor state triggers replay of the identical signed request;
   220: 334: - unrelated forks, unavailable state, and corrupt state preserve the journal and fail closed;
   226: 340: ClearPreparedJournal(Q)
   233: 347: ## F10R-02 — Reconciliation could substitute journal authority for caller authority
   239: 549: | A10R-06 | Current caller authority is retained independently from journal replay material. | Capability attenuation | Reconcile Control-authored journals through Read/Edit/Control links in every combination. |
   240: 550: | A10R-07 | Server request-idempotency records are keyed by a complete canonical-command commitment. | No request confusion | Reuse one request identifier while changing operation, target, generation, body, and signature. |
   241: 551: | A10R-08 | A monotonic external anchor exists whenever latest-state recovery is claimed. | Clean-device freshness | Replay a complete authentic historical catalog and Head to a clean profile. |
   242: 552: | A10R-09 | All local writers use the same lock and journal protocol. | No lost local state | Run concurrent CLI/browser/device mutations with controlled interleavings. |
   249: 559: | Commit then return `Accepted` | Authenticate and durably anchor successor; clear journal afterward. |
   250: 560: | Commit then return `Rejected(Conflict)` | Preserve journal; next reconciliation anchors exact successor. |
   251: 561: | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   252: 562: | Do not commit; return `Rejected` | Preserve journal; exact predecessor causes byte-identical replay. |
   253: 563: | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   254: 564: | Return corrupt Head | Fail closed; retain journal. |
   255: 565: | Return unavailable state | Preserve journal; do not report durable success. |
   256: 566: | Crash after prepare before send | Replay exact request from predecessor. |
   258: 568: | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   259: 569: | Open Control-authored journal through Read Link | Recover request if needed; returned handle remains Read-only. |
   261: 571: | Browser terminates after host commit acknowledgement | Journal remains recoverable. |
   284: 13: | Reported mutation has a durable exact request and successor | Native and browser clients persist an encrypted `PendingMutation` containing the complete canonical signed CAS request, nonce, predecessor, and exact successor before any send. No post-send reply—including `Accepted` or a valid rejection—clears it. An apparent acceptance is followed by an authenticated fetch from the retained predecessor. Recovery validates every binding; replays identical bytes only at the exact predecessor; fi
   285: 14: | Recovery never substitutes authority | The journal capability validates and replays its immutable signed request; the caller capability independently opens, refreshes, and remains on the returned `Drop`. | Control journal replayed through a Read link, followed by exact capability equality assertion |
   286: 15: | Browser acknowledgements cross a real transaction boundary | WASM stages pending/Shelf state, awaits the host, then changes memory. The host persists ciphertext in IndexedDB with a strict-durability request where supported and responds only after transaction completion. A shared fail-fast lease prevents concurrent journal persistence rounds. | injected prepare, Shelf, and clear failures; in-memory non-commit assertions; real-browser test |
   287: 16: | Shelf advancement requires typed ancestry evidence | Public `record`/import is equality-only for a retained checkpoint. `AuthenticatedObservation` is opaque outside the client and carries the exact manifest map produced by authorization-chain replay; only `record_authenticated` can advance a generation. | untrusted-record rejection plus authenticated-record advancement; checkpoint-fork suite |
   294: 23: | Every retained checkpoint is an exact ancestor | Open, refresh, Shelf advancement, and repair replay the authorization manifests and match exact generation, manifest digest, and policy hash. A higher alternate fork and conflicting same-generation anchors fail even if witnessed. | checkpoint-fork and dual-witness regressions; v10 model |
   317: 30: | F10-01 | Closed: the journal stores the complete canonical signed CAS request before send. Recovery validates its signature and all request/predecessor/successor bindings and replays those identical bytes only when the authenticated service state is the exact predecessor. Exact successor and descendant states finalize without reconstruction or replay; unavailable, malformed, corrupt, and forked states preserve the journal. |
   350: 50: | F10R-01 | Closed: the response-driven journal deletion API was removed. Every post-send outcome, including apparent acceptance, preserves the exact request until an authenticated follow-up observation proves the successor/descendant and durable anchoring completes. Integration tests cover false acceptance and replace a successfully committed Head CAS response with every protocol rejection code. Automatic edit/rotation retry on an ambiguous `Conflict` was removed. |
   351: 51: | F10R-02 | Closed: the journal capability validates and replays only its signed request. `open_reconciling_mutation` opens and returns with the current caller capability; a Control journal replayed through a Read link remains exactly Read. |
   369: 251: +The only safe journal-clearing evidence is an authenticated remote state satisfying one of the protocol’s terminal reconciliation conditions.
   376: 258: +- the exact canonical signed request remains available for byte-for-byte replay;
   377: 259: +- a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   378: 260: +- exact predecessor state triggers replay of the identical signed request;
   379: 261: +- unrelated forks, unavailable state, and corrupt state preserve the journal and fail closed;
   385: 267: +ClearPreparedJournal(Q)
   392: 274: +## F10R-02 — Reconciliation could substitute journal authority for caller authority
   398: 476: +| A10R-06 | Current caller authority is retained independently from journal replay material. | Capability attenuation | Reconcile Control-authored journals through Read/Edit/Control links in every combination. |
   399: 477: +| A10R-07 | Server request-idempotency records are keyed by a complete canonical-command commitment. | No request confusion | Reuse one request identifier while changing operation, target, generation, body, and signature. |
   400: 478: +| A10R-08 | A monotonic external anchor exists whenever latest-state recovery is claimed. | Clean-device freshness | Replay a complete authentic historical catalog and Head to a clean profile. |
   401: 479: +| A10R-09 | All local writers use the same lock and journal protocol. | No lost local state | Run concurrent CLI/browser/device mutations with controlled interleavings. |
   408: 486: +| Commit then return `Accepted` | Authenticate and durably anchor successor; clear journal afterward. |
   409: 487: +| Commit then return `Rejected(Conflict)` | Preserve journal; next reconciliation anchors exact successor. |
   410: 488: +| Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   411: 489: +| Do not commit; return `Rejected` | Preserve journal; exact predecessor causes byte-identical replay. |
   412: 490: +| Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   413: 491: +| Return corrupt Head | Fail closed; retain journal. |
   414: 492: +| Return unavailable state | Preserve journal; do not report durable success. |
   415: 493: +| Crash after prepare before send | Replay exact request from predecessor. |
   417: 495: +| Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   418: 496: +| Open Control-authored journal through Read Link | Recover request if needed; returned handle remains Read-only. |
   420: 498: +| Browser terminates after host commit acknowledgement | Journal remains recoverable. |
   435: 1885:    101  The only safe journal-clearing evidence is an authenticated remote state satisfying one of the protocol’s terminal reconciliation conditions.
   442: 1892:    108  - the exact canonical signed request remains available for byte-for-byte replay;
   443: 1893:    109  - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   444: 1894:    110  - exact predecessor state triggers replay of the identical signed request;
   445: 1895:    111  - unrelated forks, unavailable state, and corrupt state preserve the journal and fail closed;
   451: 1901:    117  ClearPreparedJournal(Q)
   458: 1908:    124  ## F10R-02 — Reconciliation could substitute journal authority for caller authority
   464: 2049:    326  | A10R-06 | Current caller authority is retained independently from journal replay material. | Capability attenuation | Reconcile Control-authored journals through Read/Edit/Control links in every combination. |
   465: 2050:    327  | A10R-07 | Server request-idempotency records are keyed by a complete canonical-command commitment. | No request confusion | Reuse one request identifier while changing operation, target, generation, body, and signature. |
   466: 2051:    328  | A10R-08 | A monotonic external anchor exists whenever latest-state recovery is claimed. | Clean-device freshness | Replay a complete authentic historical catalog and Head to a clean profile. |
   467: 2052:    329  | A10R-09 | All local writers use the same lock and journal protocol. | No lost local state | Run concurrent CLI/browser/device mutations with controlled interleavings. |
   474: 2059:    336  | Commit then return `Accepted` | Authenticate and durably anchor successor; clear journal afterward. |
   475: 2060:    337  | Commit then return `Rejected(Conflict)` | Preserve journal; next reconciliation anchors exact successor. |
   476: 2061:    338  | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   477: 2062:    339  | Do not commit; return `Rejected` | Preserve journal; exact predecessor causes byte-identical replay. |
   478: 2063:    340  | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   479: 2064:    341  | Return corrupt Head | Fail closed; retain journal. |
   480: 2065:    342  | Return unavailable state | Preserve journal; do not report durable success. |
   481: 2066:    343  | Crash after prepare before send | Replay exact request from predecessor. |
   483: 2068:    345  | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   484: 2069:    346  | Open Control-authored journal through Read Link | Recover request if needed; returned handle remains Read-only. |
   486: 2071:    348  | Browser terminates after host commit acknowledgement | Journal remains recoverable. |
   509: 2139:     30  | F10-01 | Closed: the journal stores the complete canonical signed CAS request before send. Recovery validates its signature and all request/predecessor/successor bindings and replays those identical bytes only when the authenticated service state is the exact predecessor. Exact successor and descendant states finalize without reconstruction or replay; unavailable, malformed, corrupt, and forked states preserve the journal. |
   542: 2156:     13  | Reported mutation has a durable exact request and successor | Native and browser clients persist an encrypted `PendingMutation` containing the complete canonical signed CAS request, nonce, predecessor, and exact successor before any send. Recovery validates every binding; replays identical bytes only at the exact predecessor; finalizes an exact successor or authenticated descendant; and preserves unavailable, corrupt, or forked intents. Local anchoring is idempotent, one pending 
   543: 2157:     14  | Shelf advancement requires typed ancestry evidence | Public `record`/import is equality-only for a retained checkpoint. `AuthenticatedObservation` is opaque outside the client and carries the exact manifest map produced by authorization-chain replay; only `record_authenticated` can advance a generation. | untrusted-record rejection plus authenticated-record advancement; checkpoint-fork suite |
   552: 2166:     30  | Authorization liveness matches store admission | Authorization replay and transactional store admission share `MAX_AUTHORIZATION_PROOFS = 4096`, independently of semantic history. | exact boundary tests and v10 executable model |
   567: 2746:    101  The only safe journal-clearing evidence is an authenticated remote state satisfying one of the protocol’s terminal reconciliation conditions.
   574: 2753:    108  - the exact canonical signed request remains available for byte-for-byte replay;
   575: 2754:    109  - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   576: 2755:    110  - exact predecessor state triggers replay of the identical signed request;
   577: 2756:    111  - unrelated forks, unavailable state, and corrupt state preserve the journal and fail closed;
   584: 2763:    193  The corrected tree updates executable-model paths and labels where a v10 counterpart exists and adds a dedicated false-rejection journal model. The model explicitly distinguishes:
   588: 2767:    197  - exact predecessor replay;
   596: 2783:    228    -- remote == P --> replay exact Q
   606: 2793:    336  | Commit then return `Accepted` | Authenticate and durably anchor successor; clear journal afterward. |
   607: 2794:    337  | Commit then return `Rejected(Conflict)` | Preserve journal; next reconciliation anchors exact successor. |
   608: 2795:    338  | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   609: 2796:    339  | Do not commit; return `Rejected` | Preserve journal; exact predecessor causes byte-identical replay. |
   610: 2797:    340  | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   611: 2798:    341  | Return corrupt Head | Fail closed; retain journal. |
   612: 2799:    342  | Return unavailable state | Preserve journal; do not report durable success. |
   613: 2800:    343  | Crash after prepare before send | Replay exact request from predecessor. |
   641: 7167:     13  | Reported mutation has a durable exact request and successor | Native and browser clients persist an encrypted `PendingMutation` containing the complete canonical signed CAS request, nonce, predecessor, and exact successor before any send. Recovery validates every binding; replays identical bytes only at the exact predecessor; finalizes an exact successor or authenticated descendant; and preserves unavailable, corrupt, or forked intents. Local anchoring is idempotent, one pending 
   642: 7168:     14  | Shelf advancement requires typed ancestry evidence | Public `record`/import is equality-only for a retained checkpoint. `AuthenticatedObservation` is opaque outside the client and carries the exact manifest map produced by authorization-chain replay; only `record_authenticated` can advance a generation. | untrusted-record rejection plus authenticated-record advancement; checkpoint-fork suite |
   649: 7175:     21  | Every retained checkpoint is an exact ancestor | Open, refresh, Shelf advancement, and repair replay the authorization manifests and match exact generation, manifest digest, and policy hash. A higher alternate fork and conflicting same-generation anchors fail even if witnessed. | checkpoint-fork and dual-witness regressions; v10 model |
   663: 40: 1. write exact prepared journal;
   664: 41: 2. synchronize journal storage;
   666: 43: 4. authenticate the returned successor or exact replay result;
   668: 45: 6. mark/finalize the journal;
   669: 46: 7. remove the journal.
   674: 51: local checkpoint == journal.expected_successor
   675: 52: journal still present
   678: 55: must verify that remote state is the exact successor or an authenticated descendant and then complete cleanup. Treating that state as contradictory makes the journal itself a denial-of-service primitive.
   695: 43: 4. authenticate the returned successor or exact replay result;
   697: 45: 6. mark/finalize the journal;
   698: 46: 7. remove the journal.
   703: 51: local checkpoint == journal.expected_successor
   704: 52: journal still present
   707: 55: must verify that remote state is the exact successor or an authenticated descendant and then complete cleanup. Treating that state as contradictory makes the journal itself a denial-of-service primitive.
   720: 68: Purge and Head mutation have different state machines. Purge uses its own authorization/idempotency record and does not necessarily create a new Head. Calling Head-mutation completion after purge therefore searches for a journal that was never prepared.
   732: 101: The only safe journal-clearing evidence is an authenticated remote state satisfying one of the protocol’s terminal reconciliation conditions.
   739: 108: - the exact canonical signed request remains available for byte-for-byte replay;
   740: 109: - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   741: 110: - exact predecessor state triggers replay of the identical signed request;
   742: 111: - unrelated forks, unavailable state, and corrupt state preserve the journal and fail closed;
   748: 117: ClearPreparedJournal(Q)
   755: 124: ## F10R-02 — Reconciliation could substitute journal authority for caller authority
   761: 326: | A10R-06 | Current caller authority is retained independently from journal replay material. | Capability attenuation | Reconcile Control-authored journals through Read/Edit/Control links in every combination. |
   762: 327: | A10R-07 | Server request-idempotency records are keyed by a complete canonical-command commitment. | No request confusion | Reuse one request identifier while changing operation, target, generation, body, and signature. |
   763: 328: | A10R-08 | A monotonic external anchor exists whenever latest-state recovery is claimed. | Clean-device freshness | Replay a complete authentic historical catalog and Head to a clean profile. |
   764: 329: | A10R-09 | All local writers use the same lock and journal protocol. | No lost local state | Run concurrent CLI/browser/device mutations with controlled interleavings. |
   771: 336: | Commit then return `Accepted` | Authenticate and durably anchor successor; clear journal afterward. |
   772: 337: | Commit then return `Rejected(Conflict)` | Preserve journal; next reconciliation anchors exact successor. |
   773: 338: | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   774: 339: | Do not commit; return `Rejected` | Preserve journal; exact predecessor causes byte-identical replay. |
   775: 340: | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   776: 341: | Return corrupt Head | Fail closed; retain journal. |
   777: 342: | Return unavailable state | Preserve journal; do not report durable success. |
   778: 343: | Crash after prepare before send | Replay exact request from predecessor. |
   780: 345: | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   781: 346: | Open Control-authored journal through Read Link | Recover request if needed; returned handle remains Read-only. |
   783: 348: | Browser terminates after host commit acknowledgement | Journal remains recoverable. |
   802: 89: exact_request = b"canonical-signed-cas-request"
   831: 101: The only safe journal-clearing evidence is an authenticated remote state satisfying one of the protocol’s terminal reconciliation conditions.
   838: 108: - the exact canonical signed request remains available for byte-for-byte replay;
   839: 109: - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   840: 110: - exact predecessor state triggers replay of the identical signed request;
   841: 111: - unrelated forks, unavailable state, and corrupt state preserve the journal and fail closed;
   847: 117: ClearPreparedJournal(Q)
   854: 124: ## F10R-02 — Reconciliation could substitute journal authority for caller authority
   860: 326: | A10R-06 | Current caller authority is retained independently from journal replay material. | Capability attenuation | Reconcile Control-authored journals through Read/Edit/Control links in every combination. |
   861: 327: | A10R-07 | Server request-idempotency records are keyed by a complete canonical-command commitment. | No request confusion | Reuse one request identifier while changing operation, target, generation, body, and signature. |
   862: 328: | A10R-08 | A monotonic external anchor exists whenever latest-state recovery is claimed. | Clean-device freshness | Replay a complete authentic historical catalog and Head to a clean profile. |
   863: 329: | A10R-09 | All local writers use the same lock and journal protocol. | No lost local state | Run concurrent CLI/browser/device mutations with controlled interleavings. |
   870: 336: | Commit then return `Accepted` | Authenticate and durably anchor successor; clear journal afterward. |
   871: 337: | Commit then return `Rejected(Conflict)` | Preserve journal; next reconciliation anchors exact successor. |
   872: 338: | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   873: 339: | Do not commit; return `Rejected` | Preserve journal; exact predecessor causes byte-identical replay. |
   874: 340: | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   875: 341: | Return corrupt Head | Fail closed; retain journal. |
   876: 342: | Return unavailable state | Preserve journal; do not report durable success. |
   877: 343: | Crash after prepare before send | Replay exact request from predecessor. |
   879: 345: | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   880: 346: | Open Control-authored journal through Read Link | Recover request if needed; returned handle remains Read-only. |
   882: 348: | Browser terminates after host commit acknowledgement | Journal remains recoverable. |
   897: 101: The only safe journal-clearing evidence is an authenticated remote state satisfying one of the protocol’s terminal reconciliation conditions.
   904: 108: - the exact canonical signed request remains available for byte-for-byte replay;
   905: 109: - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   906: 110: - exact predecessor state triggers replay of the identical signed request;
   907: 111: - unrelated forks, unavailable state, and corrupt state preserve the journal and fail closed;
   913: 117: ClearPreparedJournal(Q)
   920: 124: ## F10R-02 — Reconciliation could substitute journal authority for caller authority
   926: 326: | A10R-06 | Current caller authority is retained independently from journal replay material. | Capability attenuation | Reconcile Control-authored journals through Read/Edit/Control links in every combination. |
   927: 327: | A10R-07 | Server request-idempotency records are keyed by a complete canonical-command commitment. | No request confusion | Reuse one request identifier while changing operation, target, generation, body, and signature. |
   928: 328: | A10R-08 | A monotonic external anchor exists whenever latest-state recovery is claimed. | Clean-device freshness | Replay a complete authentic historical catalog and Head to a clean profile. |
   929: 329: | A10R-09 | All local writers use the same lock and journal protocol. | No lost local state | Run concurrent CLI/browser/device mutations with controlled interleavings. |
   936: 336: | Commit then return `Accepted` | Authenticate and durably anchor successor; clear journal afterward. |
   937: 337: | Commit then return `Rejected(Conflict)` | Preserve journal; next reconciliation anchors exact successor. |
   938: 338: | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   939: 339: | Do not commit; return `Rejected` | Preserve journal; exact predecessor causes byte-identical replay. |
   940: 340: | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   941: 341: | Return corrupt Head | Fail closed; retain journal. |
   942: 342: | Return unavailable state | Preserve journal; do not report durable success. |
   943: 343: | Crash after prepare before send | Replay exact request from predecessor. |
   945: 345: | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   946: 346: | Open Control-authored journal through Read Link | Recover request if needed; returned handle remains Read-only. |
   948: 348: | Browser terminates after host commit acknowledgement | Journal remains recoverable. |
   971: 13: | Reported mutation has a durable exact request and successor | Native and browser clients persist an encrypted `PendingMutation` containing the complete canonical signed CAS request, nonce, predecessor, and exact successor before any send. Recovery validates every binding; replays identical bytes only at the exact predecessor; finalizes an exact successor or authenticated descendant; and preserves unavailable, corrupt, or forked intents. Local anchoring is idempotent, one pending Head mutat
   972: 14: | Shelf advancement requires typed ancestry evidence | Public `record`/import is equality-only for a retained checkpoint. `AuthenticatedObservation` is opaque outside the client and carries the exact manifest map produced by authorization-chain replay; only `record_authenticated` can advance a generation. | untrusted-record rejection plus authenticated-record advancement; checkpoint-fork suite |
   979: 21: | Every retained checkpoint is an exact ancestor | Open, refresh, Shelf advancement, and repair replay the authorization manifests and match exact generation, manifest digest, and policy hash. A higher alternate fork and conflicting same-generation anchors fail even if witnessed. | checkpoint-fork and dual-witness regressions; v10 model |
  1004: 30: | F10-01 | Closed: the journal stores the complete canonical signed CAS request before send. Recovery validates its signature and all request/predecessor/successor bindings and replays those identical bytes only when the authenticated service state is the exact predecessor. Exact successor and descendant states finalize without reconstruction or replay; unavailable, malformed, corrupt, and forked states preserve the journal. |
  1020: 40: 1. write exact prepared journal;
  1021: 41: 2. synchronize journal storage;
  1023: 43: 4. authenticate the returned successor or exact replay result;
  1025: 45: 6. mark/finalize the journal;
  1026: 46: 7. remove the journal.
  1031: 51: local checkpoint == journal.expected_successor
  1032: 52: journal still present
  1035: 55: must verify that remote state is the exact successor or an authenticated descendant and then complete cleanup. Treating that state as contradictory makes the journal itself a denial-of-service primitive.
  1052: 43: 4. authenticate the returned successor or exact replay result;
  1054: 45: 6. mark/finalize the journal;
  1055: 46: 7. remove the journal.
  1060: 51: local checkpoint == journal.expected_successor
  1061: 52: journal still present
  1064: 55: must verify that remote state is the exact successor or an authenticated descendant and then complete cleanup. Treating that state as contradictory makes the journal itself a denial-of-service primitive.
  1077: 68: Purge and Head mutation have different state machines. Purge uses its own authorization/idempotency record and does not necessarily create a new Head. Calling Head-mutation completion after purge therefore searches for a journal that was never prepared.
  1093: 89: exact_request = b"canonical-signed-cas-request"
```

### lock

```text
   555: 2169:     33  | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
```

### checkpoint

```text
    22: ## descendant_files
   152: 109: - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   155: 112: - user-visible success occurs only after the successor checkpoint crosses the defined local durability boundary.
   162: 119:        ∧ DurableLocalCheckpointContains(ExpectedSuccessor(Q))
   185: 338: | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   187: 340: | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   192: 345: | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   218: 332: - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   221: 335: - user-visible success occurs only after the successor checkpoint crosses the defined local durability boundary.
   228: 342:        ∧ DurableLocalCheckpointContains(ExpectedSuccessor(Q))
   251: 561: | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   253: 563: | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   258: 568: | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   284: 13: | Reported mutation has a durable exact request and successor | Native and browser clients persist an encrypted `PendingMutation` containing the complete canonical signed CAS request, nonce, predecessor, and exact successor before any send. No post-send reply—including `Accepted` or a valid rejection—clears it. An apparent acceptance is followed by an authenticated fetch from the retained predecessor. Recovery validates every binding; replays identical bytes only at the exact predecessor; fi
   287: 16: | Shelf advancement requires typed ancestry evidence | Public `record`/import is equality-only for a retained checkpoint. `AuthenticatedObservation` is opaque outside the client and carries the exact manifest map produced by authorization-chain replay; only `record_authenticated` can advance a generation. | untrusted-record rejection plus authenticated-record advancement; checkpoint-fork suite |
   291: 20: | Every Head mutation proves historical authority | A persisted `HeadAuthorization` binds exact signed predecessor/successor manifests, both full authority vectors, typed policy evidence, operation/right, authorizer, validity/revocation/ancestry, transition, and monotonic epochs. Store verification and consumption are atomic with CAS. | policy-laundering, root-substitution, expired/revoked/ancestor/stale-policy tests |
   294: 23: | Every retained checkpoint is an exact ancestor | Open, refresh, Shelf advancement, and repair replay the authorization manifests and match exact generation, manifest digest, and policy hash. A higher alternate fork and conflicting same-generation anchors fail even if witnessed. | checkpoint-fork and dual-witness regressions; v10 model |
   295: 24: | Anchored repair cannot sign below known state | `open_for_repair` validates local, trusted-device, and independently witnessed checkpoints against exact authenticated ancestry before yielding the safe repair handle. Future readers repeat that check for committed `RepairEvidence`. | withheld-newer-checkpoint and repair-fork tests |
   317: 30: | F10-01 | Closed: the journal stores the complete canonical signed CAS request before send. Recovery validates its signature and all request/predecessor/successor bindings and replays those identical bytes only when the authenticated service state is the exact predecessor. Exact successor and descendant states finalize without reconstruction or replay; unavailable, malformed, corrupt, and forked states preserve the journal. |
   318: 31: | F10-02 | Closed: successor anchoring is idempotent. An already anchored exact successor or newer proven descendant is preserved, the mutation phase can advance again safely, and an anchored-predecessor contradiction fails closed. |
   350: 50: | F10R-01 | Closed: the response-driven journal deletion API was removed. Every post-send outcome, including apparent acceptance, preserves the exact request until an authenticated follow-up observation proves the successor/descendant and durable anchoring completes. Integration tests cover false acceptance and replace a successfully committed Head CAS response with every protocol rejection code. Automatic edit/rotation retry on an ambiguous `Conflict` was removed. |
   377: 259: +- a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   380: 262: +- user-visible success occurs only after the successor checkpoint crosses the defined local durability boundary.
   387: 269: +       ∧ DurableLocalCheckpointContains(ExpectedSuccessor(Q))
   410: 488: +| Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   412: 490: +| Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   417: 495: +| Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   443: 1893:    109  - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   446: 1896:    112  - user-visible success occurs only after the successor checkpoint crosses the defined local durability boundary.
   453: 1903:    119         ∧ DurableLocalCheckpointContains(ExpectedSuccessor(Q))
   476: 2061:    338  | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   478: 2063:    340  | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   483: 2068:    345  | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   509: 2139:     30  | F10-01 | Closed: the journal stores the complete canonical signed CAS request before send. Recovery validates its signature and all request/predecessor/successor bindings and replays those identical bytes only when the authenticated service state is the exact predecessor. Exact successor and descendant states finalize without reconstruction or replay; unavailable, malformed, corrupt, and forked states preserve the journal. |
   510: 2140:     31  | F10-02 | Closed: successor anchoring is idempotent. An already anchored exact successor or newer proven descendant is preserved, the mutation phase can advance again safely, and an anchored-predecessor contradiction fails closed. |
   542: 2156:     13  | Reported mutation has a durable exact request and successor | Native and browser clients persist an encrypted `PendingMutation` containing the complete canonical signed CAS request, nonce, predecessor, and exact successor before any send. Recovery validates every binding; replays identical bytes only at the exact predecessor; finalizes an exact successor or authenticated descendant; and preserves unavailable, corrupt, or forked intents. Local anchoring is idempotent, one pending 
   543: 2157:     14  | Shelf advancement requires typed ancestry evidence | Public `record`/import is equality-only for a retained checkpoint. `AuthenticatedObservation` is opaque outside the client and carries the exact manifest map produced by authorization-chain replay; only `record_authenticated` can advance a generation. | untrusted-record rejection plus authenticated-record advancement; checkpoint-fork suite |
   553: 2167:     31  | Storage is resource-bounded | Pending permits expire; committed and pending history are separate; Drop/Grant byte/object/permit ceilings and controller reserves are transactional. Per-Grant class ceilings are signed and fair by default; nested quotas attenuate, and descendants are also charged to their top-level delegation-subtree budget. | quota, nested-budget, expiry, collector, large-history, and model tests |
   575: 2754:    109  - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   590: 2769:    199  - authenticated descendant handling;
   608: 2795:    338  | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   610: 2797:    340  | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   641: 7167:     13  | Reported mutation has a durable exact request and successor | Native and browser clients persist an encrypted `PendingMutation` containing the complete canonical signed CAS request, nonce, predecessor, and exact successor before any send. Recovery validates every binding; replays identical bytes only at the exact predecessor; finalizes an exact successor or authenticated descendant; and preserves unavailable, corrupt, or forked intents. Local anchoring is idempotent, one pending 
   642: 7168:     14  | Shelf advancement requires typed ancestry evidence | Public `record`/import is equality-only for a retained checkpoint. `AuthenticatedObservation` is opaque outside the client and carries the exact manifest map produced by authorization-chain replay; only `record_authenticated` can advance a generation. | untrusted-record rejection plus authenticated-record advancement; checkpoint-fork suite |
   646: 7172:     18  | Every Head mutation proves historical authority | A persisted `HeadAuthorization` binds exact signed predecessor/successor manifests, both full authority vectors, typed policy evidence, operation/right, authorizer, validity/revocation/ancestry, transition, and monotonic epochs. Store verification and consumption are atomic with CAS. | policy-laundering, root-substitution, expired/revoked/ancestor/stale-policy tests |
   649: 7175:     21  | Every retained checkpoint is an exact ancestor | Open, refresh, Shelf advancement, and repair replay the authorization manifests and match exact generation, manifest digest, and policy hash. A higher alternate fork and conflicting same-generation anchors fail even if witnessed. | checkpoint-fork and dual-witness regressions; v10 model |
   650: 7176:     22  | Anchored repair cannot sign below known state | `open_for_repair` validates local, trusted-device, and independently witnessed checkpoints against exact authenticated ancestry before yielding the safe repair handle. Future readers repeat that check for committed `RepairEvidence`. | withheld-newer-checkpoint and repair-fork tests |
   667: 44: 5. durably anchor the successor checkpoint;
   674: 51: local checkpoint == journal.expected_successor
   678: 55: must verify that remote state is the exact successor or an authenticated descendant and then complete cleanup. Treating that state as contradictory makes the journal itself a denial-of-service primitive.
   682: 59: A checkpoint writer must distinguish two APIs:
   685: 62: - authenticated recording, whose caller has already proven exact ancestry against the retained checkpoint.
   687: 64: The submitted implementation conflates those paths and rejects the authenticated successor. The correction admits a higher generation only through the ancestry-verified path, while preserving hard failure for same-generation manifest disagreement and unverified replacement.
   696: 44: 5. durably anchor the successor checkpoint;
   703: 51: local checkpoint == journal.expected_successor
   707: 55: must verify that remote state is the exact successor or an authenticated descendant and then complete cleanup. Treating that state as contradictory makes the journal itself a denial-of-service primitive.
   711: 59: A checkpoint writer must distinguish two APIs:
   714: 62: - authenticated recording, whose caller has already proven exact ancestry against the retained checkpoint.
   716: 64: The submitted implementation conflates those paths and rejects the authenticated successor. The correction admits a higher generation only through the ancestry-verified path, while preserving hard failure for same-generation manifest disagreement and unverified replacement.
   740: 109: - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   743: 112: - user-visible success occurs only after the successor checkpoint crosses the defined local durability boundary.
   750: 119:        ∧ DurableLocalCheckpointContains(ExpectedSuccessor(Q))
   773: 338: | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   775: 340: | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   780: 345: | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   806: 93: descendant_chain = (*CHAIN, Checkpoint(12, "A12", "P12"))
   807: 94: descendant_recovery = reconcile_mutation(descendant_chain[-1], descendant_chain, intent)
   839: 109: - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   842: 112: - user-visible success occurs only after the successor checkpoint crosses the defined local durability boundary.
   849: 119:        ∧ DurableLocalCheckpointContains(ExpectedSuccessor(Q))
   872: 338: | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   874: 340: | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   879: 345: | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   905: 109: - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   908: 112: - user-visible success occurs only after the successor checkpoint crosses the defined local durability boundary.
   915: 119:        ∧ DurableLocalCheckpointContains(ExpectedSuccessor(Q))
   938: 338: | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   940: 340: | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   945: 345: | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   971: 13: | Reported mutation has a durable exact request and successor | Native and browser clients persist an encrypted `PendingMutation` containing the complete canonical signed CAS request, nonce, predecessor, and exact successor before any send. Recovery validates every binding; replays identical bytes only at the exact predecessor; finalizes an exact successor or authenticated descendant; and preserves unavailable, corrupt, or forked intents. Local anchoring is idempotent, one pending Head mutat
   972: 14: | Shelf advancement requires typed ancestry evidence | Public `record`/import is equality-only for a retained checkpoint. `AuthenticatedObservation` is opaque outside the client and carries the exact manifest map produced by authorization-chain replay; only `record_authenticated` can advance a generation. | untrusted-record rejection plus authenticated-record advancement; checkpoint-fork suite |
   976: 18: | Every Head mutation proves historical authority | A persisted `HeadAuthorization` binds exact signed predecessor/successor manifests, both full authority vectors, typed policy evidence, operation/right, authorizer, validity/revocation/ancestry, transition, and monotonic epochs. Store verification and consumption are atomic with CAS. | policy-laundering, root-substitution, expired/revoked/ancestor/stale-policy tests |
   979: 21: | Every retained checkpoint is an exact ancestor | Open, refresh, Shelf advancement, and repair replay the authorization manifests and match exact generation, manifest digest, and policy hash. A higher alternate fork and conflicting same-generation anchors fail even if witnessed. | checkpoint-fork and dual-witness regressions; v10 model |
   980: 22: | Anchored repair cannot sign below known state | `open_for_repair` validates local, trusted-device, and independently witnessed checkpoints against exact authenticated ancestry before yielding the safe repair handle. Future readers repeat that check for committed `RepairEvidence`. | withheld-newer-checkpoint and repair-fork tests |
  1004: 30: | F10-01 | Closed: the journal stores the complete canonical signed CAS request before send. Recovery validates its signature and all request/predecessor/successor bindings and replays those identical bytes only when the authenticated service state is the exact predecessor. Exact successor and descendant states finalize without reconstruction or replay; unavailable, malformed, corrupt, and forked states preserve the journal. |
  1005: 31: | F10-02 | Closed: successor anchoring is idempotent. An already anchored exact successor or newer proven descendant is preserved, the mutation phase can advance again safely, and an anchored-predecessor contradiction fails closed. |
  1024: 44: 5. durably anchor the successor checkpoint;
  1031: 51: local checkpoint == journal.expected_successor
  1035: 55: must verify that remote state is the exact successor or an authenticated descendant and then complete cleanup. Treating that state as contradictory makes the journal itself a denial-of-service primitive.
  1039: 59: A checkpoint writer must distinguish two APIs:
  1042: 62: - authenticated recording, whose caller has already proven exact ancestry against the retained checkpoint.
  1044: 64: The submitted implementation conflates those paths and rejects the authenticated successor. The correction admits a higher generation only through the ancestry-verified path, while preserving hard failure for same-generation manifest disagreement and unverified replacement.
  1053: 44: 5. durably anchor the successor checkpoint;
  1060: 51: local checkpoint == journal.expected_successor
  1064: 55: must verify that remote state is the exact successor or an authenticated descendant and then complete cleanup. Treating that state as contradictory makes the journal itself a denial-of-service primitive.
  1068: 59: A checkpoint writer must distinguish two APIs:
  1071: 62: - authenticated recording, whose caller has already proven exact ancestry against the retained checkpoint.
  1073: 64: The submitted implementation conflates those paths and rejects the authenticated successor. The correction admits a higher generation only through the ancestry-verified path, while preserving hard failure for same-generation manifest disagreement and unverified replacement.
  1097: 93: descendant_chain = (*CHAIN, Checkpoint(12, "A12", "P12"))
  1098: 94: descendant_recovery = reconcile_mutation(descendant_chain[-1], descendant_chain, intent)
```

### batch

```text
   556: 2170:     34  | Purge cannot finalize Head state | Purge uses its own signed multi-chunk operation and never calls Head mutation completion. Pending Head intents are reconciled while opening, before purge begins. | CLI purge boundary regression; executable model |
```

### freeze

```text
   290: 19: | Repair/rotation is a linearization barrier | The Head transaction calls `quarantine_prior_lineage_permits`, releases prior reservations/accounting, and marks persisted prior-lineage children quarantined. | `repair_atomically_quarantines_every_prior_lineage_permit` |
   297: 26: | Quarantined material needs fresh import | `HeadHistoricalImport` is controller-only and creates a new parentless snapshot in the current epoch/lineage; it never revives an old permit or ciphertext. | `quarantined_history_requires_a_fresh_controller_import` |
   299: 28: | One semantic child cannot fund certificate spam | One transactional transition reservation exists per child and is released on success, cancellation, expiry, purge, quarantine, or deletion. | transition reservation and quarantine tests |
   546: 2160:     17  | Repair/rotation is a linearization barrier | The Head transaction calls `quarantine_prior_lineage_permits`, releases prior reservations/accounting, and marks persisted prior-lineage children quarantined. | `repair_atomically_quarantines_every_prior_lineage_permit` |
   555: 2169:     33  | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
   556: 2170:     34  | Purge cannot finalize Head state | Purge uses its own signed multi-chunk operation and never calls Head mutation completion. Pending Head intents are reconciled while opening, before purge begins. | CLI purge boundary regression; executable model |
   645: 7171:     17  | Repair/rotation is a linearization barrier | The Head transaction calls `quarantine_prior_lineage_permits`, releases prior reservations/accounting, and marks persisted prior-lineage children quarantined. | `repair_atomically_quarantines_every_prior_lineage_permit` |
   652: 7178:     24  | Quarantined material needs fresh import | `HeadHistoricalImport` is controller-only and creates a new parentless snapshot in the current epoch/lineage; it never revives an old permit or ciphertext. | `quarantined_history_requires_a_fresh_controller_import` |
   654: 7180:     26  | One semantic child cannot fund certificate spam | One transactional transition reservation exists per child and is released on success, cancellation, expiry, purge, quarantine, or deletion. | transition reservation and quarantine tests |
   975: 17: | Repair/rotation is a linearization barrier | The Head transaction calls `quarantine_prior_lineage_permits`, releases prior reservations/accounting, and marks persisted prior-lineage children quarantined. | `repair_atomically_quarantines_every_prior_lineage_permit` |
   982: 24: | Quarantined material needs fresh import | `HeadHistoricalImport` is controller-only and creates a new parentless snapshot in the current epoch/lineage; it never revives an old permit or ciphertext. | `quarantined_history_requires_a_fresh_controller_import` |
   984: 26: | One semantic child cannot fund certificate spam | One transactional transition reservation exists per child and is released on success, cancellation, expiry, purge, quarantine, or deletion. | transition reservation and quarantine tests |
```

## `docs/weda-postreview-grep-evidence.txt`

### journal

```text
    26: ?? docs/fubix-v10-mutation-journal-model-output.txt
    27: ?? docs/fubix-v10-mutation-journal-model.py
    59: # Journal symbols
    60: /mnt/data/weda_review_fixed/crates/fubix-web/src/engine.rs:23:    ClientError, Drop, MutationJournal, PendingMutation, RevisionView, Session, ShelfProfile,
    61: /mnt/data/weda_review_fixed/crates/fubix-web/src/engine.rs:226:    fn mutation_journal(&self) -> Result<Arc<dyn MutationJournal>, ClientError> {
    62: /mnt/data/weda_review_fixed/crates/fubix-web/src/engine.rs:227:        Ok(self.browser_mutation_journal()?)
    63: /mnt/data/weda_review_fixed/crates/fubix-web/src/engine.rs:230:    fn browser_mutation_journal(&self) -> Result<Arc<BrowserMutationJournal>, ClientError> {
    64: /mnt/data/weda_review_fixed/crates/fubix-web/src/engine.rs:236:        Ok(Arc::new(BrowserMutationJournal {
    65: /mnt/data/weda_review_fixed/crates/fubix-web/src/engine.rs:271:        let journal = self.mutation_journal()?;
    66: /mnt/data/weda_review_fixed/crates/fubix-web/src/engine.rs:304:            .then(|| self.mutation_journal())
    67: /mnt/data/weda_review_fixed/crates/fubix-web/src/engine.rs:344:        let journal = self.mutation_journal()?;
    68: /mnt/data/weda_review_fixed/crates/fubix-web/src/engine.rs:356:            drop.set_mutation_journal(journal);
    69: /mnt/data/weda_review_fixed/crates/fubix-web/src/engine.rs:386:        let journal = self.mutation_journal()?;
    70: /mnt/data/weda_review_fixed/crates/fubix-web/src/engine.rs:398:            drop.set_mutation_journal(journal);
    71: /mnt/data/weda_review_fixed/crates/fubix-web/src/engine.rs:428:        let journal = self.browser_mutation_journal()?;
    72: /mnt/data/weda_review_fixed/crates/fubix-web/src/engine.rs:695:struct BrowserMutationJournal {
    73: /mnt/data/weda_review_fixed/crates/fubix-web/src/engine.rs:702:impl MutationJournal for BrowserMutationJournal {
    74: /mnt/data/weda_review_fixed/crates/fubix-web/src/engine.rs:775:impl BrowserMutationJournal {
    75: /mnt/data/weda_review_fixed/crates/fubix-web/src/engine.rs:1037:        let journal = BrowserMutationJournal {
    76: /mnt/data/weda_review_fixed/crates/fubix-cli/src/main.rs:613:    let journal = context.mutation_journal()?;
    77: /mnt/data/weda_review_fixed/crates/fubix-cli/src/main.rs:849:    context.mutation_journal()?;
    78: /mnt/data/weda_review_fixed/crates/fubix-cli/src/main.rs:879:            Some(context.mutation_journal()?),
    80: /mnt/data/weda_review_fixed/crates/fubix-cli/src/main.rs:1274:    context.mutation_journal()?;
    81: /mnt/data/weda_review_fixed/crates/fubix-cli/src/main.rs:1314:            .then(|| context.mutation_journal())
    82: /mnt/data/weda_review_fixed/crates/fubix-cli/src/main.rs:1331:    drop.set_mutation_journal(context.mutation_journal()?);
    83: /mnt/data/weda_review_fixed/crates/fubix-cli/src/main.rs:1480:    /// mutation journal. Its service acknowledgement is its own completion
    84: /mnt/data/weda_review_fixed/crates/fubix-cli/src/app.rs:10:    ClientError, FileMutationJournal, LocalStore, MutationJournal, MutationPhase, ShelfProfile,
    85: /mnt/data/weda_review_fixed/crates/fubix-cli/src/app.rs:126:    pub(crate) fn mutation_journal(&self) -> Result<Arc<dyn MutationJournal>> {
    86: /mnt/data/weda_review_fixed/crates/fubix-cli/src/app.rs:135:        Ok(Arc::new(FileMutationJournal::new(
    88: /mnt/data/weda_review_fixed/crates/fubix-proto/src/labels.rs:206:/// Encrypted exact-successor mutation journal records.
    89: /mnt/data/weda_review_fixed/crates/fubix-client/src/drop.rs:66:use crate::mutation::{MutationJournal, MutationPhase, PendingMutation};
    90: /mnt/data/weda_review_fixed/crates/fubix-client/src/drop.rs:176:    mutation_journal: Option<Arc<dyn MutationJournal>>,
    91: /mnt/data/weda_review_fixed/crates/fubix-client/src/drop.rs:306:        journal: Arc<dyn MutationJournal>,
    92: /mnt/data/weda_review_fixed/crates/fubix-client/src/drop.rs:317:        mutation_journal: Option<Arc<dyn MutationJournal>>,
    93: /mnt/data/weda_review_fixed/crates/fubix-client/src/drop.rs:394:            mutation_journal,
    94: /mnt/data/weda_review_fixed/crates/fubix-client/src/drop.rs:495:            mutation_journal: None,
    95: /mnt/data/weda_review_fixed/crates/fubix-client/src/drop.rs:585:            mutation_journal: None,
    96: /mnt/data/weda_review_fixed/crates/fubix-client/src/drop.rs:614:        journal: Option<Arc<dyn MutationJournal>>,
    97: /mnt/data/weda_review_fixed/crates/fubix-client/src/drop.rs:635:                ClientError::LocalState("Head mutation journal has no predecessor".into())
    98: /mnt/data/weda_review_fixed/crates/fubix-client/src/drop.rs:744:    pub fn set_mutation_journal(&mut self, journal: Arc<dyn MutationJournal>) {
    99: /mnt/data/weda_review_fixed/crates/fubix-client/src/drop.rs:745:        self.mutation_journal = Some(journal);
   100: /mnt/data/weda_review_fixed/crates/fubix-client/src/drop.rs:2196:            if let Some(journal) = &self.mutation_journal {
   101: /mnt/data/weda_review_fixed/crates/fubix-client/src/drop.rs:2211:                        && let Some(journal) = &self.mutation_journal
   102: /mnt/data/weda_review_fixed/crates/fubix-client/src/drop.rs:2244:            if let Some(journal) = &self.mutation_journal {
   103: /mnt/data/weda_review_fixed/crates/fubix-client/src/session.rs:35:/// are the unit persisted by the mutation journal and replayed after a crash.
   104: /mnt/data/weda_review_fixed/crates/fubix-client/src/local.rs:42:use crate::mutation::{MutationJournal, MutationPhase, PendingMutation};
   105: /mnt/data/weda_review_fixed/crates/fubix-client/src/local.rs:176:/// Re-openable native mutation journal used by a [`crate::Drop`].
   106: /mnt/data/weda_review_fixed/crates/fubix-client/src/local.rs:181:pub struct FileMutationJournal {
   107: /mnt/data/weda_review_fixed/crates/fubix-client/src/local.rs:188:impl FileMutationJournal {
   108: /mnt/data/weda_review_fixed/crates/fubix-client/src/local.rs:209:impl MutationJournal for FileMutationJournal {
   110: /mnt/data/weda_review_fixed/crates/fubix-client/src/local.rs:245:        .map_err(|_| ClientError::LocalState("mutation journal did not decrypt".into()))?;
   111: /mnt/data/weda_review_fixed/crates/fubix-client/src/local.rs:247:        .map_err(|_| ClientError::LocalState("mutation journal is malformed".into()))
   114: /mnt/data/weda_review_fixed/crates/fubix-client/src/lib.rs:66:pub use local::{FileMutationJournal, JournalEntry, LocalStore, Phase};
   115: /mnt/data/weda_review_fixed/crates/fubix-client/src/lib.rs:67:pub use mutation::{MutationJournal, MutationPhase, PendingMutation};
   116: /mnt/data/weda_review_fixed/crates/fubix-client/src/mutation.rs:97:            ClientError::LocalState("Head mutation journal has no predecessor".into())
   117: /mnt/data/weda_review_fixed/crates/fubix-client/src/mutation.rs:157:                "mutation journal does not match its exact signed CAS request".into(),
   118: /mnt/data/weda_review_fixed/crates/fubix-client/src/mutation.rs:216:pub trait MutationJournal: core::fmt::Debug {
   119: /mnt/data/weda_review_fixed/crates/fubix-client/src/mutation.rs:257:        .map_err(|_| crate::ClientError::LocalState("mutation journal did not decrypt".into()))?;
   120: /mnt/data/weda_review_fixed/crates/fubix-client/src/mutation.rs:262:        .map_err(|_| crate::ClientError::LocalState("mutation journal is malformed".into()))?;
   121: /mnt/data/weda_review_fixed/crates/fubix-client/src/mutation.rs:265:        .map_err(|_| crate::ClientError::LocalState("mutation journal is malformed".into()))?;
   122: /mnt/data/weda_review_fixed/crates/fubix-client/tests/protocol.rs:24:use fubix_client::{ClientError, Drop, MutationJournal, PendingMutation, RepairAnchors, Session};
   123: /mnt/data/weda_review_fixed/crates/fubix-client/tests/protocol.rs:227:struct RecordingMutationJournal {
   124: /mnt/data/weda_review_fixed/crates/fubix-client/tests/protocol.rs:233:impl MutationJournal for RecordingMutationJournal {
   125: /mnt/data/weda_review_fixed/crates/fubix-client/tests/protocol.rs:1482:    let journal = Arc::new(RecordingMutationJournal::default());
   126: /mnt/data/weda_review_fixed/crates/fubix-client/tests/protocol.rs:1490:    writer.set_mutation_journal(journal.clone());
   127: /mnt/data/weda_review_fixed/crates/fubix-client/tests/protocol.rs:1570:    let journal = Arc::new(RecordingMutationJournal::default());
   128: /mnt/data/weda_review_fixed/crates/fubix-client/tests/protocol.rs:1578:    interrupted.set_mutation_journal(journal.clone());
   129: /mnt/data/weda_review_fixed/crates/fubix-client/tests/protocol.rs:1687:    let journal = Arc::new(RecordingMutationJournal::default());
   130: /mnt/data/weda_review_fixed/crates/fubix-client/tests/protocol.rs:1695:    interrupted.set_mutation_journal(journal.clone());
   131: /mnt/data/weda_review_fixed/crates/fubix-client/tests/protocol.rs:1759:    let journal = Arc::new(RecordingMutationJournal::default());
   132: /mnt/data/weda_review_fixed/crates/fubix-client/tests/protocol.rs:1767:    interrupted.set_mutation_journal(journal.clone());
   322: /mnt/data/weda_review_fixed/docs/fubix-v10-mutation-journal-model-output.txt
   323: /mnt/data/weda_review_fixed/docs/fubix-v10-mutation-journal-model.py
```

### checkpoint

```text
   317: /mnt/data/weda_review_fixed/formal/fubix-v9-executable-model.py:341:print("protocol-v9 policy, checkpoint, and proof-quota model")
   318: /mnt/data/weda_review_fixed/formal/FubixV9.tla:5:(* Protocol-v9 review model: exact mutable policies, manifest ancestry,     *)
```

## `docs/fubix-v5-history-pruning-model.py`

### freeze

```text
    17: @dataclass(frozen=True)
```

## `docs/fubix-v4-epoch-visibility-model.py`

### batch

```text
    70:     cursor = tip
    71:     while cursor is not None:
    72:         event = events[cursor]
    74:             raise Unauthorized(f"missing epoch {event.epoch} for visibility {cursor}")
    78:                 f"visibility {cursor} epoch {event.epoch} != current Head epoch {current_head_epoch}"
    80:         loaded.append(cursor)
    81:         cursor = event.parent
```

### freeze

```text
    29: @dataclass(frozen=True)
    37: @dataclass(frozen=True)
```

## `docs/fubix-v3-head-splice-model.py`

### checkpoint

```text
    64: def verify_vulnerable(bundle: Bundle, checkpoint_generation: int) -> dict:
    67:     if bundle.outer_generation <= checkpoint_generation:
    92: def verify_bound(bundle: Bundle, checkpoint_generation: int, expected_previous: bytes) -> dict:
    93:     if bundle.outer_generation <= checkpoint_generation:
   122:     accepted = verify_vulnerable(spliced, checkpoint_generation=11)
   133:     verify_bound(bound_new, checkpoint_generation=10, expected_previous=previous)
   137:         verify_bound(forged, checkpoint_generation=11, expected_previous=hashlib.sha256(bound_new.manifest).digest())
```

### freeze

```text
    26: @dataclass(frozen=True)
    31: @dataclass(frozen=True)
```

## `docs/fubix-v10-2da-excluded-artifacts.txt`

### purge

```text
  1111: docs/fubix-v10-postremediation-fixed-source-tree/docs/fubix-v9-catalog-clock-purge-model-output.txt
  1112: docs/fubix-v10-postremediation-fixed-source-tree/docs/fubix-v9-catalog-clock-purge-model.py
```

### journal

```text
   902: docs/fubix-v10-postremediation-fixed-source-tree/.github/workflows/fubix-v10-journal-model.yml
  1043: docs/fubix-v10-postremediation-fixed-source-tree/docs/fubix-v10-mutation-journal-model-output.txt
  1044: docs/fubix-v10-postremediation-fixed-source-tree/docs/fubix-v10-mutation-journal-model.py
  1163: docs/fubix-v10-postremediation-fixed-source-tree/formal/fubix_v10_false_rejection_journal_model.py
```

### checkpoint

```text
  1101: docs/fubix-v10-postremediation-fixed-source-tree/docs/fubix-v8-checkpoint-fork-model-output.txt
  1102: docs/fubix-v10-postremediation-fixed-source-tree/docs/fubix-v8-checkpoint-fork-model.py
  1115: docs/fubix-v10-postremediation-fixed-source-tree/docs/fubix-v9-checkpoint-recovery-model-output.txt
  1116: docs/fubix-v10-postremediation-fixed-source-tree/docs/fubix-v9-checkpoint-recovery-model.py
```

## `docs/fubix-v10-verification-command-output.txt`

### purge

```text
    90: ?? docs/fubix-v9-catalog-clock-purge-model-output.txt
    91: ?? docs/fubix-v9-catalog-clock-purge-model.py
   399: $ python3 ./docs/fubix-v9-catalog-clock-purge-model.py
   406: purge-history liveness model
   407: Head remains after purge: True
   408: required history remains after purge: False
   470: catalog writes prune and purged Drop remains deletable: True
  1052: purge completion
```

### delete

```text
   208: forged Delete signature valid: False
   209: forged Delete replay returned accepted: True
   307: anchor children omitted by client delete: ['attachment-a1', 'grant-envelope-g1', 'transition-t1']
   475: foreign delete after accepted nonce: rejected; victim present
```

### journal

```text
   209: forged Delete replay returned accepted: True
   427: checkpoint after replayed recovery: A5
   436: malicious service replays catalog and Head: A5
   438: clean-device recovery accepts replay: True
   518: multi-step Delegate/Revoke policy replay accepted: True
  1033: $ python3 /mnt/data/fubix-v10-mutation-journal-model.py
  1036: - anchored-journal-uncleared: already-anchored successor not recognized
```

### lock

```text
   495: cross-shard expiry: an unconfirmed physical child is durably fenced before its inventory record is retired
   498: deletion: authoritative inventory removed and fenced revisions, visibility, attachments, grants, transitions, and pending permits
```

### checkpoint

```text
    62:  M docs/fubix-v8-checkpoint-fork-model.py
    94: ?? docs/fubix-v9-checkpoint-recovery-model-output.txt
    95: ?? docs/fubix-v9-checkpoint-recovery-model.py
   373: $ python3 ./docs/fubix-v8-checkpoint-fork-model.py
   374: protocol-v8 higher-generation checkpoint bypass model
   375: local checkpoint: generation 10, manifest A10
   377: v8 checkpoint comparison accepts: True
   379: alternate chain contains checkpointed manifest: False
   382: corrected ancestry-aware verifier accepts: False
   422: $ python3 ./docs/fubix-v9-checkpoint-recovery-model.py
   424: persisted Shelf checkpoint: A10
   426: successful mutation omitted from accepted ancestry: True
   427: checkpoint after replayed recovery: A5
   440: required external monotonic evidence: witness/latest-root, replica quorum, or offline checkpoint
   515: protocol-v9 policy, checkpoint, and proof-quota model
   522: all exact local/device/witness checkpoints accepted on their branch: True
   524: dual-branch witness cannot override ancestry: True
  1042: - authenticated-descendant: authenticated-descendant
  1049: - fixed record accepted after ancestry verification: True
```

### freeze

```text
   493: repair: controller snapshot quarantines prior history and resets the verification floor
```

## `docs/FUBIX-v9-SECURITY-DISPOSITION.md`

### journal

```text
    11: | F8-01 — historical policy laundering/root substitution | Resolved by exact predecessor and successor authority vectors, typed Grant/revocation evidence, canonical root/tree validation, and one shared protocol predicate used by store and client proof replay. | `HeadAuthorization`, `PolicyTransitionEvidence`, `policy_transition_valid`; policy-laundering regressions |
    13: | F8-03 — authorization-chain liveness mismatch | Resolved with the separate 4096-proof constant enforced by store admission and client replay. The per-Grant object limit is also 4096. | `MAX_AUTHORIZATION_PROOFS`, authorization child budget, boundary regressions |
```

### checkpoint

```text
    12: | F8-02 — higher-generation checkpoint fork | Resolved by exact generation/manifest/policy matching in the authenticated authorization ancestry for open, refresh, Shelf advancement, anchored repair, and later repair readers. Witness observations cannot override ancestry. | `authenticate_authorization_chain`, `observe_authenticated`, repair-evidence ancestry checks; fork regressions |
    14: | F8-04 — formal models overstate or omit implementation behavior | Replaced with v9 models for exact mutable policies, explicit fork graphs/checkpoints/witnesses, proof quotas, malicious selection, and stepwise non-root authorization evidence. | v9 Python, TLA+, and ProVerif sources and checked outputs |
```

## `docs/fubix-v5-authority-divergence-model.py`

### freeze

```text
    13: @dataclass(frozen=True)
    18: @dataclass(frozen=True)
```

## `docs/PROTOCOL-v9.md`

### journal

```text
    30: require byte-for-byte equal authority vectors. Clean replay carries the exact
    41: Open, refresh, Shelf advancement, and anchored repair replay the authorization
    57: Authorization replay uses `MAX_AUTHORIZATION_PROOFS = 4096`. The store checks
```

### checkpoint

```text
    34: ## Checkpoint ancestry and repair
    36: A checkpoint commits to an exact generation, signed manifest digest,
    39: is not ancestry evidence.
    42: chain and require every retained local, device, and witnessed checkpoint to
    47: manifest ancestry.
    49: `RepairEvidence` checkpoints are checked before signing and again by future
    50: readers against the authenticated authorization-manifest map. If ancestry
    81: policy/root replacement, explicit manifest forks, exact checkpoints, a witness
```

## `docs/fubix-v5-executable-model-output.txt`

### delete

```text
     2: foreign delete after accepted nonce: rejected; victim present
```

## `docs/fubix-v5-security-review.md`

### purge

```text
     7: Protocol v5 is materially stronger than v4 and implements most of the previous remediation faithfully. In particular, the nonce-confusion deletion primitive from v4 is no longer present in the reviewed control flow. Idempotency is now typed by phase, bound to a complete canonical command commitment, scoped to the relevant shard, and backed by durable child/purge authorization records. Epoch cutovers, visibility attribution, current-Head expiry checks, recovery-share identifiers, and release tool
    44: | Formal model omissions | **Improved but not closed** | Nonce, purge, cutover, visibility attribution, revocation, and rollback are modeled; arbitrary authorized selection transitions are absent. |
   465: 3. **Typed command idempotency.** Create, child authorization, child persistence, CAS, and purge authorization have separate domains.
   466: 4. **Complete command commitments.** Locator, payload, authority replacement, signed request, child anchor, purge targets, batch index, and finalizer are covered.
   467: 5. **Durable child and purge records.** A cached acceptance is not reinterpreted without reloading exact durable authorization state.
   507: - source-level tracing of idempotency, child authorization, Head transitions, purge/delete, cutover, visibility, Grants, recovery, release verification, and keyfile handling;
```

### delete

```text
   507: - source-level tracing of idempotency, child authorization, Head transitions, purge/delete, cutover, visibility, Grants, recovery, release verification, and keyfile handling;
```

### journal

```text
    39: | Nonce-only idempotency outcome confusion | **Closed** | Typed namespaces and complete command commitments prevent changed-command replay; durable records are reloaded before execution. |
```

### checkpoint

```text
   100:    - Local generation checkpoints and witnesses see a newer signed manifest, not a rollback.
   340: - require an authenticated compaction/checkpoint transition before the bound; or
   395: - assert reachability and ancestry invariants;
   571: | False-positive check | F5-01 survives aggregate-manifest, AEAD, signature, CAS, local-checkpoint, and witness analysis because each authenticates the invalid forward state rather than its DAG relation. |
```

### batch

```text
   466: 4. **Complete command commitments.** Locator, payload, authority replacement, signed request, child anchor, purge targets, batch index, and finalizer are covered.
```

### freeze

```text
   600: **Development disposition: retain the architecture, freeze protocol v5, and design an incompatible protocol v6 around authenticated child-to-Head transition permits and an immutable selection-transition ledger.**
```

## `docs/fubix-v10-postremediation-fixed-repo-tree.txt`

### purge

```text
   191: docs/fubix-v9-catalog-clock-purge-model-output.txt
   192: docs/fubix-v9-catalog-clock-purge-model.py
```

### journal

```text
     2: .github/workflows/fubix-v10-journal-model.yml
   123: docs/fubix-v10-mutation-journal-model-output.txt
   124: docs/fubix-v10-mutation-journal-model.py
   242: formal/fubix_v10_false_rejection_journal_model.py
```

### checkpoint

```text
   181: docs/fubix-v8-checkpoint-fork-model-output.txt
   182: docs/fubix-v8-checkpoint-fork-model.py
   195: docs/fubix-v9-checkpoint-recovery-model-output.txt
   196: docs/fubix-v9-checkpoint-recovery-model.py
```

## `docs/fubix-v9-checkpoint-recovery-model.py`

### journal

```text
    39:     replayed_chain = chain[:10]  # malicious service rolls the Head back to A10
    40:     accepted = v9_open(a10, replayed_chain, disk)
    42:     print("successful mutation omitted from accepted ancestry:", a11 not in replayed_chain)
    49:     print("checkpoint after replayed recovery:", disk.checkpoint.manifest)
    57:     print("corrected rollback accepted:", v9_open(a10, replayed_chain, corrected))
```

### checkpoint

```text
     2: """Executable abstract model of v9 checkpoint persistence and catalog recovery rollback."""
     6: class Checkpoint:
    13:     checkpoint: Checkpoint | None
    16: def is_ancestor(anchor: Checkpoint, chain: list[Checkpoint]) -> bool:
    20: def v9_open(served: Checkpoint, served_chain: list[Checkpoint], persisted: Shelf) -> bool:
    21:     """Models open_checked: exact ancestry is enforced only for the persisted anchor."""
    22:     anchor = persisted.checkpoint
    29:     chain = [Checkpoint(i, f"A{i}", "P0") for i in range(1, 12)]
    33:     # edit/rotate/revoke/expiry do not persist the successor checkpoint.
    37:     print("persisted Shelf checkpoint:", disk.checkpoint.manifest)
    42:     print("successful mutation omitted from accepted ancestry:", a11 not in replayed_chain)
    49:     print("checkpoint after replayed recovery:", disk.checkpoint.manifest)
    55:     # exact ancestry has been verified against all retained anchors.
    59:     merge_allowed = recovered_candidate.generation >= corrected.checkpoint.generation and is_ancestor(
    60:         corrected.checkpoint, old_chain
```

### freeze

```text
     5: @dataclass(frozen=True)
```

## `docs/FUBIX-v5-SECURITY-DISPOSITION.md`

### purge

```text
     9: | F4-01 nonce-only Outcome confusion | Implemented | Typed namespaces, full canonical command commitments, shard-local claims, exact durable replay, trusted purge execution records, changed-field and cross-tenant/shard exploit tests. |
    14: | F4-06 incomplete formal models | Implemented locally; independent/ProVerif runs pending | New executable, TLA+, and ProVerif v5 models cover nonce, purge, cutover, visibility, revocation, and malicious serving. Python is compared in CI; the checksum-pinned bounded TLC config completed 1,324,934 generated/92,490 distinct states with no violation. ProVerif and independent runs remain pending. |
```

### journal

```text
     9: | F4-01 nonce-only Outcome confusion | Implemented | Typed namespaces, full canonical command commitments, shard-local claims, exact durable replay, trusted purge execution records, changed-field and cross-tenant/shard exploit tests. |
    11: | F4-03 historical epoch/visibility bricking | Implemented | Revision history floor, per-object epoch verification, visibility floor/baseline, and full-root replay across the old chain. |
```

## `docs/fubix-v10-false-rejection-journal-checked-output.txt`

### journal

```text
     3: vulnerable journal retained: False
     6: fixed journal retained after rejection: True
    10: false acceptance remains exactly replayable: True
    11: all post-send replies retain prepared journal: True
    12: predecessor recovery replays exact bytes: True
    13: proved descendant finalizes without replay: True
    14: fork, unavailable, and corrupt preserve journal: True
```

### checkpoint

```text
    13: proved descendant finalizes without replay: True
```

## `docs/fubix-v8-tla-model-output.txt`

### checkpoint

```text
    11: - RepairUsesHighestCheckpoint
```

## `docs/asd13-v5-static-evidence.md`

### purge

```text
  1538:     87 |                     nonceClaims, changedRejected, purgeAuthorizations,
  1546:     95 |                     changedRejected, purgeAuthorizations, deletions,
  1568:    117 |                     changedRejected, purgeAuthorizations, deletions,
  1599:    148 |                     changedRejected, purgeAuthorizations, deletions,
  1910:     64 |     PURGE = 9, "purge";
  1946:    100 |             | Self::PURGE.0
  1963:    103 |     Purge = 3,
  2006:    146 |             Self::Purge => Rights::PURGE,
  2027:    167 |             3 => Some(Self::Purge),
  2046:    186 |             Self::Purge => "purge",
```

### delete

```text
    40: foreign delete after accepted nonce: rejected; victim present
  1801:    141 |     mode="w", encoding="ascii", dir=state_path.parent, delete=False
  1911:     65 |     /// Delete the entire Drop from the active service.
  1912:     66 |     DELETE = 10, "delete";
  1926:     80 |     /// Deliberately excludes `DELEGATE`, `REVOKE`, `ROTATE`, `DELETE` and
  1947:    101 |             | Self::DELETE.0
  1965:    105 |     Delete = 4,
  2007:    147 |             Self::Delete => Rights::DELETE,
  2028:    168 |             4 => Some(Self::Delete),
  2047:    187 |             Self::Delete => "delete",
```

### journal

```text
   241:    125 |     /// Opaque Drop scope, preventing cross-Drop replay of an attributed body.
   755:   1277 |         // The visibility chain, newest first, then replayed forwards.
  1319:    217 |     /// Single-use nonce, providing replay detection and idempotency.
```

### checkpoint

```text
   174:     58 | /// checkpoints cost `O(m0 + sum of patches + checkpoints)`. Checkpoints are
   356:    458 |                 if self.patch_chain_length(parents[0]) < self.options.checkpoint_interval =>
  1254:    259 |     /// ancestry anchor in every later manifest.
  1539:     88 |                     deletions, localCheckpoint, servedGeneration,
  1547:     96 |                     localCheckpoint, servedGeneration, rollbackDetected>>
  1569:    118 |                     localCheckpoint, servedGeneration, rollbackDetected>>
  1600:    149 |                     localCheckpoint, servedGeneration, rollbackDetected>>
```

### batch

```text
   757:   1279 |         let mut cursor = self.head.visibility_tip;
   760:   1282 |         while cursor.is_some() && (traverse_visibility_to_root || cursor != scoped_stop) {
   761:   1283 |             let hash = cursor.ok_or(ClientError::Tampered)?;
   804:   1326 |             cursor = event.body.parent;
   807:   1329 |         if !traverse_visibility_to_root && cursor != visibility_floor {
```

## `docs/fubix-v7-epoch-substitution-model.py`

### freeze

```text
    21: @dataclass(frozen=True)
    33: @dataclass(frozen=True)
    48: @dataclass(frozen=True)
```

## `docs/fubix-v3-security-review.md`

### purge

```text
    18: - purge no longer relies solely on stale ACLs copied onto historical child objects;
    58: - purge/delete authorization;
   127: | Purge authorized using stale historical child ACL | Purge is re-anchored to current authority | **Closed for the former path** |
   135: F3-02 is not the stale-ACL purge bug. It occurs at immutable-object creation: a content/membership anchor is being treated as sufficient write authorization, although the material is available to a read-only holder.
   338: - an `APPEND` Grant cannot create policy, grant, expiry, visibility, purge, or control objects unless those rights are independently present;
   466: - best-effort purge with an explicit statement that shortening does not affect pre-existing child availability.
   755: - Purge authorization is connected to current control state rather than only historical child ACLs.
```

### delete

```text
    57: - expiry and tombstone behavior;
    58: - purge/delete authorization;
   103: | Database attacker | Obtains all stored ciphertexts, object metadata, authorization public keys, and tombstones |
   112: - permanent availability against a server that deletes or withholds all data;
   450: This is distinct from the unavoidable fact that a recipient may have retained plaintext. The server itself remains willing to deliver a previously unfetched or deleted-local-copy ciphertext after the configured Drop expiry.
   703: - tombstone lifetime;
```

### journal

```text
   341: - replaying the same request nonce is idempotent or rejected;
   355: - Revoke the Grant and replay a previously unused create request; it fails.
   416: - admission-token replay protection;
   427: - Replay one valid challenge solution; second use must fail or be idempotent according to policy.
   737: - replay nonce.
   838: - [ ] Admission replay behavior is defined and tested.
```

### checkpoint

```text
    17: - the local rollback checkpoint is checked before replacement;
    53: - Head-cell creation, retrieval, comparison, and checkpointing;
   105: | Local-state-loss user | Recovers from the Recovery Key with no trusted current checkpoint except independently retained witness material |
   126: | New checkpoint recorded before old checkpoint verified | Previous checkpoint is verified first | **Closed** |
   198: Every selected cell is genuine. The outer generation is fresher than the client’s local checkpoint. If the client validates only cell authenticity plus monotonic outer generation, it accepts a state that never existed.
   254: 7. Make the local checkpoint store the manifest commitment and witness root, not only an outer generation.
   271: - Lose all local state but retain a pinned witness checkpoint; the old or mixed state must fail.
   682: - Distinguish UI states precisely: `local checkpoint`, `application witness`, `independent witness 1/2`, `quorum witnessed`.
   753: - Local checkpoint ordering is fail-safe relative to the v2 implementation.
   856: - [ ] Local checkpoint stores manifest commitment, not only generation.
   882: | A3-08 | The client may lose local state | F3-01, F3-07 | Recover with only Recovery Key plus separately retained witness checkpoint |
```

### freeze

```text
   739: Model this state machine in TLA+ and the authorization/capability flows in Tamarin or ProVerif before another protocol version is frozen.
```

## `docs/fubix-v10-fixed-repo-tree.txt`

### purge

```text
   176: docs/fubix-v9-catalog-clock-purge-model-output.txt
   177: docs/fubix-v9-catalog-clock-purge-model.py
```

### checkpoint

```text
   166: docs/fubix-v8-checkpoint-fork-model-output.txt
   167: docs/fubix-v8-checkpoint-fork-model.py
   180: docs/fubix-v9-checkpoint-recovery-model-output.txt
   181: docs/fubix-v9-checkpoint-recovery-model.py
```

## `docs/fubix-v10-2da-modified-paths.txt`

### delete

```text
     5: added	docs/security-review/reference/delete_reconciliation.rs
     9: added	formal/executable/protocol_v10_delete_journal_model.py
```

### journal

```text
     7: added	docs/security-review/reference/prepared_mutation_reconciliation.rs
     9: added	formal/executable/protocol_v10_delete_journal_model.py
```

### lock

```text
     6: added	docs/security-review/reference/fenced_local_transaction.rs
```

### checkpoint

```text
    10: added	formal/executable/protocol_v10_descendant_anchor.py
```

## `docs/fubix-v10-2da-build-metadata.json`

### delete

```text
    49:       "path": "docs/security-review/reference/delete_reconciliation.rs",
    89:       "path": "formal/executable/protocol_v10_delete_journal_model.py",
```

### journal

```text
    69:       "path": "docs/security-review/reference/prepared_mutation_reconciliation.rs",
    89:       "path": "formal/executable/protocol_v10_delete_journal_model.py",
```

### lock

```text
    59:       "path": "docs/security-review/reference/fenced_local_transaction.rs",
```

### checkpoint

```text
    99:       "path": "formal/executable/protocol_v10_descendant_anchor.py",
```

## `docs/PROTOCOL-v5.md`

### purge

```text
    27: authority replacement, signed request and signature, child anchor, purge target
    43: persistence, compare-and-swap, and purge authorization have distinct phase
   101: ## 6. Durable purge and delete
   103: Purge authorization records the exact operation, anchor, expected generation
   104: and manifest, purge manifest, batch index/finalizer, target list, request
   113: chunk accounting, and anchor equality are mandatory. Delete and purge still
```

### delete

```text
   101: ## 6. Durable purge and delete
   106: only this reloaded record for cross-shard removal. A Delete finalizer reloads the
   113: chunk accounting, and anchor equality are mandatory. Delete and purge still
   179: - `formal/fubix-v5-auth.pv` states exact-replay, delete-authorization, cutover,
```

### journal

```text
    39: An unexpired equal claim may replay only the exact phase outcome. Any changed
    98: visibility floor. A full-root reader replays the complete chain using each
    99: event's own key and verifies that replay at the floor equals the cutover state.
   179: - `formal/fubix-v5-auth.pv` states exact-replay, delete-authorization, cutover,
```

### checkpoint

```text
   155: The UI distinguishes no witness, a local checkpoint, an application-operated
```

### batch

```text
    28: list and manifest, batch index, and finalizer bit. Only the server receipt clock
   104: and manifest, purge manifest, batch index/finalizer, target list, request
   111: One chunk contains at most 256 targets; one operation contains at most 256
   112: chunks and 65,536 total targets. Canonical ordering, full-set hashing, completed
   113: chunk accounting, and anchor equality are mandatory. Delete and purge still
```

## `docs/fubix-v10-false-rejection-journal-model.py`

### journal

```text
     2: """Executable abstract model for post-commit false rejection and journal durability."""
    36:     journal: Request | None
    39:         assert self.journal is not None
    40:         reply = server.cas(self.journal)
    42:             self.journal = None  # invalid: unauthenticated negative evidence
    46:         assert self.journal is not None
    47:         reply = server.cas(self.journal)
    48:         # A service reply never clears the journal. Only authenticated remote state does.
    52:         assert self.journal is not None
    53:         if server.head == self.journal.successor:
    54:             self.checkpoint = self.journal.successor
    55:             self.journal = None
    57:         if server.head == self.journal.predecessor:
    58:             reply = server.cas(self.journal)  # exact signed bytes, byte-for-byte replay
    59:             if server.head == self.journal.successor:
    60:                 self.checkpoint = self.journal.successor
    61:                 self.journal = None
    62:                 return "replayed-and-anchored"
    70: req = Request(pred, succ, b"canonical-signed-CAS-request")
    77: print("vulnerable journal retained:", v_client.journal is not None)
    84: print("fixed journal retained after rejection:", f_client.journal is not None)
    88: journal_authority = "control"
    90: vulnerable_returned_authority = journal_authority
```

### checkpoint

```text
    35:     checkpoint: bytes
    54:             self.checkpoint = self.journal.successor
    60:                 self.checkpoint = self.journal.successor
    64:         return "fork-or-descendant-requires-proof"
    78: print("successor recoverably anchored:", v_client.checkpoint == succ)
    86: print("fixed successor anchored:", f_client.checkpoint == succ)
```

### freeze

```text
    11: @dataclass(frozen=True)
```

## `docs/xyy-v6-static-evidence.md`

### purge

```text
  1894: ## 11. Source evidence: F6-08 incomplete purge/delete enumeration
  1919: `purge_history` and `delete` use that incomplete list.
  1925:   1199      pub async fn purge_history(&mut self) -> Result<()> {
  1926:   1200          self.capability.require(Rights::PURGE)?;
  1932:   1206              .purge(
  1933:   1207                  Operation::Purge,
  1958:   1232              .purge(
  1982:    297      /// Purges or deletes objects.
  1989:    304      pub async fn purge(&self, command: PurgeCommand) -> Result<Outcome> {
  1994:    309          let authorization = primary.authorize_purge(command).await?;
  2000:    315              context: "accepted purge without durable execution state",
  2013:    328              Burial::Purged
  2020:    335                  .purge_targets(execution.anchor, targets, execution.authorized_at, cause)
  2024:    339                      "purge manifest contains a target not bound to its control anchor".into(),
  2029:    344          if !execution.finalize && !primary.complete_purge_batch(execution.clone()).await? {
  2031:    346                  "purge chunk could not be recorded as complete".into(),
  2043:    358          if execution.finalize && !primary.finish_purge(execution).await? {
  2045:    360                  "purge finalizer lost its durable authorization".into(),
  2060:   2118  pub(crate) fn purge_targets(
  2089:   2147  pub(crate) fn finalize_delete(txn: &WriteTransaction, execution: &PurgeExecution) -> Result<bool> {
  2090:   2148      let authorization = load_purge_record(
```

### delete

```text
   102: anchor children omitted by client delete: ['attachment-a1', 'grant-envelope-g1', 'transition-t1']
  1894: ## 11. Source evidence: F6-08 incomplete purge/delete enumeration
  1919: `purge_history` and `delete` use that incomplete list.
  1949:   1223      /// Deletes the Drop and every reachable object from active service.
  1951:   1225      /// A tombstone keeps the locator unusable until the original 180-day boundary
  1954:   1228      pub async fn delete(&mut self) -> Result<()> {
  1955:   1229          self.capability.require(Rights::DELETE)?;
  1959:   1233                  Operation::Delete,
  1982:    297      /// Purges or deletes objects.
  1988:    303      /// is never reported as complete, and tombstones make retries idempotent.
  2010:    325          let cause = if execution.operation == fubix_proto::wire::Operation::Delete {
  2011:    326              Burial::Deleted
  2036:    351              && execution.operation == fubix_proto::wire::Operation::Delete
  2037:    352              && !primary.finalize_delete(execution.clone()).await?
  2040:    355                  "delete anchor changed before manifest finalization".into(),
  2058:   2116  /// registered under the authorized Head anchor. Tombstones retain that binding,
  2079:   2137              decode::<Tombstone>(stored.value(), "tombstone")
  2080:   2138                  .is_ok_and(|tombstone| tombstone.control_anchor == Some(anchor))
  2087:   2145  /// Removes a Delete operation's Head only if it is still the generation that
  2089:   2147  pub(crate) fn finalize_delete(txn: &WriteTransaction, execution: &PurgeExecution) -> Result<bool> {
  2096:   2154      if execution.operation != Operation::Delete
  2109:   2167          let tombstone: Tombstone = decode(stored.value(), "tombstone")?;
  2110:   2168          return Ok(tombstone.cause == Burial::Deleted);
  2129:   2187          Burial::Deleted,
```

### journal

```text
  1312:    125      /// Opaque Drop scope, preventing cross-Drop replay of an attributed body.
  1395:    135      /// Opaque Drop scope, preventing cross-Drop event replay.
```

### checkpoint

```text
  2515: - Revoked/expired ancestor Grants disable the complete descendant subtree.
```

### batch

```text
   511:   1665          let Some(mut cursor) = self.head.transition else {
   528:   1682              if !seen.insert(cursor.commitment) || seen.len() > MAX_TRAVERSAL {
   533:   1687                  .fetch(cursor.locator)
   538:   1692                  cursor.locator,
   540:   1694                  cursor,
   598:   1752                  Some(previous) => cursor = previous,
  2029:    344          if !execution.finalize && !primary.complete_purge_batch(execution.clone()).await? {
  2031:    346                  "purge chunk could not be recorded as complete".into(),
  2057:   2115  /// Removes an already-authorized chunk, accepting only objects cryptographically
  2094:   2152          execution.batch_index,
```

### freeze

```text
  2150:     21  @dataclass(frozen=True)
  2160:     31  @dataclass(frozen=True)
```

## `docs/IMPLEMENTATION.md`

### purge

```text
    31: | One semantic child cannot fund certificate spam | One transactional transition reservation exists per child and is released on success, cancellation, expiry, purge, quarantine, or deletion. | transition reservation and quarantine tests |
    39: | Purge cannot finalize Head state | Purge uses the same typed exact-request/terminal-receipt journal as Delete, but never calls Head mutation completion or buries the live Head. Pending Head intents are reconciled while opening, before purge begins. | CLI purge boundary, multi-batch manifest, exact-replay, and executable-model regressions |
```

### delete

```text
    38: | Whole-Drop deletion is inventory-driven and exactly recoverable | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. A typed encrypted journal retains every canonical signed request. The store commits a request-bound terminal receipt with the Head tombstone, retains exact replay state through `absolute_max_expiry`, and the client persists the receipt-bearing Shelf befo
    39: | Purge cannot finalize Head state | Purge uses the same typed exact-request/terminal-receipt journal as Delete, but never calls Head mutation completion or buries the live Head. Pending Head intents are reconciled while opening, before purge begins. | CLI purge boundary, multi-batch manifest, exact-replay, and executable-model regressions |
    56: - Delete's request-bound terminal receipt proves that the honest active store
    57:   committed its terminal record and Head tombstone. It is not a server-signed
    64:   delete-journal, and browser-durability models are checked in verification.
```

### journal

```text
    15: | Reported mutation has a durable exact request and successor | Native and browser clients persist an encrypted `PendingMutation` containing the complete canonical signed CAS request, nonce, predecessor, and exact successor before any send. No post-send reply—including `Accepted` or a valid rejection—clears it. An apparent acceptance is followed by an authenticated fetch from the retained predecessor. Recovery validates every binding; replays identical bytes only at the exact predecessor; and du
    16: | Recovery never substitutes authority | The journal capability validates and replays its immutable signed request; the caller capability independently opens, refreshes, and remains on the returned `Drop`. | Control journal replayed through a Read link, followed by exact capability equality assertion |
    18: | Native Shelf writes are command-wide fenced transactions | A filesystem writer lock is held from the command's first local read through preparation, transmission, authentication, anchoring, publication, and final journal write. Every Shelf save compares and increments a monotonic redb revision in the same transaction and rejects checkpoint regression or equal-generation forks. | shared-handle lease and stale read-modify-write regression tests |
    19: | Shelf advancement requires typed ancestry evidence | Public `record`/import is equality-only for a retained checkpoint. `AuthenticatedObservation` is opaque outside the client and carries the exact manifest map produced by authorization-chain replay; only `record_authenticated` can advance a generation. | untrusted-record rejection plus authenticated-record advancement; checkpoint-fork suite |
    26: | Every retained checkpoint is an exact ancestor | Open, refresh, Shelf advancement, and repair replay the authorization manifests and match exact generation, manifest digest, and policy hash. A higher alternate fork and conflicting same-generation anchors fail even if witnessed. | checkpoint-fork and dual-witness regressions; v10 model |
    35: | Authorization liveness matches store admission | Authorization replay and transactional store admission share `MAX_AUTHORIZATION_PROOFS = 4096`, independently of semantic history. | exact boundary tests and v10 executable model |
    38: | Whole-Drop deletion is inventory-driven and exactly recoverable | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. A typed encrypted journal retains every canonical signed request. The store commits a request-bound terminal receipt with the Head tombstone, retains exact replay state through `absolute_max_expiry`, and the client persists the receipt-bearing Shelf befo
    39: | Purge cannot finalize Head state | Purge uses the same typed exact-request/terminal-receipt journal as Delete, but never calls Head mutation completion or buries the live Head. Pending Head intents are reconciled while opening, before purge begins. | CLI purge boundary, multi-batch manifest, exact-replay, and executable-model regressions |
    64:   delete-journal, and browser-durability models are checked in verification.
```

### lock

```text
    17: | Browser acknowledgements cross a fenced transaction boundary | One `fubix.writer.v10` Web Lock spans the complete operation where available. Every browser uses the authoritative `fubix.writer-fence.v10` IndexedDB record: acquisition increments its revision, heartbeats renew a bounded lease, and every store/remove checks the owner and revision in the same strict-durability transaction. Malformed fence records fail closed. WASM stages pending/Shelf state, awaits the host's transaction `complete`
    18: | Native Shelf writes are command-wide fenced transactions | A filesystem writer lock is held from the command's first local read through preparation, transmission, authentication, anchoring, publication, and final journal write. Every Shelf save compares and increments a monotonic redb revision in the same transaction and rejects checkpoint regression or equal-generation forks. | shared-handle lease and stale read-modify-write regression tests |
    38: | Whole-Drop deletion is inventory-driven and exactly recoverable | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. A typed encrypted journal retains every canonical signed request. The store commits a request-bound terminal receipt with the Head tombstone, retains exact replay state through `absolute_max_expiry`, and the client persists the receipt-bearing Shelf befo
```

### checkpoint

```text
    15: | Reported mutation has a durable exact request and successor | Native and browser clients persist an encrypted `PendingMutation` containing the complete canonical signed CAS request, nonce, predecessor, and exact successor before any send. No post-send reply—including `Accepted` or a valid rejection—clears it. An apparent acceptance is followed by an authenticated fetch from the retained predecessor. Recovery validates every binding; replays identical bytes only at the exact predecessor; and du
    18: | Native Shelf writes are command-wide fenced transactions | A filesystem writer lock is held from the command's first local read through preparation, transmission, authentication, anchoring, publication, and final journal write. Every Shelf save compares and increments a monotonic redb revision in the same transaction and rejects checkpoint regression or equal-generation forks. | shared-handle lease and stale read-modify-write regression tests |
    19: | Shelf advancement requires typed ancestry evidence | Public `record`/import is equality-only for a retained checkpoint. `AuthenticatedObservation` is opaque outside the client and carries the exact manifest map produced by authorization-chain replay; only `record_authenticated` can advance a generation. | untrusted-record rejection plus authenticated-record advancement; checkpoint-fork suite |
    23: | Every Head mutation proves historical authority | A persisted `HeadAuthorization` binds exact signed predecessor/successor manifests, both full authority vectors, typed policy evidence, operation/right, authorizer, validity/revocation/ancestry, transition, and monotonic epochs. Store verification and consumption are atomic with CAS. | policy-laundering, root-substitution, expired/revoked/ancestor/stale-policy tests |
    26: | Every retained checkpoint is an exact ancestor | Open, refresh, Shelf advancement, and repair replay the authorization manifests and match exact generation, manifest digest, and policy hash. A higher alternate fork and conflicting same-generation anchors fail even if witnessed. | checkpoint-fork and dual-witness regressions; v10 model |
    27: | Anchored repair cannot sign below known state | `open_for_repair` validates local, trusted-device, and independently witnessed checkpoints against exact authenticated ancestry before yielding the safe repair handle. Future readers repeat that check for committed `RepairEvidence`. | withheld-newer-checkpoint and repair-fork tests |
    36: | Storage is resource-bounded | Pending permits expire; committed and pending history are separate; Drop/Grant byte/object/permit ceilings and controller reserves are transactional. Per-Grant class ceilings are signed and fair by default; nested quotas attenuate, and descendants are also charged to their top-level delegation-subtree budget. | quota, nested-budget, expiry, collector, large-history, and model tests |
    52:   signed forks require independent checkpoints or witnesses to distinguish.
    63: - The executable v10, false-rejection, descendant-anchor, local-writer,
```

### batch

```text
    39: | Purge cannot finalize Head state | Purge uses the same typed exact-request/terminal-receipt journal as Delete, but never calls Head mutation completion or buries the live Head. Pending Head intents are reconciled while opening, before purge begins. | CLI purge boundary, multi-batch manifest, exact-replay, and executable-model regressions |
```

### freeze

```text
    17: | Browser acknowledgements cross a fenced transaction boundary | One `fubix.writer.v10` Web Lock spans the complete operation where available. Every browser uses the authoritative `fubix.writer-fence.v10` IndexedDB record: acquisition increments its revision, heartbeats renew a bounded lease, and every store/remove checks the owner and revision in the same strict-durability transaction. Malformed fence records fail closed. WASM stages pending/Shelf state, awaits the host's transaction `complete`
    22: | Repair/rotation is a linearization barrier | The Head transaction calls `quarantine_prior_lineage_permits`, releases prior reservations/accounting, and marks persisted prior-lineage children quarantined. | `repair_atomically_quarantines_every_prior_lineage_permit` |
    29: | Quarantined material needs fresh import | `HeadHistoricalImport` is controller-only and creates a new parentless snapshot in the current epoch/lineage; it never revives an old permit or ciphertext. | `quarantined_history_requires_a_fresh_controller_import` |
    31: | One semantic child cannot fund certificate spam | One transactional transition reservation exists per child and is released on success, cancellation, expiry, purge, quarantine, or deletion. | transition reservation and quarantine tests |
    38: | Whole-Drop deletion is inventory-driven and exactly recoverable | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. A typed encrypted journal retains every canonical signed request. The store commits a request-bound terminal receipt with the Head tombstone, retains exact replay state through `absolute_max_expiry`, and the client persists the receipt-bearing Shelf befo
```

## `docs/fubix-v7-repair-rollback-model.py`

### checkpoint

```text
    16:                      local_checkpoint: State|None, witnessed: State|None,
    18:     floor=max([s.generation for s in (local_checkpoint,witnessed) if s is not None],default=-1)
```

### freeze

```text
     5: @dataclass(frozen=True)
```

## `docs/fubix-v9-catalog-merge-model.py`

### delete

```text
    13: CONTROL = frozenset({"read", "edit", "delete", "delegate", "rotate", "revoke"})
```

### checkpoint

```text
     2: """Executable abstract model of v9 catalog authority/checkpoint merge semantics."""
    18:     # Shelf::record preserves title/created_at but unconditionally replaces authority/checkpoint.
```

### freeze

```text
     5: @dataclass(frozen=True)
    10:     rights: frozenset[str]
    13: CONTROL = frozenset({"read", "edit", "delete", "delegate", "rotate", "revoke"})
    14: READ = frozenset({"read"})
```

## `docs/fubix-v10-postremediation-modified-paths.txt`

### journal

```text
     1: .github/workflows/fubix-v10-journal-model.yml
     5: formal/fubix_v10_false_rejection_journal_model.py
```

## `docs/fubix-v9-checkpoint-recovery-model-output.txt`

### journal

```text
     5: checkpoint after replayed recovery: A5
```

### checkpoint

```text
     2: persisted Shelf checkpoint: A10
     4: successful mutation omitted from accepted ancestry: True
     5: checkpoint after replayed recovery: A5
```

## `docs/fubix-v4-nonce-confusion-model.py`

### purge

```text
    11: * Store::purge consumes the current caller's locator, operation, targets,
    79:     def authorize_purge(self, request: Request) -> Outcome:
    87:             request.operation in {"Purge", "Delete"}
    96:     def purge(self, request: Request) -> Outcome:
    97:         outcome = self.authorize_purge(request)
   100:         # Concrete Store::purge/finalize_delete behavior relevant to the attack:
   106:         # finish_purge would additionally loop over caller-controlled batch_count.
   126:         return "create" if request.operation == "Create" else "purge-delete"
   158:     def purge(self, request: Request) -> Outcome:
   163:             request.operation in {"Purge", "Delete"}
   220:     result = vulnerable.purge(forged_delete)
   237:     fixed_result = fixed.purge(forged_delete)
   246:         operation="Purge",
   255:         operation="Purge",
   265:     first = cache.purge(original)
   266:     second = cache.purge(substituted)
```

### delete

```text
    14: * Delete finalization checks only that the victim Head exists at the caller's
    87:             request.operation in {"Purge", "Delete"}
   100:         # Concrete Store::purge/finalize_delete behavior relevant to the attack:
   102:         if request.finalize and request.operation == "Delete":
   126:         return "create" if request.operation == "Create" else "purge-delete"
   163:             request.operation in {"Purge", "Delete"}
   171:         if valid and request.finalize and request.operation == "Delete":
   205:     forged_delete = Request(
   206:         operation="Delete",
   210:         body_hash=sha256(b"malformed unsigned delete finalizer").digest(),
   220:     result = vulnerable.purge(forged_delete)
   227:     print(f"forged Delete signature valid: {forged_delete.signature_valid}")
   228:     print(f"forged Delete replay returned accepted: {result.accepted}")
   237:     fixed_result = fixed.purge(forged_delete)
   244:     # Target/operation substitution is the same primitive even without final delete.
```

### journal

```text
    13:   Accepted replay;
    17: The corrected model binds a nonce to a canonical request commitment and replays
    80:         # Concrete flaw: replay happens before operation/body/signature checks.
    85:         # would be rejected without the replay shortcut.
   118:     """Reference invariant: a nonce replays only the exact same command."""
   132:     def replay_or_reject_changed(self, request: Request) -> Outcome | None:
   150:         replay = self.replay_or_reject_changed(request)
   151:         if replay is not None:
   152:             return replay
   159:         replay = self.replay_or_reject_changed(request)
   160:         if replay is not None:
   161:             return replay
   228:     print(f"forged Delete replay returned accepted: {result.accepted}")
```

### batch

```text
    12:   expected_generation, manifest, batch_index, and finalize fields after an
    36:     batch_count: int = 0
    48:             "batch_count": self.batch_count,
   106:         # finish_purge would additionally loop over caller-controlled batch_count.
   212:         batch_count=0,
```

### freeze

```text
    28: @dataclass(frozen=True)
    54: @dataclass(frozen=True)
   110: @dataclass(frozen=True)
```

## `docs/weda-v10-postremediation-static-evidence.md`

### purge

```text
   403: +7. **Operation isolation:** purge and other non-Head operations do not invoke Head-journal completion unless they created that journal.
   455: +## R10-05 — Purge is not universal erasure
   457: +Server-side ciphertext purge cannot remove plaintext already copied by recipients, screenshots, exports, endpoint caches, undeclared provider snapshots, or forensic captures.
  1044:     10  //! drop        revisions, the DAG, visibility, merges, rotation, purge
  2009:    253  7. **Operation isolation:** purge and other non-Head operations do not invoke Head-journal completion unless they created that journal.
  2142:     33  | F10-04 | Closed: CLI purge no longer calls Head mutation finalization. Purge completion is confined to its signed purge state machine; any prior Head intent is reconciled during open. |
  2169:     33  | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
  2170:     34  | Purge cannot finalize Head state | Purge uses its own signed multi-chunk operation and never calls Head mutation completion. Pending Head intents are reconciled while opening, before purge begins. | CLI purge boundary regression; executable model |
  2215:    167  checkpoint without traversing semantic history, so a purged Drop can still be
  2216:    168  removed cleanly. Purge has no Head CAS and therefore never invokes Head mutation
  2217:    169  journal completion; its own authenticated purge response is its completion
  2230:    190  post-purge deletion rules. `FubixV10.tla` exhausts a branchable manifest graph
  2879:     31  | F6-08 — client deletion omits active children and permits | **Core defect resolved; receipt assurance remains open.** Delete freezes the Head and uses authoritative inventory for persisted/pending children, removes their permits and transition reservations, and requires zero residual active state before Head burial. Expired unconfirmed cross-shard children receive an anchor-specific target fence before inventory retirement, including foreign-locator collisions; ordinary Purge also inva
  3112:   1538      87 |                     nonceClaims, changedRejected, purgeAuthorizations,
  3120:   1546      95 |                     changedRejected, purgeAuthorizations, deletions,
  3134:   1568     117 |                     changedRejected, purgeAuthorizations, deletions,
  3148:   1599     148 |                     changedRejected, purgeAuthorizations, deletions,
  3234:   2730      15:           nonceClaims, changedRejected, purgeAuthorizations, deletions,
  3238:   2734      19:           nonceClaims, changedRejected, purgeAuthorizations, deletions,
  3244:   2740      19:           nonceClaims, changedRejected, purgeAuthorizations, deletions,
  3259:   2771      52:   /\ purgeAuthorizations = {}
  3272:   2786      63:                     visibilityEvents, changedRejected, purgeAuthorizations,
  3288:   2800      72:                     visibilityEvents, nonceClaims, purgeAuthorizations,
  3300:   2815      87:                     nonceClaims, changedRejected, purgeAuthorizations,
  3314:   2829      95:                     changedRejected, purgeAuthorizations, deletions,
  3328:   2856     117:                     changedRejected, purgeAuthorizations, deletions,
  3342:   2884     148:                     changedRejected, purgeAuthorizations, deletions,
  3345:   2887     151: AuthorizePurge ==
  3381:   2941     186:                   purgeAuthorizations, deletions>>
  3395:   2955     194:                     purgeAuthorizations, deletions, localCheckpoint>>
  3398:   2958     197:         AppendVisibility \/ Rotate \/ AuthorizePurge \/ FinalizeDelete \/
  3412:   2983     219:     \E authorization \in purgeAuthorizations:
  3423:   3065     273:   /\ Cardinality(purgeAuthorizations) <= 1
  3464:   3888     148:                     changedRejected, purgeAuthorizations, deletions,
  3467:   3891     151: AuthorizePurge ==
  5017:     23      Admission, CasRequest, CreateRequest, FetchRequest, MAX_PURGE_TARGETS, Operation,
  5018:     24      PurgeManifest, PurgeRequest, QuotaRequest, QuotaResponse, RejectionCode, RequestContext,
  5020:     26      purge_body, purge_target_set_hash,
  5130:    471              body_hash: body_hash(&purge_body(&manifest, batch_index, finalize, &targets)),
  5696:     10  //! drop        revisions, the DAG, visibility, merges, rotation, purge
  6815:    253  7. **Operation isolation:** purge and other non-Head operations do not invoke Head-journal completion unless they created that journal.
  6889:     17  | F9-10 | Closed: purge is named as shredding and controller deletion authenticates without traversing purged semantic history. |
  6953:     14  | F4-06 incomplete formal models | Implemented locally; independent/ProVerif runs pending | New executable, TLA+, and ProVerif v5 models cover nonce, purge, cutover, visibility, revocation, and malicious serving. Python is compared in CI; the checksum-pinned bounded TLC config completed 1,324,934 generated/92,490 distinct states with no violation. ProVerif and independent runs remain pending. |
  7026:     31  | F6-08 — client deletion omits active children and permits | **Core defect resolved; receipt assurance remains open.** Delete freezes the Head and uses authoritative inventory for persisted/pending children, removes their permits and transition reservations, and requires zero residual active state before Head burial. Expired unconfirmed cross-shard children receive an anchor-specific target fence before inventory retirement, including foreign-locator collisions; ordinary Purge also inva
  7180:     26  | One semantic child cannot fund certificate spam | One transactional transition reservation exists per child and is released on success, cancellation, expiry, purge, quarantine, or deletion. | transition reservation and quarantine tests |
  7187:     33  | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
  7188:     34  | Purge cannot finalize Head state | Purge uses its own signed multi-chunk operation and never calls Head mutation completion. Pending Head intents are reconciled while opening, before purge begins. | CLI purge boundary regression; executable model |
  7268:    190  post-purge deletion rules. `FubixV10.tla` exhausts a branchable manifest graph
  7872:   1045      37 | purge authority, but it does not provide within-Drop unlinkability. It also sees current selected revision
```

### delete

```text
   228: +The vulnerable client interpreted the rejection as proof that no state transition occurred and deleted `Q`.
   257: +- no post-send transport, HTTP, decoding, application, conflict, or service error automatically deletes a prepared mutation;
   717: deleted file mode 100644
   721: deleted file mode 100644
   725: deleted file mode 100644
   729: deleted file mode 100644
   733: deleted file mode 100644
   737: deleted file mode 100644
   741: deleted file mode 100644
   745: deleted file mode 100644
  1891:    107  - no post-send transport, HTTP, decoding, application, conflict, or service error automatically deletes a prepared mutation;
  2169:     33  | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
  2732:     78  The vulnerable client interpreted the rejection as proof that no state transition occurred and deleted `Q`.
  2752:    107  - no post-send transport, HTTP, decoding, application, conflict, or service error automatically deletes a prepared mutation;
  2812:     14  | F3-04 child expiry divergence | Closed in v4 | all child fetches gate on the current live Head; create expiry cannot exceed current effective expiry; shorten/create authorization serializes on the Head shard; expiry/tombstone rules forbid resurrection |
  2879:     31  | F6-08 — client deletion omits active children and permits | **Core defect resolved; receipt assurance remains open.** Delete freezes the Head and uses authoritative inventory for persisted/pending children, removes their permits and transition reservations, and requires zero residual active state before Head burial. Expired unconfirmed cross-shard children receive an anchor-specific target fence before inventory retirement, including foreign-locator collisions; ordinary Purge also inva
  3008:     40  foreign delete after accepted nonce: rejected; victim present
  3398:   2958     197:         AppendVisibility \/ Rotate \/ AuthorizePurge \/ FinalizeDelete \/
  3410:   2981     217: DeleteRequiresExactDurableAuthorization ==
  3626:    235      /// Deletes the Head and the server's complete child inventory.
  3627:    236      pub async fn delete(&mut self) -> Result<()> {
  3965:      5  //! object is missing, expired, deleted, or beyond the caller's authority, and the
  3982:     21      /// The object is missing, expired, deleted, or beyond this capability.
  3988:     27          "that Drop is not available: it may never have existed, may have expired, may have been deleted, or may be outside this capability"
  5341:    237          self.drop.delete().await
  6917:     14  | F3-04 child expiry divergence | Closed in v4 | all child fetches gate on the current live Head; create expiry cannot exceed current effective expiry; shorten/create authorization serializes on the Head shard; expiry/tombstone rules forbid resurrection |
  7026:     31  | F6-08 — client deletion omits active children and permits | **Core defect resolved; receipt assurance remains open.** Delete freezes the Head and uses authoritative inventory for persisted/pending children, removes their permits and transition reservations, and requires zero residual active state before Head burial. Expired unconfirmed cross-shard children receive an anchor-specific target fence before inventory retirement, including foreign-locator collisions; ordinary Purge also inva
  7187:     33  | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
  7317:    179  - `formal/fubix-v5-auth.pv` states exact-replay, delete-authorization, cutover,
  7452:     40  foreign delete after accepted nonce: rejected; victim present
```

### journal

```text
    37: ?? .github/workflows/fubix-v10-journal-model.yml
    46: ?? docs/fubix-v10-mutation-journal-model-output.txt
    47: ?? docs/fubix-v10-mutation-journal-model.py
    59: ?? formal/fubix_v10_false_rejection_journal_model.py
    92: diff --git a/mnt/data/weda_review_fixed/.github/workflows/fubix-v10-journal-model.yml b/mnt/data/weda_review_fixed/.github/workflows/fubix-v10-journal-model.yml
    96: +++ b/mnt/data/weda_review_fixed/.github/workflows/fubix-v10-journal-model.yml
    98: +name: FUBIX v10 journal-state model
   119: +          output="$(python3 formal/fubix_v10_false_rejection_journal_model.py)"
   122: +          grep -Fq 'vulnerable journal retained: False' <<<"$output"
   123: +          grep -Fq 'fixed journal retained after rejection: True' <<<"$output"
   155: +The submitted `weda.zip` tree materially implements the previously requested durable, byte-for-byte replay mechanism. The exact signed CAS command is persisted and the recovery state machine distinguishes predecessor, successor, authenticated descendant, fork, unavailable, and corrupt observations.
   159: +1. a service could commit the exact prepared CAS and then return an unauthenticated rejection, causing the client to erase the only recovery journal;
   160: +2. reconciliation could substitute the journal-associated authority for the capability actually supplied by the caller;
   161: +3. the browser path could advance in-memory journal state before host persistence had acknowledged durable storage;
   179: +No primitive break was established in XChaCha20-Poly1305, Ed25519, HPKE, HKDF, BLAKE3, or the canonical request encoding.
   188: +- replaying older authentic state;
   200: +## F10R-01 — Post-commit false rejection erased the only prepared mutation journal
   211: +- `Q` be the canonical signed CAS request persisted in the local journal.
   235: +local journal:     absent
   238: +The service may then replay `P`. Because the client discarded the only object committing to `S`, later ancestry verification begins from `P` and cannot prove that the user previously caused `S` to be committed.
   251: +The only safe journal-clearing evidence is an authenticated remote state satisfying one of the protocol’s terminal reconciliation conditions.
   258: +- the exact canonical signed request remains available for byte-for-byte replay;
   259: +- a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   260: +- exact predecessor state triggers replay of the identical signed request;
   261: +- unrelated forks, unavailable state, and corrupt state preserve the journal and fail closed;
   267: +ClearPreparedJournal(Q)
   274: +## F10R-02 — Reconciliation could substitute journal authority for caller authority
   279: +The journal contains enough material to replay the already signed mutation. That does not authorize the client to replace the capability through which the caller opened the Drop.
   281: +A reconciliation path returning the journal-associated authority creates an authority-substitution hazard. For example:
   288: +Recovery may need to replay the previously signed Control operation, but the returned live `Drop` handle must still have only Read authority.
   294: +1. authority needed to replay the immutable signed request already in the journal; and
   299: +## F10R-03 — Browser journal state could precede durable host persistence
   309: +WASM marks journal prepared
   315: +The remote successor can then exist without a recoverable local journal.
   322: +serialize exact prepared journal
   328: +Host failure leaves the mutation unsent and the in-memory state non-final. Completion similarly requires durable successor checkpoint persistence before journal cleanup.
   343: +The corrected tree updates executable-model paths and labels where a v10 counterpart exists and adds a dedicated false-rejection journal model. The model explicitly distinguishes:
   347: +- exact predecessor replay;
   378: +  -- remote == P --> replay exact Q
   388: +  -- durable journal removal --> COMPLETE
   391: +A stale journal found with an already anchored successor is a recoverable crash state, not automatic corruption.
   397: +1. **Deterministic replay:** the exact signed command can be retransmitted byte-for-byte.
   402: +6. **Capability preservation:** journal recovery does not change the authority supplied by the current caller.
   403: +7. **Operation isolation:** purge and other non-Head operations do not invoke Head-journal completion unless they created that journal.
   425: +## R10-02 — Idempotency retention and journal lifetime must be reconciled
   429: +If the server Head remains at the exact predecessor, replaying the exact signed request is safe under CAS semantics. If the state has advanced through an unrelated path, the client must not infer non-commit from the missing idempotency record.
   434: +- maximum local journal retention, if any;
   473: +| A10R-03 | Service replies are treated as adversarial hints, not commit proofs. | False-rejection resistance | Commit then return every rejection/error variant; verify journal preservation. |
   476: +| A10R-06 | Current caller authority is retained independently from journal replay material. | Capability attenuation | Reconcile Control-authored journals through Read/Edit/Control links in every combination. |
   477: +| A10R-07 | Server request-idempotency records are keyed by a complete canonical-command commitment. | No request confusion | Reuse one request identifier while changing operation, target, generation, body, and signature. |
   478: +| A10R-08 | A monotonic external anchor exists whenever latest-state recovery is claimed. | Clean-device freshness | Replay a complete authentic historical catalog and Head to a clean profile. |
   479: +| A10R-09 | All local writers use the same lock and journal protocol. | No lost local state | Run concurrent CLI/browser/device mutations with controlled interleavings. |
   486: +| Commit then return `Accepted` | Authenticate and durably anchor successor; clear journal afterward. |
   487: +| Commit then return `Rejected(Conflict)` | Preserve journal; next reconciliation anchors exact successor. |
   488: +| Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   489: +| Do not commit; return `Rejected` | Preserve journal; exact predecessor causes byte-identical replay. |
   490: +| Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   491: +| Return corrupt Head | Fail closed; retain journal. |
   492: +| Return unavailable state | Preserve journal; do not report durable success. |
   493: +| Crash after prepare before send | Replay exact request from predecessor. |
   495: +| Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   496: +| Open Control-authored journal through Read Link | Recover request if needed; returned handle remains Read-only. |
   498: +| Browser terminates after host commit acknowledgement | Journal remains recoverable. |
   517: +A digest alone is insufficient because deterministic replay requires the original bytes.
   533: +A transactional local database can reduce routine write amplification without changing the journal invariants.
   544: +- exact-request and journal-lifecycle review;
   554: +The corrected tree closes the newly identified false-rejection journal-loss path without weakening request-bound idempotency or exact-ancestry verification.
   556: +The correction deliberately does **not** treat ordinary rejection as a terminal state. This can retain a journal longer after a genuine non-commit, but that is the correct fail-closed result under a malicious-service model. Availability inconvenience is preferable to silently discarding the only evidence of a possibly committed successor.
   617: diff --git a/mnt/data/weda_review_fixed/formal/fubix_v10_false_rejection_journal_model.py b/mnt/data/weda_review_fixed/formal/fubix_v10_false_rejection_journal_model.py
   621: +++ b/mnt/data/weda_review_fixed/formal/fubix_v10_false_rejection_journal_model.py
   624: +"""Executable abstract model for post-commit false rejection and journal durability."""
   658: +    journal: Request | None
   661: +        assert self.journal is not None
   662: +        reply = server.cas(self.journal)
   664: +            self.journal = None  # invalid: unauthenticated negative evidence
   668: +        assert self.journal is not None
   669: +        reply = server.cas(self.journal)
   670: +        # A service reply never clears the journal. Only authenticated remote state does.
   674: +        assert self.journal is not None
   675: +        if server.head == self.journal.successor:
   676: +            self.checkpoint = self.journal.successor
   677: +            self.journal = None
   679: +        if server.head == self.journal.predecessor:
   680: +            reply = server.cas(self.journal)  # exact signed bytes, byte-for-byte replay
   681: +            if server.head == self.journal.successor:
   682: +                self.checkpoint = self.journal.successor
   683: +                self.journal = None
   684: +                return "replayed-and-anchored"
   692: +req = Request(pred, succ, b"canonical-signed-CAS-request")
   699: +print("vulnerable journal retained:", v_client.journal is not None)
   706: +print("fixed journal retained after rejection:", f_client.journal is not None)
   710: +journal_authority = "control"
   712: +vulnerable_returned_authority = journal_authority
   771: ## Mutation journal and reconciliation
   773: ### `.github/workflows/fubix-v10-journal-model.yml:1-5`
   776:      1  name: FUBIX v10 journal-state model
   783: ### `.github/workflows/fubix-v10-journal-model.yml:18-29`
   790:     22            output="$(python3 formal/fubix_v10_false_rejection_journal_model.py)"
   793:     25            grep -Fq 'vulnerable journal retained: False' <<<"$output"
   794:     26            grep -Fq 'fixed journal retained after rejection: True' <<<"$output"
   807:     66  use crate::mutation::{MutationJournal, MutationPhase, PendingMutation};
   821:    176      mutation_journal: Option<Arc<dyn MutationJournal>>,
   835:    287      /// the intent in its journal before starting (§6.2.29).
   849:    300      pub async fn create_journaled(
   855:    306          journal: Arc<dyn MutationJournal>,
   857:    308          Self::create_inner(session, secrets, persona, document, options, Some(journal)).await
   866:    317          mutation_journal: Option<Arc<dyn MutationJournal>>,
   880:    394              mutation_journal,
   894:    495              mutation_journal: None,
   908:    585              mutation_journal: None,
   926:    604      /// presents that exact predecessor, the stored canonical request is replayed
   929:    607      /// responses leave the journal untouched.
   936:    614          journal: Option<Arc<dyn MutationJournal>>,
   943:    621              let journal = journal.ok_or_else(|| {
   944:    622                  ClientError::LocalState("pending mutation has no durability journal".into())
   958:    635                  ClientError::LocalState("Head mutation journal has no predecessor".into())
   972:    674              journal.accepted(&mutation).await?;
   986:    744      pub fn set_mutation_journal(&mut self, journal: Arc<dyn MutationJournal>) {
   987:    745          self.mutation_journal = Some(journal);
  1001:   2196              if let Some(journal) = &self.mutation_journal {
  1002:   2197                  journal.prepare(&mutation).await?;
  1016:   2211                          && let Some(journal) = &self.mutation_journal
  1018:   2213                          journal.rejected(&mutation).await?;
  1032:   2244              if let Some(journal) = &self.mutation_journal {
  1033:   2245                  journal.accepted(&mutation).await?;
  1047:     13  //! local       encrypted device state and the transaction journal
  1061:     66  pub use local::{FileMutationJournal, JournalEntry, LocalStore, Phase};
  1062:     67  pub use mutation::{MutationJournal, MutationPhase, PendingMutation};
  1072:      1  //! Encrypted local state and the transaction journal.
  1086:     23  //! # The journal
  1090:     27  //! second Drop. The journal records the intent under a stable operation
  1104:     42  use crate::mutation::{MutationJournal, MutationPhase, PendingMutation};
  1109:     47  /// Journal entries, keyed by operation identifier.
  1110:     48  const JOURNAL: TableDefinition<'static, &[u8; 16], &[u8]> = TableDefinition::new("journal");
  1124:    105  pub struct JournalEntry {
  1138:    123  impl Encode for JournalEntry {
  1152:    143  impl Decode for JournalEntry {
  1158:    149              fubix_proto::codec::CodecError::Invalid("unknown journal phase"),
  1172:    176  /// Re-openable native mutation journal used by a [`crate::Drop`].
  1177:    181  pub struct FileMutationJournal {
  1184:    188  impl FileMutationJournal {
  1198:    209  impl MutationJournal for FileMutationJournal {
  1212:    245          .map_err(|_| ClientError::LocalState("mutation journal did not decrypt".into()))?;
  1214:    247          .map_err(|_| ClientError::LocalState("mutation journal is malformed".into()))
  1228:    261              txn.open_table(JOURNAL)
  1242:    461      ) -> Result<JournalEntry> {
  1243:    462          let entry = JournalEntry {
  1257:    475      pub fn advance(&self, entry: &mut JournalEntry, phase: Phase) -> Result<()> {
  1263:    481      pub fn complete(&self, entry: &JournalEntry) -> Result<()> {
  1270:    488                  .open_table(JOURNAL)
  1284:    500      pub fn pending(&self) -> Result<Vec<JournalEntry>> {
  1290:    506              .open_table(JOURNAL)
  1300:    516                  fubix_proto::labels::LOCAL_JOURNAL_AAD,
  1303:    519              .map_err(|_| ClientError::LocalState("journal entry did not decrypt".into()))?;
  1304:    520              let entry = JournalEntry::from_canonical(&plaintext)
  1305:    521                  .map_err(|_| ClientError::LocalState("journal entry is malformed".into()))?;
  1312:    528      fn put_entry(&self, entry: &JournalEntry) -> Result<()> {
  1315:    531              fubix_proto::labels::LOCAL_JOURNAL_AAD,
  1324:    540                  .open_table(JOURNAL)
  1338:    689          // A crash after the Shelf write but before journal cleanup re-enters the
  1352:    758      fn the_journal_surfaces_an_interrupted_operation() {
  1366:    782      fn journal_phases_only_move_forwards() {
  1376:    792      fn journal_entries_are_encrypted_at_rest() {
  1400:     90      /// Verifies that every security-relevant journal field is bound by the
  1401:     91      /// exact signed request, then reconstructs the replayable request.
  1407:     97              ClientError::LocalState("Head mutation journal has no predecessor".into())
  1409:     99          let prepared = PreparedCas::from_canonical(&self.canonical_request)?;
  1421:    157                  "mutation journal does not match its exact signed CAS request".into(),
  1435:    216  pub trait MutationJournal: core::fmt::Debug {
  1436:    217      /// Persists the complete canonical request and exact expected successor
  1449:    254  /// an empty journal.
  1452:    257          .map_err(|_| crate::ClientError::LocalState("mutation journal did not decrypt".into()))?;
  1457:    262          .map_err(|_| crate::ClientError::LocalState("mutation journal is malformed".into()))?;
  1460:    265          .map_err(|_| crate::ClientError::LocalState("mutation journal is malformed".into()))?;
  1472:     35  /// are the unit persisted by the mutation journal and replayed after a crash.
  1500:   1590              "the exact dirty-slot journal must survive restart"
  1514:     24  use fubix_client::{ClientError, Drop, MutationJournal, PendingMutation, RepairAnchors, Session};
  1528:    227  struct RecordingMutationJournal {
  1534:    233  impl MutationJournal for RecordingMutationJournal {
  1548:   1482      let journal = Arc::new(RecordingMutationJournal::default());
  1556:   1490      writer.set_mutation_journal(journal.clone());
  1565:   1499      let mutation = journal
  1579:   1518          Some(journal.clone()),
  1585:   1524          replay_transport.canonical_requests(),
  1586:   1525          vec![mutation.canonical_request]
  1589:   1528          journal
  1597:   1536          journal
  1611:   1570      let journal = Arc::new(RecordingMutationJournal::default());
  1619:   1578      interrupted.set_mutation_journal(journal.clone());
  1621:   1580      let mutation = journal
  1635:   1594          Some(journal.clone()),
  1643:   1602          journal
  1657:   1618          Some(journal.clone()),
  1665:   1626          journal
  1679:   1642          Some(journal.clone()),
  1684:   1647      assert!(recovery_transport.canonical_requests().is_empty());
  1686:   1649          journal
  1694:   1657          journal
  1708:   1687      let journal = Arc::new(RecordingMutationJournal::default());
  1716:   1695      interrupted.set_mutation_journal(journal.clone());
  1718:   1697      let mutation = journal
  1732:   1722          Some(journal.clone()),
  1737:   1727      assert!(recovery_transport.canonical_requests().is_empty());
  1739:   1729          journal
  1749:   1739  /// evidence that the pending mutation committed. The journal must survive.
  1763:   1759      let journal = Arc::new(RecordingMutationJournal::default());
  1771:   1767      interrupted.set_mutation_journal(journal.clone());
  1773:   1769      let mutation = journal
  1787:   1790          Some(journal.clone()),
  1792:   1795          journal
  1799:   1802          journal
  1813:   2203  async fn an_interrupted_creation_is_recoverable_from_the_journal() {
  1823:      5  The submitted `weda.zip` tree materially implements the previously requested durable, byte-for-byte replay mechanism. The exact signed CAS command is persisted and the recovery state machine distinguishes predecessor, successor, authenticated descendant, fork, unavailable, and corrupt observations.
  1827:      9  1. a service could commit the exact prepared CAS and then return an unauthenticated rejection, causing the client to erase the only recovery journal;
  1828:     10  2. reconciliation could substitute the journal-associated authority for the capability actually supplied by the caller;
  1829:     11  3. the browser path could advance in-memory journal state before host persistence had acknowledged durable storage;
  1843:     50  ## F10R-01 — Post-commit false rejection erased the only prepared mutation journal
  1857:     61  - `Q` be the canonical signed CAS request persisted in the local journal.
  1871:     85  local journal:     absent
  1874:     88  The service may then replay `P`. Because the client discarded the only object committing to `S`, later ancestry verification begins from `P` and cannot prove that the user previously caused `S` to be committed.
  1885:    101  The only safe journal-clearing evidence is an authenticated remote state satisfying one of the protocol’s terminal reconciliation conditions.
  1892:    108  - the exact canonical signed request remains available for byte-for-byte replay;
  1893:    109  - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
  1894:    110  - exact predecessor state triggers replay of the identical signed request;
  1895:    111  - unrelated forks, unavailable state, and corrupt state preserve the journal and fail closed;
  1901:    117  ClearPreparedJournal(Q)
  1908:    124  ## F10R-02 — Reconciliation could substitute journal authority for caller authority
  1913:    129  The journal contains enough material to replay the already signed mutation. That does not authorize the client to replace the capability through which the caller opened the Drop.
  1915:    131  A reconciliation path returning the journal-associated authority creates an authority-substitution hazard. For example:
  1929:    144  1. authority needed to replay the immutable signed request already in the journal; and
  1934:    149  ## F10R-03 — Browser journal state could precede durable host persistence
  1944:    159  WASM marks journal prepared
  1950:    165  The remote successor can then exist without a recoverable local journal.
  1957:    172  serialize exact prepared journal
  1963:    178  Host failure leaves the mutation unsent and the in-memory state non-final. Completion similarly requires durable successor checkpoint persistence before journal cleanup.
  1977:    193  The corrected tree updates executable-model paths and labels where a v10 counterpart exists and adds a dedicated false-rejection journal model. The model explicitly distinguishes:
  1981:    197  - exact predecessor replay;
  1991:    238    -- durable journal removal --> COMPLETE
  1994:    241  A stale journal found with an already anchored successor is a recoverable crash state, not automatic corruption.
  2008:    252  6. **Capability preservation:** journal recovery does not change the authority supplied by the current caller.
  2009:    253  7. **Operation isolation:** purge and other non-Head operations do not invoke Head-journal completion unless they created that journal.
  2023:    275  ## R10-02 — Idempotency retention and journal lifetime must be reconciled
  2027:    279  If the server Head remains at the exact predecessor, replaying the exact signed request is safe under CAS semantics. If the state has advanced through an unrelated path, the client must not infer non-commit from the missing idempotency record.
  2032:    284  - maximum local journal retention, if any;
  2046:    323  | A10R-03 | Service replies are treated as adversarial hints, not commit proofs. | False-rejection resistance | Commit then return every rejection/error variant; verify journal preservation. |
  2049:    326  | A10R-06 | Current caller authority is retained independently from journal replay material. | Capability attenuation | Reconcile Control-authored journals through Read/Edit/Control links in every combination. |
  2050:    327  | A10R-07 | Server request-idempotency records are keyed by a complete canonical-command commitment. | No request confusion | Reuse one request identifier while changing operation, target, generation, body, and signature. |
  2051:    328  | A10R-08 | A monotonic external anchor exists whenever latest-state recovery is claimed. | Clean-device freshness | Replay a complete authentic historical catalog and Head to a clean profile. |
  2052:    329  | A10R-09 | All local writers use the same lock and journal protocol. | No lost local state | Run concurrent CLI/browser/device mutations with controlled interleavings. |
  2059:    336  | Commit then return `Accepted` | Authenticate and durably anchor successor; clear journal afterward. |
... 195 more matches
```

### lock

```text
   447: +One local writer lock must span the complete sequence. Required tests include process termination while holding the lock and recovery from stale lock metadata.
  2169:     33  | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
  2879:     31  | F6-08 — client deletion omits active children and permits | **Core defect resolved; receipt assurance remains open.** Delete freezes the Head and uses authoritative inventory for persisted/pending children, removes their permits and transition reservations, and requires zero residual active state before Head burial. Expired unconfirmed cross-shard children receive an anchor-specific target fence before inventory retirement, including foreign-locator collisions; ordinary Purge also inva
  2880:     32  | F6-09 — formal models assume missing implementation bindings | **Model correspondence corrected; independent validation incomplete.** v7 models include observed-Head semantic binding, repair, resource/fence states, complete Grant proofs, reuse/time gates, modes, and inventory deletion. TLC and the executable model ran locally; ProVerif was unavailable. | v7 Python/TLA+/ProVerif sources and checked output |
  7026:     31  | F6-08 — client deletion omits active children and permits | **Core defect resolved; receipt assurance remains open.** Delete freezes the Head and uses authoritative inventory for persisted/pending children, removes their permits and transition reservations, and requires zero residual active state before Head burial. Expired unconfirmed cross-shard children receive an anchor-specific target fence before inventory retirement, including foreign-locator collisions; ordinary Purge also inva
  7027:     32  | F6-09 — formal models assume missing implementation bindings | **Model correspondence corrected; independent validation incomplete.** v7 models include observed-Head semantic binding, repair, resource/fence states, complete Grant proofs, reuse/time gates, modes, and inventory deletion. TLC and the executable model ran locally; ProVerif was unavailable. | v7 Python/TLA+/ProVerif sources and checked output |
  7187:     33  | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
  7610:    549      17: | History and child storage are resource-bounded | Pending permits expire after 10 minutes. Committed and pending history are separate. Drop, Grant, byte, object, and pending-permit ceilings are enforced before persistence. Delegates cannot consume controller reserves. A refused target write is cancelled immediately; after a crash, an expired cross-shard create remains in a durable outbox/inventory state until its target has an anchor-specific fence, even when another Drop occupi
  7641:   1213      17: | History and child storage are resource-bounded | Pending permits expire after 10 minutes. Committed and pending history are separate. Drop, Grant, byte, object, and pending-permit ceilings are enforced before persistence. Delegates cannot consume controller reserves. A refused target write is cancelled immediately; after a crash, an expired cross-shard create remains in a durable outbox/inventory state until its target has an anchor-specific fence, even when another Drop occupi
```

### checkpoint

```text
   155: +The submitted `weda.zip` tree materially implements the previously requested durable, byte-for-byte replay mechanism. The exact signed CAS command is persisted and the recovery state machine distinguishes predecessor, successor, authenticated descendant, fork, unavailable, and corrupt observations.
   171: +- local Shelf checkpoint advancement;
   234: +local checkpoint:  P
   238: +The service may then replay `P`. Because the client discarded the only object committing to `S`, later ancestry verification begins from `P` and cannot prove that the user previously caused `S` to be committed.
   259: +- a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   262: +- user-visible success occurs only after the successor checkpoint crosses the defined local durability boundary.
   269: +       ∧ DurableLocalCheckpointContains(ExpectedSuccessor(Q))
   328: +Host failure leaves the mutation unsent and the in-memory state non-final. Completion similarly requires durable successor checkpoint persistence before journal cleanup.
   349: +- authenticated descendant handling;
   385: +  -- durable local checkpoint(S) --> SUCCESSOR_DURABLY_ANCHORED
   415: +- trusted-device checkpoint gossip;
   417: +- or an offline signed recovery checkpoint stored with the Recovery Key.
   436: +- proof requirements for successor descendants;
   474: +| A10R-04 | Successor ancestry verification is complete and fail-closed. | Safe descendant reconciliation | Return sibling forks, omitted proofs, malformed chains, and valid longer alternate forks. |
   488: +| Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   490: +| Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   495: +| Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   507: +- `h` be the authorization/Head ancestry length inspected during reconciliation;
   519: +Successor/descendant verification requires:
   554: +The corrected tree closes the newly identified false-rejection journal-loss path without weakening request-bound idempotency or exact-ancestry verification.
   573: +- RFC 9162 — Certificate Transparency Version 2.0; append-only consistency does not by itself prove application-object latest-state freshness or Head ancestry.
   657: +    checkpoint: bytes
   676: +            self.checkpoint = self.journal.successor
   682: +                self.checkpoint = self.journal.successor
   686: +        return "fork-or-descendant-requires-proof"
   700: +print("successor recoverably anchored:", v_client.checkpoint == succ)
   708: +print("fixed successor anchored:", f_client.checkpoint == succ)
   911:    588          if !checkpoints.is_empty() {
   934:    612          mut trusted_checkpoints: Vec<Checkpoint>,
   940:    618                  return Self::open_checked_many(session, capability, persona, trusted_checkpoints)
   960:    637              trusted_checkpoints.push(predecessor.clone());
   962:    639                  Self::open_checked_many(session, mutation_capability, persona, trusted_checkpoints)
   971:    673              drop.authenticates_checkpoint(&mutation.successor)?;
   997:   2192                  checkpoint_for(&next, successor.commitment(), self.session.now()),
  1607:   1566      let predecessor = checkpoint(&created);
  1704:   1683      let predecessor = checkpoint(&created);
  1759:   1755      let predecessor = checkpoint(&created);
  1823:      5  The submitted `weda.zip` tree materially implements the previously requested durable, byte-for-byte replay mechanism. The exact signed CAS command is persisted and the recovery state machine distinguishes predecessor, successor, authenticated descendant, fork, unavailable, and corrupt observations.
  1870:     84  local checkpoint:  P
  1874:     88  The service may then replay `P`. Because the client discarded the only object committing to `S`, later ancestry verification begins from `P` and cannot prove that the user previously caused `S` to be committed.
  1893:    109  - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
  1896:    112  - user-visible success occurs only after the successor checkpoint crosses the defined local durability boundary.
  1903:    119         ∧ DurableLocalCheckpointContains(ExpectedSuccessor(Q))
  1963:    178  Host failure leaves the mutation unsent and the in-memory state non-final. Completion similarly requires durable successor checkpoint persistence before journal cleanup.
  1988:    235    -- durable local checkpoint(S) --> SUCCESSOR_DURABLY_ANCHORED
  2034:    286  - proof requirements for successor descendants;
  2047:    324  | A10R-04 | Successor ancestry verification is complete and fail-closed. | Safe descendant reconciliation | Return sibling forks, omitted proofs, malformed chains, and valid longer alternate forks. |
  2061:    338  | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
  2063:    340  | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
  2068:    345  | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
  2109:    404  The corrected tree closes the newly identified false-rejection journal-loss path without weakening request-bound idempotency or exact-ancestry verification.
  2126:      9  | F9-02 | Closed: recovered checkpoints remain candidates; existing anchors and capabilities are retained; all anchors require exact authenticated ancestry before promotion. |
  2139:     30  | F10-01 | Closed: the journal stores the complete canonical signed CAS request before send. Recovery validates its signature and all request/predecessor/successor bindings and replays those identical bytes only when the authenticated service state is the exact predecessor. Exact successor and descendant states finalize without reconstruction or replay; unavailable, malformed, corrupt, and forked states preserve the journal. |
  2140:     31  | F10-02 | Closed: successor anchoring is idempotent. An already anchored exact successor or newer proven descendant is preserved, the mutation phase can advance again safely, and an anchored-predecessor contradiction fails closed. |
  2156:     13  | Reported mutation has a durable exact request and successor | Native and browser clients persist an encrypted `PendingMutation` containing the complete canonical signed CAS request, nonce, predecessor, and exact successor before any send. Recovery validates every binding; replays identical bytes only at the exact predecessor; finalizes an exact successor or authenticated descendant; and preserves unavailable, corrupt, or forked intents. Local anchoring is idempotent, one pending Head m
  2157:     14  | Shelf advancement requires typed ancestry evidence | Public `record`/import is equality-only for a retained checkpoint. `AuthenticatedObservation` is opaque outside the client and carries the exact manifest map produced by authorization-chain replay; only `record_authenticated` can advance a generation. | untrusted-record rejection plus authenticated-record advancement; checkpoint-fork suite |
  2167:     31  | Storage is resource-bounded | Pending permits expire; committed and pending history are separate; Drop/Grant byte/object/permit ceilings and controller reserves are transactional. Per-Grant class ceilings are signed and fair by default; nested quotas attenuate, and descendants are also charged to their top-level delegation-subtree budget. | quota, nested-budget, expiry, collector, large-history, and model tests |
  2192:     31  On restart, recovery opens against the retained trusted checkpoint and the
  2203:     43  newer ancestry-proven checkpoint. A locally anchored journal paired with a served
  2214:    166  the current Head, service ACL, authorization ancestry, and every retained
  2215:    167  checkpoint without traversing semantic history, so a purged Drop can still be
  2232:    192  retained exact checkpoints, and unproved recovery rejection. The v10 ProVerif
  2303:    204                  "checkpoint conflicts with the authenticated Head lineage".into(),
  2317:    549                      "retained checkpoints conflict at the same generation".into(),
  2345:    785                  "checkpoint conflicts with the authenticated Head lineage".into(),
  2450:   2871                      "checkpoint generation {} is on a conflicting Head lineage",
  2451:   2872                      checkpoint.generation
  2493:   3366      /// checkpoint an ancestor of a served higher-generation fork.
  2495:   3368      fn higher_generation_and_dual_witnesses_do_not_override_exact_ancestry() {
  2581:    544              let mut checkpoints = Vec::new();
  2591:   1211              "catalog checkpoints conflict at the same generation".into(),
  2652:   1029  /// below the highest local/witnessed checkpoint is rejected while the client is
  2656:   1033  async fn anchored_repair_rejects_a_withheld_newer_checkpoint_before_signing() {
  2754:    109  - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
  2769:    199  - authenticated descendant handling;
  2795:    338  | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
  2797:    340  | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
  2892:     27  | F7-04 — repair can legitimize rollback | **Resolved for the anchored API; explicitly classified otherwise.** Safe repair verifies local, authenticated trusted-device, and independently witnessed checkpoints against the served predecessor before signing and commits the exact evidence/range. A separate API is named unanchored destructive recovery. | `anchored_repair_rejects_a_withheld_newer_checkpoint_before_signing`; `RepairEvidence`; witness consistency verification |
  2894:     29  | F7-06 — formal models omit the attacks | **Model scope corrected; independent validation remains open.** The executable model independently varies every adversarial dimension listed by the review. TLA+ covers repair/permit races and checkpoint floors. ProVerif covers proof-carrying authorization correspondence. Python, bounded TLC, and checksum-pinned ProVerif 2.05 completed locally. | v8 Python/TLA+/ProVerif sources and checked outputs |
  2906:     18  | Every Head mutation proves historical authority | A persisted `HeadAuthorization` binds exact signed predecessor/successor manifests, both full authority vectors, typed policy evidence, operation/right, authorizer, validity/revocation/ancestry, transition, and monotonic epochs. Store verification and consumption are atomic with CAS. | policy-laundering, root-substitution, expired/revoked/ancestor/stale-policy tests |
  2909:     21  | Every retained checkpoint is an exact ancestor | Open, refresh, Shelf advancement, and repair replay the authorization manifests and match exact generation, manifest digest, and policy hash. A higher alternate fork and conflicting same-generation anchors fail even if witnessed. | checkpoint-fork and dual-witness regressions; v10 model |
  2910:     22  | Anchored repair cannot sign below known state | `open_for_repair` validates local, trusted-device, and independently witnessed checkpoints against exact authenticated ancestry before yielding the safe repair handle. Future readers repeat that check for committed `RepairEvidence`. | withheld-newer-checkpoint and repair-fork tests |
  3113:   1539      88 |                     deletions, localCheckpoint, servedGeneration,
  3121:   1547      96 |                     localCheckpoint, servedGeneration, rollbackDetected>>
  3135:   1569     118 |                     localCheckpoint, servedGeneration, rollbackDetected>>
  3149:   1600     149 |                     localCheckpoint, servedGeneration, rollbackDetected>>
  3235:   2731      16:           localCheckpoint, servedGeneration, rollbackDetected
  3245:   2741      20:           localCheckpoint, servedGeneration, rollbackDetected>>
  3261:   2773      54:   /\ localCheckpoint = 1
  3273:   2787      64:                     deletions, localCheckpoint, servedGeneration,
  3289:   2801      73:                     deletions, localCheckpoint, servedGeneration,
  3301:   2816      88:                     deletions, localCheckpoint, servedGeneration,
  3315:   2830      96:                     localCheckpoint, servedGeneration, rollbackDetected>>
  3329:   2857     118:                     localCheckpoint, servedGeneration, rollbackDetected>>
  3343:   2885     149:                     localCheckpoint, servedGeneration, rollbackDetected>>
  3376:   2936     181:   /\ localCheckpoint' = head.generation
  3392:   2952     191:     /\ rollbackDetected' = (generation < localCheckpoint)
  3395:   2955     194:                     purgeAuthorizations, deletions, localCheckpoint>>
  3465:   3889     149:                     localCheckpoint, servedGeneration, rollbackDetected>>
  3547:     50      AttributionMode, Audience, AuthorizationIntent, AuthorizedOperation, Checkpoint, ChildContext,
  3591:    184  /// alter it. That separates ancestry-proven checkpoint advancement from the
  3636:    242  /// `trusted_devices` contains the highest checkpoint obtained from each other
  3640:    246      /// Highest checkpoint retained locally by the repairing device.
  3641:    247      pub local: Checkpoint,
  3756:    433      /// semantic history. Every retained checkpoint still has to be an exact
  3762:    439          checkpoints: Vec<Checkpoint>,
  3766:    443          for checkpoint in &checkpoints {
  3767:    444              crate::shelf::Shelf::verify_checkpoint_floor(handle.drop.head(), manifest, checkpoint)?;
  3768:    445              handle.drop.authenticates_checkpoint(checkpoint)?;
  3800:    477              checkpoint_interval: DEFAULT_CHECKPOINT_INTERVAL,
  3827:    518      /// checkpoint. The check happens before following any history links.
  3832:    523          checkpoint: Option<Checkpoint>,
  3838:    529              checkpoint.into_iter().collect(),
  3846:    534      /// Opens only after proving the served Head is an exact descendant of every
  3852:    540          mut checkpoints: Vec<Checkpoint>,
  3854:    542          checkpoints.sort_unstable_by_key(|checkpoint| checkpoint.generation);
  3855:    543          for pair in checkpoints.windows(2) {
  3861:    549                      "retained checkpoints conflict at the same generation".into(),
  3866:    554          for previous in &checkpoints {
  3875:    567              checkpoint_interval: DEFAULT_CHECKPOINT_INTERVAL,
  3895:    612          mut trusted_checkpoints: Vec<Checkpoint>,
  3901:    618                  return Self::open_checked_many(session, capability, persona, trusted_checkpoints)
  3920:    637              trusted_checkpoints.push(predecessor.clone());
  3922:    639                  Self::open_checked_many(session, mutation_capability, persona, trusted_checkpoints)
  3948:    688          let retained = Checkpoint {
  4721:    600      use fubix_proto::objects::Checkpoint;
  4737:    647          let successor = Checkpoint {
  4745:    655          let predecessor = Checkpoint {
  4770:    703              shelf.get(capability.scope).unwrap().checkpoint.as_ref(),
  4830:     16  use fubix_proto::objects::{Checkpoint, ObjectKind, open_head};
  4849:     55      pub predecessor: Option<Checkpoint>,
  4851:     57      pub successor: Checkpoint,
  4862:     72          predecessor: Option<Checkpoint>,
  4863:     73          successor: Checkpoint,
  4965:    172              Some(checkpoint) => checkpoint.encode(map.key(5)),
  4978:    190          let predecessor = map.key(5)?.option(Checkpoint::decode)?;
  4979:    191          let successor = Checkpoint::decode(map.key(6)?)?;
  5151:     40      CatalogAuthority, CatalogDescriptor, CatalogSlot, Checkpoint, CheckpointFreshness,
  5200:    223          let checkpoint = Some(Self::checkpoint(head, manifest, now));
  5346:    242  /// `trusted_devices` contains the highest checkpoint obtained from each other
  5359:    273      /// checkpoint exists. This makes no cryptographic rollback-safety claim.
  5463:    588          if !checkpoints.is_empty() {
  5479:    612          mut trusted_checkpoints: Vec<Checkpoint>,
  5485:    618                  return Self::open_checked_many(session, capability, persona, trusted_checkpoints)
  5505:    637              trusted_checkpoints.push(predecessor.clone());
  5507:    639                  Self::open_checked_many(session, mutation_capability, persona, trusted_checkpoints)
  5516:    673              drop.authenticates_checkpoint(&mutation.successor)?;
  5544:   1163      /// Performs a controller repair without an independent checkpoint. The
  5550:   1169              local_checkpoint: None,
  5560:   1188                  "rollback-safe repair requires an independently witnessed checkpoint".into(),
  5584:   2192                  checkpoint_for(&next, successor.commitment(), self.session.now()),
  5715:     39  //! Drop before (§5.2.3) — for that it needs a local checkpoint, which the Shelf
  6110:     57      pub successor: Checkpoint,
  6274:    265                  checkpoint,
  6275:    266                  recovery_checkpoints: Vec::new(),
  6277:    268                      CheckpointFreshness::RollbackAnchored
  6279:    270                      CheckpointFreshness::WitnessAnchored
  6289:    309      /// Updates the local checkpoint after observing a Head.
  6306:    369      /// ancestry through the authorization chain.
  6307:    370      pub(crate) fn verify_checkpoint_floor(
  6315:    456      /// Folds a descriptor in without overwriting a newer local checkpoint.
  6318:    459      /// may be older than what this device has already seen, and a checkpoint that
  6323:    464              .recovery_checkpoints
  6329:    705                      .map_or_else(Vec::new, |entry| entry.recovery_checkpoints.clone()),
  6333:    709                          .map_or(CheckpointFreshness::RollbackAnchored, |entry| {
  6337:    713                      CheckpointFreshness::RollbackAnchored
  6339:    715                      CheckpointFreshness::WitnessAnchored
  6365:   1495      /// §5.2.3: a local checkpoint is what makes a rollback detectable.
  6367:   1497      fn raw_checkpoint_updates_cannot_assert_unproved_forward_ancestry() {
  6375:   1503          let manifest = head.checkpoint_digest();
  6376:   1504          shelf.entries.get_mut(&capability.scope).unwrap().checkpoint =
  6377:   1505              Some(Shelf::checkpoint(&head, manifest, NOW));
  6384:   1512                  rolled_back.checkpoint_digest(),
  6490:    120      /// checkpoint, and only for state this device has seen before.
  6492:    122      /// A local checkpoint exists from a previous visit.
  6493:    123      LocalCheckpoint {
  6506:    158              Self::LocalCheckpoint { .. } => {
  6507:    159                  "local checkpoint: a version older than the one this device already saw is \
  6548:    285                      WitnessState::LocalCheckpoint { generation, .. } => {
  6549:    286                          format!("local checkpoint at generation {generation}")
  6734:   1029  /// below the highest local/witnessed checkpoint is rejected while the client is
  6747:      5  The submitted `weda.zip` tree materially implements the previously requested durable, byte-for-byte replay mechanism. The exact signed CAS command is persisted and the recovery state machine distinguishes predecessor, successor, authenticated descendant, fork, unavailable, and corrupt observations.
  6767:     21  - local Shelf checkpoint advancement;
  6787:    178  Host failure leaves the mutation unsent and the in-memory state non-final. Completion similarly requires durable successor checkpoint persistence before journal cleanup.
  6853:    404  The corrected tree closes the newly identified false-rejection journal-loss path without weakening request-bound idempotency or exact-ancestry verification.
  7060:     25  | F7-02 — transition-authority laundering | **Resolved in code.** Every Head mutation has a persisted, consumed, operation-authorized `HeadAuthorization` binding exact signed predecessor/successor manifests, both policy commitments, the full predecessor ACL, required right, Grant/key/ancestry/validity/revocation, semantic transition, and monotonic epochs. Every capability and delegated delivery preserves the creator's genesis-authority pin; clients replay to that exact root independently
  7062:     27  | F7-04 — repair can legitimize rollback | **Resolved for the anchored API; explicitly classified otherwise.** Safe repair verifies local, authenticated trusted-device, and independently witnessed checkpoints against the served predecessor before signing and commits the exact evidence/range. A separate API is named unanchored destructive recovery. | `anchored_repair_rejects_a_withheld_newer_checkpoint_before_signing`; `RepairEvidence`; witness consistency verification |
  7064:     29  | F7-06 — formal models omit the attacks | **Model scope corrected; independent validation remains open.** The executable model independently varies every adversarial dimension listed by the review. TLA+ covers repair/permit races and checkpoint floors. ProVerif covers proof-carrying authorization correspondence. Python, bounded TLC, and checksum-pinned ProVerif 2.05 completed locally. | v8 Python/TLA+/ProVerif sources and checked outputs |
  7075:     41  | Historical rights/policy verification | Full canonical predecessor `ServerAuthority` set plus commitments, validity, revocation, ancestry, attenuation, required right, policy/revocation epochs |
  7076:     42  | Highest-known repair floor | `RepairAnchors` verification before safe repair signing; exact classified checkpoints in `RepairEvidence` |
  7079:     45  | Compiled regressions for four supplied exploits | Epoch substitution, authority laundering, repair permit invalidation, and withheld-checkpoint repair tests |
  7096:     72    epoch/lineage equality, repair invalidation, and checkpoint reconciliation.
  7140:     12  | F8-02 — higher-generation checkpoint fork | Resolved by exact generation/manifest/policy matching in the authenticated authorization ancestry for open, refresh, Shelf advancement, anchored repair, and later repair readers. Witness observations cannot override ancestry. | `authenticate_authorization_chain`, `observe_authenticated`, repair-evidence ancestry checks; fork regressions |
  7142:     14  | F8-04 — formal models overstate or omit implementation behavior | Replaced with v9 models for exact mutable policies, explicit fork graphs/checkpoints/witnesses, proof quotas, malicious selection, and stepwise non-root authorization evidence. | v9 Python, TLA+, and ProVerif sources and checked outputs |
  7167:     13  | Reported mutation has a durable exact request and successor | Native and browser clients persist an encrypted `PendingMutation` containing the complete canonical signed CAS request, nonce, predecessor, and exact successor before any send. Recovery validates every binding; replays identical bytes only at the exact predecessor; finalizes an exact successor or authenticated descendant; and preserves unavailable, corrupt, or forked intents. Local anchoring is idempotent, one pending Head m
  7168:     14  | Shelf advancement requires typed ancestry evidence | Public `record`/import is equality-only for a retained checkpoint. `AuthenticatedObservation` is opaque outside the client and carries the exact manifest map produced by authorization-chain replay; only `record_authenticated` can advance a generation. | untrusted-record rejection plus authenticated-record advancement; checkpoint-fork suite |
  7172:     18  | Every Head mutation proves historical authority | A persisted `HeadAuthorization` binds exact signed predecessor/successor manifests, both full authority vectors, typed policy evidence, operation/right, authorizer, validity/revocation/ancestry, transition, and monotonic epochs. Store verification and consumption are atomic with CAS. | policy-laundering, root-substitution, expired/revoked/ancestor/stale-policy tests |
  7175:     21  | Every retained checkpoint is an exact ancestor | Open, refresh, Shelf advancement, and repair replay the authorization manifests and match exact generation, manifest digest, and policy hash. A higher alternate fork and conflicting same-generation anchors fail even if witnessed. | checkpoint-fork and dual-witness regressions; v10 model |
  7176:     22  | Anchored repair cannot sign below known state | `open_for_repair` validates local, trusted-device, and independently witnessed checkpoints against exact authenticated ancestry before yielding the safe repair handle. Future readers repeat that check for committed `RepairEvidence`. | withheld-newer-checkpoint and repair-fork tests |
  7185:     31  | Storage is resource-bounded | Pending permits expire; committed and pending history are separate; Drop/Grant byte/object/permit ceilings and controller reserves are transactional. Per-Grant class ceilings are signed and fair by default; nested quotas attenuate, and descendants are also charged to their top-level delegation-subtree budget. | quota, nested-budget, expiry, collector, large-history, and model tests |
  7270:    192  retained exact checkpoints, and unproved recovery rejection. The v10 ProVerif
  7389:    178  authorization state, and checkpoint reconciliation. Its checksum-pinned TLC
  7413:     81  policy/root replacement, explicit manifest forks, exact checkpoints, a witness
```

### batch

```text
  2170:     34  | Purge cannot finalize Head state | Purge uses its own signed multi-chunk operation and never calls Head mutation completion. Pending Head intents are reconciled while opening, before purge begins. | CLI purge boundary regression; executable model |
  4609:     13  //! Bounded by construction: the caller supplies the batch, so the number of
  5130:    471              body_hash: body_hash(&purge_body(&manifest, batch_index, finalize, &targets)),
  6351:    976              // bounded batch together, so the host issues that many requests at
  6355:    980              for window in addresses.chunks(RECOVERY_CONCURRENCY) {
  7188:     34  | Purge cannot finalize Head state | Purge uses its own signed multi-chunk operation and never calls Head mutation completion. Pending Head intents are reconciled while opening, before purge begins. | CLI purge boundary regression; executable model |
```

### freeze

```text
   633: +@dataclass(frozen=True)
  2160:     17  | Repair/rotation is a linearization barrier | The Head transaction calls `quarantine_prior_lineage_permits`, releases prior reservations/accounting, and marks persisted prior-lineage children quarantined. | `repair_atomically_quarantines_every_prior_lineage_permit` |
  2169:     33  | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
  2170:     34  | Purge cannot finalize Head state | Purge uses its own signed multi-chunk operation and never calls Head mutation completion. Pending Head intents are reconciled while opening, before purge begins. | CLI purge boundary regression; executable model |
  2872:     24  | F6-01 — encrypted/public transition semantics can disagree | **Resolved in v7.** There is one authoritative public `ChildSemantic` envelope; private history wire forms omit independent topology. Transitions bind its digest and the full sealed object, while non-Repair parents/predecessors must equal the Head state observed at permit issue. Restricted `open_for_repair` plus `HeadRepair` provides a controller-only quarantined floor. | semantic mismatch, impossible-parent, exact relation, 
  2879:     31  | F6-08 — client deletion omits active children and permits | **Core defect resolved; receipt assurance remains open.** Delete freezes the Head and uses authoritative inventory for persisted/pending children, removes their permits and transition reservations, and requires zero residual active state before Head burial. Expired unconfirmed cross-shard children receive an anchor-specific target fence before inventory retirement, including foreign-locator collisions; ordinary Purge also inva
  2891:     26  | F7-03 — repair is not a permit invalidation barrier | **Resolved in code.** Selection lineage exists in every required object and store record. Repair and rotation advance the lineage and quarantine every unconsumed prior-lineage permit and reservation in the same transaction as Head CAS. Persisted old children cannot be ordinarily selected. | `repair_atomically_quarantines_every_prior_lineage_permit`; historical-import integration test; TLA+ model |
  2905:     17  | Repair/rotation is a linearization barrier | The Head transaction calls `quarantine_prior_lineage_permits`, releases prior reservations/accounting, and marks persisted prior-lineage children quarantined. | `repair_atomically_quarantines_every_prior_lineage_permit` |
  2912:     24  | Quarantined material needs fresh import | `HeadHistoricalImport` is controller-only and creates a new parentless snapshot in the current epoch/lineage; it never revives an old permit or ciphertext. | `quarantined_history_requires_a_fresh_controller_import` |
  3217:    617      24: | F6-01 — encrypted/public transition semantics can disagree | **Resolved in v7.** There is one authoritative public `ChildSemantic` envelope; private history wire forms omit independent topology. Transitions bind its digest and the full sealed object, while non-Repair parents/predecessors must equal the Head state observed at permit issue. Restricted `open_for_repair` plus `HeadRepair` provides a controller-only quarantined floor. | semantic mismatch, impossible-parent, exact re
  7019:     24  | F6-01 — encrypted/public transition semantics can disagree | **Resolved in v7.** There is one authoritative public `ChildSemantic` envelope; private history wire forms omit independent topology. Transitions bind its digest and the full sealed object, while non-Repair parents/predecessors must equal the Head state observed at permit issue. Restricted `open_for_repair` plus `HeadRepair` provides a controller-only quarantined floor. | semantic mismatch, impossible-parent, exact relation, 
  7026:     31  | F6-08 — client deletion omits active children and permits | **Core defect resolved; receipt assurance remains open.** Delete freezes the Head and uses authoritative inventory for persisted/pending children, removes their permits and transition reservations, and requires zero residual active state before Head burial. Expired unconfirmed cross-shard children receive an anchor-specific target fence before inventory retirement, including foreign-locator collisions; ordinary Purge also inva
  7059:     24  | F7-01 — stale-child epoch substitution | **Resolved in code.** `ChildSemantic` is the epoch authority; header decoding cross-checks it. Permits, persisted semantics, transition, current manifest, and control state must have the exact current epoch and lineage before CAS. Rotation advances both and atomically quarantines prior-lineage permits. | `v8_rejects_the_pre_v8_child_epoch_substitution_shape`; `honest_store_rejects_a_stale_child_after_epoch_rotation`; executable model |
  7061:     26  | F7-03 — repair is not a permit invalidation barrier | **Resolved in code.** Selection lineage exists in every required object and store record. Repair and rotation advance the lineage and quarantine every unconsumed prior-lineage permit and reservation in the same transaction as Head CAS. Persisted old children cannot be ordinarily selected. | `repair_atomically_quarantines_every_prior_lineage_permit`; historical-import integration test; TLA+ model |
  7077:     43  | Explicit quarantine range/import | Signed interval and quarantined transition; controller-only fresh `HeadHistoricalImport` snapshot |
  7171:     17  | Repair/rotation is a linearization barrier | The Head transaction calls `quarantine_prior_lineage_permits`, releases prior reservations/accounting, and marks persisted prior-lineage children quarantined. | `repair_atomically_quarantines_every_prior_lineage_permit` |
  7178:     24  | Quarantined material needs fresh import | `HeadHistoricalImport` is controller-only and creates a new parentless snapshot in the current epoch/lineage; it never revives an old permit or ciphertext. | `quarantined_history_requires_a_fresh_controller_import` |
  7180:     26  | One semantic child cannot fund certificate spam | One transactional transition reservation exists per child and is released on success, cancellation, expiry, purge, quarantine, or deletion. | transition reservation and quarantine tests |
  7187:     33  | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
  7188:     34  | Purge cannot finalize Head state | Purge uses its own signed multi-chunk operation and never calls Head mutation completion. Pending Head intents are reconciled while opening, before purge begins. | CLI purge boundary regression; executable model |
  7608:    547      15: | A controller can recover without endorsing corrupt history | `Drop::open_for_repair` authenticates the Head, ACL, and controller authority without traversing selected history and exposes only the Head plus a consuming repair operation. `HeadRepair` then installs a parentless snapshot, resets visibility, replaces rotation state with an explicit quarantined floor, and stops subsequent verification at that certificate. | damaged-history repair/reopen; repair after visibility plus 
  7622:    617      24: | F6-01 — encrypted/public transition semantics can disagree | **Resolved in v7.** There is one authoritative public `ChildSemantic` envelope; private history wire forms omit independent topology. Transitions bind its digest and the full sealed object, while non-Repair parents/predecessors must equal the Head state observed at permit issue. Restricted `open_for_repair` plus `HeadRepair` provides a controller-only quarantined floor. | semantic mismatch, impossible-parent, exact re
  7639:   1211      15: | A controller can recover without endorsing corrupt history | `Drop::open_for_repair` authenticates the Head, ACL, and controller authority without traversing selected history and exposes only the Head plus a consuming repair operation. `HeadRepair` then installs a parentless snapshot, resets visibility, replaces rotation state with an explicit quarantined floor, and stops subsequent verification at that certificate. | damaged-history repair/reopen; repair after visibility plus 
  7735:   1889      95: @dataclass(frozen=True)
  7750:   1904     107: @dataclass(frozen=True)
```

## `docs/colleague-review-integrated-architecture-v2.md`

### purge

```text
   131: | **Control capability** | Management authority for grants, rotation, expiry, visibility, and purge. | Explicit authority tier. |
   135: | **Purge** | A best-effort request to remove ciphertext from active server storage. | Distinct from hide and from cryptographic recall. |
   165: | Hidden revision as mutable tombstone | Umbra | Reject | Use immutable visibility events; purge is a distinct server operation. |
   439: - purge is a separate server deletion operation;
  1020: ### 13.5 Purge and redaction
  1024: - **Purge:** server removes selected ciphertext from active storage and leaves a commitment/tombstone where required.
  1139: | PURGE | Request selected ciphertext removal. |
  1172: POST /v2/object/purge
  1222: ## 17. Lifetime, purge, and tombstones
  1388: - keep the previous bucket floor for visibility/purge metadata transitions where required;
  1472: | A-15 | Storage and backup deletion follow stated policy. | Purge claims. | Restore every replica/backup after purge. |
```

### delete

```text
   165: | Hidden revision as mutable tombstone | Umbra | Reject | Use immutable visibility events; purge is a distinct server operation. |
   396: `Store.Put` reads existing metadata and checks only the capability hash. It does not reject the update when `now >= m.Expiry`. An expired record therefore remains mutable until some `GET`, `DELETE`, or GC path first removes it.
   402: - a compact tombstone prevents the same locator from being recreated until its immutable maximum-lifetime boundary has passed.
   579: `web/src/api.js` transmits `X-Umbra-Cap` on every mutation. Although the server normally hashes and discards it, a malicious or prospectively compelled server can record the raw capability and obtain future edit/delete authority.
   606: An attacker can test locator existence and distinguish an existing object with wrong authority from a missing object. The consolidated protocol should return uniform externally observable responses for missing, expired, deleted, and unauthorized mutation attempts, subject to a carefully designed authenticated local error channel where needed.
   622: `Store` uses one process-wide mutex for all reads, writes, deletes, and GC. GC scans every metadata file while holding that mutex (`store.go:194–218`). This serializes unrelated Drops and allows GC latency to block the entire API.
  1024: - **Purge:** server removes selected ciphertext from active storage and leaves a commitment/tombstone where required.
  1140: | DELETE | Delete the entire Drop from active service. |
  1203: Missing, expired, deleted, and unauthorized requests should be indistinguishable to an unauthenticated remote client in status, body class, and coarse timing. Authenticated clients may receive encrypted error detail that does not create a public oracle.
  1222: ## 17. Lifetime, purge, and tombstones
  1247: A tombstone or creation commitment prevents locator reuse until `absolute_max_expiry`, so an old capability cannot revive a logically deleted identifier under a fresh lifetime.
  1557: 14. tombstones preventing expiry/deletion resurrection;
```

### journal

```text
   589: The server stores only the corresponding per-Drop or per-grant public key and revocation state. This still permits a malicious server to deny or replay service but does not hand it a reusable private bearer secret during normal operation.
   616: `store.go:111–134` writes temporary blob and metadata files, renames the blob first, then renames metadata. There is no directory `fsync`, no file `fsync`, and no journal tying the two records together. A crash can leave new ciphertext with old metadata, or an orphaned temporary file.
   644: Use a client transaction journal with stable operation IDs and repairable phases. The server need not learn the relation, but the client must be able to resume or expose the orphan link.
  1303: - host journal;
  1432: | R-AUTH-01 | Mutation uses scoped request signatures, not replayable bearer caps sent on every write. |
  1466: | A-09 | Server may deny, withhold, replay, or fork state. | Availability and consistency limits. | Return older valid Head, split two clients, and withhold witness updates. |
  1471: | A-14 | Immutable max expiry is enforced by every mutation path. | 180-day maximum. | Update at day 179, replay old requests, restore backups, and attempt resurrection. |
```

### checkpoint

```text
   123: | **Shelf** | The client-side collection of Drop descriptors, grants, checkpoints, and recovery metadata. | Preferred over *Vault* and *Satchel*. “Vault” suggests one stable server object; “Satchel” is less immediately intelligible. |
   282: - detection of internal reordering or gaps when the client has a newer checkpoint.
   284: It does **not** allow a clean client with no checkpoint to distinguish the latest valid state from an older valid state. That requires local checkpoints, gossip, or an independent append-only witness.
   887: - current known Head/checkpoint;
   998:     witness_checkpoint
  1030: Use patches with periodic checkpoints. Let \(r\) be revisions, \(m\) current snapshot size, and \(\Delta_i\) patch sizes.
  1038: Patch/checkpoint storage:
  1041: O\left(m_0+\sum_{i=1}^{r}\Delta_i+\sum_j m_j^{checkpoint}\right)
  1044: Create a checkpoint after a bounded patch count or when cumulative patch size exceeds a configured fraction of the current snapshot.
  1522: Pass at architecture level. Immutable revisions, DAG parents, Head CAS, visibility events, checkpoints, and witnesses cover lost-update, rewrite, rollback, and fork classes without claiming that one control solves all of them.
```

### batch

```text
   612: A metadata claim must include the underlying storage layer. Possible controls include append-only packed segments with bucketed flushes, explicit timestamp normalization where supported, encrypted object stores whose visible object mutation cadence is batched, and strict backup-retention policy. None removes live timing from the process itself.
  1478: | A-21 | Anonymous quota roles do not trivially correlate. | Token unlinkability. | Correlate issuance and redemption by IP, timing, batch, token class, and payment event. |
```

## `docs/fubix-v9-clean-recovery-freshness-model-output.txt`

### journal

```text
     2: malicious service replays catalog and Head: A5
     4: clean-device recovery accepts replay: True
```

### checkpoint

```text
     6: required external monotonic evidence: witness/latest-root, replica quorum, or offline checkpoint
```

## `docs/fubix-v9-verification-command-output.txt`

### purge

```text
    87: ### fubix-v9-catalog-clock-purge-model.py
    94: purge-history liveness model
    95: Head remains after purge: True
    96: required history remains after purge: False
```

### journal

```text
    61: multi-step Delegate/Revoke policy replay accepted: True
   111: checkpoint after replayed recovery: A5
   118: malicious service replays catalog and Head: A5
   120: clean-device recovery accepts replay: True
```

### checkpoint

```text
    58: protocol-v9 policy, checkpoint, and proof-quota model
    65: all exact local/device/witness checkpoints accepted on their branch: True
    67: dual-branch witness cannot override ancestry: True
   106: ### fubix-v9-checkpoint-recovery-model.py
   108: persisted Shelf checkpoint: A10
   110: successful mutation omitted from accepted ancestry: True
   111: checkpoint after replayed recovery: A5
   122: required external monotonic evidence: witness/latest-root, replica quorum, or offline checkpoint
```

## `docs/fubix-v8-policy-laundering-model.py`

### purge

```text
    24:     "DELEGATE", "REVOKE", "ROTATE", "PURGE", "DELETE",
```

### delete

```text
    24:     "DELEGATE", "REVOKE", "ROTATE", "PURGE", "DELETE",
```

### freeze

```text
    26: CONTROLLER = frozenset(RIGHTS)
    28: @dataclass(frozen=True)
    32:     rights: frozenset[str]
    54: def permits(a: Authority, required: frozenset[str], at: int) -> bool:
    63:                        required: frozenset[str], at: int) -> bool:
    82:         if not permits(parent, frozenset({"READ", "DELEGATE"}), at):
    94: @dataclass(frozen=True)
   104: @dataclass(frozen=True)
   109:     required: frozenset[str]
   144:     "1-delegator", "K_D", frozenset({"READ", "DELEGATE", "EXPIRY"}),
   163: p1 = Proof(m0, m1, valid_policy, frozenset({"READ", "DELEGATE"}), 10, "K_D")
   173: p3 = Proof(m2, m3, malformed_policy, frozenset({"READ", "DELEGATE"}), 30, "K_A")
   178: p4 = Proof(m3, m4, valid_policy, frozenset({"EXPIRY"}), 40, "K_D")
   220: rp1 = Proof(m0, r1, valid_policy, frozenset({"READ", "DELEGATE"}), 10, "K_D")
   224: rp3 = Proof(r2, r3, root_replaced_policy, frozenset({"READ", "DELEGATE"}), 30, "K_FAKE_ROOT")
   226: rp4 = Proof(r3, r4, valid_policy, frozenset({"EXPIRY"}), 40, "K_D")
```

## `docs/fubix-v2-security-review.md`

### purge

```text
    28: 4. **Purge/delete authorization uses stale per-object ACLs and is not gated by successful authorization at the current Head.** A revoked former delegate can still purge historical ciphertext that retains the old ACL.
    53: - `fubix-store`: authorization, CAS, purge/delete, tombstones, expiry, consistency repair.
   207: The protocol defines separate rights for `APPEND`, `EDIT`, `MERGE`, `HIDE`, `EXPIRY`, `DELEGATE`, `REVOKE`, `ROTATE`, `PURGE`, `DELETE`, and `TRANSFER`.
   262: - deletion/purge anchored to a current management object.
   345: ## C-04 — Revoked historical authorities can still purge ciphertext
   356: The purge/delete routine claims the primary object is the authorization anchor, but successful primary authorization is not a prerequisite for processing targets:
   366: A former delegate with `PURGE` or `DELETE` whose Grant has been revoked in the current Head still retains:
   372: It can sign a purge request that fails authorization against the current Head but succeeds against historical child objects, causing their ciphertext to be deleted.
   374: The inverse is also broken: a newly granted controller is absent from old immutable ACLs and therefore cannot purge older history even when the current Head grants that authority.
   384:    - a two-stage purge manifest signed by current management authority and validated by the store.
   387:    - revoked old controller attempting to purge old and new objects;
   462: **Required fix:** Every hash referenced by an authenticated Head or authenticated revision must resolve to the exact expected object, unless an authenticated purge/redaction tombstone explicitly accounts for it. Absence must be a hard integrity error with a distinct incomplete-history state.
   649: ## H-15 — Purge/delete cannot process the supported maximum history
   653: A purge request accepts at most 256 target locators. Revision traversal permits up to 4096 objects. `purge_history()` and `delete()` collect all reachable locators and issue one request; there is no chunking or transaction manifest.
   655: Large Drops therefore cannot reliably purge or delete all supported history through the provided client path.
   657: **Required fix:** Introduce a signed, idempotent multi-part purge manifest with an operation ID and target-set commitment. Process bounded chunks, verify completion, and delete the current control anchor only after all intended children have been accounted for.
   746: | Revision purge/delete | **Fail for full model** | Stale ACL exploit and 256-target cap make destructive semantics unsafe/incomplete |
   788: 5. Anchor purge/delete to current control authority and authenticated reachability.
   794: 2. Treat every missing referenced object as an integrity failure unless covered by an authenticated purge marker.
   807: 6. Add durable multi-part purge manifests for histories larger than 256 objects.
```

### delete

```text
    28: 4. **Purge/delete authorization uses stale per-object ACLs and is not gated by successful authorization at the current Head.** A revoked former delegate can still purge historical ciphertext that retains the old ACL.
    53: - `fubix-store`: authorization, CAS, purge/delete, tombstones, expiry, consistency repair.
   168: recovered: operation=delete; capability=SECRET-B; phase=3
   207: The protocol defines separate rights for `APPEND`, `EDIT`, `MERGE`, `HIDE`, `EXPIRY`, `DELEGATE`, `REVOKE`, `ROTATE`, `PURGE`, `DELETE`, and `TRANSFER`.
   356: The purge/delete routine claims the primary object is the authorization anchor, but successful primary authorization is not a prerequisite for processing targets:
   366: A former delegate with `PURGE` or `DELETE` whose Grant has been revoked in the current Head still retains:
   372: It can sign a purge request that fails authorization against the current Head but succeeds against historical child objects, causing their ciphertext to be deleted.
   462: **Required fix:** Every hash referenced by an authenticated Head or authenticated revision must resolve to the exact expected object, unless an authenticated purge/redaction tombstone explicitly accounts for it. Absence must be a hard integrity error with a distinct incomplete-history state.
   649: ## H-15 — Purge/delete cannot process the supported maximum history
   653: A purge request accepts at most 256 target locators. Revision traversal permits up to 4096 objects. `purge_history()` and `delete()` collect all reachable locators and issue one request; there is no chunking or transaction manifest.
   655: Large Drops therefore cannot reliably purge or delete all supported history through the provided client path.
   657: **Required fix:** Introduce a signed, idempotent multi-part purge manifest with an operation ID and target-set commitment. Process bounded chunks, verify completion, and delete the current control anchor only after all intended children have been accounted for.
   665: `crates/fubix-store/src/engine.rs:598-669` removes metadata whose payload is missing without leaving a tombstone. The same locator can subsequently be recreated even though its original capability may still circulate. Preserve the original absolute maximum and a tombstone/reservation during repair.
   719: | Expiry | Normal object creation records an immutable maximum lifetime and uses tombstones on ordinary deletion |
   726: | Store design | Transactional redb state, expiry indexes, nonce replay records, tombstones, and consistency checking are present |
   746: | Revision purge/delete | **Fail for full model** | Stale ACL exploit and 256-target cap make destructive semantics unsafe/incomplete |
   788: 5. Anchor purge/delete to current control authority and authenticated reachability.
   848: - The review does **not** claim that the store intentionally permits revoked delegates to delete the current Head. C-04 is narrower and stronger: historical child records retain stale ACLs and are processed even when primary authorization fails.
```

### journal

```text
    52: - `fubix-client`: Drop operations, revision traversal, Shelf recovery, local encrypted state, transaction journal, Grants, transport.
   134: | Local journal | Every journal row and every phase rewrite uses the same `LocalStore.key` and constant `JOURNAL_AAD` | Yes |
   162: The supplied review probe reproduced the project’s HKDF derivation and fixed-nonce XChaCha20-Poly1305 behavior using libsodium. Two local-journal plaintexts produced:
   175: - A local attacker who obtains multiple journal rows can recover capabilities and operation data from known or inferred entries.
   188: 7. Migrate or re-encrypt local Shelf/journal state under a new framing version before accepting it into a corrected client.
   321: A malicious or compelled server can replay an older valid Head, restoring older Grant state, old content selection, or prior expiry state without the shipped clients reliably detecting it. The UI can display a witnessed state without verifying that the current Drop state was witnessed.
   424: - no server-visible append inbox, branch registry, or local durable journal records the orphan revision hash;
   443: **Required fix:** Sign a canonical hash of the complete mutation request, including the optional authority set and every clear metadata field. On read, derive the expected server authority representation from authenticated encrypted Grant state and compare it with the returned server record.
   539: **Required fix:** Merge into an existing descriptor; preserve original creation time, title, tags, and prior checkpoint. Track exact old and new `SlotAddress` values in a durable dirty journal so migration or deletion updates both locations.
   726: | Store design | Transactional redb state, expiry indexes, nonce replay records, tombstones, and consistency checking are present |
   778: 4. Use separate local-state framing for Shelf and journal records, each with unique random nonces.
   786: 3. Sign the full canonical request, including replacement ACLs and all clear metadata.
   830: | A-04 | The service can be malicious or prospectively compelled. | Rollback, ACL, metadata, and signed-client findings. | Instrument selective replay, request mutation, split views, and targeted client delivery. |
   846: - The review does **not** claim that every encrypted object is immediately decryptable by the server. C-01 states that repeated contexts expose XOR relations and can enable recovery where plaintext is known or structured; the executable journal example demonstrates exact recovery.
```

### checkpoint

```text
    27: 3. **Rollback and witness protection are not actually enforced by either shipped client.** The browser destroys the checkpoint before comparing it; the CLI does not compare it at all.
   222: - witness checkpoint.
   286: 1. `Shelf::record(...)`, which unconditionally replaces the descriptor and sets the checkpoint to the newly served Head;
   287: 2. `Shelf::observe(...)`, which compares the same Head to the checkpoint just written;
   290: An old valid Head returned by a malicious server therefore replaces the newer checkpoint before any comparison can reject it.
   294: The CLI helper opens a Drop directly through `Drop::open`. It does not load and compare the Shelf checkpoint before accepting the Head. Its status renderer treats the mere presence of `head.witness` as `WitnessState::Witnessed`.
   296: ### Checkpoint incompleteness
   305: The checkpoint does not commit to the authenticated Head ciphertext or a complete canonical Head digest.
   309: `WitnessCheckpoint` contains only:
   325: 1. Load the prior local checkpoint **before** fetching or accepting a new Head.
   326: 2. Check the new Head against the prior checkpoint before mutating Shelf state.
   341: 8. Model clean-device recovery honestly: without an independent witness or out-of-band checkpoint, rollback remains undetectable.
   533: - a checkpoint derived from the newly served Head.
   539: **Required fix:** Merge into an existing descriptor; preserve original creation time, title, tags, and prior checkpoint. Track exact old and new `SlotAddress` values in a durable dirty journal so migration or deletion updates both locations.
   796: 4. Compare local checkpoints before state mutation and reject same-generation divergence.
```

### batch

```text
   653: A purge request accepts at most 256 target locators. Revision traversal permits up to 4096 objects. `purge_history()` and `delete()` collect all reachable locators and issue one request; there is no chunking or transaction manifest.
   657: **Required fix:** Introduce a signed, idempotent multi-part purge manifest with an operation ID and target-set commitment. Process bounded chunks, verify completion, and delete the current control anchor only after all intended children have been accounted for.
```

### freeze

```text
   474: **Required fix:** Verify the attestation mode and signature/MAC before accepting an object into the revision DAG or visibility log. Invalid audit-mode objects must block or enter a quarantined tampered state. Implement a real keyed group tag for visibility events or state that visibility events are unattributed in group-ambiguous mode.
   766: ## Phase 0 — Freeze and relabel
   817: 7. Commission independent protocol and implementation audits after the v3 design is frozen, not before.
```

## `docs/fubix-v6-security-review.md`

### purge

```text
    37: | **F6-08** | **High/Medium** | Client purge/delete enumeration omits transitions, Grant envelopes, attachments, and abandoned children | A successful delete makes residual objects unavailable through normal fetch but does not remove all anchor-bound ciphertext and metadata from active storage. |
   120: Attacker prerequisite: one active Grant with `APPEND` plus `EDIT`, or `HIDE` for the visibility variant. The attacker does not need `DELETE`, `PURGE`, `REVOKE`, `ROTATE`, or controller authority.
   611: `purge_history()` and `delete()` use this list:
   653: - purge;
   786: | A6-02 | `EDIT`, `HIDE`, `DELETE`, and `PURGE` are intentionally distinct authorities. | Severity of F6-01 and F6-08 | Verify rights masks and product UI; if every editor is intentionally a controller, revise the authorization model rather than retaining false attenuation. |
   906: - source-level tracing of child permits, transition permits, Head CAS, Grant evidence, attribution modes, Invitation derivation, resource counters, purge/delete, formal models, and keyfiles;
   926: No. `EDIT` authority permits creating a new version, not permanently destroying the ability of every clean client to open the Drop or invalidating the entire verifiable transition history. The separate `DELETE`/`PURGE` rights demonstrate intended attenuation. F6-01 crosses that boundary.
```

### delete

```text
    20: A legitimate holder of `EDIT` or `HIDE` authority can therefore sign and commit a valid forward Head transition that ordinary clean clients subsequently reject. This allows permanent Drop unavailability and history corruption without `DELETE`, without server compromise, and without breaking Ed25519, AEAD, hashing, CAS, or witness verification.
    37: | **F6-08** | **High/Medium** | Client purge/delete enumeration omits transitions, Grant envelopes, attachments, and abandoned children | A successful delete makes residual objects unavailable through normal fetch but does not remove all anchor-bound ciphertext and metadata from active storage. |
   120: Attacker prerequisite: one active Grant with `APPEND` plus `EDIT`, or `HIDE` for the visibility variant. The attacker does not need `DELETE`, `PURGE`, `REVOKE`, `ROTATE`, or controller authority.
   142: - destruction of usable history by an editor lacking delete authority;
   600: Complexity is O(1) counter maintenance per create/delete, plus O(n) eventual anchor inventory or collection.
   602: # 11. F6-08 — Delete does not remove every anchor-bound object
   611: `purge_history()` and `delete()` use this list:
   630: `finalize_delete()` validates the Head generation/manifest and then buries the Head. It does not assert that the anchor has zero remaining children:
   636: After the Head is deleted, ordinary `fetch()` refuses anchor-bound child objects because the live Head no longer exists. This prevents normal application retrieval. However:
   641: - the README claim that delete accounts for “every anchor-bound target” is false;
   656: Delete flow:
   671: This costs O(1) index insertion/removal and O(n) delete enumeration for n anchor-bound records.
   731: DeletedHead ==> NoLiveAnchorChild
   786: | A6-02 | `EDIT`, `HIDE`, `DELETE`, and `PURGE` are intentionally distinct authorities. | Severity of F6-01 and F6-08 | Verify rights masks and product UI; if every editor is intentionally a controller, revise the authorization model rather than retaining false attenuation. |
   788: | A6-04 | No unreviewed external repair tool or complete anchor-child index exists outside the archive. | Persistence of F6-01 and F6-08 | Search deployment code and operational tooling; execute a recovery/delete drill against a corrupted Drop. |
   795: | A6-11 | “Delete” is expected to remove active operator-controlled records, while recipient copies/backups have separately qualified semantics. | F6-08 | After delete, inspect every storage table and backup tier for the anchor and child records. |
   804: | Database attacker | Plaintext remains protected, but public transition/Grant graph, control-anchor groupings, and residual post-delete records are available. |
   860: - Freeze creates during delete.
   869: - Model abandoned permits, storage quotas, and incomplete delete sets.
   887: | Proposed anchor-child index update | O(1) per child insert/delete | O(n) locators for n anchor-bound objects |
   888: | Complete delete | O(n) | O(batch) client/server working memory |
   906: - source-level tracing of child permits, transition permits, Head CAS, Grant evidence, attribution modes, Invitation derivation, resource counters, purge/delete, formal models, and keyfiles;
   926: No. `EDIT` authority permits creating a new version, not permanently destroying the ability of every clean client to open the Drop or invalidating the entire verifiable transition history. The separate `DELETE`/`PURGE` rights demonstrate intended attenuation. F6-01 crosses that boundary.
```

### checkpoint

```text
   548: - Make compaction/checkpointing a signed protocol operation before the committed history limit is reached.
   806: | Malicious server | Transition chain, aggregate manifests, local checkpoints, and independent witnesses materially reduce rollback/splice attacks. A malicious server still controls availability and browser delivery. |
```

### batch

```text
   883: | Revision/content sealing | O(m) for m bytes | O(m), or O(chunk) with streaming redesign |
   888: | Complete delete | O(n) | O(batch) client/server working memory |
```

### freeze

```text
    40: | **F6-11** | **Low** | Visibility object hashing reuses the visibility-signature domain label | Domain separation is weaker than intended and should be corrected before protocol freeze. No practical cross-primitive collision exploit was established. |
   201: Repair must be explicit, visible, and incapable of silently rewriting a valid history. It should quarantine the invalid forward state and permit migration to a fresh epoch/snapshot.
   658: 1. Freeze new child authorization for the anchor.
   860: - Freeze creates during delete.
   934: The owner can sign a newer Head, but the transition chain still contains the invalid certificate/child relation. Clean full-history verification follows that chain and rejects it. No shipped quarantine/repair operation cuts over from a last-known-good manifest while preserving an explicit corruption record.
```

## `docs/fubix-v10-postremediation-build-metadata.json`

### journal

```text
     8:     ".github/workflows/fubix-v10-journal-model.yml",
    12:     "formal/fubix_v10_false_rejection_journal_model.py"
```

## `docs/fubix-v8-checkpoint-fork-model.py`

### checkpoint

```text
     2: """Executable model of Fubix v8's higher-generation checkpoint bypass.
     4: Mirrors Shelf::verify_checkpoint():
     8:   * higher generation is accepted without proving ancestry.
    11: while omitting the locally checkpointed manifest.
    24: class Checkpoint:
    31: def verify_checkpoint_v8(current: Manifest, current_grants: str,
    32:                          absolute_max_expiry: int, previous: Checkpoint) -> bool:
    39:     return True  # No ancestry check for a higher-generation Head.
    54: def contains_checkpoint(tip: Manifest, by_digest: dict[str, Manifest], checkpoint: Checkpoint) -> bool:
    56:     while cursor.generation > checkpoint.generation:
    60:     return cursor.generation == checkpoint.generation and cursor.digest == checkpoint.manifest_digest
    70: checkpoint = Checkpoint(10, observed.digest, "P-A10", 9999)
    73: # from generation 5 and extend it one generation beyond the local checkpoint.
    81: print("protocol-v8 higher-generation checkpoint bypass model")
    82: print(f"local checkpoint: generation {checkpoint.generation}, manifest {checkpoint.manifest_digest}")
    84: print(f"v8 checkpoint comparison accepts: {verify_checkpoint_v8(served, 'P-B11', 9999, checkpoint)}")
    86: print(f"alternate chain contains checkpointed manifest: {contains_checkpoint(served, all_manifests, checkpoint)}")
    90: assert verify_checkpoint_v8(served, "P-B11", 9999, checkpoint)
    92: assert not contains_checkpoint(served, all_manifests, checkpoint)
    95: # through the exact checkpoint digest at the exact checkpoint generation.
    96: corrected = verify_checkpoint_v8(served, "P-B11", 9999, checkpoint) and contains_checkpoint(
    97:     served, all_manifests, checkpoint
    99: print(f"corrected ancestry-aware verifier accepts: {corrected}")
```

### batch

```text
    43:     cursor = tip
    44:     while cursor.generation > 1:
    45:         if not cursor.signed or cursor.previous not in by_digest:
    47:         parent = by_digest[cursor.previous]
    48:         if parent.generation + 1 != cursor.generation:
    50:         cursor = parent
    51:     return cursor.digest == "M1" and cursor.signed
    55:     cursor = tip
    56:     while cursor.generation > checkpoint.generation:
    57:         if cursor.previous not in by_digest:
    59:         cursor = by_digest[cursor.previous]
    60:     return cursor.generation == checkpoint.generation and cursor.digest == checkpoint.manifest_digest
```

### freeze

```text
    16: @dataclass(frozen=True)
    23: @dataclass(frozen=True)
```

## `docs/fubix-v5-tlc-output.txt`

### purge

```text
    14: while ModelBound limits nonce claims, changed-command rejections, purge
```

## `docs/PROTOCOL-v7.md`

### purge

```text
    56: released on cancellation, successful CAS, Purge of its child, or Drop deletion.
   139: ## 7. Purge and deletion
   141: Ordinary Purge uses caller-signed bounded target manifests. Whole-Drop Delete
```

### delete

```text
    54: object at the same adversarially selected locator, so cleanup never deletes the
   141: Ordinary Purge uses caller-signed bounded target manifests. Whole-Drop Delete
   144: invalidates pending permits and transition reservations, tombstone-fences their
   148: retaining its tombstone.
```

### lock

```text
    53: anchor-specific expiry fence. Such a fence can coexist with a different Drop's
   132: inventory records are retained until a cross-shard fence is durable. A
   144: invalidates pending permits and transition reservations, tombstone-fences their
```

### freeze

```text
    62: visibility tip, and replaces any rotation cutover with a `Quarantined` floor.
    67: Editor or Reader. It is recovery/compaction, not proof that quarantined history
   143: Head shard freezes new creates, enumerates the complete anchor-child inventory,
```

## `docs/SECURITY-REMEDIATION-v3.md`

### purge

```text
    15: | C-04 stale child ACL purge | Implemented: immutable children carry no replicated ACL, only `control_anchor`; every destructive request is authorized against the current exact Head generation | stale-authority and foreign-target store tests |
    30: | H-15 256-target purge cap | Implemented: signed durable multi-part manifests, complete target-set hash, final marker, retry tombstones, and abandoned-progress GC | >256-history integration test |
```

### delete

```text
    30: | H-15 256-target purge cap | Implemented: signed durable multi-part manifests, complete target-set hash, final marker, retry tombstones, and abandoned-progress GC | >256-history integration test |
```

### journal

```text
    12: | C-01 fixed AEAD nonce | Implemented: explicit v3 envelope, fresh serialized nonce, key commitment, hard legacy rejection | AEAD uniqueness, bit-flip, replay-generation, and legacy-version tests |
```

### checkpoint

```text
    14: | C-03 rollback/witness non-functional | Implemented in clients: prior checkpoint is loaded before `Drop::open_checked`; complete Head digest and Grant hash are pinned. Witness receipts bind the Head and verify inclusion/signature/consistency | rollback integration test and Merkle proof suite |
```

## `docs/fubix-v9-catalog-clock-purge-model.py`

### purge

```text
     2: """Executable abstraction of v9 catalog epoch placement and purge-history liveness."""
    39: def purge_case() -> None:
    43:     # v9 purge_history deletes all history locators but not the Head.
    48:     print("purge-history liveness model")
    49:     print("Head remains after purge:", head_present)
    50:     print("required history remains after purge:", required_history_present)
    57:     purge_case()
```

### delete

```text
    43:     # v9 purge_history deletes all history locators but not the Head.
```

## `docs/PROTOCOL-v4.md`

### delete

```text
    87: | Tombstone removal | server clock at immutable maximum | prevents resurrection before the original lifetime boundary |
```

### journal

```text
    63: shard. A durable accepted permit is replayable after a crash because it records
```

### checkpoint

```text
   125: ## 6. Checkpoints and witnesses
   127: Local checkpoints persist the exact signed Head-manifest digest, generation,
   136: This avoids recursion while retaining a signed ancestry anchor.
```

## `docs/FUBIX-v10-SECURITY-DISPOSITION.md`

### purge

```text
    17: | F9-10 | Closed: purge is named as shredding and controller deletion authenticates without traversing purged semantic history. |
    33: | F10-04 | Closed: CLI purge no longer calls Head mutation finalization. Purge completion is confined to its signed purge state machine; any prior Head intent is reconciled during open. |
    39: purge cannot erase reader copies, operator backups, or other replicas.
```

### delete

```text
    16: | F9-09 | Closed: prune on every catalog write, live-boundary retention, short empty tombstones, durable published removal. |
```

### journal

```text
     8: | F9-01 | Closed: durable-profile preflight; exact canonical signed-request/successor journal before CAS; atomic local anchor after CAS; catalog and post-publish persistence before success; browser host acknowledgements. |
    30: | F10-01 | Closed: the journal stores the complete canonical signed CAS request before send. Recovery validates its signature and all request/predecessor/successor bindings and replays those identical bytes only when the authenticated service state is the exact predecessor. Exact successor and descendant states finalize without reconstruction or replay; unavailable, malformed, corrupt, and forked states preserve the journal. |
    50: | F10R-01 | Closed: the response-driven journal deletion API was removed. Every post-send outcome, including apparent acceptance, preserves the exact request until an authenticated follow-up observation proves the successor/descendant and durable anchoring completes. Integration tests cover false acceptance and replace a successfully committed Head CAS response with every protocol rejection code. Automatic edit/rotation retry on an ambiguous `Conflict` was removed. |
    51: | F10R-02 | Closed: the journal capability validates and replays only its signed request. `open_reconciling_mutation` opens and returns with the current caller capability; a Control journal replayed through a Read link remains exactly Read. |
```

### checkpoint

```text
     9: | F9-02 | Closed: recovered checkpoints remain candidates; existing anchors and capabilities are retained; all anchors require exact authenticated ancestry before promotion. |
    30: | F10-01 | Closed: the journal stores the complete canonical signed CAS request before send. Recovery validates its signature and all request/predecessor/successor bindings and replays those identical bytes only when the authenticated service state is the exact predecessor. Exact successor and descendant states finalize without reconstruction or replay; unavailable, malformed, corrupt, and forked states preserve the journal. |
    31: | F10-02 | Closed: successor anchoring is idempotent. An already anchored exact successor or newer proven descendant is preserved, the mutation phase can advance again safely, and an anchored-predecessor contradiction fails closed. |
    50: | F10R-01 | Closed: the response-driven journal deletion API was removed. Every post-send outcome, including apparent acceptance, preserves the exact request until an authenticated follow-up observation proves the successor/descendant and durable anchoring completes. Integration tests cover false acceptance and replace a successfully committed Head CAS response with every protocol rejection code. Automatic edit/rotation retry on an ambiguous `Conflict` was removed. |
```

## `docs/fubix-v10-postremediation-modified-files-full.md`

### purge

```text
   476: 7. **Operation isolation:** purge and other non-Head operations do not invoke Head-journal completion unless they created that journal.
   528: ## R10-05 — Purge is not universal erasure
   530: Server-side ciphertext purge cannot remove plaintext already copied by recipients, screenshots, exports, endpoint caches, undeclared provider snapshots, or forensic captures.
```

### delete

```text
   121:           find crates -maxdepth 2 -type f -name '*.cdx.json' -delete
   124:           find crates -maxdepth 2 -type f -name '*.cdx.json' -delete
   301: The vulnerable client interpreted the rejection as proof that no state transition occurred and deleted `Q`.
   330: - no post-send transport, HTTP, decoding, application, conflict, or service error automatically deletes a prepared mutation;
```

### journal

```text
     3: --- .github/workflows/fubix-v10-journal-model.yml ---
     5: name: FUBIX v10 journal-state model
    26:           output="$(python3 formal/fubix_v10_false_rejection_journal_model.py)"
    29:           grep -Fq 'vulnerable journal retained: False' <<<"$output"
    30:           grep -Fq 'fixed journal retained after rejection: True' <<<"$output"
   228: The submitted `weda.zip` tree materially implements the previously requested durable, byte-for-byte replay mechanism. The exact signed CAS command is persisted and the recovery state machine distinguishes predecessor, successor, authenticated descendant, fork, unavailable, and corrupt observations.
   232: 1. a service could commit the exact prepared CAS and then return an unauthenticated rejection, causing the client to erase the only recovery journal;
   233: 2. reconciliation could substitute the journal-associated authority for the capability actually supplied by the caller;
   234: 3. the browser path could advance in-memory journal state before host persistence had acknowledged durable storage;
   252: No primitive break was established in XChaCha20-Poly1305, Ed25519, HPKE, HKDF, BLAKE3, or the canonical request encoding.
   261: - replaying older authentic state;
   273: ## F10R-01 — Post-commit false rejection erased the only prepared mutation journal
   284: - `Q` be the canonical signed CAS request persisted in the local journal.
   308: local journal:     absent
   311: The service may then replay `P`. Because the client discarded the only object committing to `S`, later ancestry verification begins from `P` and cannot prove that the user previously caused `S` to be committed.
   324: The only safe journal-clearing evidence is an authenticated remote state satisfying one of the protocol’s terminal reconciliation conditions.
   331: - the exact canonical signed request remains available for byte-for-byte replay;
   332: - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   333: - exact predecessor state triggers replay of the identical signed request;
   334: - unrelated forks, unavailable state, and corrupt state preserve the journal and fail closed;
   340: ClearPreparedJournal(Q)
   347: ## F10R-02 — Reconciliation could substitute journal authority for caller authority
   352: The journal contains enough material to replay the already signed mutation. That does not authorize the client to replace the capability through which the caller opened the Drop.
   354: A reconciliation path returning the journal-associated authority creates an authority-substitution hazard. For example:
   361: Recovery may need to replay the previously signed Control operation, but the returned live `Drop` handle must still have only Read authority.
   367: 1. authority needed to replay the immutable signed request already in the journal; and
   372: ## F10R-03 — Browser journal state could precede durable host persistence
   382: WASM marks journal prepared
   388: The remote successor can then exist without a recoverable local journal.
   395: serialize exact prepared journal
   401: Host failure leaves the mutation unsent and the in-memory state non-final. Completion similarly requires durable successor checkpoint persistence before journal cleanup.
   416: The corrected tree updates executable-model paths and labels where a v10 counterpart exists and adds a dedicated false-rejection journal model. The model explicitly distinguishes:
   420: - exact predecessor replay;
   451:   -- remote == P --> replay exact Q
   461:   -- durable journal removal --> COMPLETE
   464: A stale journal found with an already anchored successor is a recoverable crash state, not automatic corruption.
   470: 1. **Deterministic replay:** the exact signed command can be retransmitted byte-for-byte.
   475: 6. **Capability preservation:** journal recovery does not change the authority supplied by the current caller.
   476: 7. **Operation isolation:** purge and other non-Head operations do not invoke Head-journal completion unless they created that journal.
   498: ## R10-02 — Idempotency retention and journal lifetime must be reconciled
   502: If the server Head remains at the exact predecessor, replaying the exact signed request is safe under CAS semantics. If the state has advanced through an unrelated path, the client must not infer non-commit from the missing idempotency record.
   507: - maximum local journal retention, if any;
   546: | A10R-03 | Service replies are treated as adversarial hints, not commit proofs. | False-rejection resistance | Commit then return every rejection/error variant; verify journal preservation. |
   549: | A10R-06 | Current caller authority is retained independently from journal replay material. | Capability attenuation | Reconcile Control-authored journals through Read/Edit/Control links in every combination. |
   550: | A10R-07 | Server request-idempotency records are keyed by a complete canonical-command commitment. | No request confusion | Reuse one request identifier while changing operation, target, generation, body, and signature. |
   551: | A10R-08 | A monotonic external anchor exists whenever latest-state recovery is claimed. | Clean-device freshness | Replay a complete authentic historical catalog and Head to a clean profile. |
   552: | A10R-09 | All local writers use the same lock and journal protocol. | No lost local state | Run concurrent CLI/browser/device mutations with controlled interleavings. |
   559: | Commit then return `Accepted` | Authenticate and durably anchor successor; clear journal afterward. |
   560: | Commit then return `Rejected(Conflict)` | Preserve journal; next reconciliation anchors exact successor. |
   561: | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   562: | Do not commit; return `Rejected` | Preserve journal; exact predecessor causes byte-identical replay. |
   563: | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   564: | Return corrupt Head | Fail closed; retain journal. |
   565: | Return unavailable state | Preserve journal; do not report durable success. |
   566: | Crash after prepare before send | Replay exact request from predecessor. |
   568: | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   569: | Open Control-authored journal through Read Link | Recover request if needed; returned handle remains Read-only. |
   571: | Browser terminates after host commit acknowledgement | Journal remains recoverable. |
   590: A digest alone is insufficient because deterministic replay requires the original bytes.
   606: A transactional local database can reduce routine write amplification without changing the journal invariants.
   617: - exact-request and journal-lifecycle review;
   627: The corrected tree closes the newly identified false-rejection journal-loss path without weakening request-bound idempotency or exact-ancestry verification.
   629: The correction deliberately does **not** treat ordinary rejection as a terminal state. This can retain a journal longer after a genuine non-commit, but that is the correct fail-closed result under a malicious-service model. Availability inconvenience is preferable to silently discarding the only evidence of a possibly committed successor.
   666: --- formal/fubix_v10_false_rejection_journal_model.py ---
   669: """Executable abstract model for post-commit false rejection and journal durability."""
   703:     journal: Request | None
   706:         assert self.journal is not None
   707:         reply = server.cas(self.journal)
   709:             self.journal = None  # invalid: unauthenticated negative evidence
   713:         assert self.journal is not None
   714:         reply = server.cas(self.journal)
   715:         # A service reply never clears the journal. Only authenticated remote state does.
   719:         assert self.journal is not None
   720:         if server.head == self.journal.successor:
   721:             self.checkpoint = self.journal.successor
   722:             self.journal = None
   724:         if server.head == self.journal.predecessor:
   725:             reply = server.cas(self.journal)  # exact signed bytes, byte-for-byte replay
   726:             if server.head == self.journal.successor:
   727:                 self.checkpoint = self.journal.successor
   728:                 self.journal = None
   729:                 return "replayed-and-anchored"
   737: req = Request(pred, succ, b"canonical-signed-CAS-request")
   744: print("vulnerable journal retained:", v_client.journal is not None)
   751: print("fixed journal retained after rejection:", f_client.journal is not None)
   755: journal_authority = "control"
   757: vulnerable_returned_authority = journal_authority
```

### lock

```text
   520: One local writer lock must span the complete sequence. Required tests include process termination while holding the lock and recovery from stale lock metadata.
```

### checkpoint

```text
   228: The submitted `weda.zip` tree materially implements the previously requested durable, byte-for-byte replay mechanism. The exact signed CAS command is persisted and the recovery state machine distinguishes predecessor, successor, authenticated descendant, fork, unavailable, and corrupt observations.
   244: - local Shelf checkpoint advancement;
   307: local checkpoint:  P
   311: The service may then replay `P`. Because the client discarded the only object committing to `S`, later ancestry verification begins from `P` and cannot prove that the user previously caused `S` to be committed.
   332: - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   335: - user-visible success occurs only after the successor checkpoint crosses the defined local durability boundary.
   342:        ∧ DurableLocalCheckpointContains(ExpectedSuccessor(Q))
   401: Host failure leaves the mutation unsent and the in-memory state non-final. Completion similarly requires durable successor checkpoint persistence before journal cleanup.
   422: - authenticated descendant handling;
   458:   -- durable local checkpoint(S) --> SUCCESSOR_DURABLY_ANCHORED
   488: - trusted-device checkpoint gossip;
   490: - or an offline signed recovery checkpoint stored with the Recovery Key.
   509: - proof requirements for successor descendants;
   547: | A10R-04 | Successor ancestry verification is complete and fail-closed. | Safe descendant reconciliation | Return sibling forks, omitted proofs, malformed chains, and valid longer alternate forks. |
   561: | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   563: | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   568: | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   580: - `h` be the authorization/Head ancestry length inspected during reconciliation;
   592: Successor/descendant verification requires:
   627: The corrected tree closes the newly identified false-rejection journal-loss path without weakening request-bound idempotency or exact-ancestry verification.
   646: - RFC 9162 — Certificate Transparency Version 2.0; append-only consistency does not by itself prove application-object latest-state freshness or Head ancestry.
   702:     checkpoint: bytes
   721:             self.checkpoint = self.journal.successor
   727:                 self.checkpoint = self.journal.successor
   731:         return "fork-or-descendant-requires-proof"
   745: print("successor recoverably anchored:", v_client.checkpoint == succ)
   753: print("fixed successor anchored:", f_client.checkpoint == succ)
```

### freeze

```text
   678: @dataclass(frozen=True)
```

## `docs/asd2-v3-static-evidence.md`

### purge

```text
   160:     22 |     Admission, CasRequest, CreateRequest, FetchRequest, Operation, PurgeRequest, QuotaRequest,
   162:     24 |     MAX_PURGE_TARGETS, PurgeManifest, authority_set_hash, body_hash, endpoint, purge_body,
   163:     25 |     purge_target_set_hash,
   574:     85 |     /// Purge ciphertext from active storage.
   575:     86 |     pub const PURGE: &str = "/v3/object/purge";
   910:    837 |             .purge(
   911:    838 |                 Operation::Purge,
   924:    857 |             .purge(
   925:    858 |                 Operation::Purge,
   938:    878 |             .purge(
  1093:    244 |                 self.purge_chunk(
  1107:    262 |         self.purge_chunk(
  1120:    277 |     async fn purge_chunk(
  1125:    282 |         manifest: PurgeManifest,
  1140:    295 |             body_hash: body_hash(&purge_body(&manifest, batch_index, finalize, &targets)),
  1410:     37 | //! ciphertext before that boundary, use [`Drop::delete`] or [`Drop::purge`],
  1488:    577 |     /// [`Drop::purge`] is the operation that removes ciphertext.
  1604:    302 |         let request = PurgeRequest {
  1731:    751 |     assert!(targets.len() > fubix_proto::wire::MAX_PURGE_TARGETS);
  1758:    199 |     /// Management authority over grants, rotation, expiry, visibility, and purge.
  2025:    375 |         Command::Purge { link, yes } => purge(&context, &link, yes).await,
  2111:     37 | //! ciphertext before that boundary, use [`Drop::delete`] or [`Drop::purge`],
  4262:    838 |                 Operation::Purge,
  4276:    858 |                 Operation::Purge,
```

### delete

```text
   939:    879 |                 Operation::Delete,
  1410:     37 | //! ciphertext before that boundary, use [`Drop::delete`] or [`Drop::purge`],
  2111:     37 | //! ciphertext before that boundary, use [`Drop::delete`] or [`Drop::purge`],
  2330:    869 |     /// Deletes the Drop and every reachable object from active service.
  2332:    871 |     /// A tombstone keeps the locator unusable until the original 180-day boundary
  2335:    874 |     pub async fn delete(&mut self) -> Result<()> {
  2336:    875 |         self.capability.require(Rights::DELETE)?;
  2444:      5 | //! object is missing, expired, deleted, or beyond the caller's authority, and the
  2458:     21 |     /// The object is missing, expired, deleted, or beyond this capability.
  2472:     26 |     #[error("that Drop is not available: it may never have existed, may have expired, may have been deleted, or may be outside this capability")]
  2542:     24 | //!   expired, deleted, and unauthorized arrive as one answer, and
  4290:    879 |                 Operation::Delete,
```

### journal

```text
  2138:    154 |     /// the intent in its journal before starting (§6.2.29).
  3044:    154 |     /// the intent in its journal before starting (§6.2.29).
  3327:     62 | pub use local::{JournalEntry, LocalStore, Phase};
```

### checkpoint

```text
   732:    749 |     // witness deployment. This client has a local checkpoint but no configured
   734:    751 |     let witness = WitnessState::LocalCheckpoint {
   746:   1003 |     let checkpoint = shelf.get(capability.scope).and_then(|entry| entry.checkpoint);
   747:   1004 |     let drop = Drop::open_checked(&context.session, capability, persona, checkpoint)
   750:   1007 |     // The old checkpoint was enforced before `open_checked` traversed history;
   760:     27 | //! that Head reveals it. Detection needs a local checkpoint — which the Shelf
   774:     48 |     AttributionMode, Audience, Checkpoint, Discriminator, Document, DocumentPatch, GrantRecord,
   788:     75 | pub const DEFAULT_CHECKPOINT_INTERVAL: usize = 16;
   802:     89 |     pub checkpoint_interval: usize,
   816:     99 |             checkpoint_interval: DEFAULT_CHECKPOINT_INTERVAL,
   830:    259 |     /// checkpoint. The check happens before following any history links.
   841:    264 |         checkpoint: Option<Checkpoint>,
   844:    267 |         if let Some(previous) = checkpoint {
   845:    268 |             crate::shelf::Shelf::verify_checkpoint(&head, &previous)?;
   858:    275 |             checkpoint_interval: DEFAULT_CHECKPOINT_INTERVAL,
   874:    298 |                 && head.checkpoint_digest() != self.head.checkpoint_digest())
   887:    298 |                 && head.checkpoint_digest() != self.head.checkpoint_digest())
   900:    431 |                 if self.patch_chain_length(parents[0]) < self.options.checkpoint_interval =>
  1012:     39 | //! Drop before (§5.2.3) — for that it needs a local checkpoint, which the Shelf
  1180:     39 |     CatalogAuthority, CatalogDescriptor, CatalogSlot, Checkpoint, Discriminator, HeadState,
  1194:    194 |         let checkpoint = Some(Self::checkpoint(head, now));
  1208:    217 |                 checkpoint,
  1222:    238 |             checkpoint,
  1236:    247 |     /// Updates the local checkpoint after observing a Head.
  1247:    247 |     /// Updates the local checkpoint after observing a Head.
  1264:    264 |         let Some(previous) = self.entries.get(&scope).and_then(|entry| entry.checkpoint) else {
  1267:    267 |         Self::verify_checkpoint(head, &previous)
  1275:    264 |         let Some(previous) = self.entries.get(&scope).and_then(|entry| entry.checkpoint) else {
  1278:    267 |         Self::verify_checkpoint(head, &previous)
  1281:    270 |     /// Checks a freshly authenticated Head against a checkpoint before any
  1288:    272 |     pub fn verify_checkpoint(head: &HeadState, previous: &Checkpoint) -> Result<()> {
  1307:    283 |             && (head.checkpoint_digest() != previous.head_digest
  1320:    306 |     fn checkpoint(head: &HeadState, now: Timestamp) -> Checkpoint {
  1321:    307 |         Checkpoint {
  1323:    309 |             head_digest: head.checkpoint_digest(),
  1334:    327 |     /// Folds a descriptor in without overwriting a newer local checkpoint.
  1337:    330 |     /// may be older than what this device has already seen, and a checkpoint that
  1920:     23 | //! checkpoint. It does **not** let a clean client with no prior state distinguish
  1924:     27 | //! local checkpoint, gossip, or an independent append-only witness — hence
  1925:     28 | //! [`WitnessCheckpoint`], and hence the honest wording in the security-state panel.
  2221:    275 |             checkpoint_interval: DEFAULT_CHECKPOINT_INTERVAL,
  2237:    298 |                 && head.checkpoint_digest() != self.head.checkpoint_digest())
  2977:   1003 |     let checkpoint = shelf.get(capability.scope).and_then(|entry| entry.checkpoint);
  2978:   1004 |     let drop = Drop::open_checked(&context.session, capability, persona, checkpoint)
  2981:   1007 |     // The old checkpoint was enforced before `open_checked` traversed history;
  2995:     48 |     AttributionMode, Audience, Checkpoint, Discriminator, Document, DocumentPatch, GrantRecord,
  3128:    259 |     /// checkpoint. The check happens before following any history links.
  3133:    264 |         checkpoint: Option<Checkpoint>,
  3136:    267 |         if let Some(previous) = checkpoint {
  3260:    749 |     // witness deployment. This client has a local checkpoint but no configured
  3262:    751 |     let witness = WitnessState::LocalCheckpoint {
  3287:     27 | //! that Head reveals it. Detection needs a local checkpoint — which the Shelf
  3315:     39 | //! Drop before (§5.2.3) — for that it needs a local checkpoint, which the Shelf
  3367:    309 |             head_digest: head.checkpoint_digest(),
  3415:    131 |         /// The witness log size at the last checkpoint.
  3423:    144 |             Self::LocalCheckpoint { .. } => {
  3424:    145 |                 "local checkpoint: a version older than the one this device already saw is \
  3485:    259 |                     WitnessState::LocalCheckpoint { generation, .. } => {
  3486:    260 |                         format!("local checkpoint at generation {generation}")
  3541:    459 |             WitnessState::LocalCheckpoint {
  3567:    644 |         WitnessState::LocalCheckpoint { generation: drop.head().generation, observed_at: T0 },
  3697:    225 | impl Encode for Checkpoint {
  3763:      5 | //! expiry, and — when a witness is configured — the last consistency checkpoint.
  3773:     23 | //! checkpoint. It does **not** let a clean client with no prior state distinguish
  3777:     27 | //! local checkpoint, gossip, or an independent append-only witness — hence
  3778:     28 | //! [`WitnessCheckpoint`], and hence the honest wording in the security-state panel.
  3861:    108 | pub struct WitnessCheckpoint {
```

### batch

```text
  1093:    244 |                 self.purge_chunk(
  1098:    249 |                     batch_index,
  1100:    251 |                     chunk.to_vec(),
  1107:    262 |         self.purge_chunk(
  1112:    267 |             batch_count,
  1120:    277 |     async fn purge_chunk(
  1126:    283 |         batch_index: u32,
  1140:    295 |             body_hash: body_hash(&purge_body(&manifest, batch_index, finalize, &targets)),
```

## `docs/fubix-v10-state-regression-model-output.txt`

### purge

```text
     6: purge completion
```

### checkpoint

```text
     3: - fixed record accepted after ancestry verification: True
```

## `docs/qwe1-v10-static-evidence.md`

### purge

```text
    10: ## Relevant unchanged file: `docs/fubix-v9-catalog-clock-purge-model.py`
    16:      2  """Executable abstraction of v9 catalog epoch placement and purge-history liveness."""
    32:      2  """Executable abstraction of v9 catalog epoch placement and purge-history liveness."""
    78:     24      "DELEGATE", "REVOKE", "ROTATE", "PURGE", "DELETE",
   100:     11  * Store::purge consumes the current caller's locator, operation, targets,
   120:     79      def authorize_purge(self, request: Request) -> Outcome:
   128:     87              request.operation in {"Purge", "Delete"}
   140:     87              request.operation in {"Purge", "Delete"}
   149:     96      def purge(self, request: Request) -> Outcome:
   280:      2  """Executable finite model for the v5 nonce, purge, cutover, and visibility invariants."""
   300:     29      purge_manifest: str
   320:     46          self.purge_records: dict[str, Command] = {}
   400:     14  //! * `hide` and `purge` are separate commands with different consequences, and
   420:    155      Purge {
   421:    156          /// A fubix link carrying purge authority.
   439:    155      Purge {
   440:    156          /// A fubix link carrying purge authority.
   462:     10  //! * hide and purge are visibly different actions with different consequences;
   608:    200      /// Management authority over grants, rotation, expiry, visibility, and purge.
   630:     17  //! POST /v10/object/purge
   650:     74  /// Largest number of locators one purge request may name.
   651:     75  pub const MAX_PURGE_TARGETS: usize = 256;
   652:     76  /// Largest number of chunks one purge operation may register.
   653:     77  pub const MAX_PURGE_BATCHES: u32 = 256;
   654:     78  /// Largest complete target set one purge operation may register.
   655:     79  pub const MAX_PURGE_TOTAL_TARGETS: u32 = 65_536;
   669:     74  /// Largest number of locators one purge request may name.
   670:     75  pub const MAX_PURGE_TARGETS: usize = 256;
   671:     76  /// Largest number of chunks one purge operation may register.
   672:     77  pub const MAX_PURGE_BATCHES: u32 = 256;
   673:     78  /// Largest complete target set one purge operation may register.
   674:     79  pub const MAX_PURGE_TOTAL_TARGETS: u32 = 65_536;
   692:    160  /// Commitment to the complete target set of a multi-part purge.
   693:    161  pub const PURGE_TARGET_SET: &[u8] = b"fubix/purge-target-set-v10";
   711:    160  /// Commitment to the complete target set of a multi-part purge.
   712:    161  pub const PURGE_TARGET_SET: &[u8] = b"fubix/purge-target-set-v10";
   732:    279          super::PURGE_TARGET_SET,
   754:     64      PURGE = 9, "purge";
   774:     98              | Self::PURGE.0
   796:     21  //! * **Purge** — the server removes the ciphertext from active storage. Effective
   902:     28      Operation, PurgeManifest, RejectionCode, RequestContext, ServerAuthority, SignedRequest,
   903:     29      body_hash, purge_target_set_hash,
   905:     31  use fubix_store::{CasCommand, CreateCommand, Outcome, PurgeCommand, Store, StoreConfig};
   921:     28      Operation, PurgeManifest, RejectionCode, RequestContext, ServerAuthority, SignedRequest,
   922:     29      body_hash, purge_target_set_hash,
   924:     31  use fubix_store::{CasCommand, CreateCommand, Outcome, PurgeCommand, Store, StoreConfig};
   939:     28      Operation, PurgeManifest, RejectionCode, RequestContext, ServerAuthority, SignedRequest,
   940:     29      body_hash, purge_target_set_hash,
   942:     31  use fubix_store::{CasCommand, CreateCommand, Outcome, PurgeCommand, Store, StoreConfig};
   964:     48      Operation, PurgeManifest, RejectionCode, ServerAuthority, SignedRequest, authority_set_hash,
   965:     49      body_hash, purge_target_set_hash,
   970:     54      CasCommand, CreateCommand, IdempotencyBinding, IdempotencyNamespace, PurgeCommand,
   983:     48      Operation, PurgeManifest, RejectionCode, ServerAuthority, SignedRequest, authority_set_hash,
   984:     49      body_hash, purge_target_set_hash,
   989:     54      CasCommand, CreateCommand, IdempotencyBinding, IdempotencyNamespace, PurgeCommand,
   999:     49      body_hash, purge_target_set_hash,
  1004:     54      CasCommand, CreateCommand, IdempotencyBinding, IdempotencyNamespace, PurgeCommand,
  1026:     13  use fubix_proto::wire::{PurgeManifest, ServerAuthority, SignedRequest};
  1046:     26      PurgeAuthorize = 5,
  1066:     40              5 => Some(Self::PurgeAuthorize),
  1088:     16  use crate::command::{CasCommand, CreateCommand, PurgeCommand};
  1128:    355      /// Purges or deletes objects.
  1135:    362      pub async fn purge(&self, command: PurgeCommand) -> Result<Outcome> {
  1150:    182      /// The former object's management anchor, retained for idempotent purge accounting.
  1159:    191      /// An authorized holder purged its ciphertext.
  1170:    191      /// An authorized holder purged its ciphertext.
  1171:    192      Purged = 2,
  1189:    191      /// An authorized holder purged its ciphertext.
  1190:    192      Purged = 2,
  1232:     49  pub use command::{CasCommand, CreateCommand, PurgeCommand};
  1273:     42  use crate::command::{CasCommand, CreateCommand, PurgeCommand};
  1275:     44      self, AuthorizedPurge, ChildPermit, CollectReport, ConsistencyReport, InvitationClaim,
  1276:     45      PurgeExecution,
  1291:     42  use crate::command::{CasCommand, CreateCommand, PurgeCommand};
  1293:     44      self, AuthorizedPurge, ChildPermit, CollectReport, ConsistencyReport, InvitationClaim,
  1294:     45      PurgeExecution,
  1439:     22      Admission, CasRequest, CreateRequest, FetchRequest, MAX_PURGE_TARGETS, Operation,
  1440:     23      PurgeManifest, PurgeRequest, QuotaRequest, QuotaResponse, RejectionCode, RequestContext,
  1442:     25      purge_body, purge_target_set_hash,
  1458:     22      Admission, CasRequest, CreateRequest, FetchRequest, MAX_PURGE_TARGETS, Operation,
  1459:     23      PurgeManifest, PurgeRequest, QuotaRequest, QuotaResponse, RejectionCode, RequestContext,
  1461:     25      purge_body, purge_target_set_hash,
  1476:     22      Admission, CasRequest, CreateRequest, FetchRequest, MAX_PURGE_TARGETS, Operation,
  1477:     23      PurgeManifest, PurgeRequest, QuotaRequest, QuotaResponse, RejectionCode, RequestContext,
  1479:     25      purge_body, purge_target_set_hash,
  1501:     10  //! drop        revisions, the DAG, visibility, merges, rotation, purge
  1637:      1  //! Drop operations: the revision DAG, visibility, merges, rotation, and purge.
  1719:     71      /// The reconstructed content, absent when the history has been purged.
  1783:     27      Admission, CasRequest, CreateRequest, FetchRequest, Operation, PurgeManifest, PurgeRequest,
  1785:     29      SignedRequest, body_hash, endpoint, purge_target_set_hash,
  1801:     27      Admission, CasRequest, CreateRequest, FetchRequest, Operation, PurgeManifest, PurgeRequest,
  1803:     29      SignedRequest, body_hash, endpoint, purge_target_set_hash,
  1823:    257  fn manifest(targets: &[Locator]) -> PurgeManifest {
  1824:    258      PurgeManifest {
  1826:    260          target_set_hash: purge_target_set_hash(targets),
  1845:     44                  purge_batches = report.purge_batches_reclaimed,
  1889:     15      self, CasRequest, CreateRequest, FetchRequest, Operation, PurgeRequest, QuotaRequest,
  1892:     18  use fubix_store::{CasCommand, CreateCommand, PurgeCommand};
  1906:     15      self, CasRequest, CreateRequest, FetchRequest, Operation, PurgeRequest, QuotaRequest,
  1909:     18  use fubix_store::{CasCommand, CreateCommand, PurgeCommand};
  1929:     36          .route(endpoint::PURGE, post(purge))
```

### delete

```text
    78:     24      "DELEGATE", "REVOKE", "ROTATE", "PURGE", "DELETE",
   103:     14  * Delete finalization checks only that the victim Head exists at the caller's
   128:     87              request.operation in {"Purge", "Delete"}
   140:     87              request.operation in {"Purge", "Delete"}
   321:     47          self.deleted: set[str] = set()
   357:    208              mode="w", encoding="ascii", dir=state_path.parent, delete=False
   403:     17  //!   unqualified delete;
   429:    164          /// A fubix link carrying delete authority.
   448:    164          /// A fubix link carrying delete authority.
   463:     11  //! * "delete from the service" is never rendered as "delete";
   755:     65      /// Delete the entire Drop from the active service.
   756:     66      DELETE = 10, "delete";
   775:     99              | Self::DELETE.0,
   973:     57  use crate::record::{Burial, NonceClaim, NonceRecord, ObjectRecord, Outcome, Tombstone};
   992:     57  use crate::record::{Burial, NonceClaim, NonceRecord, ObjectRecord, Outcome, Tombstone};
  1007:     57  use crate::record::{Burial, NonceClaim, NonceRecord, ObjectRecord, Outcome, Tombstone};
  1128:    355      /// Purges or deletes objects.
  1134:    361      /// is never reported as complete, and tombstones make retries idempotent.
  1172:    193      /// An authorized holder deleted it.
  1173:    194      Deleted = 3,
  1191:    193      /// An authorized holder deleted it.
  1192:    194      Deleted = 3,
  1235:     52  pub use record::{Burial, ObjectRecord, Outcome, Tombstone};
  1249:      9  //! reads, writes, deletes, and collection, so unrelated Drops queued behind each
  1843:     42                  tombstones = report.tombstones_released,
```

### journal

```text
   102:     13    Accepted replay;
   106:     17  The corrected model binds a nonce to a canonical request commitment and replays
   121:     80          # Concrete flaw: replay happens before operation/body/signature checks.
   126:     85          # would be rejected without the replay shortcut.
   138:     85          # would be rejected without the replay shortcut.
   484:     10      ClientError, FileMutationJournal, LocalStore, MutationJournal, MutationPhase, ShelfProfile,
   503:    125      /// Journal installed on every mutating Drop before it can issue CAS.
   504:    126      pub(crate) fn mutation_journal(&self) -> Result<Arc<dyn MutationJournal>> {
   513:    135          Ok(Arc::new(FileMutationJournal::new(
   524:    135          Ok(Arc::new(FileMutationJournal::new(
  1218:     38  //! means "on disk", which is what the client's crash-recovery journal depends on.
  1377:     42  use crate::mutation::{MutationJournal, MutationPhase, PendingMutation};
  1382:     47  /// Journal entries, keyed by operation identifier.
  1383:     48  const JOURNAL: TableDefinition<'static, &[u8; 16], &[u8]> = TableDefinition::new("journal");
  1392:    176  /// Re-openable native mutation journal used by a [`crate::Drop`].
  1397:    181  pub struct FileMutationJournal {
  1404:    188  impl FileMutationJournal {
  1417:    188  impl FileMutationJournal {
  1504:     13  //! local       encrypted device state and the transaction journal
  1521:     63  pub use local::{FileMutationJournal, JournalEntry, LocalStore, Phase};
  1522:     64  pub use mutation::{MutationJournal, MutationPhase, PendingMutation};
  1538:     63  pub use local::{FileMutationJournal, JournalEntry, LocalStore, Phase};
  1539:     64  pub use mutation::{MutationJournal, MutationPhase, PendingMutation};
  1620:    130  pub trait MutationJournal: core::fmt::Debug {
  1657:     66  use crate::mutation::{MutationJournal, PendingMutation};
  1677:    176      mutation_journal: Option<Arc<dyn MutationJournal>>,
  1699:     23      ClientError, Drop, MutationJournal, PendingMutation, RevisionView, Session, ShelfProfile,
  1739:    224      fn mutation_journal(&self) -> Result<Arc<dyn MutationJournal>, ClientError> {
  1740:    225          Ok(self.browser_mutation_journal()?)
  1743:    228      fn browser_mutation_journal(&self) -> Result<Arc<BrowserMutationJournal>, ClientError> {
```

### checkpoint

```text
   152: ## Relevant unchanged file: `docs/fubix-v8-checkpoint-fork-model.py`
   158:      2  """Executable model of Fubix v8's higher-generation checkpoint bypass.
   160:      4  Mirrors Shelf::verify_checkpoint():
   164:      8    * higher generation is accepted without proving ancestry.
   167:     11  while omitting the locally checkpointed manifest.
   180:     31  def verify_checkpoint_v8(current: Manifest, current_grants: str,
   181:     32                           absolute_max_expiry: int, previous: Checkpoint) -> bool:
   188:     39      return True  # No ancestry check for a higher-generation Head.
   197:     81  print("protocol-v8 higher-generation checkpoint bypass model")
   198:     82  print(f"local checkpoint: generation {checkpoint.generation}, manifest {checkpoint.manifest_digest}")
   200:     84  print(f"v8 checkpoint comparison accepts: {verify_checkpoint_v8(served, 'P-B11', 9999, checkpoint)}")
   202:     86  print(f"alternate chain contains checkpointed manifest: {contains_checkpoint(served, all_manifests, checkpoint)}")
   206:     90  assert verify_checkpoint_v8(served, "P-B11", 9999, checkpoint)
   208:     92  assert not contains_checkpoint(served, all_manifests, checkpoint)
   224:    103          local.checkpoint.generation == recovered.checkpoint.generation
   225:    104          and local.checkpoint != recovered.checkpoint
   230:    109          checkpoint=max((local.checkpoint, recovered.checkpoint), key=lambda item: item.generation),
   264:    128          Descriptor(frozenset({"read"}), Checkpoint(10, "B10", "Q10"), "x", (), 2000),
   696:    164  /// Hash of a complete authenticated Head plaintext for local rollback checkpoints.
   697:    165  pub const HEAD_CHECKPOINT: &[u8] = b"fubix/head-checkpoint-v10";
   715:    164  /// Hash of a complete authenticated Head plaintext for local rollback checkpoints.
   716:    165  pub const HEAD_CHECKPOINT: &[u8] = b"fubix/head-checkpoint-v10";
   734:    281          super::HEAD_CHECKPOINT,
   879:     49      CatalogAuthority, CatalogDescriptor, CatalogSlot, Checkpoint, CheckpointFreshness, SlotAddress,
   888:     58      EpochCutover, HeadManifest, HeadState, PriorHistoryPolicy, VisibilityMark, WitnessCheckpoint,
  1554:    306              .and_then(|entry| entry.checkpoint.clone())
  1558:    310          Self::verify_checkpoint(head, manifest, &previous)
  1561:    313      /// Checks a freshly authenticated Head against a checkpoint before any
  1563:    315      pub fn verify_checkpoint(
  1566:    318          previous: &Checkpoint,
  1573:    310          Self::verify_checkpoint(head, manifest, &previous)
  1576:    313      /// Checks a freshly authenticated Head against a checkpoint before any
  1578:    315      pub fn verify_checkpoint(
  1581:    318          previous: &Checkpoint,
  1583:    320          Self::verify_checkpoint_floor(head, manifest, previous)?;
  1586:    323                  "a newer Head requires an authenticated authorization-chain ancestry proof".into(),
  1593:    315      pub fn verify_checkpoint(
  1596:    318          previous: &Checkpoint,
  1598:    320          Self::verify_checkpoint_floor(head, manifest, previous)?;
  1601:    323                  "a newer Head requires an authenticated authorization-chain ancestry proof".into(),
  1717:     69      /// Signed aggregate manifest digest for rollback checkpointing.
```

### batch

```text
   101:     12    expected_generation, manifest, batch_index, and finalize fields after an
   301:     30      batch: int
   652:     76  /// Largest number of chunks one purge operation may register.
   653:     77  pub const MAX_PURGE_BATCHES: u32 = 256;
   671:     76  /// Largest number of chunks one purge operation may register.
   672:     77  pub const MAX_PURGE_BATCHES: u32 = 256;
  1103:     47      pub max_batch: usize,
  1216:     36  //! Mutations are batched into one durable commit per shard; reads never touch the
  1238:     55      DEFAULT_CACHE_BYTES, DEFAULT_MAX_BATCH, DEFAULT_QUEUE_DEPTH, DEFAULT_SHARDS, FetchedObject,
  1253:     13  //! applies **a batch of mutations inside one transaction, with one fsync**. This
  1258:     18  //!   flight. Under load the batch grows on its own, so the system gets more
  1828:    262          batch_count: u32::from(!targets.is_empty()),
  1845:     44                  purge_batches = report.purge_batches_reclaimed,
  1862:     95      pub max_batch: usize,
```

### freeze

```text
    80:     26  CONTROLLER = frozenset(RIGHTS)
    82:     28  @dataclass(frozen=True)
    86:     32      rights: frozenset[str]
   240:    116  local = Descriptor(frozenset({"control"}), CHAIN[9], "local", ("private",), 2000)
   241:    117  read_recovery = Descriptor(frozenset({"read"}), CHAIN[10], "remote", (), 2000)
   245:    121      and merged.authorities == frozenset({"control", "read"})
   257:    121      and merged.authorities == frozenset({"control", "read"})
   264:    128          Descriptor(frozenset({"read"}), Checkpoint(10, "B10", "Q10"), "x", (), 2000),
   289:     11  @dataclass(frozen=True)
```

## `docs/fubix-v6-transition-semantic-mismatch-model.py`

### freeze

```text
    21: @dataclass(frozen=True)
    33: @dataclass(frozen=True)
    42: @dataclass(frozen=True)
```

## `docs/fubix-v9-catalog-clock-purge-model-output.txt`

### purge

```text
     7: purge-history liveness model
     8: Head remains after purge: True
     9: required history remains after purge: False
```

## `docs/PROTOCOL-v8.md`

### purge

```text
    89: already persisted ciphertext for explicit purge or offline recovery.
```

### journal

```text
    59: clients replay the authorization chain independently from the latest signed
```

### lock

```text
   139: - authoritative inventory-driven whole-Drop deletion with cross-shard fences;
```

### checkpoint

```text
    42: - authorizing Grant, API public key, validity, revocation state, ancestry, and
    80: retained or independently witnessed checkpoint.
    97: highest local checkpoint and a checkpoint with independently signed witness
    98: tree heads. Additional trusted-device checkpoints are bounded, sorted, and
   100: Every checkpoint is verified against the served signed Head before any repair
   107: - the local checkpoint;
   108: - checkpoints from other trusted devices;
   109: - the independently witnessed checkpoint;
   135:   bounded validity, ancestry attenuation, and one-use Invitation claims;
   152: ancestry, object sizes, coarse times, and rotation, repair, revocation, and
   178: authorization state, and checkpoint reconciliation. Its checksum-pinned TLC
```

### freeze

```text
    87: the authoritative inventory and quarantines every unconsumed prior-lineage
    91: A quarantined pending or persisted child cannot fund an ordinary Head
   111: - the exact quarantined generation interval; and
   112: - the quarantined semantic-transition tip.
   123: The only path that carries quarantined information forward is
   126: clears visibility, installs a new quarantined verification floor, and signs an
```

## `docs/FUBIX-v7-SECURITY-DISPOSITION.md`

### purge

```text
    31: | F6-08 — client deletion omits active children and permits | **Core defect resolved; receipt assurance remains open.** Delete freezes the Head and uses authoritative inventory for persisted/pending children, removes their permits and transition reservations, and requires zero residual active state before Head burial. Expired unconfirmed cross-shard children receive an anchor-specific target fence before inventory retirement, including foreign-locator collisions; ordinary Purge also invalidates 
```

### delete

```text
    31: | F6-08 — client deletion omits active children and permits | **Core defect resolved; receipt assurance remains open.** Delete freezes the Head and uses authoritative inventory for persisted/pending children, removes their permits and transition reservations, and requires zero residual active state before Head burial. Expired unconfirmed cross-shard children receive an anchor-specific target fence before inventory retirement, including foreign-locator collisions; ordinary Purge also invalidates 
```

### lock

```text
    31: | F6-08 — client deletion omits active children and permits | **Core defect resolved; receipt assurance remains open.** Delete freezes the Head and uses authoritative inventory for persisted/pending children, removes their permits and transition reservations, and requires zero residual active state before Head burial. Expired unconfirmed cross-shard children receive an anchor-specific target fence before inventory retirement, including foreign-locator collisions; ordinary Purge also invalidates 
    32: | F6-09 — formal models assume missing implementation bindings | **Model correspondence corrected; independent validation incomplete.** v7 models include observed-Head semantic binding, repair, resource/fence states, complete Grant proofs, reuse/time gates, modes, and inventory deletion. TLC and the executable model ran locally; ProVerif was unavailable. | v7 Python/TLA+/ProVerif sources and checked output |
```

### freeze

```text
    24: | F6-01 — encrypted/public transition semantics can disagree | **Resolved in v7.** There is one authoritative public `ChildSemantic` envelope; private history wire forms omit independent topology. Transitions bind its digest and the full sealed object, while non-Repair parents/predecessors must equal the Head state observed at permit issue. Restricted `open_for_repair` plus `HeadRepair` provides a controller-only quarantined floor. | semantic mismatch, impossible-parent, exact relation, and dama
    31: | F6-08 — client deletion omits active children and permits | **Core defect resolved; receipt assurance remains open.** Delete freezes the Head and uses authoritative inventory for persisted/pending children, removes their permits and transition reservations, and requires zero residual active state before Head burial. Expired unconfirmed cross-shard children receive an anchor-specific target fence before inventory retirement, including foreign-locator collisions; ordinary Purge also invalidates 
```

## `docs/fubix-v10-mutation-journal-model.py`

### journal

```text
    29:     journal: Optional[Request] = None
    39:     local.journal = REQ
    42:     # Exact request replay is idempotent. A server at the predecessor applies it;
    54:     local.journal = None
    57:     req = local.journal
    61:         # Crash after local anchor but before journal cleanup.
    63:             local.journal = None
    67:         raise RuntimeError("journal does not match retained local checkpoint")
    73:         local.journal = None
    77:         local.journal = None
    82:         local.journal = None
    87:     # The prior journal retained expected state but not the exact signed command.
    88:     if local.journal is None:
   103:     assert local.checkpoint == B and local.journal is None
   110:     assert local.checkpoint == B and local.journal is None
   112:     # 3. Crash after local anchor, before journal cleanup.
   118:     assert local.checkpoint == B and local.journal is None
   124:     assert local.checkpoint == C and local.journal is None
   126:     # 5. Unrelated fork must fail closed and preserve the journal.
   135:     assert local.checkpoint == A and local.journal == REQ
   142:         ("anchored-journal-uncleared", B, Remote.SUCCESSOR),
```

### checkpoint

```text
    16:     DESCENDANT = auto()
    28:     checkpoint: bytes
    51:     local.checkpoint = B
    60:     if local.checkpoint == req.successor:
    62:         if remote in (Remote.SUCCESSOR, Remote.DESCENDANT):
    66:     if local.checkpoint != req.predecessor:
    67:         raise RuntimeError("journal does not match retained local checkpoint")
    72:         local.checkpoint = req.successor
    76:         local.checkpoint = req.successor
    79:     if remote is Remote.DESCENDANT:
    80:         # Real implementation must authenticate exact ancestry before anchoring C.
    81:         local.checkpoint = C
    83:         return "authenticated-descendant"
    92:     if local.checkpoint == B:
   103:     assert local.checkpoint == B and local.journal is None
   110:     assert local.checkpoint == B and local.journal is None
   118:     assert local.checkpoint == B and local.journal is None
   120:     # 4. Server moved to an authenticated descendant after the accepted successor.
   123:     results.append(("authenticated-descendant", recover_fixed(local, Remote.DESCENDANT)))
   124:     assert local.checkpoint == C and local.journal is None
   135:     assert local.checkpoint == A and local.journal == REQ
   140:     for name, checkpoint, remote in [
   144:         local = Local(checkpoint, REQ)
```

### freeze

```text
    19: @dataclass(frozen=True)
```

## `docs/fubix-v4-nonce-confusion-model-output.txt`

### delete

```text
     6: forged Delete signature valid: False
     7: forged Delete replay returned accepted: True
```

### journal

```text
     7: forged Delete replay returned accepted: True
```

## `docs/asd3-v4-static-evidence.md`

### purge

```text
    73:     75 | /// Durable signed purge chunks, keyed by anchor, operation id, and batch index.
    74:     76 | pub(crate) const PURGE_BATCH: TableDefinition<'static, &[u8; 52], &[u8]> =
    75:     77 |     TableDefinition::new("purge_batch");
    76:     78 | /// Expiry index for abandoned purge operations.
    77:     79 | pub(crate) const PURGE_BATCH_EXPIRY: TableDefinition<'static, &[u8; 60], ()> =
    78:     80 |     TableDefinition::new("purge_batch_expiry");
   312: ### Purge authorization replays before operation/body/signature checks
   317:   1134 | /// Authorizes one signed purge-manifest chunk against the live Head anchor.
   322:   1139 | pub(crate) fn authorize_purge(txn: &WriteTransaction, command: &PurgeCommand) -> Result<Outcome> {
   330:   1147 |     let expected_body = body_hash(&fubix_proto::wire::purge_body(
   339:   1156 |         .div_ceil(u32::try_from(fubix_proto::wire::MAX_PURGE_TARGETS).unwrap_or(u32::MAX));
   346:   1163 |     if !matches!(context.operation, Operation::Purge | Operation::Delete)
   375:   1192 |             purge_manifest_complete(txn, command)?
   377:   1194 |             register_purge_batch(txn, command)?
   426: ### Purge uses current caller fields after accepted authorization result
   431:    294 |     /// Purges or deletes objects.
   438:    301 |     pub async fn purge(&self, command: PurgeCommand) -> Result<Outcome> {
   443:    306 |         let outcome = primary.authorize_purge(command.clone()).await?;
   458:    321 |             Burial::Purged
   465:    328 |                 .purge_targets(command.locator, targets, command.now, cause)
   469:    332 |                     "purge manifest contains a target not bound to its control anchor".into(),
   476:    339 |                 .complete_purge_batch(command.locator, command.manifest, command.batch_index)
   480:    343 |                 "purge chunk could not be recorded as complete".into(),
   500:    363 |                 .finish_purge(command.locator, command.manifest)
   532: ### Purge API dispatches decoded current fields
   537:    257 | async fn purge(State(state): State<AppState>, body: Bytes) -> Response {
   539:    259 |     let Some(request) = parse::<PurgeRequest>(&body) else {
   546:    266 |         Operation::Purge | Operation::Delete
   551:    271 |     let command = PurgeCommand {
   560:    280 |     let answer = match state.store().purge(command).await {
   563:    283 |             tracing::error!(error = %error, "purge failed");
  1045:     37 | purge authority, but it does not provide within-Drop unlinkability. It also sees current selected revision
```

### delete

```text
   135:    703 |     // A locator that is occupied, or that a tombstone still guards, is refused
   137:    705 |     if is_tombstoned(txn, command.locator, now)? || load(txn, command.locator)?.is_some() {
   255:    931 |     if is_tombstoned(txn, command.locator, command.now)?
   346:   1163 |     if !matches!(context.operation, Operation::Purge | Operation::Delete)
   431:    294 |     /// Purges or deletes objects.
   437:    300 |     /// is never reported as complete, and tombstones make retries idempotent.
   455:    318 |         let cause = if command.request.context.operation == fubix_proto::wire::Operation::Delete {
   456:    319 |             Burial::Deleted
   485:    348 |             && command.request.context.operation == fubix_proto::wire::Operation::Delete
   487:    350 |                 .finalize_delete(
   495:    358 |                 "delete anchor changed before manifest finalization".into(),
   505: ### Delete finalizer checks only Head kind and expected generation
   510:   1340 | /// Removes a Delete operation's Head only if it is still the generation that
   512:   1342 | pub(crate) fn finalize_delete(
   523:   1353 |         let tombstone: Tombstone = decode(stored.value(), "tombstone")?;
   524:   1354 |         return Ok(tombstone.cause == Burial::Deleted);
   529:   1359 |     bury(txn, anchor, &record, now, Burial::Deleted)?;
   546:    266 |         Operation::Purge | Operation::Delete
```

### journal

```text
    37:    346 | /// A recorded request outcome, retained until the nonce can no longer be replayed.
    80:     82 | /// How long a recorded request outcome is retained for idempotent replay.
    83: ### Replay and remember omit request binding
    89:    191 | fn replay(txn: &WriteTransaction, nonce: RequestNonce, now: Timestamp) -> Result<Option<Outcome>> {
   114: ### Top-level create replays before request validation
   122:    690 |     if let Some(outcome) = replay(txn, context.request_nonce, now)? {
   140: ### Child authorization replays before live Head checks
   151:    831 |     if let Some(outcome) = replay(txn, context.request_nonce, command.now)? {
   235: ### Child persistence consumes an accepted replay permit
   247:    923 |     if let Some(outcome) = replay(txn, context.request_nonce, command.now)? {
   271: ### CAS replays before object and signature checks
   284:   1016 |     if let Some(outcome) = replay(txn, context.request_nonce, now)? {
   312: ### Purge authorization replays before operation/body/signature checks
   325:   1142 |     if let Some(outcome) = replay(txn, context.request_nonce, now)? {
   737:   1156 |         // The visibility chain, newest first, then replayed forwards.
   770:   1189 |         self.visibility = fubix_proto::objects::replay_visibility(&events)
  1137:     84 | NoReplay == Cardinality(usedNonces) >= Cardinality(children)
  1141:     88 | Safety == TypeOK /\ ChildBound /\ NoReplay
  1495:     27 | //!   and replaying across thousands of creations — the obvious attack on a
```

### checkpoint

```text
   589:    457 |                 if self.patch_chain_length(parents[0]) < self.options.checkpoint_interval =>
  1034:     26 | | Rollback | Exact signed-manifest checkpoints are checked before history opens. Multi-witness quorum, pin rotation, and gossip verification exist; no independent operators ship here. |
```

### batch

```text
    73:     75 | /// Durable signed purge chunks, keyed by anchor, operation id, and batch index.
    74:     76 | pub(crate) const PURGE_BATCH: TableDefinition<'static, &[u8; 52], &[u8]> =
    75:     77 |     TableDefinition::new("purge_batch");
    77:     79 | pub(crate) const PURGE_BATCH_EXPIRY: TableDefinition<'static, &[u8; 60], ()> =
    78:     80 |     TableDefinition::new("purge_batch_expiry");
   317:   1134 | /// Authorizes one signed purge-manifest chunk against the live Head anchor.
   332:   1149 |         command.batch_index,
   336:   1153 |     let expected_batches = command
   341:   1158 |     let chunk_shape = if command.finalize {
   342:   1159 |         command.targets.is_empty() && command.batch_index == command.manifest.batch_count
   344:   1161 |         !command.targets.is_empty() && command.batch_index < command.manifest.batch_count
   353:   1170 |         || command.manifest.batch_count != expected_batches
   356:   1173 |         || !chunk_shape
   377:   1194 |             register_purge_batch(txn, command)?
   407:     28 | pub const DEFAULT_MAX_BATCH: usize = 256;
   476:    339 |                 .complete_purge_batch(command.locator, command.manifest, command.batch_index)
   480:    343 |                 "purge chunk could not be recorded as complete".into(),
   557:    277 |         batch_index: request.batch_index,
   739:   1158 |         let mut cursor = self.head.visibility_tip;
   740:   1159 |         while let Some(hash) = cursor {
   766:   1185 |             cursor = event.body.parent;
```

## `web/app.js`

### delete

```text
   739:   if (drop.rights.includes("delete")) {
```

### journal

```text
    21:  *     journal go to transaction-acknowledged IndexedDB, sealed by the engine.
```

### lock

```text
   160:       // Renew the fence immediately before any local or remote transmission.
   162:       // this explicit check prevents a writer already fenced out from sending.
```

### batch

```text
   167:        * The engine hands out a batch of independent requests. Performing them
   430:   let cursor = 0;
   433:     if (match.index > cursor) into.appendChild(document.createTextNode(source.slice(cursor, match.index)));
   443:     cursor = match.index + match[0].length;
   446:   if (cursor < source.length) into.appendChild(document.createTextNode(source.slice(cursor)));
```

## `web/storage.js`

### delete

```text
   246:   await mutateFence(lease, (store) => store.delete(key));
```

### lock

```text
     4:  * Web Locks provides exclusion when available. IndexedDB supplies the
     5:  * authoritative monotonic fence in every browser: acquisition increments the
     6:  * fence, heartbeats renew its bounded lease, and every durable mutation checks
     7:  * and renews the same fence in the transaction that changes sealed state.
    15: export const STORAGE_FENCE = "fubix.writer-fence.v10";
    17: const WRITER_LOCK = "fubix.writer.v10";
    54: function fenceRecord(value) {
    61:     throw new Error("browser writer fence record is malformed");
    75: async function acquireFence(owner) {
    82:     const request = store.get(STORAGE_FENCE);
    86:         current = fenceRecord(request.result);
    97:         abort(transaction, failure, new Error("browser writer fence counter exhausted"));
   101:       store.put(acquired, STORAGE_FENCE);
   106:       reject(failure.value ?? transaction.error ?? new Error("writer fence acquisition aborted"));
   113: async function mutateFence(lease, change) {
   119:     const request = store.get(STORAGE_FENCE);
   123:         current = fenceRecord(request.result);
   133:         abort(transaction, failure, new Error("stale browser writer was fenced out"));
   140:           STORAGE_FENCE,
   156: async function releaseFence(lease) {
   162:     const request = store.get(STORAGE_FENCE);
   166:         current = fenceRecord(request.result);
   172:         store.put({ revision: current.revision, owner: null, expiresAt: 0 }, STORAGE_FENCE);
   179:         failure.value ?? transaction.error ?? request.error ?? new Error("writer fence release aborted"),
   200:       mutateFence(this, () => {})
   212:     await mutateFence(this, () => {});
   224:     const lease = new WriterLease(await acquireFence(ownerId()));
   230:       await releaseFence(lease);
   233:   if (navigator.locks && typeof navigator.locks.request === "function") {
   234:     return navigator.locks.request(WRITER_LOCK, { mode: "exclusive" }, execute);
   241:   await mutateFence(lease, (store) => store.put(value, key));
   246:   await mutateFence(lease, (store) => store.delete(key));
```

## `web/app.css`

### batch

```text
    77:   cursor: pointer;
   449:   cursor: default;
```

## `formal/fubix-v10-executable-model.py`

### purge

```text
   147: def purge_completion(pending_head_mutation: bool) -> bool:
   148:     """Purge has no Head-CAS journal and cannot finalize one."""
   152: purge_preserves_head_journal = purge_completion(True)
   365: purged_drop_deletable_without_semantic_history = deletion_open(
   377: assert purge_preserves_head_journal
   385: assert catalog_prunes_on_every_write and purged_drop_deletable_without_semantic_history
   394: print(f"purge cannot finalize a Head mutation journal: {purge_preserves_head_journal}")
   404: print(f"catalog writes prune and purged Drop remains deletable: {catalog_prunes_on_every_write and purged_drop_deletable_without_semantic_history}")
```

### journal

```text
    37:     replayed: bytes | None
    38:     journal_preserved: bool
    48:     """Model predecessor replay and exact-successor ancestry promotion."""
    51:     replayed = None
    55:         replayed = intent.stored_request
    59:         return RecoveryResult(False, replayed, True)
    60:     return RecoveryResult(True, replayed, False)
    89: exact_request = b"canonical-signed-cas-request"
   109:     and predecessor_recovery.replayed == exact_request
   111:     and exact_successor_recovery.replayed is None
   114:     and fork_recovery.journal_preserved
   115:     and unavailable_recovery.journal_preserved
   116:     and corrupt_recovery.journal_preserved
   117:     and anchored_predecessor_recovery.journal_preserved
   148:     """Purge has no Head-CAS journal and cannot finalize one."""
   152: purge_preserves_head_journal = purge_completion(True)
   377: assert purge_preserves_head_journal
   389: print(f"every post-send reply preserves the prepared journal: {response_distrust}")
   390: print(f"predecessor recovery replays exact canonical request: {predecessor_recovery.replayed == exact_request}")
   391: print(f"successor/descendant recovery finalizes without replay: {exact_successor_recovery.accepted and descendant_recovery.accepted}")
   392: print(f"fork, unavailable, corrupt, and anchored-predecessor recovery preserve journal: {recovery_state_machine_is_fail_closed}")
   394: print(f"purge cannot finalize a Head mutation journal: {purge_preserves_head_journal}")
```

### checkpoint

```text
    11: class Checkpoint:
    17: CHAIN = tuple(Checkpoint(i, f"A{i}", f"P{i}") for i in range(1, 12))
    18: FORK = tuple((*CHAIN[:5], *(Checkpoint(i, f"B{i}", f"Q{i}") for i in range(6, 13))))
    21: def exact_ancestor(anchor: Checkpoint, chain: tuple[Checkpoint, ...]) -> bool:
    27:     predecessor: Checkpoint
    28:     successor: Checkpoint
    42:     served: Checkpoint,
    43:     chain: tuple[Checkpoint, ...],
    48:     """Model predecessor replay and exact-successor ancestry promotion."""
    93: descendant_chain = (*CHAIN, Checkpoint(12, "A12", "P12"))
    94: descendant_recovery = reconcile_mutation(descendant_chain[-1], descendant_chain, intent)
   112:     and descendant_recovery.accepted
   133: def record_checkpoint(
   134:     previous: Checkpoint,
   135:     current: Checkpoint,
   136:     authenticated_chain: tuple[Checkpoint, ...] | None,
   143: untrusted_record_cannot_advance = not record_checkpoint(predecessor, successor, None)
   144: authenticated_record_can_advance = record_checkpoint(predecessor, successor, CHAIN[9:])
   156:     retained: tuple[Checkpoint, ...],
   157:     recovered_chain: tuple[Checkpoint, ...],
   158: ) -> tuple[Checkpoint, ...] | None:
   166: recovery_accepts_descendant = recovery_merge(retained, CHAIN) is not None
   187:     checkpoint: Checkpoint
   195:         local.checkpoint.generation == recovered.checkpoint.generation
   196:         and local.checkpoint != recovered.checkpoint
   201:         checkpoint=max((local.checkpoint, recovered.checkpoint), key=lambda item: item.generation),
   220:         Descriptor(frozenset({"read"}), Checkpoint(10, "B10", "Q10"), "x", (), 2000),
   279: descendants_share_top_level_budget = within(subtree_usage, FAIR) and not within(
   285:     and descendants_share_top_level_budget
   378: assert recovery_preserves_anchor and recovery_accepts_descendant
   391: print(f"successor/descendant recovery finalizes without replay: {exact_successor_recovery.accepted and descendant_recovery.accepted}")
```

### freeze

```text
    10: @dataclass(frozen=True)
    25: @dataclass(frozen=True)
    34: @dataclass(frozen=True)
   184: @dataclass(frozen=True)
   186:     authorities: frozenset[str]
   208: local = Descriptor(frozenset({"control"}), CHAIN[9], "local", ("private",), 2000)
   209: read_recovery = Descriptor(frozenset({"read"}), CHAIN[10], "remote", (), 2000)
   213:     and merged.authorities == frozenset({"control", "read"})
   220:         Descriptor(frozenset({"read"}), Checkpoint(10, "B10", "Q10"), "x", (), 2000),
   254: @dataclass(frozen=True)
```

## `formal/fubix-v6-executable-model.py`

### freeze

```text
    12: @dataclass(frozen=True)
    21: @dataclass(frozen=True)
    31: @dataclass(frozen=True)
   158:     cutover_accumulator = frozenset({"pre-cutover-r0"})
```

## `formal/fubix-v8-executable-model.py`

### journal

```text
    91:         (False, True),  # replay terminates at capability-pinned genesis authority
```

### freeze

```text
    11:     "controller": frozenset({"EDIT", "REPAIR", "ROTATE"}),
    12:     "editor": frozenset({"EDIT"}),
    13:     "revoked": frozenset(),
    18: @dataclass(frozen=True)
```

## `formal/fubix-v7-executable-model.py`

### delete

```text
   242:     def delete(self) -> tuple[str, ...]:
   402:     deleted = deletion.delete()
   403:     assert deleted == ("abandoned", "blob", "certificate", "event", "grant", "revision")
   404:     assert deletion.fences == set(deleted)
```

### lock

```text
    69:     fences: set[str] = field(default_factory=set)
    71:     fence_outbox: set[str] = field(default_factory=set)
    86:             and locator not in self.fences
   145:                 self.fence_outbox.add(locator)
   152:     def complete_fences(self) -> None:
   153:         for locator in tuple(self.fence_outbox):
   155:             self.fences.add(locator)
   158:             self.fence_outbox.remove(locator)
   248:         self.complete_fences()
   259:         self.fences.update(targets)
   369:     assert "orphan" in crashed.fence_outbox
   371:     crashed.complete_fences()
   374:     assert "orphan" in crashed.fences
   375:     print("cross-shard expiry: an unconfirmed physical child is durably fenced before its inventory record is retired")
   404:     assert deletion.fences == set(deleted)
   406:     print("deletion: authoritative inventory removed and fenced revisions, visibility, attachments, grants, transitions, and pending permits")
```

### freeze

```text
    20: @dataclass(frozen=True)
   330:     print("repair: controller snapshot quarantines prior history and resets the verification floor")
```

## `formal/fubix-v5-executable-model.py`

### purge

```text
     2: """Executable finite model for the v5 nonce, purge, cutover, and visibility invariants."""
    29:     purge_manifest: str
    46:         self.purge_records: dict[str, Command] = {}
    67:         if accepted and command.namespace == "purge":
    68:             self.purge_records[digest] = command
    73:         durable = self.purge_records.get(digest)
   174:         "purge", "0001", "purge", 7, "N" * 16, "body-A", 99, "alice", 1,
   185:         "purge_manifest": "manifest-B", "batch": 1, "finalize": True,
   206:         purge_manifest="foreign", signature="invalid"
```

### delete

```text
    47:         self.deleted: set[str] = set()
    71:     def finalize_delete(self, command: Command) -> bool:
    77:             or durable.operation != "delete"
    81:         self.deleted.add(durable.locator)
   179:         "namespace": "create", "locator": "0005", "operation": "delete",
   204:     forged_delete = replace(
   205:         base, locator="0005", operation="delete", targets=(), finalize=True,
   208:     assert not store.authorize(forged_delete, False)
   209:     assert not store.finalize_delete(forged_delete)
   210:     assert forged_delete.locator not in store.deleted
   211:     print("foreign delete after accepted nonce: rejected; victim present")
```

### checkpoint

```text
   254:     local_checkpoint = 8
   256:     assert served < local_checkpoint
   262:     assert head_generation > local_checkpoint
```

### batch

```text
    30:     batch: int
   185:         "purge_manifest": "manifest-B", "batch": 1, "finalize": True,
```

### freeze

```text
    11: @dataclass(frozen=True)
    85: @dataclass(frozen=True)
    95: @dataclass(frozen=True)
   101:     visibility_snapshot: frozenset[str]
   107: @dataclass(frozen=True)
   219:         "s1", "s1", ("r0",), "v0", frozenset({"r0"}), "head-1", 1, 1
```

## `formal/fubix_v10_false_rejection_journal_model.py`

### journal

```text
     2: """Finite model of false replies, exact replay, authority, and durability."""
    58:     journal: Request | None
    63:         assert self.journal is not None
    64:         self.transmitted.append(self.journal.signed_bytes)
    65:         reply = server.cas(self.journal)
    67:             self.journal = None
    71:         assert self.journal is not None
    72:         self.transmitted.append(self.journal.signed_bytes)
    73:         return server.cas(self.journal)
    82:         assert self.journal is not None
    83:         request = self.journal
    90:                 return "preserved-after-replay"
    94:             self.journal = None
    98:             self.journal = None
   105:     durable_journal: bool = False
   106:     memory_journal: bool = False
   111:             self.durable_journal = True
   112:             self.memory_journal = True
   129:     b"canonical-signed-CAS-request",
   143: fixed_journal_retained = fixed_client.journal is not None
   153:     and false_accept_client.journal is not None
   165:     all_replies_retain &= client.journal is not None
   167: replay_server = Server(predecessor)
   168: replay_client = Client(predecessor, request, "read", [])
   169: replay_result = replay_client.reconcile(replay_server, Observation.PREDECESSOR)
   170: exact_replay = replay_client.transmitted == [request.signed_bytes]
   185:     preserved_nonterminal &= client.journal is not None
   192: assert vulnerable_server.head == successor and vulnerable_client.journal is None
   197: assert replay_result == "anchored-successor" and exact_replay
   201: assert not failed_browser_prepare.memory_journal
   203: assert successful_browser_prepare.durable_journal
   208: print("vulnerable journal retained:", vulnerable_client.journal is not None)
   211: print("fixed journal retained after rejection:", fixed_journal_retained)
   215: print("false acceptance remains exactly replayable:", false_accept_recovery == "anchored-successor")
   216: print("all post-send replies retain prepared journal:", all_replies_retain)
   217: print("predecessor recovery replays exact bytes:", exact_replay)
   218: print("proved descendant finalizes without replay:", descendant_result == "anchored-proved-descendant")
   219: print("fork, unavailable, and corrupt preserve journal:", preserved_nonterminal)
   221: print("failed browser persistence leaves memory uncommitted:", not failed_browser_prepare.memory_journal)
```

### checkpoint

```text
    20:     DESCENDANT = auto()
    57:     checkpoint: bytes
    80:         descendant_proved: bool = False,
    93:             self.checkpoint = request.successor
    96:         if observation is Observation.DESCENDANT and descendant_proved:
    97:             self.checkpoint = server.head
    99:             return "anchored-proved-descendant"
   100:         return "preserved-fork-or-unproved-descendant"
   120: predecessor, successor, descendant, fork = (
   152:     and false_accept_client.checkpoint == predecessor
   172: descendant_server = Server(descendant)
   173: descendant_client = Client(predecessor, request, "read", [])
   174: descendant_result = descendant_client.reconcile(
   175:     descendant_server,
   176:     Observation.DESCENDANT,
   177:     descendant_proved=True,
   198: assert descendant_result == "anchored-proved-descendant"
   209: print("successor recoverably anchored:", vulnerable_client.checkpoint == successor)
   213: print("fixed successor anchored:", fixed_client.checkpoint == successor)
   218: print("proved descendant finalizes without replay:", descendant_result == "anchored-proved-descendant")
```

### freeze

```text
    26: @dataclass(frozen=True)
```

## `formal/fubix-v9-executable-model.py`

### journal

```text
   174: def replay_policy_steps(
   258: multi_step_delegate_revoke = replay_policy_steps(
   296: temporary_root_then_restore_rejected = not replay_policy_steps(
   320: # The store admits the same maximum count the client can replay. No sequence can
   344: print(f"multi-step Delegate/Revoke policy replay accepted: {multi_step_delegate_revoke}")
```

### checkpoint

```text
   121: def descendant(policy: tuple[Authority, ...], target: Authority, actor: Authority) -> bool:
   167:             and descendant(before, target, actor)
   200: class Checkpoint:
   206: def checkpoint_is_ancestor(
   207:     tip: Manifest, by_digest: dict[str, Manifest], checkpoint: Checkpoint
   210:     while cursor.generation > checkpoint.generation:
   215:         cursor.generation == checkpoint.generation
   216:         and cursor.digest == checkpoint.digest
   217:         and cursor.policy == checkpoint.policy
   227: local_checkpoint = Checkpoint(10, "A10", "PA10")
   228: device_checkpoint = Checkpoint(8, "A8", "PA8")
   229: witness_checkpoint = Checkpoint(7, "A7", "PA7")
   230: retained_checkpoints = (local_checkpoint, device_checkpoint, witness_checkpoint)
   302: honest_checkpoints_accepted = all(
   303:     checkpoint_is_ancestor(honest_tip, manifests, checkpoint)
   304:     for checkpoint in retained_checkpoints
   307:     not checkpoint_is_ancestor(fork_tip, manifests, checkpoint)
   308:     for checkpoint in retained_checkpoints
   310: witness_does_not_override_ancestry = witness_observes_both and fork_rejected
   315:         checkpoint_is_ancestor(tip, manifests, checkpoint)
   316:         for checkpoint in retained_checkpoints
   335: assert honest_checkpoints_accepted
   337: assert witness_does_not_override_ancestry
   341: print("protocol-v9 policy, checkpoint, and proof-quota model")
   348: print(f"all exact local/device/witness checkpoints accepted on their branch: {honest_checkpoints_accepted}")
   350: print(f"dual-branch witness cannot override ancestry: {witness_does_not_override_ancestry}")
```

### batch

```text
   209:     cursor = tip
   210:     while cursor.generation > checkpoint.generation:
   211:         if cursor.previous not in by_digest:
   213:         cursor = by_digest[cursor.previous]
   215:         cursor.generation == checkpoint.generation
   216:         and cursor.digest == checkpoint.digest
   217:         and cursor.policy == checkpoint.policy
```

### freeze

```text
    14: @dataclass(frozen=True)
    18:     rights: frozenset[str]
    29:     frozenset({"CONTROLLER", "DELEGATE", "REVOKE", "READ"}),
    35:     frozenset({"DELEGATE", "READ"}),
    43:     frozenset({"CONTROLLER", "DELEGATE"}),
    50:     frozenset({"DELEGATE", "READ"}),
    58:     frozenset({"READ"}),
   191: @dataclass(frozen=True)
   199: @dataclass(frozen=True)
```

## `mockup/support.js`

### delete

```text
   182:           entry.subs.delete(sub);
  1020:         registry.get(this.__name).subs.delete(this.__sub);
  1119:             registry.get(name).subs.delete(sub);
  1291:           polling.delete(name);
  1798:         since.delete(n);
  1807:         else since.delete(name);
```

### batch

```text
  1359:     ".fx{display:flex}.col{display:flex;flex-direction:column}.grid{display:grid}.ac{align-items:center}.jc{justify-content:center}.jb{justify-content:space-between}.f1{flex:1}.noshrink{flex-shrink:0}.wrap{flex-wrap:wrap}.fw5{font-weight:500}.fw6{font-weight:600}.fw7{font-weight:700}.fw8{font-weight:800}.fs11{font-size:11px}.fs12{font-size:12px}.fs13{font-size:13px}.fs14{font-size:14px}.fs15{font-size:15px}.fs16{font-size:16px}.fs20{font-size:20px}.fs22{font-size:22px}.upper{text-transform:upper
```

## `mockup/PasteDrop.dc.html`

### purge

```text
   310: <sc-if value="{{ r.canPurge }}" hint-placeholder-val="{{ true }}">
   311: <button onClick="{{ r.onPurge }}" style="appearance:none;background:#ff4d3d;border:1px solid #ff4d3d;padding:2px 8px;font:400 11px/1.4 'DM Mono',monospace;color:#080706;cursor:pointer" style-hover="background:#12100e;color:#ff4d3d">purge</button>
   710:     read: 'read', edit: 'read+append+edit+merge+hide', control: 'read+append+edit+merge+hide+expiry+delegate+revoke+rotate+purge+delete'
   890:         created: now - 6.4e8, ttlDays: 180, revisions: a, purged: [a[1].digest],
   896:         created: now - 9.7e7, ttlDays: 90, revisions: b, purged: [],
   905:         purged: [], visibility: [], grants: []
  1158:       if (drop.purged.indexOf(tips[i].digest) < 0) return tips[i];
  1305:       created: now, ttlDays: parseInt(st.ttl, 10) || 30, revisions: [rev], purged: [], visibility: [], grants: []
  1616:         const purged = current.purged.indexOf(r.digest) >= 0;
  1623:         if (purged) flags.push({ label: 'purged', color: '#ff4d3d' });
  1634:           bg: purged ? '#12100e' : 'transparent',
  1641:           canHide: isEditor && !purged,
  1647:           canHideReaders: isEditor && !purged && !aud,
  1652:           canPurge: isEditor && !purged && !isHead && this.can(tier, 'purge'),
  1653:           onPurge: () => this.setState({ confirm: { kind: 'purge', id: current.id, digest: r.digest } }),
  1654:           note: purged || !!aud,
  1655:           noteText: purged
  1657:             : 'hiding is cosmetic and appends an event; it is not future-key redaction and it is not a purge.'
  1744:         control: 'every right, including delegate, revoke, rotate, purge and delete. a subordinate Grant can never exceed it.'
  1777:       confirmTitle: st.confirm ? ({ wipe: 'clear this device', remove: 'remove from the service', purge: 'purge this ciphertext', revoke: 'revoke this grant' })[st.confirm.kind] : '',
  1778:       confirmVerb: st.confirm ? ({ wipe: 'clear everything', remove: 'remove from the service', purge: 'purge the ciphertext', revoke: 'revoke future writes' })[st.confirm.kind] : '',
  1782:         purge: 'the service removes this revision\'s ciphertext from active storage. the public semantics stay, so history remains verifiable and the purge itself is visible. it is effective only against anyone who has not already fetched it.',
  1806:         if (c.kind === 'purge') {
  1807:           this.updateDrops(d => (d.id === c.id ? Object.assign({}, d, { purged: [...d.purged, c.digest], revisions: d.revisions.map(r => (r.digest === c.digest ? Object.assign({}, r, { files: null }) : r)) }) : d));
  1809:           this.notify('warn', 'purged', 'ciphertext removed from active storage. the public semantics stay verifiable.');
```

### delete

```text
   710:     read: 'read', edit: 'read+append+edit+merge+hide', control: 'read+append+edit+merge+hide+expiry+delegate+revoke+rotate+purge+delete'
  1167:       else delete map[e.target];
  1743:         edit: 'an editor can change what a Drop says. only a controller can change who may say it — delegate, revoke, rotate and delete are excluded.',
  1744:         control: 'every right, including delegate, revoke, rotate, purge and delete. a subordinate Grant can never exceed it.'
```

### checkpoint

```text
  1768:         { label: 'witness', value: 'local checkpoint only', color: '#ffb000', detail: 'rollback detection compares against a checkpoint this device holds. two independently operated witnesses and separately distributed trust pins are not deployed.' },
```

### batch

```text
    53: <button onClick="{{ t.onPick }}" title="click again to rename" style="appearance:none;background:transparent;border:0;padding:8px 4px 8px 12px;font:400 13px/1.4 'DM Mono',monospace;color:{{ t.fg }};cursor:pointer;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;flex:1;min-width:0;text-align:left">{{ t.label }}<span style="color:#8c8177;margin-left:8px">{{ t.dot }}</span></button>
    55: <button onClick="{{ t.onClose }}" aria-label="close file" style="appearance:none;background:transparent;border:0;padding:0 10px 0 4px;font:400 13px/1 'DM Mono',monospace;cursor:pointer;color:{{ t.closeColor }};transition:color 60ms linear" style-hover="color:#ff3d8b">×</button>
   146: <button onClick="{{ p.onPick }}" style="appearance:none;border:0;padding:5px 12px;font:400 12px/1.4 'DM Mono',monospace;cursor:pointer;background:{{ p.bg }};color:{{ p.fg }}">{{ p.label }}</button>
   189: <button onClick="{{ d.onRemove }}" style="appearance:none;background:transparent;border:1px solid #3d352e;padding:3px 8px;font:400 11px/1.4 'DM Mono',monospace;color:#8c8177;cursor:pointer;justify-self:end" style-hover="border-color:#ff4d3d;color:#ff4d3d">remove from service</button>
   263: <button onClick="{{ f.onRendered }}" style="appearance:none;background:{{ f.renderedBg }};border:0;padding:3px 10px;font:400 11px/1.4 'DM Mono',monospace;color:{{ f.renderedFg }};cursor:pointer">rendered</button>
   264: <button onClick="{{ f.onSource }}" style="appearance:none;background:{{ f.sourceBg }};border:0;padding:3px 10px;font:400 11px/1.4 'DM Mono',monospace;color:{{ f.sourceFg }};cursor:pointer">source</button>
   305: <button onClick="{{ r.onHide }}" style="appearance:none;background:transparent;border:1px solid #3d352e;padding:2px 8px;font:400 11px/1.4 'DM Mono',monospace;color:#8c8177;cursor:pointer" style-hover="border-color:#8c8177;color:#f5efe8">{{ r.hideLabel }}</button>
   308: <button onClick="{{ r.onHideReaders }}" style="appearance:none;background:transparent;border:1px solid #3d352e;padding:2px 8px;font:400 11px/1.4 'DM Mono',monospace;color:#8c8177;cursor:pointer" style-hover="border-color:#8c8177;color:#f5efe8">hide from readers</button>
   311: <button onClick="{{ r.onPurge }}" style="appearance:none;background:#ff4d3d;border:1px solid #ff4d3d;padding:2px 8px;font:400 11px/1.4 'DM Mono',monospace;color:#080706;cursor:pointer" style-hover="background:#12100e;color:#ff4d3d">purge</button>
   338: <x-import component-from-global-scope="PhosphorDesignSystem_fb6aa4.Terminal" lines="{{ missingLines }}" cursor="{{ false }}" hint-size="100%,110px"></x-import>
   350: <button onClick="{{ onSecurity }}" style="appearance:none;background:transparent;border:1px solid #3d352e;padding:2px 8px;font:400 11px/1.4 'DM Mono',monospace;color:#8c8177;cursor:pointer;flex:none" style-hover="border-color:#ffb000;color:#ffb000">what is and is not protected</button>
   422: <button onClick="{{ g.onRevoke }}" style="appearance:none;background:transparent;border:1px solid #3d352e;padding:3px 8px;font:400 11px/1.4 'DM Mono',monospace;color:#8c8177;cursor:pointer;flex:none" style-hover="border-color:#ff4d3d;color:#ff4d3d">revoke</button>
   441: <button onClick="{{ t.onPick }}" style="appearance:none;border:0;padding:5px 14px;font:400 12px/1.4 'DM Mono',monospace;cursor:pointer;background:{{ t.bg }};color:{{ t.fg }}">{{ t.label }}</button>
   512: <div onClick="{{ onAck }}" style="display:flex;align-items:flex-start;gap:10px;margin-top:18px;padding:12px;border:1px solid {{ ackBorder }};background:#12100e;cursor:pointer">
   520: <button onClick="{{ onKeyContinue }}" disabled="{{ ackPending }}" style="appearance:none;border:1px solid {{ contBorder }};background:{{ contBg }};padding:7px 14px;font:400 13px/1.2 'DM Mono',monospace;color:{{ contFg }};cursor:{{ contCursor }}">continue</button>
  1423:       contCursor: st.ack ? 'pointer' : 'not-allowed',
```

### freeze

```text
   568:     ' Eastern Elder Empty Exact Faint Fast Fearless Fine First Flint Fluent Foggy Forest Frozen Gentle Gilded Glacial' +
```

## `mockup/uploads/claude.md`

### delete

```text
    46: | FR-09 | Delete a drop; delete an entire satchel. | stated |
    48: | FR-11 | Countersign at drop scope: grant another handle read/write/delete/delegate. | stated |
   156: ### C8 — "Delete" ⊥ already-distributed unlock keys
   158: Crypto-shredding is the only real delete, and it requires that you control the key. For a shared drop, you do not — it is in someone's URL bar, browser history, Slack unfurl cache, and their vendor's cloud sync. Server-side deletion is a **request**, subject to backups, replicas, CDN caches, and legal-hold preservation orders. Label the button "Delete from server," not "Delete."
   166: - Report-by-URL → delete-by-opaque-ID, published transparency report, no ability to enumerate.
   248: | Server deletes a middle revision | ✅ | chain break |
   266: | **Redact** | Server deletes the body; a tombstone retains `H_n` and `seq` | Chain stays verifiable, content unrecoverable *from the server*. |
   333: | A-04 | Delete means gone | **False** post-share (C8). |
   362: - Countersign flow: invitation nonce out-of-band, capability scope picker (read/write/delete/delegate), explicit "revocation requires rekeying everything" warning.
   363: - "Delete from server" copy, never "Delete."
```

### lock

```text
   138: The server checks `Verify(pk ∈ writers, sig over drop_id‖H(blob)‖seq)` and `seq == head_seq+1`. It learns "these pubkeys may write this drop" and nothing else, because every pubkey is `Ed25519(HKDF(seed, "sign" ‖ drop_id))` — a fresh, unlinkable key per drop. The `seq` check is also your rollback defence.
```

### freeze

```text
   342: ## 10. Open decisions blocking design freeze
```

## `mockup/_ds/phosphor-design-system-fb6aa4cd-3d01-4b74-821e-5d5151571665/readme.md`

### batch

```text
   167: behaviours: `ds-blink` (1s `steps(2,end)` cursor and live indicators) and
```

## `mockup/_ds/phosphor-design-system-fb6aa4cd-3d01-4b74-821e-5d5151571665/_ds_manifest.json`

### batch

```text
     1: {"namespace":"PhosphorDesignSystem_fb6aa4","components":[{"name":"Badge","sourcePath":"components/core/Badge.jsx"},{"name":"Button","sourcePath":"components/core/Button.jsx"},{"name":"Icon","sourcePath":"components/core/Icon.jsx"},{"name":"IconButton","sourcePath":"components/core/IconButton.jsx"},{"name":"KeyHint","sourcePath":"components/core/KeyHint.jsx"},{"name":"Tag","sourcePath":"components/core/Tag.jsx"},{"name":"Dialog","sourcePath":"components/feedback/Dialog.jsx"},{"name":"Meter","sour
```

## `mockup/_ds/phosphor-design-system-fb6aa4cd-3d01-4b74-821e-5d5151571665/_ds_bundle.js`

### delete

```text
  1936:           body: '418 rows deleted from acme.db'
  1945:   }, /*#__PURE__*/React.createElement("div", null, "this deletes every host, cert and email collected for acme.tld. the db file stays on disk."), /*#__PURE__*/React.createElement(Input, {
```

### batch

```text
   344:   cursor = true,
   369:   }, "$ "), prompt, cursor ? /*#__PURE__*/React.createElement("span", {
   370:     className: "ph-term__cursor"
   742:         cursor: 'pointer'
  2666:         cursor: 'pointer'
```

## `mockup/_ds/phosphor-design-system-fb6aa4cd-3d01-4b74-821e-5d5151571665/components/ui.css`

### batch

```text
     5: .ph-btn{display:inline-flex;align-items:center;justify-content:center;gap:var(--sp-3);height:var(--control-h);padding:0 var(--pad-control-x);font:var(--type-body-sm);font-weight:var(--fw-medium);border:var(--border-default);background:var(--surface-raised);color:var(--text-primary);cursor:pointer;transition:var(--transition-state);white-space:nowrap;text-decoration:none}
    17: .ph-btn[disabled],.ph-btn--disabled{color:var(--text-disabled);background:transparent;border-color:var(--line-hairline);cursor:not-allowed}
    21: .ph-iconbtn{display:inline-flex;align-items:center;justify-content:center;width:var(--control-h);height:var(--control-h);border:var(--border-default);background:var(--surface-raised);color:var(--text-secondary);cursor:pointer;transition:var(--transition-state);padding:0}
    28: .ph-iconbtn[disabled]{color:var(--text-disabled);cursor:not-allowed}
    44: .ph-tag__x{background:none;border:0;color:var(--text-muted);cursor:pointer;padding:0 0 0 var(--sp-1);line-height:1}
    60: .ph-input[disabled]{color:var(--text-disabled);background:transparent;cursor:not-allowed}
    73: .ph-check{display:inline-flex;align-items:flex-start;gap:var(--sp-3);font:var(--type-body-sm);color:var(--text-secondary);cursor:pointer}
    79: .ph-check--disabled{color:var(--text-disabled);cursor:not-allowed}
    82: .ph-switch{display:inline-flex;align-items:center;gap:var(--sp-3);cursor:pointer;font:var(--type-body-sm);color:var(--text-secondary)}
    87: .ph-switch--disabled{color:var(--text-disabled);cursor:not-allowed}
   122: .ph-tab{appearance:none;background:transparent;border:0;border-bottom:var(--bw-thick) solid transparent;padding:var(--sp-3) var(--sp-4);font:var(--type-body-sm);color:var(--text-muted);cursor:pointer;transition:var(--transition-state);margin-bottom:-1px}
   173: .ph-term__cursor{display:inline-block;width:8px;height:14px;background:var(--accent);vertical-align:-2px;animation:ds-blink var(--blink-period) var(--ease-step) infinite}
```

## `formal/executable/protocol_v10_delete_journal_model.py`

### delete

```text
     9:     delete_journal: bool
    15:     deleted: bool
    20:     store.deleted = True
    22:     client.delete_journal = False
    26:     client.delete_journal = True
    27:     store.deleted = True
    34:     client.delete_journal = False
    41:     print("vulnerable store deleted:", vulnerable_store.deleted)
    47:     print("corrected store deleted:", corrected_store.deleted)
    49:     print("corrected journal cleared after anchor:", not corrected_client.delete_journal)
    50:     assert vulnerable_store.deleted and not vulnerable_client.terminal_anchored
    52:         corrected_store.deleted
    55:         and not corrected_client.delete_journal
```

### journal

```text
     9:     delete_journal: bool
    22:     client.delete_journal = False
    26:     client.delete_journal = True
    29:     # Exact replay observes the durable terminal record twice. Only then does
    30:     # the client anchor it locally and retire the exact-request journal.
    34:     client.delete_journal = False
    49:     print("corrected journal cleared after anchor:", not corrected_client.delete_journal)
    55:         and not corrected_client.delete_journal
```

## `formal/executable/protocol_v10_descendant_anchor.py`

### journal

```text
    30:     """Authenticate D, persist S, and clear the journal: the v10 regression."""
    41:     journal_cleared = durable.digest == remote.digest
    42:     return durable, journal_cleared
    51:     print("vulnerable journal cleared:", vulnerable_clear)
    52:     print("vulnerable replay to S accepted:", vulnerable_anchor == SUCCESSOR)
    54:     print("corrected journal cleared:", corrected_clear)
    55:     print("corrected replay to S rejected:", corrected_anchor.generation > SUCCESSOR.generation)
```

### checkpoint

```text
    16: DESCENDANT = Head(12, "D", "S")
    31:     graph = {head.digest: head for head in (PREDECESSOR, SUCCESSOR, DESCENDANT)}
    38:     graph = {head.digest: head for head in (PREDECESSOR, SUCCESSOR, DESCENDANT)}
    46:     vulnerable_anchor, vulnerable_clear = vulnerable_reconcile(DESCENDANT)
    47:     corrected_anchor, corrected_clear = corrected_reconcile(DESCENDANT)
    49:     print("remote authenticated descendant:", DESCENDANT.digest)
    58:     assert corrected_anchor == DESCENDANT and corrected_clear
```

### freeze

```text
     7: @dataclass(frozen=True)
```

## `formal/executable/protocol_v10_local_writer_model.py`

### lock

```text
    20: def fenced_save(store: Store, loaded_revision: int, new_checkpoint: int) -> bool:
    41:     assert fenced_save(corrected, writer_a_revision, 101)
    42:     stale_accepted = fenced_save(corrected, writer_b_revision, 100)
    43:     print("fenced stale writer accepted:", stale_accepted)
```

### checkpoint

```text
    10:     checkpoint: int
    13: def vulnerable_save(store: Store, loaded_revision: int, new_checkpoint: int) -> None:
    17:     store.checkpoint = new_checkpoint
    20: def fenced_save(store: Store, loaded_revision: int, new_checkpoint: int) -> bool:
    23:     if new_checkpoint < store.checkpoint:
    26:     store.checkpoint = new_checkpoint
    36:     print("vulnerable stale writer erased checkpoint 101:", vulnerable.checkpoint == 100)
    44:     print("corrected checkpoint retained:", corrected.checkpoint)
    45:     assert not stale_accepted and corrected.checkpoint == 101
```

## `docs/security-review/FUBIX-v10.1-TRANSACTION-DISPOSITION.md`

### delete

```text
    36: | F10.1-03 — destructive exact-request journal and terminal reconciliation | Implemented | `PendingDestructiveOperation` durably binds every canonical signed chunk/finalizer, unique request nonce, operation, scope, predecessor, ordered target-set manifest, lifetime, and expected receipt. Native redb and browser IndexedDB have separate encrypted destructive journals. The store retains exact records through `absolute_max_expiry`, commits Delete's terminal commitment with its Head tombstone, and re
```

### journal

```text
    27: Lock can deadlock there. The concrete client performs replay inside one already
    34: | F10.1-01 — authenticated descendant downgrade | Implemented | `AuthenticatedObservation` exposes its exact checkpoint; `MutationJournal::accepted` receives that observation; `Shelf::anchor_reconciled_mutation` authenticates the expected successor in its lineage, records the exact observed descendant, and only then merges journal authority. The descendant recovery test asserts exact manifest/policy checkpoint equality and a generation strictly above the expected successor. |
    36: | F10.1-03 — destructive exact-request journal and terminal reconciliation | Implemented | `PendingDestructiveOperation` durably binds every canonical signed chunk/finalizer, unique request nonce, operation, scope, predecessor, ordered target-set manifest, lifetime, and expected receipt. Native redb and browser IndexedDB have separate encrypted destructive journals. The store retains exact records through `absolute_max_expiry`, commits Delete's terminal commitment with its Head tombstone, and re
    43: | A10.1-01 exact persisted/transmitted bytes | Enforced by canonical-byte journals and byte-identical replay tests. Every decoded field, signature, nonce, and target manifest is revalidated before replay. |
    44: | A10.1-02 highest authenticated observation | Enforced by the typed observation passed to the journal and exact checkpoint assertion in the descendant regression. |
    47: | A10.1-05 destructive retention | New destructive records expire only at the immutable Drop boundary, the maximum possible client-journal lifetime. Ambiguous failures retain the local journal. No pre-v10 destructive journal format existed to migrate. |
    48: | R10.1-01 / A10.1-06 clean-device freshness | Open by design and stated as such. One Byzantine service can replay a complete authentic historical snapshot. Independent monotonic witness/checkpoint distribution is required for a stronger claim. |
```

### lock

```text
    35: | F10.1-02 — native transaction-span serialization | Implemented | `LocalWriterLease` locks `<state>.writer.lock`; CLI `Context` retains one shared lease for the complete command. Every Shelf save requires a preceding load, compares and increments `shelf_revision` in the same redb transaction, and rejects checkpoint removal, generation regression, and equal-generation fork replacement. Shared-handle and stale-read-modify-write tests exercise both layers. |
    37: | F10.1-04 — cross-tab exclusion and actual IndexedDB completion | Implemented | `web/storage.js` uses the `fubix.writer.v10` Web Lock where available and an authoritative monotonic IndexedDB owner/revision/expiry fence in all cases. Malformed fence records fail closed; every durable store/remove checks and renews the fence in the same transaction. Host acknowledgements are emitted only after `transaction.oncomplete`; the full WASM operation runs under the lease. Unit tests and the live-browser 
    45: | A10.1-03 every writer participates | Native mutating CLI commands share the command-wide lease. The shipped browser host wraps complete actions in the Web Lock/IndexedDB fence. Direct third-party access to the state file/database remains outside the application trust boundary and is detected by revision/fence or authenticated-state validation where possible. |
    67: build, and an in-browser multi-tab/fence/destructive run all pass. Independent
```

### checkpoint

```text
    34: | F10.1-01 — authenticated descendant downgrade | Implemented | `AuthenticatedObservation` exposes its exact checkpoint; `MutationJournal::accepted` receives that observation; `Shelf::anchor_reconciled_mutation` authenticates the expected successor in its lineage, records the exact observed descendant, and only then merges journal authority. The descendant recovery test asserts exact manifest/policy checkpoint equality and a generation strictly above the expected successor. |
    35: | F10.1-02 — native transaction-span serialization | Implemented | `LocalWriterLease` locks `<state>.writer.lock`; CLI `Context` retains one shared lease for the complete command. Every Shelf save requires a preceding load, compares and increments `shelf_revision` in the same redb transaction, and rejects checkpoint removal, generation regression, and equal-generation fork replacement. Shared-handle and stale-read-modify-write tests exercise both layers. |
    44: | A10.1-02 highest authenticated observation | Enforced by the typed observation passed to the journal and exact checkpoint assertion in the descendant regression. |
    48: | R10.1-01 / A10.1-06 clean-device freshness | Open by design and stated as such. One Byzantine service can replay a complete authentic historical snapshot. Independent monotonic witness/checkpoint distribution is required for a stronger claim. |
```

### batch

```text
    36: | F10.1-03 — destructive exact-request journal and terminal reconciliation | Implemented | `PendingDestructiveOperation` durably binds every canonical signed chunk/finalizer, unique request nonce, operation, scope, predecessor, ordered target-set manifest, lifetime, and expected receipt. Native redb and browser IndexedDB have separate encrypted destructive journals. The store retains exact records through `absolute_max_expiry`, commits Delete's terminal commitment with its Head tombstone, and re
```

### freeze

```text
    36: | F10.1-03 — destructive exact-request journal and terminal reconciliation | Implemented | `PendingDestructiveOperation` durably binds every canonical signed chunk/finalizer, unique request nonce, operation, scope, predecessor, ordered target-set manifest, lifetime, and expected receipt. Native redb and browser IndexedDB have separate encrypted destructive journals. The store retains exact records through `absolute_max_expiry`, commits Delete's terminal commitment with its Head tombstone, and re
```

## `docs/security-review/model-output/protocol_v10_delete_journal_model.txt`

### delete

```text
     1: vulnerable store deleted: True
     3: corrected store deleted: True
```

### journal

```text
     5: corrected journal cleared after anchor: True
```

## `docs/security-review/model-output/protocol_v10_descendant_anchor.txt`

### journal

```text
     3: vulnerable journal cleared: True
     4: vulnerable replay to S accepted: True
     6: corrected journal cleared: True
     7: corrected replay to S rejected: True
```

### checkpoint

```text
     1: remote authenticated descendant: D
```

## `docs/security-review/model-output/protocol_v10_local_writer_model.txt`

### lock

```text
     2: fenced stale writer accepted: False
```

### checkpoint

```text
     1: vulnerable stale writer erased checkpoint 101: True
     3: corrected checkpoint retained: 101
```

## `crates/fubix-client/tests/protocol.rs`

### purge

```text
    44:     CasRequest, DestructiveReceipt, Operation, PurgeRequest, RejectionCode, ResponseKind,
    45:     body_hash, purge_body,
   343:             if path != fubix_proto::wire::endpoint::PURGE {
  1427:     owner.purge(&[missing]).await.unwrap();
  2422:             Operation::Purge,
  2434:         operation: Operation::Purge,
  2453:     let mut chunk = PurgeRequest::from_canonical(&retargeted.canonical_requests[0]).unwrap();
  2456:     context.body_hash = body_hash(&purge_body(
  2467:     let chunk = PurgeRequest::from_canonical(&duplicate_nonce.canonical_requests[0]).unwrap();
  2469:         PurgeRequest::from_canonical(&duplicate_nonce.canonical_requests[1]).unwrap();
  2689: /// §13.5: purge and delete are different operations with different consequences.
  2712:     drop.purge_history().await.unwrap();
  2729:     assert!(removed >= 2, "semantic history survived a purge");
  2754: async fn purge_manifests_span_more_than_256_history_objects() {
  2773:     assert!(targets.len() > fubix_proto::wire::MAX_PURGE_TARGETS);
  2776:     drop.purge_history().await.unwrap();
  2786:     assert!(removed > fubix_proto::wire::MAX_PURGE_TARGETS);
```

### delete

```text
   358:                     "injected loss after Delete commit".into(),
   902:         reader.delete().await,
  2225:     drop.delete().await.unwrap();
  2253:     // The locator cannot be reused: a tombstone guards it (§17).
  2268:         "a deleted locator must not be recreatable"
  2273: /// the exact Delete request. Restart reconciliation replays the identical bytes
  2274: /// and accepts only the durable terminal receipt bound into the tombstone.
  2276: async fn delete_commit_with_lost_or_falsified_reply_reconciles_exactly() {
  2310:         assert!(deletion.delete().await.is_err());
  2341: async fn native_delete_terminal_receipt_is_durable_before_journal_retirement() {
  2388:     deletion.delete().await.unwrap();
  2397:     assert_eq!(receipt.operation, fubix_proto::wire::Operation::Delete);
  2689: /// §13.5: purge and delete are different operations with different consequences.
  2740:     // without accepting the now-missing semantic history, then delete it.
  2747:     deletion.delete().await.unwrap();
```

### journal

```text
    27:     AuthenticatedObservation, ClientError, DestructivePhase, Drop, FileMutationJournal,
    28:     MutationJournal, PendingDestructiveOperation, PendingMutation, RepairAnchors, Session,
    59:     /// When set, the transport replays the previous response instead of the
   219:     fn canonical_requests(&self) -> Vec<Vec<u8>> {
   242:                     .and_then(|canonical| CasRequest::from_canonical(canonical).ok())
   326:     fn canonical_requests(&self) -> Vec<Vec<u8>> {
   380: struct RecordingMutationJournal {
   387: impl MutationJournal for RecordingMutationJournal {
   547: /// F7-02: replay must terminate at the authority pinned by the capability, not
   845:     // A fresh reader replays the chain and reaches the same conclusion.
  1426:     owner.set_mutation_journal(Arc::new(RecordingMutationJournal::default()));
  1640: async fn a_predecessor_recovery_replays_the_exact_signed_cas_bytes() {
  1659:     let journal = Arc::new(RecordingMutationJournal::default());
  1667:     writer.set_mutation_journal(journal.clone());
  1676:     let mutation = journal
  1682:         failed_transport.canonical_requests(),
  1683:         vec![mutation.canonical_request.clone()]
  1686:     let replay_transport = Arc::new(CasFault::pass(Arc::clone(&harness.loopback)));
  1687:     let replay_session = Session::new(Arc::clone(&replay_transport) as Arc<dyn Transport>)
  1690:         &replay_session,
  1695:         Some(journal.clone()),
  1701:         replay_transport.canonical_requests(),
  1702:         vec![mutation.canonical_request]
  1705:         journal
  1718: async fn post_commit_false_rejections_never_discard_the_prepared_journal() {
  1748:         let journal = Arc::new(RecordingMutationJournal::default());
  1756:         writer.set_mutation_journal(journal.clone());
  1765:                     hostile_transport.canonical_requests().len(),
  1766:                     journal
  1774:         let mutation = journal
  1780:             .expect("the exact request remains journaled");
  1782:             journal
  1798:             Some(journal.clone()),
  1804:             recovery_transport.canonical_requests().is_empty(),
  1805:             "the committed successor is authenticated without replay"
  1808:             journal
  1820: /// fail the operation while retaining the exact request for predecessor replay.
  1840:     let journal = Arc::new(RecordingMutationJournal::default());
  1848:     writer.set_mutation_journal(journal.clone());
  1853:         journal
  1859:     let mutation = journal
  1865:     let replay_transport = Arc::new(CasFault::pass(Arc::clone(&harness.loopback)));
  1866:     let replay_session = Session::new(Arc::clone(&replay_transport) as Arc<dyn Transport>)
  1869:         &replay_session,
  1874:         Some(journal.clone()),
  1880:         replay_transport.canonical_requests(),
  1881:         vec![mutation.canonical_request]
  1884:         journal
  1893: /// F10R-02: replay may use the stronger authority sealed into an old journal,
  1896: async fn reconciliation_replays_with_journal_authority_but_returns_caller_authority() {
  1917:     let journal = Arc::new(RecordingMutationJournal::default());
  1925:     writer.set_mutation_journal(journal.clone());
  1927:     let mutation = journal
  1933:     let replay_transport = Arc::new(CasFault::pass(Arc::clone(&harness.loopback)));
  1934:     let replay_session = Session::new(Arc::clone(&replay_transport) as Arc<dyn Transport>)
  1937:         &replay_session,
  1942:         Some(journal),
  1949:         replay_transport.canonical_requests(),
  1950:         vec![mutation.canonical_request]
  1976:     let journal = Arc::new(RecordingMutationJournal::default());
  1984:     interrupted.set_mutation_journal(journal.clone());
  1986:     let mutation = journal
  1993:     corrupt.canonical_request[0] ^= 1;
  2000:         Some(journal.clone()),
  2008:         journal
  2024:         Some(journal.clone()),
  2032:         journal
  2048:         Some(journal.clone()),
  2053:     assert!(recovery_transport.canonical_requests().is_empty());
  2055:         journal
  2068: async fn a_descendant_finalizes_a_lost_acknowledgement_without_replay() {
  2086:     let journal = Arc::new(RecordingMutationJournal::default());
  2094:     interrupted.set_mutation_journal(journal.clone());
  2096:     let mutation = journal
  2121:         Some(journal.clone()),
  2126:     assert!(recovery_transport.canonical_requests().is_empty());
  2127:     let accepted = journal
  2137: /// evidence that the pending mutation committed. The journal must survive.
  2157:     let journal = Arc::new(RecordingMutationJournal::default());
  2165:     interrupted.set_mutation_journal(journal.clone());
  2167:     let mutation = journal
  2188:         Some(journal.clone()),
  2193:         journal
  2224:     drop.set_mutation_journal(Arc::new(RecordingMutationJournal::default()));
  2273: /// the exact Delete request. Restart reconciliation replays the identical bytes
  2300:         let journal = Arc::new(RecordingMutationJournal::default());
  2309:         deletion.set_mutation_journal(journal.clone());
  2312:         let pending = journal
  2317:         assert_eq!(fault.canonical_requests(), pending.canonical_requests);
  2319:             journal
  2326:         Drop::reconcile_destructive(&harness.session, &pending, journal.clone())
  2330:             let terminal = journal
  2341: async fn native_delete_terminal_receipt_is_durable_before_journal_retirement() {
  2359:     let journal = Arc::new(
  2360:         FileMutationJournal::new(
  2369:         let mut local = journal.local_store().unwrap();
  2387:     deletion.set_mutation_journal(journal.clone());
  2390:     let mut local = journal.local_store().unwrap();
  2401: fn destructive_journal_rejects_corrupt_reordered_and_resigned_target_sets() {
  2438:         canonical_requests: prepared.canonical_requests(),
  2445:     corrupt.canonical_requests[0][0] ^= 0x80;
  2449:     reordered.canonical_requests.swap(0, 1);
  2453:     let mut chunk = PurgeRequest::from_canonical(&retargeted.canonical_requests[0]).unwrap();
  2463:     retargeted.canonical_requests[0] = chunk.to_canonical();
  2467:     let chunk = PurgeRequest::from_canonical(&duplicate_nonce.canonical_requests[0]).unwrap();
  2469:         PurgeRequest::from_canonical(&duplicate_nonce.canonical_requests[1]).unwrap();
  2473:     duplicate_nonce.canonical_requests[1] = finalizer.to_canonical();
  2711:     drop.set_mutation_journal(Arc::new(RecordingMutationJournal::default()));
  2746:     deletion.set_mutation_journal(Arc::new(RecordingMutationJournal::default()));
  2775:     drop.set_mutation_journal(Arc::new(RecordingMutationJournal::default()));
  2803: async fn an_interrupted_creation_is_recoverable_from_the_journal() {
```

### checkpoint

```text
    37:     AttributionMode, Audience, Checkpoint, Document, DocumentFile, HeadTransition, ObjectKind,
    38:     PriorHistoryPolicy, WitnessCheckpoint,
   382:     accepted: Mutex<Vec<(PendingMutation, Checkpoint)>>,
   410:                 .push((mutation.clone(), observation.checkpoint()));
   494: fn checkpoint(drop: &Drop<'_>) -> Checkpoint {
   495:     Checkpoint {
   638: async fn patches_and_checkpoints_reconstruct_the_document() {
   642:         checkpoint_interval: 3,
   664:     // Checkpoints exist, so reconstruction never walks the whole chain.
   674:         "expected periodic checkpoints, found {snapshots}"
  1202: /// below the highest local/witnessed checkpoint is rejected while the client is
  1206: async fn anchored_repair_rejects_a_withheld_newer_checkpoint_before_signing() {
  1224:     let leaf_index = log.append(&WitnessCheckpoint::leaf_bytes(
  1229:         .record_witnesses(vec![WitnessCheckpoint {
  1241:     // real Head and the device's authenticated checkpoint forward. Successful
  1252:     let highest = Checkpoint {
  1303:         evidence.local_checkpoint.unwrap().generation,
  1306:     assert!(evidence.witnessed_checkpoint.is_some());
  1527:             fubix_proto::objects::CheckpointFreshness::Unanchored,
  1528:             "the same mutable service proves ancestry, not independent freshness"
  1555: /// checkpoint, and is *not* detected without one. Both halves matter.
  1557: async fn a_rollback_is_detected_only_against_a_local_checkpoint() {
  1594:         "untrusted record/import must not assert forward ancestry"
  1618:     let checkpoint = shelf
  1620:         .and_then(|entry| entry.checkpoint.clone())
  1626:         Some(checkpoint),
  1632:             "the checkpoint must reject an older generation before open"
  1654:     let predecessor = checkpoint(&created);
  1741:         let predecessor = checkpoint(&created);
  1836:     let predecessor = checkpoint(&created);
  1913:     let predecessor = checkpoint(&created);
  1972:     let predecessor = checkpoint(&created);
  2065: /// later authenticated descendant must finalize the old exact-successor intent
  2068: async fn a_descendant_finalizes_a_lost_acknowledgement_without_replay() {
  2082:     let predecessor = checkpoint(&created);
  2132:     assert_eq!(accepted[0].1, checkpoint(&later));
  2153:     let predecessor = checkpoint(&created);
  2411:     let predecessor = Checkpoint {
  2498:         WitnessState::LocalCheckpoint {
```

### batch

```text
  2453:     let mut chunk = PurgeRequest::from_canonical(&retargeted.canonical_requests[0]).unwrap();
  2454:     chunk.targets[0] = Locator::from_bytes([0x84; 32]);
  2455:     let mut context = chunk.request.context;
  2457:         &chunk.manifest,
  2458:         chunk.batch_index,
  2459:         chunk.finalize,
  2460:         &chunk.targets,
  2462:     chunk.request = context.sign(&signer);
  2463:     retargeted.canonical_requests[0] = chunk.to_canonical();
  2467:     let chunk = PurgeRequest::from_canonical(&duplicate_nonce.canonical_requests[0]).unwrap();
  2471:     context.request_nonce = chunk.request.context.request_nonce;
  2751: /// Histories larger than one wire chunk are committed and accounted under one
```

### freeze

```text
    28:     MutationJournal, PendingDestructiveOperation, PendingMutation, RepairAnchors, Session,
   383:     destructive: Mutex<Vec<PendingDestructiveOperation>>,
   417:         operation: &'a PendingDestructiveOperation,
   431:         operation: &'a PendingDestructiveOperation,
  1133: /// rotation state inherited from the quarantined chain, and remains unavailable
  1136: async fn controller_repair_quarantines_prior_history() {
  1179:         PriorHistoryPolicy::Quarantined
  1195:         PriorHistoryPolicy::Quarantined
  1344: async fn quarantined_history_requires_a_fresh_controller_import() {
  2432:     let operation = PendingDestructiveOperation {
```

## `crates/fubix-client/src/mutation.rs`

### purge

```text
    20:     DestructiveReceipt, MAX_PURGE_BATCHES, Operation, PurgeRequest, authority_set_hash, body_hash,
    21:     canonical_authority_set_hash, destructive_request_commitment, purge_body,
    22:     purge_target_set_hash,
   220: /// Durable phase of an irreversible purge/delete operation.
   239: /// Crash-surviving exact request set for one purge or whole-Drop Delete.
   244:     /// Purge or Delete.
   262:     pub fn prepared_requests(&self) -> Result<Vec<PurgeRequest>> {
   293:             let request = PurgeRequest::from_canonical(canonical).map_err(|_| {
   304:                     != body_hash(&purge_body(
   338:             || purge_target_set_hash(&targets) != manifest.target_set_hash
   341:             || (self.operation == Operation::Purge && targets.is_empty())
   375:             "purge" => Operation::Purge,
   388:             .array(MAX_PURGE_BATCHES as usize + 1)?
```

### delete

```text
   220: /// Durable phase of an irreversible purge/delete operation.
   239: /// Crash-surviving exact request set for one purge or whole-Drop Delete.
   244:     /// Purge or Delete.
   339:             || (self.operation == Operation::Delete
   376:             "delete" => Operation::Delete,
```

### journal

```text
     6: //! canonical signed request and exact expected successor before CAS, then
    21:     canonical_authority_set_hash, destructive_request_commitment, purge_body,
    65:     /// Exact canonical signed CAS request, persisted before its first send.
    66:     pub canonical_request: Vec<u8>,
    80:         canonical_request: Vec<u8>,
    90:             canonical_request,
    95:     /// Verifies that every security-relevant journal field is bound by the
    96:     /// exact signed request, then reconstructs the replayable request.
   102:             ClientError::LocalState("Head mutation journal has no predecessor".into())
   104:         let prepared = PreparedCas::from_canonical(&self.canonical_request)?;
   162:                 "mutation journal does not match its exact signed CAS request".into(),
   183:         map.key(9).bytes(&self.canonical_request);
   201:         let canonical_request = map
   214:             canonical_request,
   253:     pub canonical_requests: Vec<Vec<u8>>,
   261:     /// Reconstructs and verifies every signed request byte before replay.
   274:                 "destructive journal identity is inconsistent".into(),
   280:             .ok_or_else(|| ClientError::LocalState("destructive journal is too large".into()))?;
   281:         if self.canonical_requests.len() != expected_count {
   283:                 "destructive journal request count is inconsistent".into(),
   292:         for (index, canonical) in self.canonical_requests.iter().enumerate() {
   294:                 ClientError::LocalState("destructive journal request is malformed".into())
   319:                     "destructive journal does not match its exact signed request".into(),
   328:             ClientError::LocalState("destructive journal has no finalizer".into())
   344:                 "destructive journal target manifest is inconsistent".into(),
   359:         let mut requests = map.key(6).array(self.canonical_requests.len());
   360:         for request in &self.canonical_requests {
   386:         let canonical_requests = map
   392:             fubix_proto::codec::CodecError::Invalid("unknown destructive journal phase"),
   401:             canonical_requests,
   409: pub trait MutationJournal: core::fmt::Debug {
   410:     /// Persists the complete canonical request and exact expected successor
   434:                 "destructive operation has no durable journal".into(),
   439:     /// Atomically anchors an exact terminal receipt before journal retirement.
   469: /// an empty journal.
   472:         .map_err(|_| crate::ClientError::LocalState("mutation journal did not decrypt".into()))?;
   477:         .map_err(|_| crate::ClientError::LocalState("mutation journal is malformed".into()))?;
   480:         .map_err(|_| crate::ClientError::LocalState("mutation journal is malformed".into()))?;
   484: /// Seals browser destructive journals for opaque host persistence.
   502: /// Opens browser destructive journals, failing closed on corruption.
   508:         .map_err(|_| ClientError::LocalState("destructive journal did not decrypt".into()))?;
   513:         .map_err(|_| ClientError::LocalState("destructive journal is malformed".into()))?;
   516:         .map_err(|_| ClientError::LocalState("destructive journal is malformed".into()))?;
```

### checkpoint

```text
    17: use fubix_proto::objects::{Checkpoint, ObjectKind, open_head};
    60:     pub predecessor: Option<Checkpoint>,
    62:     pub successor: Checkpoint,
    77:         predecessor: Option<Checkpoint>,
    78:         successor: Checkpoint,
   177:             Some(checkpoint) => checkpoint.encode(map.key(5)),
   195:         let predecessor = map.key(5)?.option(Checkpoint::decode)?;
   196:         let successor = Checkpoint::decode(map.key(6)?)?;
   251:     pub predecessor: Checkpoint,
   385:         let predecessor = Checkpoint::decode(map.key(5)?)?;
   418:     /// reconciling this mutation before success is returned. A descendant is
```

### batch

```text
    20:     DestructiveReceipt, MAX_PURGE_BATCHES, Operation, PurgeRequest, authority_set_hash, body_hash,
   242:     /// Stable multi-batch operation identity.
   252:     /// Canonical signed chunks followed by the canonical signed finalizer.
   277:         let expected_count = usize::try_from(self.expected_receipt.manifest.batch_count)
   306:                         request.batch_index,
   311:                 || request.batch_index != u32::try_from(index).unwrap_or(u32::MAX)
   340:                 && (!targets.is_empty() || manifest.batch_count != 0))
   388:             .array(MAX_PURGE_BATCHES as usize + 1)?
```

### freeze

```text
   241: pub struct PendingDestructiveOperation {
   260: impl PendingDestructiveOperation {
   351: impl Encode for PendingDestructiveOperation {
   370: impl Decode for PendingDestructiveOperation {
   430:         _operation: &'a PendingDestructiveOperation,
   442:         _operation: &'a PendingDestructiveOperation,
   486:     operations: &[PendingDestructiveOperation],
   506: ) -> Result<Vec<PendingDestructiveOperation>> {
   512:         .and_then(|array| array.collect(PendingDestructiveOperation::decode))
```

## `crates/fubix-client/src/session.rs`

### purge

```text
    23:     Admission, CasRequest, CreateRequest, DestructiveReceipt, FetchRequest, MAX_PURGE_TARGETS,
    24:     Operation, PurgeManifest, PurgeRequest, QuotaRequest, QuotaResponse, RejectionCode,
    26:     destructive_request_commitment, endpoint, purge_body, purge_target_set_hash,
   372:     /// Purges ciphertext, or deletes objects outright.
   375:         reason = "a purge binds its full signed object, generation, manifest, grant, and signer context"
   377:     pub async fn purge(
   401:     /// Constructs every exact signed purge/delete request without transmitting.
   427:             .map_err(|_| ClientError::Verification("purge target set is too large".into()))?;
   428:         let batch_count = u32::try_from(targets.len().div_ceil(MAX_PURGE_TARGETS))
   429:             .map_err(|_| ClientError::Verification("purge has too many chunks".into()))?;
   430:         let manifest = PurgeManifest {
   432:             target_set_hash: purge_target_set_hash(&targets),
   437:         let mut requests = Vec::with_capacity(targets.len().div_ceil(MAX_PURGE_TARGETS) + 1);
   438:         for (index, chunk) in targets.chunks(MAX_PURGE_TARGETS).enumerate() {
   440:                 .map_err(|_| ClientError::Verification("purge has too many chunks".into()))?;
   441:             requests.push(Self::prepare_purge_chunk(
   455:         if requests.is_empty() && operation == Operation::Purge {
   457:                 "purge target set is empty".into(),
   460:         requests.push(Self::prepare_purge_chunk(
   489:         reason = "a purge chunk binds its full manifest"
   491:     fn prepare_purge_chunk(
   496:         manifest: PurgeManifest,
   502:     ) -> Result<PurgeRequest> {
   509:             body_hash: body_hash(&purge_body(&manifest, batch_index, finalize, &targets)),
   518:         Ok(PurgeRequest {
   535:                 endpoint::PURGE,
   552:                     endpoint::PURGE,
   579:     requests: Vec<PurgeRequest>,
   595:     pub(crate) fn from_verified(requests: Vec<PurgeRequest>, receipt: DestructiveReceipt) -> Self {
```

### delete

```text
   372:     /// Purges ciphertext, or deletes objects outright.
   401:     /// Constructs every exact signed purge/delete request without transmitting.
   423:         if operation == Operation::Delete {
```

### journal

```text
    35: /// are the unit persisted by the mutation journal and replayed after a crash.
    63:     /// Exact unpadded canonical bytes to persist before the request is sent.
   358:         let canonical = request.to_canonical();
   404:         reason = "the journal binds the complete destructive authorization context"
   527:     /// Replays the exact prepared bytes and accepts only the exact terminal receipt.
   584:     /// Exact canonical signed requests, ending with the finalizer.
   585:     pub fn canonical_requests(&self) -> Vec<Vec<u8>> {
   594:     /// Reconstructs a prepared request set after journal validation.
```

### batch

```text
   428:         let batch_count = u32::try_from(targets.len().div_ceil(MAX_PURGE_TARGETS))
   429:             .map_err(|_| ClientError::Verification("purge has too many chunks".into()))?;
   434:             batch_count,
   438:         for (index, chunk) in targets.chunks(MAX_PURGE_TARGETS).enumerate() {
   439:             let batch_index = u32::try_from(index)
   440:                 .map_err(|_| ClientError::Verification("purge has too many chunks".into()))?;
   441:             requests.push(Self::prepare_purge_chunk(
   447:                 batch_index,
   449:                 chunk.to_vec(),
   460:         requests.push(Self::prepare_purge_chunk(
   466:             batch_count,
   489:         reason = "a purge chunk binds its full manifest"
   491:     fn prepare_purge_chunk(
   497:         batch_index: u32,
   509:             body_hash: body_hash(&purge_body(&manifest, batch_index, finalize, &targets)),
   522:             batch_index,
```

## `crates/fubix-client/src/shelf.rs`

### purge

```text
   760:     /// the immutable lifetime boundary. Purge receipts coexist with the Head.
   769:             || !matches!(receipt.operation, Operation::Purge | Operation::Delete)
  1480:     use fubix_proto::wire::{PurgeManifest, purge_target_set_hash};
  1530:             manifest: PurgeManifest {
  1532:                 target_set_hash: purge_target_set_hash(&[]),
```

### delete

```text
   229:                 receipt.operation == Operation::Delete
   234:                 "Drop contradicts a locally anchored terminal Delete receipt".into(),
   758:     /// Durably records an exact destructive terminal receipt. A Delete receipt
   769:             || !matches!(receipt.operation, Operation::Purge | Operation::Delete)
   781:             && previous.operation == Operation::Delete
   784:                 "terminal Delete receipt conflicts with retained local state".into(),
   788:         if receipt.operation == Operation::Delete {
   912:         // short-lived authenticated tombstones and are collected promptly.
  1123:                         receipt.operation == Operation::Delete
  1521:     fn terminal_delete_receipt_survives_export_and_blocks_resurrection() {
  1526:             operation: Operation::Delete,
```

### journal

```text
   739:     /// mutation. The journal capability is merged only as authority; it cannot
  1770:             "the exact dirty-slot journal must survive restart"
```

### checkpoint

```text
    40:     CatalogAuthority, CatalogDescriptor, CatalogSlot, Checkpoint, CheckpointFreshness,
   238:         let checkpoint = Some(Self::checkpoint(head, manifest, now));
   260:                 checkpoint,
   261:                 recovery_checkpoints: existing.recovery_checkpoints.clone(),
   265:                     CheckpointFreshness::WitnessAnchored
   280:                 checkpoint,
   281:                 recovery_checkpoints: Vec::new(),
   283:                     CheckpointFreshness::RollbackAnchored
   285:                     CheckpointFreshness::WitnessAnchored
   297:     /// generation, but only after proving the retained checkpoint is an exact
   311:             .and_then(|entry| entry.checkpoint.as_ref())
   313:             Self::verify_checkpoint_floor(&observation.head, observation.manifest, previous)?;
   314:             observation.authenticates_checkpoint(previous)?;
   324:     /// Updates the local checkpoint after observing a Head.
   341:         entry.checkpoint = Some(Self::checkpoint(head, manifest, now));
   343:             entry.freshness = CheckpointFreshness::WitnessAnchored;
   360:             .and_then(|entry| entry.checkpoint.clone())
   364:         Self::verify_checkpoint(head, manifest, &previous)
   367:     /// Checks a freshly authenticated Head against a checkpoint before any
   369:     pub fn verify_checkpoint(
   372:         previous: &Checkpoint,
   374:         Self::verify_checkpoint_floor(head, manifest, previous)?;
   377:                 "a newer Head requires an authenticated authorization-chain ancestry proof".into(),
   384:     /// ancestry through the authorization chain.
   385:     pub(crate) fn verify_checkpoint_floor(
   388:         previous: &Checkpoint,
   437:     /// Advances a Shelf checkpoint from a fully authenticated open Drop.
   446:     fn checkpoint(head: &HeadState, manifest: Digest, now: Timestamp) -> Checkpoint {
   447:         Checkpoint {
   471:     /// Folds a descriptor in without overwriting a newer local checkpoint.
   474:     /// may be older than what this device has already seen, and a checkpoint that
   479:             .recovery_checkpoints
   480:             .extend(incoming.checkpoint.take());
   481:         incoming.freshness = CheckpointFreshness::Unanchored;
   482:         canonicalize_checkpoints(&mut incoming.recovery_checkpoints)?;
   497:         if let Some(trusted) = &existing.checkpoint {
   498:             for candidate in &incoming.recovery_checkpoints {
   502:         let mut recovered = existing.recovery_checkpoints.clone();
   503:         recovered.extend(incoming.recovery_checkpoints);
   504:         canonicalize_checkpoints(&mut recovered)?;
   519:                 recovery_checkpoints: recovered,
   525:                 checkpoint: existing.checkpoint,
   535:     /// ancestry for every retained local and recovered checkpoint.
   559:             let mut checkpoints = Vec::new();
   561:                 checkpoints.extend(existing.checkpoint.clone());
   562:                 checkpoints.extend(existing.recovery_checkpoints.clone());
   564:             checkpoints.extend(incoming.checkpoint.clone());
   565:             checkpoints.extend(incoming.recovery_checkpoints.clone());
   566:             canonicalize_checkpoints(&mut checkpoints)?;
   590:                     checkpoints.clone(),
   609:                 if entry.freshness == CheckpointFreshness::Unanchored {
   632:                     checkpoint: existing.as_ref().and_then(|entry| entry.checkpoint.clone()),
   633:                     recovery_checkpoints: checkpoints,
   645:                 CheckpointFreshness::WitnessAnchored
   668:             if let Some(current) = &existing.checkpoint {
   680:             .and_then(|entry| entry.checkpoint.as_ref())
   713:                 checkpoint: if preserve_current {
   714:                     existing.as_ref().and_then(|entry| entry.checkpoint.clone())
   718:                 recovery_checkpoints: existing
   720:                     .map_or_else(Vec::new, |entry| entry.recovery_checkpoints.clone()),
   724:                         .map_or(CheckpointFreshness::RollbackAnchored, |entry| {
   728:                     CheckpointFreshness::RollbackAnchored
   730:                     CheckpointFreshness::WitnessAnchored
   740:     /// replace a newer authenticated descendant with the expected successor.
   753:         observation.authenticates_checkpoint(&mutation.successor)?;
  1135:                     .recovery_checkpoints
  1136:                     .extend(descriptor.checkpoint.take());
  1137:                 descriptor.freshness = CheckpointFreshness::Unanchored;
  1150:                 canonicalize_checkpoints(&mut descriptor.recovery_checkpoints)?;
  1185:                     descriptor.recovery_checkpoints.clone(),
  1204:                 && entry.freshness != CheckpointFreshness::WitnessAnchored
  1207:                 // service. This establishes ancestry, not independent freshness.
  1208:                 entry.freshness = CheckpointFreshness::Unanchored;
  1297: fn reject_equal_generation_fork(left: &Checkpoint, right: &Checkpoint) -> Result<()> {
  1303:             "catalog checkpoints conflict at the same generation".into(),
  1309: fn canonicalize_checkpoints(checkpoints: &mut Vec<Checkpoint>) -> Result<()> {
  1310:     checkpoints.sort_unstable_by_key(|checkpoint| checkpoint.generation);
  1311:     for pair in checkpoints.windows(2) {
  1314:     checkpoints.dedup();
  1506:             .record(&capability, &head, head.checkpoint_digest(), NOW)
  1529:             expected_manifest: head.checkpoint_digest(),
  1558:             restored.record(&capability, &head, head.checkpoint_digest(), NOW),
  1579:             .record(&reader, &head, head.checkpoint_digest(), NOW)
  1618:             .record(&capability, &head, head.checkpoint_digest(), later)
  1661:     fn recovered_equal_generation_checkpoint_fork_is_a_hard_error() {
  1666:         recovered.checkpoint.as_mut().unwrap().manifest_digest =
  1675:     /// §5.2.3: a local checkpoint is what makes a rollback detectable.
  1677:     fn raw_checkpoint_updates_cannot_assert_unproved_forward_ancestry() {
  1683:         let manifest = head.checkpoint_digest();
  1684:         shelf.entries.get_mut(&capability.scope).unwrap().checkpoint =
  1685:             Some(Shelf::checkpoint(&head, manifest, NOW));
  1692:                 rolled_back.checkpoint_digest(),
  1700:         // ancestry evidence.
  1710:                 .checkpoint
```

### batch

```text
   891:         // aggregate batch to the store's exact successor generation here.
   980:     /// Probes are issued in bounded batches. Unbounded concurrency would be a
  1002:             for window in addresses.chunks(RECOVERY_CONCURRENCY) {
  1054:             // bounded batch together, so the host issues that many requests at
  1058:             for window in addresses.chunks(RECOVERY_CONCURRENCY) {
  1534:                 batch_count: 0,
```

## `crates/fubix-client/src/grants.rs`

### delete

```text
   662:         assert!(!capability.rights.contains(Rights::DELETE));
   672:             rights: Rights::DELETE,
```

## `crates/fubix-client/src/join.rs`

### batch

```text
    13: //! Bounded by construction: the caller supplies the batch, so the number of
   170:     fn an_empty_batch_completes_immediately() {
```

## `crates/fubix-client/src/status.rs`

### checkpoint

```text
   120:     /// checkpoint, and only for state this device has seen before.
   122:     /// A local checkpoint exists from a previous visit.
   123:     LocalCheckpoint {
   131:         /// The witness log size at the last checkpoint.
   136:         /// The witness log size at the last checkpoint.
   141:         /// Smallest log size among the accepted checkpoints.
   145:         /// Number required to accept a checkpoint.
   158:             Self::LocalCheckpoint { .. } => {
   159:                 "local checkpoint: a version older than the one this device already saw is \
   285:                     WitnessState::LocalCheckpoint { generation, .. } => {
   286:                         format!("local checkpoint at generation {generation}")
   548:             WitnessState::LocalCheckpoint {
```

## `crates/fubix-client/src/local.rs`

### purge

```text
    55: /// Exact signed purge/delete request sets, keyed by their operation identity.
```

### delete

```text
    55: /// Exact signed purge/delete request sets, keyed by their operation identity.
```

### journal

```text
     1: //! Encrypted local state and the transaction journal.
    23: //! # The journal
    27: //! second Drop. The journal records the intent under a stable operation
    45: use crate::mutation::{MutationJournal, MutationPhase, PendingMutation};
    50: /// Journal entries, keyed by operation identifier.
    51: const JOURNAL: TableDefinition<'static, &[u8; 16], &[u8]> = TableDefinition::new("journal");
    63: /// final journal/Shelf write. Cloned local handles share one lease; another
   155: pub struct JournalEntry {
   173: impl Encode for JournalEntry {
   193: impl Decode for JournalEntry {
   199:             fubix_proto::codec::CodecError::Invalid("unknown journal phase"),
   229: /// Re-openable native mutation journal used by a [`crate::Drop`].
   234: pub struct FileMutationJournal {
   242: impl FileMutationJournal {
   260:     /// Opens a database handle under this journal's command-wide writer lease.
   266: impl MutationJournal for FileMutationJournal {
   322:         .map_err(|_| ClientError::LocalState("mutation journal did not decrypt".into()))?;
   324:         .map_err(|_| ClientError::LocalState("mutation journal is malformed".into()))
   340:         .map_err(|_| ClientError::LocalState("destructive journal did not decrypt".into()))?;
   342:         .map_err(|_| ClientError::LocalState("destructive journal is malformed".into()))
   420:             txn.open_table(JOURNAL)
   687:     /// Anchors the exact terminal receipt, then retires the request journal.
   688:     /// A crash between these commits leaves the journal for an idempotent replay.
   814:     ) -> Result<JournalEntry> {
   815:         let entry = JournalEntry {
   828:     pub fn advance(&self, entry: &mut JournalEntry, phase: Phase) -> Result<()> {
   834:     pub fn complete(&self, entry: &JournalEntry) -> Result<()> {
   841:                 .open_table(JOURNAL)
   853:     pub fn pending(&self) -> Result<Vec<JournalEntry>> {
   859:             .open_table(JOURNAL)
   869:                 fubix_proto::labels::LOCAL_JOURNAL_AAD,
   872:             .map_err(|_| ClientError::LocalState("journal entry did not decrypt".into()))?;
   873:             let entry = JournalEntry::from_canonical(&plaintext)
   874:                 .map_err(|_| ClientError::LocalState("journal entry is malformed".into()))?;
   881:     fn put_entry(&self, entry: &JournalEntry) -> Result<()> {
   884:             fubix_proto::labels::LOCAL_JOURNAL_AAD,
   893:                 .open_table(JOURNAL)
   973:         let journal = FileMutationJournal::new(
   980:         let local = journal.local_store().unwrap();
   988:         drop(journal);
  1074:         // A crash after the Shelf write but before journal cleanup re-enters the
  1149:     fn the_journal_surfaces_an_interrupted_operation() {
  1173:     fn journal_phases_only_move_forwards() {
  1183:     fn journal_entries_are_encrypted_at_rest() {
```

### lock

```text
    62: /// An operating-system writer lock held from the first local read through the
    82:         lock_name.push(".writer.lock");
   364:             // revision fence still prevents a stale empty Shelf from doing so.
   620:                     "stale local Shelf writer was fenced out".into(),
   993:     fn shelf_revision_fences_a_stale_read_modify_write() {
```

### checkpoint

```text
   374:         match (&prior.checkpoint, &proposed.checkpoint) {
   377:                     "local Shelf checkpoint was removed in place".into(),
   382:                     "local Shelf checkpoint generation regressed".into(),
   391:                     "local Shelf checkpoint forked at an anchored generation".into(),
   930:     use fubix_proto::objects::Checkpoint;
  1032:         let successor = Checkpoint {
  1040:         let predecessor = Checkpoint {
  1088:             shelf.get(capability.scope).unwrap().checkpoint.as_ref(),
```

### freeze

```text
    44: use crate::mutation::PendingDestructiveOperation;
   291:         operation: &'a PendingDestructiveOperation,
   298:         operation: &'a PendingDestructiveOperation,
   329:     operation: &PendingDestructiveOperation,
   338: fn open_destructive(key: &SymmetricKey, sealed: &[u8]) -> Result<PendingDestructiveOperation> {
   341:     PendingDestructiveOperation::from_canonical(&plaintext)
   490:                 "a destructive operation is pending for this Drop".into(),
   644:     pub fn prepare_destructive(&self, operation: &PendingDestructiveOperation) -> Result<()> {
   674:                         "another destructive operation is already pending for this Drop".into(),
   691:         operation: &PendingDestructiveOperation,
   722:     pub fn pending_destructive(&self) -> Result<Vec<PendingDestructiveOperation>> {
   738:             pending.push(operation);
   740:         pending.sort_by_key(|operation| operation.operation_id);
```

## `crates/fubix-client/src/transport.rs`

### journal

```text
   185: /// Sends an already-canonical request without re-encoding it.
   187: /// Crash-replayed mutations use this boundary so the bytes submitted after a
```

## `crates/fubix-client/src/drop.rs`

### purge

```text
     1: //! Drop operations: the revision DAG, visibility, merges, rotation, and purge.
   231: /// authorization lineage without traversing already-purged semantic history.
  1138:     /// for audit and purge accounting.
  1310:     /// [`Drop::purge`] is the operation that removes ciphertext.
  1871:     /// deliberately excluded: purge is cryptographic content shredding, while
  1905:     pub async fn purge(&mut self, revisions: &[Digest]) -> Result<()> {
  1906:         self.capability.require(Rights::PURGE)?;
  1915:         self.execute_destructive(Operation::Purge, targets).await
  1919:     pub async fn purge_history(&mut self) -> Result<()> {
  1920:         self.capability.require(Rights::PURGE)?;
  1925:         self.execute_destructive(Operation::Purge, targets).await
  1945:             ClientError::LocalState("purge/delete requires a durable exact-request journal".into())
  1977:     /// Replays a crash-surviving purge/delete request set byte for byte and
```

### delete

```text
   248:     /// Deletes the Head and the server's complete child inventory.
   249:     pub async fn delete(&mut self) -> Result<()> {
   250:         self.drop.delete().await
  1928:     /// Deletes the Drop and every server-inventoried child from active service.
  1930:     /// A tombstone keeps the locator unusable until the original 180-day boundary
  1933:     pub async fn delete(&mut self) -> Result<()> {
  1934:         self.capability.require(Rights::DELETE)?;
  1935:         self.execute_destructive(Operation::Delete, Vec::new())
  1945:             ClientError::LocalState("purge/delete requires a durable exact-request journal".into())
  1977:     /// Replays a crash-surviving purge/delete request set byte for byte and
```

### journal

```text
    67:     DestructivePhase, MutationJournal, MutationPhase, PendingDestructiveOperation, PendingMutation,
   178:     mutation_journal: Option<Arc<dyn MutationJournal>>,
   244:     pub fn set_mutation_journal(&mut self, journal: Arc<dyn MutationJournal>) {
   245:         self.drop.set_mutation_journal(journal);
   300:     /// the intent in its journal before starting (§6.2.29).
   313:     pub async fn create_journaled(
   319:         journal: Arc<dyn MutationJournal>,
   321:         Self::create_inner(session, secrets, persona, document, options, Some(journal)).await
   330:         mutation_journal: Option<Arc<dyn MutationJournal>>,
   407:             mutation_journal,
   508:             mutation_journal: None,
   598:             mutation_journal: None,
   617:     /// presents that exact predecessor, the stored canonical request is replayed
   620:     /// responses leave the journal untouched.
   627:         journal: Option<Arc<dyn MutationJournal>>,
   634:             let journal = journal.ok_or_else(|| {
   635:                 ClientError::LocalState("pending mutation has no durability journal".into())
   648:                 ClientError::LocalState("Head mutation journal has no predecessor".into())
   651:             // The journal capability exists solely to authenticate and replay
   668:                 // between fetch and replay. Recovery therefore preserves the
   669:                 // evidence on every replay error and reclassifies remote state
   687:             journal.accepted(&mutation, &observation).await?;
   757:     pub fn set_mutation_journal(&mut self, journal: Arc<dyn MutationJournal>) {
   758:         self.mutation_journal = Some(journal);
   994:         // first journal still requires reconciliation.
  1944:         let journal = self.mutation_journal.as_ref().ok_or_else(|| {
  1945:             ClientError::LocalState("purge/delete requires a durable exact-request journal".into())
  1966:             canonical_requests: prepared.canonical_requests(),
  1972:         journal.prepare_destructive(&pending).await?;
  1974:         journal.terminal_destructive(&pending, &receipt).await
  1977:     /// Replays a crash-surviving purge/delete request set byte for byte and
  1982:         journal: Arc<dyn MutationJournal>,
  1987:         journal.terminal_destructive(pending, &receipt).await
  2181:             if let Some(journal) = &self.mutation_journal {
  2182:                 journal.prepare(&mutation).await?;
  2192:             // the journal.
  2208:             // journal crosses its local durability boundary.
  2211:             if let Some(journal) = &self.mutation_journal {
  2213:                 journal.accepted(&mutation, &observation).await?;
  2462:         // The visibility chain, newest first, then replayed forwards.
  2746:     /// Replays every operation-authorization proof back to the capability-pinned
```

### checkpoint

```text
    27: //! that Head reveals it. Detection needs a local checkpoint — which the Shelf
    50:     AttributionMode, Audience, AuthorizationIntent, AuthorizedOperation, Checkpoint, ChildContext,
    56:     WitnessCheckpoint,
    84: pub const DEFAULT_CHECKPOINT_INTERVAL: usize = 16;
    98:     pub checkpoint_interval: usize,
   108:             checkpoint_interval: DEFAULT_CHECKPOINT_INTERVAL,
   186: /// alter it. That separates ancestry-proven checkpoint advancement from the
   198:     /// Exact durable checkpoint represented by this authenticated observation.
   199:     pub fn checkpoint(&self) -> Checkpoint {
   200:         checkpoint_for(&self.head, self.manifest, self.observed_at)
   203:     pub(crate) fn authenticates_checkpoint(&self, checkpoint: &Checkpoint) -> Result<()> {
   204:         if checkpoint_matches_authenticated_lineage(
   205:             checkpoint,
   212:                 "checkpoint conflicts with the authenticated Head lineage".into(),
   255: /// `trusted_devices` contains the highest checkpoint obtained from each other
   259:     /// Highest checkpoint retained locally by the repairing device.
   260:     pub local: Checkpoint,
   261:     /// Highest checkpoint from each additional trusted device.
   262:     pub trusted_devices: Vec<Checkpoint>,
   263:     /// Highest checkpoint carrying independently signed witness state.
   264:     pub witnessed: Checkpoint,
   286:     /// checkpoint exists. This makes no cryptographic rollback-safety claim.
   446:     /// semantic history. Every retained checkpoint still has to be an exact
   452:         checkpoints: Vec<Checkpoint>,
   456:         for checkpoint in &checkpoints {
   457:             crate::shelf::Shelf::verify_checkpoint_floor(handle.drop.head(), manifest, checkpoint)?;
   458:             handle.drop.authenticates_checkpoint(checkpoint)?;
   490:             checkpoint_interval: DEFAULT_CHECKPOINT_INTERVAL,
   531:     /// checkpoint. The check happens before following any history links.
   536:         checkpoint: Option<Checkpoint>,
   542:             checkpoint.into_iter().collect(),
   547:     /// Opens only after proving the served Head is an exact descendant of every
   553:         mut checkpoints: Vec<Checkpoint>,
   555:         checkpoints.sort_unstable_by_key(|checkpoint| checkpoint.generation);
   556:         for pair in checkpoints.windows(2) {
   562:                     "retained checkpoints conflict at the same generation".into(),
   567:         for previous in &checkpoints {
   573:             crate::shelf::Shelf::verify_checkpoint_floor(&head, manifest, previous)?;
   580:             checkpoint_interval: DEFAULT_CHECKPOINT_INTERVAL,
   601:         if !checkpoints.is_empty() {
   603:                 .authenticate_authorization_chain(&drop.head, &drop.head_sealed, &checkpoints)
   625:         mut trusted_checkpoints: Vec<Checkpoint>,
   631:                 return Self::open_checked_many(session, capability, persona, trusted_checkpoints)
   650:             trusted_checkpoints.push(predecessor.clone());
   655:                 Self::open_checked_many(session, capability, persona, trusted_checkpoints).await?;
   685:             drop.authenticates_checkpoint(&mutation.successor)?;
   701:         let retained = Checkpoint {
   719:         crate::shelf::Shelf::verify_checkpoint_floor(&head, served_manifest, &retained)?;
   792:     pub(crate) fn authenticates_checkpoint(&self, checkpoint: &Checkpoint) -> Result<()> {
   793:         if !checkpoint_matches_authenticated_lineage(
   794:             checkpoint,
   799:                 "checkpoint conflicts with the authenticated Head lineage".into(),
   928:                 if self.patch_chain_length(parents[0]) < self.options.checkpoint_interval =>
  1148:     /// Performs a controller repair without an independent checkpoint. The
  1154:             local_checkpoint: None,
  1155:             trusted_device_checkpoints: Vec::new(),
  1156:             witnessed_checkpoint: None,
  1173:                 "rollback-safe repair requires an independently witnessed checkpoint".into(),
  1179:             .sort_by_key(|checkpoint| (checkpoint.generation, checkpoint.manifest_digest));
  1185:                 "repair checkpoints contain duplicates".into(),
  1188:         for checkpoint in core::iter::once(&anchors.local)
  1192:             crate::shelf::Shelf::verify_checkpoint_floor(&self.head, predecessor, checkpoint)?;
  1194:         let checkpoints: Vec<_> = core::iter::once(&anchors.local)
  1199:         self.authenticate_authorization_chain(&self.head, &self.head_sealed, &checkpoints)
  1202:             local_checkpoint: Some(anchors.local.clone()),
  1203:             trusted_device_checkpoints: trusted_devices,
  1204:             witnessed_checkpoint: Some(anchors.witnessed.clone()),
  1217:                 "repair checkpoint evidence is not canonical".into(),
  1561:     pub async fn record_witnesses(&mut self, mut receipts: Vec<WitnessCheckpoint>) -> Result<()> {
  1948:         let predecessor = checkpoint_for(&self.head, manifest, self.session.now());
  2172:                 Some(checkpoint_for(
  2177:                 checkpoint_for(&next, successor.commitment(), self.session.now()),
  2191:             // Only authenticated successor/descendant reconciliation completes
  2210:             self.authenticates_checkpoint(&mutation.successor)?;
  2643:                     .local_checkpoint
  2645:                     .chain(evidence.trusted_device_checkpoints.iter())
  2646:                     .chain(evidence.witnessed_checkpoint.iter())
  2647:                     .any(|checkpoint| {
  2648:                         checkpoint.absolute_max_expiry != self.head.absolute_max_expiry
  2651:                                 .get(&checkpoint.generation)
  2653:                                     *manifest != checkpoint.manifest_digest
  2654:                                         || *policy != checkpoint.authority_commitment
  2659:                     "repair evidence contains a checkpoint outside the authenticated Head lineage"
  2755:         checkpoints: &[Checkpoint],
  2832:         for checkpoint in checkpoints {
  2833:             if !checkpoint_matches_authenticated_lineage(
  2834:                 checkpoint,
  2839:                     "checkpoint generation {} is on a conflicting Head lineage",
  2840:                     checkpoint.generation
  2922: fn checkpoint_for(head: &HeadState, manifest: Digest, observed_at: Timestamp) -> Checkpoint {
  2923:     Checkpoint {
  3223: fn checkpoint_matches_authenticated_lineage(
  3224:     checkpoint: &Checkpoint,
  3228:     checkpoint.absolute_max_expiry == absolute_max_expiry
  3230:             .get(&checkpoint.generation)
  3232:                 *manifest == checkpoint.manifest_digest
  3233:                     && *policy == checkpoint.authority_commitment
  3334:     /// checkpoint an ancestor of a served higher-generation fork.
  3336:     fn higher_generation_and_dual_witnesses_do_not_override_exact_ancestry() {
  3338:         let checkpoint = Checkpoint {
  3348:             (checkpoint.manifest_digest, checkpoint.authority_commitment),
  3361:         assert!(checkpoint_matches_authenticated_lineage(
  3362:             &checkpoint,
  3366:         assert!(!checkpoint_matches_authenticated_lineage(
  3367:             &checkpoint,
```

### batch

```text
  2464:         let mut cursor = self.head.visibility_tip;
  2467:         while cursor.is_some() && (traverse_visibility_to_root || cursor != scoped_stop) {
  2468:             let hash = cursor.ok_or(ClientError::Tampered)?;
  2537:             cursor = event.body.parent;
  2540:         if !traverse_visibility_to_root && cursor != visibility_floor {
  2609:         let Some(mut cursor) = self.head.transition else {
  2626:             if !seen.insert(cursor.commitment) || seen.len() > MAX_TRAVERSAL {
  2631:                 .fetch(cursor.locator)
  2636:                 cursor.locator,
  2638:                 cursor,
  2719:             self.transition_locators.insert(cursor.locator);
  2738:                 Some(previous) => cursor = previous,
```

### freeze

```text
    67:     DestructivePhase, MutationJournal, MutationPhase, PendingDestructiveOperation, PendingMutation,
   268:     /// The authenticated Head whose selected history will be quarantined.
  1133:     /// snapshot and quarantines the exact prior transition chain.
  1137:     /// repair certificate, while the certificate retains the quarantined tip
  1159:             quarantine_start: self
  1164:             quarantine_end: self.head.generation,
  1165:             quarantined_transition: self.head.transition.ok_or(ClientError::IncompleteHistory)?,
  1207:             quarantine_start: self
  1212:             quarantine_end: self.head.generation,
  1213:             quarantined_transition: self.head.transition.ok_or(ClientError::IncompleteHistory)?,
  1250:             prior_history: PriorHistoryPolicy::Quarantined,
  1271:     /// the only supported way to carry quarantined material forward; an old
  1293:             prior_history: PriorHistoryPolicy::Quarantined,
  1960:         let pending = PendingDestructiveOperation {
  1981:         pending: &PendingDestructiveOperation,
  2418:                     PriorHistoryPolicy::Quarantined => revision.body.parents.is_empty(),
```

## `crates/fubix-client/src/lib.rs`

### purge

```text
    10: //! drop        revisions, the DAG, visibility, merges, rotation, purge
```

### delete

```text
    24: //!   expired, deleted, and unauthorized arrive as one answer, and
```

### journal

```text
    13: //! local       encrypted device state and the transaction journal
    66: pub use local::{FileMutationJournal, JournalEntry, LocalStore, Phase};
    68:     DestructivePhase, MutationJournal, MutationPhase, PendingDestructiveOperation, PendingMutation,
```

### checkpoint

```text
    39: //! Drop before (§5.2.3) — for that it needs a local checkpoint, which the Shelf
```

### freeze

```text
    68:     DestructivePhase, MutationJournal, MutationPhase, PendingDestructiveOperation, PendingMutation,
```

## `crates/fubix-client/src/error.rs`

### delete

```text
     5: //! object is missing, expired, deleted, or beyond the caller's authority, and the
    21:     /// The object is missing, expired, deleted, or beyond this capability.
    27:         "that Drop is not available: it may never have existed, may have expired, may have been deleted, or may be outside this capability"
```

## `crates/fubix-store/tests/invariants.rs`

### purge

```text
    28:     Operation, PurgeManifest, RejectionCode, RequestContext, ServerAuthority, SignedRequest,
    29:     body_hash, purge_target_set_hash,
    31: use fubix_store::{CasCommand, CreateCommand, Outcome, PurgeCommand, Store, StoreConfig};
   643: fn manifest(targets: &[Locator]) -> PurgeManifest {
   644:     let target_set_hash = purge_target_set_hash(targets);
   647:     PurgeManifest {
   943:     let command = PurgeCommand {
   955:             &fubix_proto::wire::purge_body(&manifest, 0, true, &[]),
   964:     let deleted = store.purge(command.clone()).await.unwrap();
   972:     let replayed = store.purge(late_replay).await.unwrap();
  1152:         .purge(PurgeCommand {
  1164:                 &fubix_proto::wire::purge_body(&manifest, 0, true, &[]),
  1386: async fn accepted_purge_nonce_cannot_be_replayed_as_another_tenants_delete() {
  1402:         .purge(PurgeCommand {
  1408:                 Operation::Purge,
  1414:                 &fubix_proto::wire::purge_body(&empty, 0, true, &[]),
  1430:         .purge(PurgeCommand {
  1442:                 &fubix_proto::wire::purge_body(&forged_manifest, 0, true, &[]),
  1593:         .purge(PurgeCommand {
  1605:                 &fubix_proto::wire::purge_body(&manifest, 0, true, &[]),
  2412: async fn genesis_rejects_a_preseeded_purge_authority() {
  2536:         .purge(PurgeCommand {
  2542:                 Operation::Purge,
  2548:                 &fubix_proto::wire::purge_body(&old_manifest, 0, false, &targets),
  2603:             .purge(PurgeCommand {
  2609:                     Operation::Purge,
  2615:                     &fubix_proto::wire::purge_body(&new_manifest, 0, false, &targets),
  2636:     assert_eq!(report.purge_batches_reclaimed, 1);
  2673: /// A purge removes the objects the requester is authorized for, and only those.
  2675: async fn purge_removes_only_authorized_targets_across_shards() {
  2777:     let purge_manifest = manifest(&targets);
  2779:         .purge(PurgeCommand {
  2785:                 Operation::Purge,
  2791:                 &fubix_proto::wire::purge_body(&purge_manifest, 0, false, &targets),
  2796:             manifest: purge_manifest,
  2828:         .purge(PurgeCommand {
  2834:                 Operation::Purge,
  2840:                 &fubix_proto::wire::purge_body(&foreign_manifest, 0, false, &foreign_targets),
```

### delete

```text
   929: /// `R-LIFE-03`: the tombstone blocks the locator until the *original* boundary,
   932: async fn a_tombstone_blocks_locator_reuse_until_the_original_boundary() {
   941:     // Delete it outright on day zero.
   949:             Operation::Delete,
   964:     let deleted = store.purge(command.clone()).await.unwrap();
   965:     assert!(deleted.is_accepted());
   973:     assert_eq!(replayed, deleted);
   988:     // After the boundary lapses and the tombstone is collected, it is free.
  1001:         "a lapsed tombstone must release its locator"
  1090: /// `R-ERROR-01`, §16.3: missing, expired, deleted, and unauthorized must be one
  1147:     // (c) an object that was deleted
  1148:     let deleted = Locator::from_bytes([33; 32]);
  1149:     create_head(&store, deleted, &owner, expiry, T0, 43).await;
  1153:             locator: deleted,
  1158:                 Operation::Delete,
  1159:                 deleted,
  1177:             locator: deleted,
  1183:                 deleted,
  1386: async fn accepted_purge_nonce_cannot_be_replayed_as_another_tenants_delete() {
  1436:                 Operation::Delete,
  1590:     // A reader cannot delete.
  1599:                 Operation::Delete,
  2856: /// Collection reclaims expired objects and leaves a tombstone in their place.
  2858: async fn collection_is_bounded_and_leaves_tombstones() {
  2886:     assert_eq!(consistency.tombstones, 40);
```

### journal

```text
   970:     let mut late_replay = command;
   971:     late_replay.now = T0.saturating_add(Duration::from_days(2));
   972:     let replayed = store.purge(late_replay).await.unwrap();
   973:     assert_eq!(replayed, deleted);
  1243: /// §16.4: a retried request replays its recorded outcome rather than re-applying.
  1245: async fn a_replayed_request_is_idempotent() {
  1287:     // A missing durable transition permit is rejected identically on replay.
  1299:     // A recreate replay is likewise stable.
  1304: /// A nonce can replay only the exact command that claimed it. Same-shard tuple
  1386: async fn accepted_purge_nonce_cannot_be_replayed_as_another_tenants_delete() {
  2632:     let after_replay_window = T0
  2635:     let report = store.collect(after_replay_window, 128).await.unwrap();
```

### batch

```text
   639:     config.max_batch = 64;
   651:         batch_count: u32::from(!targets.is_empty()),
   961:         batch_index: 0,
  1170:             batch_index: 0,
  1420:             batch_index: 0,
  1448:             batch_index: 0,
  1611:             batch_index: 0,
  2554:             batch_index: 0,
  2621:                 batch_index: 0,
  2636:     assert_eq!(report.purge_batches_reclaimed, 1);
  2797:             batch_index: 0,
  2846:             batch_index: 0,
  2916: /// point of the batching writer.
  2933:                 payload(ObjectKind::Head, 1, "batched"),
  3025:     config.max_batch = 0;
```

## `crates/fubix-store/src/record.rs`

### purge

```text
   182:     /// The former object's management anchor, retained for idempotent purge accounting.
   193:     /// An authorized holder purged its ciphertext.
   194:     Purged = 2,
   209:             2 => Some(Self::Purged),
   220:             Self::Purged => "purged",
   576:         for cause in [Burial::Expired, Burial::Purged, Burial::Deleted] {
```

### delete

```text
   169: /// §17: a tombstone prevents locator reuse until the original
   170: /// `absolute_max_expiry`, so an old capability cannot revive a logically deleted
   171: /// identifier under a fresh lifetime. Without it, "delete then recreate" would
   175: pub struct Tombstone {
   184:     /// Exact terminal Delete receipt commitment, present only on the Head tombstone.
   195:     /// An authorized holder deleted it.
   196:     Deleted = 3,
   210:             3 => Some(Self::Deleted),
   221:             Self::Deleted => "deleted",
   227: impl Encode for Tombstone {
   245: impl Decode for Tombstone {
   286:     /// Missing, expired, deleted, or unauthorized — deliberately one outcome.
   575:     fn tombstones_and_outcomes_round_trip() {
   576:         for cause in [Burial::Expired, Burial::Purged, Burial::Deleted] {
   577:             let tombstone = Tombstone {
   585:                 Tombstone::from_canonical(&tombstone.to_canonical()).unwrap(),
   586:                 tombstone
```

### journal

```text
   271: /// A retried request replays this rather than re-executing, which makes every
   403: /// A recorded request outcome, retained until the nonce can no longer be replayed.
   405: /// The response is replayable only when all fields match. The namespace keeps
```

### freeze

```text
    58:     /// Whether an authorized whole-Drop deletion has frozen new mutations.
```

## `crates/fubix-store/src/store.rs`

### purge

```text
    16: use crate::command::{CasCommand, CreateCommand, PurgeCommand};
   355:     /// Purges or deletes objects.
   362:     pub async fn purge(&self, command: PurgeCommand) -> Result<Outcome> {
   367:         let authorization = primary.authorize_purge(command).await?;
   376:             context: "accepted purge without durable execution state",
   389:             Burial::Purged
   396:                 .purge_targets(
   406:                     "purge manifest contains a target not bound to its control anchor".into(),
   411:             .account_purged_children(execution.anchor, execution.targets.clone())
   415:                 "purged children could not be removed from the authoritative inventory".into(),
   419:         if !execution.finalize && !primary.complete_purge_batch(execution.clone()).await? {
   421:                 "purge chunk could not be recorded as complete".into(),
   434:             if !primary.finish_purge(execution.clone()).await? {
   436:                     "purge finalizer lost its durable authorization".into(),
   452:                     .purge_targets(
   467:                     .account_purged_children(fence.anchor, vec![fence.child])
```

### delete

```text
   355:     /// Purges or deletes objects.
   361:     /// is never reported as complete, and tombstones make retries idempotent.
   386:         let cause = if execution.operation == fubix_proto::wire::Operation::Delete {
   387:             Burial::Deleted
   426:             && execution.operation == fubix_proto::wire::Operation::Delete
   427:             && !primary.finalize_delete(execution.clone()).await?
   430:                 "delete anchor changed before manifest finalization".into(),
```

### lock

```text
   449:             for fence in core::mem::take(&mut partial.expired_child_fences) {
   451:                     .shard(fence.child)
   453:                         fence.anchor,
   454:                         vec![fence.child],
   457:                         fence.absolute_max_expiry,
   462:                         "expired child reservation could not fence its target locator".into(),
   466:                     .shard(fence.anchor)
   467:                     .account_purged_children(fence.anchor, vec![fence.child])
```

### batch

```text
    31: pub const DEFAULT_MAX_BATCH: usize = 256;
    47:     pub max_batch: usize,
    67:             max_batch: DEFAULT_MAX_BATCH,
    82:         if self.max_batch == 0 {
    83:             return Err(StoreError::Config("batch size must be at least one"));
   144:     pub batched_jobs: u64,
   151:     pub fn mean_batch_size(&self) -> f64 {
   160:             self.batched_jobs as f64 / self.commits as f64
   185:             max_batch: config.max_batch,
   419:         if !execution.finalize && !primary.complete_purge_batch(execution.clone()).await? {
   421:                 "purge chunk could not be recorded as complete".into(),
   508:             batched_jobs: counters.batched_jobs.load(Ordering::Relaxed),
```

## `crates/fubix-store/src/command.rs`

### purge

```text
    14:     PurgeManifest, PurgeRequest, ServerAuthority, SignedRequest, destructive_request_commitment,
    28:     PurgeAuthorize = 5,
    42:             5 => Some(Self::PurgeAuthorize),
   100: /// Purge ciphertext, or delete objects outright.
   102: pub struct PurgeCommand {
   112:     pub manifest: PurgeManifest,
   188: impl PurgeCommand {
   194:     /// Exact command identity for one purge chunk or finalizer.
   199:             PurgeRequest {
   210:             namespace: IdempotencyNamespace::PurgeAuthorize,
   219:         destructive_request_commitment(&PurgeRequest {
   384:         let purge = PurgeCommand {
   389:             manifest: PurgeManifest {
   398:         let purge_id = purge.idempotency().request_commitment;
   400:             PurgeCommand {
   402:                 ..purge.clone()
   404:             PurgeCommand {
   406:                 ..purge.clone()
   408:             PurgeCommand {
   410:                 ..purge.clone()
   412:             PurgeCommand {
   413:                 manifest: PurgeManifest {
   415:                     ..purge.manifest
   417:                 ..purge.clone()
   419:             PurgeCommand {
   420:                 manifest: PurgeManifest {
   422:                     ..purge.manifest
   424:                 ..purge.clone()
   426:             PurgeCommand {
   427:                 manifest: PurgeManifest {
   429:                     ..purge.manifest
   431:                 ..purge.clone()
   433:             PurgeCommand {
   434:                 manifest: PurgeManifest {
   436:                     ..purge.manifest
   438:                 ..purge.clone()
   440:             PurgeCommand {
   442:                 ..purge.clone()
   444:             PurgeCommand {
   446:                 ..purge.clone()
   449:             assert_ne!(variant.idempotency().request_commitment, purge_id);
```

### delete

```text
   100: /// Purge ciphertext, or delete objects outright.
   115:     /// Whether a Delete may remove the primary after this chunk is accounted.
   290:         changed!(command.request.context.operation = Operation::Delete);
```

### journal

```text
   160:     /// Exact command identity for CAS response replay.
```

### batch

```text
   113:     /// Zero-based target-chunk index.
   114:     pub batch_index: u32,
   115:     /// Whether a Delete may remove the primary after this chunk is accounted.
   194:     /// Exact command identity for one purge chunk or finalizer.
   203:                 batch_index: self.batch_index,
   223:             batch_index: self.batch_index,
   393:                 batch_count: 1,
   395:             batch_index: 0,
   435:                     batch_count: 2,
   441:                 batch_index: 1,
```

## `crates/fubix-store/src/engine.rs`

### purge

```text
    48:     DestructiveReceipt, Operation, PurgeManifest, RejectionCode, ServerAuthority, SignedRequest,
    49:     authority_set_hash, body_hash, purge_target_set_hash,
    54:     CasCommand, CreateCommand, IdempotencyBinding, IdempotencyNamespace, PurgeCommand,
   433: /// Durable signed purge chunks, keyed by anchor, operation id, and batch index.
   434: pub(crate) const PURGE_BATCH: TableDefinition<'static, &[u8; 52], &[u8]> =
   435:     TableDefinition::new("purge_batch");
   436: /// Expiry index for abandoned purge operations.
   437: pub(crate) const PURGE_BATCH_EXPIRY: TableDefinition<'static, &[u8; 60], ()> =
   438:     TableDefinition::new("purge_batch_expiry");
   458: struct PurgeBatchRecord {
   462:     manifest: PurgeManifest,
   474: impl Encode for PurgeBatchRecord {
   478:             Operation::Purge => 1,
   502: impl Decode for PurgeBatchRecord {
   506:             1 => Operation::Purge,
   508:             _ => return Err(codec::CodecError::Invalid("invalid purge operation")),
   512:         let manifest = PurgeManifest::decode(map.key(4)?)?;
   548: /// The only state the facade may use to execute a purge after authorization.
   551: pub(crate) struct PurgeExecution {
   556:     pub(crate) manifest: PurgeManifest,
   565: impl PurgeExecution {
   580: pub(crate) struct AuthorizedPurge {
   582:     pub(crate) execution: Option<PurgeExecution>,
   585: impl PurgeBatchRecord {
   586:     fn execution(&self, anchor: Locator) -> PurgeExecution {
   587:         PurgeExecution {
   602:     fn matches_execution(&self, execution: &PurgeExecution) -> bool {
   619: fn terminal_purge_receipt(
   622:     manifest: PurgeManifest,
   626:     let Some(record) = load_purge_record(txn, anchor, manifest, batch_index)? else {
   653: fn purge_batch_key(anchor: Locator, operation_id: RequestNonce, batch_index: u32) -> [u8; 52] {
   661: fn purge_batch_expiry_key(expiry: Timestamp, batch_key: [u8; 52]) -> [u8; 60] {
   908: /// retained for explicit purge or a future controller-only historical import,
  3204: /// Authorizes one signed purge-manifest chunk against the live Head anchor.
  3211:     reason = "purge authorization validates and persists one complete atomic security record"
  3213: pub(crate) fn authorize_purge(
  3215:     command: &PurgeCommand,
  3216: ) -> Result<AuthorizedPurge> {
  3221:     if let Some(receipt) = terminal_purge_receipt(
  3228:         return Ok(AuthorizedPurge {
  3236:                 load_purge_record(txn, command.locator, command.manifest, command.batch_index)?
  3244:                     context: "accepted purge without durable authorization",
  3247:             return Ok(AuthorizedPurge { outcome, execution });
  3250:             return Ok(AuthorizedPurge {
  3259:     let expected_body = body_hash(&fubix_proto::wire::purge_body(
  3268:         .div_ceil(u32::try_from(fubix_proto::wire::MAX_PURGE_TARGETS).unwrap_or(u32::MAX));
  3281:     if !matches!(context.operation, Operation::Purge | Operation::Delete)
  3288:         || command.manifest.total_targets > fubix_proto::wire::MAX_PURGE_TOTAL_TARGETS
  3289:         || command.manifest.batch_count > fubix_proto::wire::MAX_PURGE_BATCHES
  3297:         return Ok(AuthorizedPurge {
  3319:             register_purge_record(
  3327:             if purge_manifest_complete(txn, command)? {
  3328:                 register_purge_record(
  3339:             register_purge_record(
  3356:                 let key = purge_batch_key(
  3361:                 txn.open_table(PURGE_BATCH)?
  3391:     Ok(AuthorizedPurge { outcome, execution })
  3394: fn load_purge_record(
  3397:     manifest: PurgeManifest,
  3399: ) -> Result<Option<PurgeBatchRecord>> {
  3400:     let key = purge_batch_key(anchor, manifest.operation_id, batch_index);
  3401:     txn.open_table(PURGE_BATCH)?
  3403:         .map(|stored| decode(stored.value(), "purge batch"))
  3407: fn register_purge_record(
  3409:     command: &PurgeCommand,
  3413: ) -> Result<Option<PurgeBatchRecord>> {
  3414:     let key = purge_batch_key(
  3422:     let expected = PurgeBatchRecord {
  3439:     let mut table = txn.open_table(PURGE_BATCH)?;
  3441:         let existing: PurgeBatchRecord = decode(stored.value(), "purge batch")?;
  3455:     txn.open_table(PURGE_BATCH_EXPIRY)?
  3456:         .insert(&purge_batch_expiry_key(expected.expires_at, key), ())?;
  3460: fn purge_manifest_complete(txn: &WriteTransaction, command: &PurgeCommand) -> Result<bool> {
  3461:     let table = txn.open_table(PURGE_BATCH)?;
  3464:         let key = purge_batch_key(command.locator, command.manifest.operation_id, batch_index);
  3468:         let batch: PurgeBatchRecord = decode(stored.value(), "purge batch")?;
  3483:         && purge_target_set_hash(&all_targets) == command.manifest.target_set_hash)
  3487: pub(crate) fn complete_purge_batch(
  3489:     execution: &PurgeExecution,
  3494:     let key = purge_batch_key(
  3499:     let mut table = txn.open_table(PURGE_BATCH)?;
  3500:     let mut batch: PurgeBatchRecord = {
  3504:         decode(stored.value(), "purge batch")?
  3517: pub(crate) fn finish_purge(txn: &WriteTransaction, execution: &PurgeExecution) -> Result<bool> {
  3521:     let key = purge_batch_key(
  3526:     let mut table = txn.open_table(PURGE_BATCH)?;
  3527:     let mut record: PurgeBatchRecord = {
  3531:         decode(stored.value(), "purge finalizer")?
  3567: pub(crate) fn purge_targets(
  3648: /// Removes successfully purged children from the authoritative Head-shard
  3650: pub(crate) fn account_purged_children(
  3745: pub(crate) fn finalize_delete(txn: &WriteTransaction, execution: &PurgeExecution) -> Result<bool> {
  3746:     let authorization = load_purge_record(
  3821:     /// Abandoned purge-manifest batches that were reclaimed.
  3822:     pub purge_batches_reclaimed: usize,
  3838:             && self.purge_batches_reclaimed == 0
  3857:         self.purge_batches_reclaimed = self
  3858:             .purge_batches_reclaimed
  3859:             .saturating_add(other.purge_batches_reclaimed);
  3904:             // purge or delete. Drop the stale index entry.
  4183:     // Abandoned purge manifests past their replay window.
  4184:     let mut purge_horizon = [0u8; 60];
  4185:     purge_horizon[..8].copy_from_slice(&now.as_secs().to_be_bytes());
  4187:         let index = txn.open_table(PURGE_BATCH_EXPIRY)?;
  4189:             .range::<&[u8; 60]>(..&purge_horizon)?
  4197:             context: "purge expiry index key",
  4200:             context: "purge expiry index key",
  4202:         txn.open_table(PURGE_BATCH)?.remove(&batch_key)?;
  4203:         txn.open_table(PURGE_BATCH_EXPIRY)?.remove(&key)?;
  4204:         report.purge_batches_reclaimed = report.purge_batches_reclaimed.saturating_add(1);
  4345:     txn.open_table(PURGE_BATCH)?;
  4346:     txn.open_table(PURGE_BATCH_EXPIRY)?;
  4351:         || txn.open_table(PURGE_BATCH)?.len()? > 0;
  4849:         assert!(purge_targets(&txn, anchor, &[child], now, Burial::Deleted, boundary,).unwrap());
  4851:         assert!(purge_targets(&txn, anchor, &[child], now, Burial::Deleted, boundary,).unwrap());
  4855:             !purge_targets(&txn, anchor, &[unrelated], now, Burial::Purged, boundary,).unwrap()
  4876:         assert!(purge_targets(&txn, anchor, &[child], now, Burial::Expired, boundary).unwrap());
  4978:             purge_targets(
  4988:         assert!(account_purged_children(&txn, anchor, &[child]).unwrap());
```

### delete

```text
    14: //! as missing state. §16.3 requires that missing, expired, deleted, and
    20: //! 2. tombstoned locator?  -> Unavailable            (§17: no resurrection)
    32: //! existed from one that expired, was deleted, or that it simply may not touch.
    57: use crate::record::{Burial, NonceClaim, NonceRecord, ObjectRecord, Outcome, Tombstone};
   384: /// Tombstones, keyed by locator.
   386: /// Tombstone expiry index: `u64be(absolute_max_expiry) || locator`.
   416: /// Anchor-specific locator fences for expired or deleted child authorizations.
   450: /// Capacity unavailable to delegated writers so a controller can repair/delete.
   479:             Operation::Delete => 2,
   507:             2 => Operation::Delete,
   633:     if record.operation == Operation::Delete {
   634:         let tombstones = txn.open_table(TOMB)?;
   635:         let Some(stored) = tombstones.get(anchor.as_bytes())? else {
   637:                 context: "terminal Delete has no Head tombstone",
   640:         let tombstone: Tombstone = decode(stored.value(), "terminal Delete tombstone")?;
   641:         if tombstone.cause != Burial::Deleted
   642:             || tombstone.absolute_max_expiry != receipt.absolute_max_expiry
   643:             || tombstone.terminal_commitment != Some(receipt.commitment())
   646:                 context: "terminal Delete tombstone does not match its receipt",
  1455: /// Whether a locator is blocked by a tombstone that has not yet lapsed.
  1456: fn is_tombstoned(txn: &WriteTransaction, locator: Locator, now: Timestamp) -> Result<bool> {
  1461:     let tombstone: Tombstone = decode(stored.value(), "tombstone")?;
  1462:     Ok(!now.is_at_or_after(tombstone.absolute_max_expiry))
  1940: /// Removes an object and leaves a tombstone that blocks its locator until the
  1954:     let tombstone = Tombstone {
  1962:         .insert(locator.as_bytes(), tombstone.to_canonical().as_slice())?;
  1992:     // A locator that is occupied, or that a tombstone still guards, is refused
  1994:     if is_tombstoned(txn, command.locator, now)? || load(txn, command.locator)?.is_some() {
  2767:     if is_tombstoned(txn, command.locator, command.now)?
  3275:     let delete_shape = context.operation != Operation::Delete
  3281:     if !matches!(context.operation, Operation::Purge | Operation::Delete)
  3294:         || !delete_shape
  3307:         && (!record.deleting || context.operation == Operation::Delete)
  3318:         let mut authorization = if context.operation == Operation::Delete {
  3348:             if context.operation == Operation::Delete {
  3365:                         context: "delete anchor disappeared during authorization",
  3537:     if execution.operation == Operation::Delete {
  3538:         let mut tombstones = txn.open_table(TOMB)?;
  3539:         let mut tombstone: Tombstone = {
  3540:             let Some(stored) = tombstones.get(execution.anchor.as_bytes())? else {
  3543:             decode(stored.value(), "delete tombstone")?
  3545:         if tombstone.cause != Burial::Deleted
  3546:             || tombstone.absolute_max_expiry != execution.absolute_max_expiry
  3547:             || tombstone
  3553:         tombstone.terminal_commitment = Some(receipt.commitment());
  3554:         tombstones.insert(
  3556:             tombstone.to_canonical().as_slice(),
  3565: /// registered under the authorized Head anchor. Tombstones retain that binding,
  3576:     let fence_absent = matches!(cause, Burial::Deleted | Burial::Expired);
  3583:             // Unlike a locator tombstone, this fence can coexist with an
  3605:                     decode::<Tombstone>(stored.value(), "tombstone").is_ok_and(|tombstone| {
  3606:                         tombstone.control_anchor == Some(anchor)
  3608:                                 || tombstone.absolute_max_expiry == absolute_max_expiry)
  3621:             // the other Drop's locator tombstone intact.
  3629:         // Delete and expired-permit collection inventory pending children
  3633:         let tombstone = Tombstone {
  3641:             .insert(locator.as_bytes(), tombstone.to_canonical().as_slice())?;
  3743: /// Removes a Delete operation's Head only if it is still the generation that
  3745: pub(crate) fn finalize_delete(txn: &WriteTransaction, execution: &PurgeExecution) -> Result<bool> {
  3752:     if execution.operation != Operation::Delete
  3765:         let tombstone: Tombstone = decode(stored.value(), "tombstone")?;
  3766:         return Ok(tombstone.cause == Burial::Deleted);
  3792:         Burial::Deleted,
  3811:     /// Tombstones whose creation boundary lapsed and were released.
  3812:     pub tombstones_released: usize,
  3833:             && self.tombstones_released == 0
  3844:         self.tombstones_released = self
  3845:             .tombstones_released
  3846:             .saturating_add(other.tombstones_released);
  3866: /// Reclaims expired objects, lapsed tombstones, and stale nonces.
  3904:             // purge or delete. Drop the stale index entry.
  3909:     // Tombstones whose creation boundary has lapsed. Once it has, the locator is
  3924:         report.tombstones_released = report.tombstones_released.saturating_add(1);
  3955:             report.tombstones_released = report.tombstones_released.saturating_add(1);
  4001:     // survive a refreshed claim, so it may delete only the exact expiry it names.
  4223:     /// Tombstones present.
  4224:     pub tombstones: u64,
  4242:         self.tombstones = self.tombstones.saturating_add(other.tombstones);
  4264:         report.tombstones = txn.open_table(TOMB)?.len()?;
  4841:         let database = Database::create(directory.path().join("delete-fence.redb")).unwrap();
  4849:         assert!(purge_targets(&txn, anchor, &[child], now, Burial::Deleted, boundary,).unwrap());
  4850:         assert!(is_tombstoned(&txn, child, now).unwrap());
  4851:         assert!(purge_targets(&txn, anchor, &[child], now, Burial::Deleted, boundary,).unwrap());
  4995:         assert!(is_tombstoned(&txn, child, after_expiry).unwrap());
  5141:         assert_eq!(repaired.tombstones, 1);
  5142:         let tombstone = txn.open_table(TOMB).unwrap();
  5143:         let stored = tombstone.get(locator.as_bytes()).unwrap().unwrap();
  5144:         let tombstone: Tombstone = decode(stored.value(), "tombstone").unwrap();
  5145:         assert_eq!(tombstone.absolute_max_expiry, boundary);
```

### journal

```text
    19: //! 1. replayed nonce?      -> replay the recorded outcome, unchanged
   440: /// How long a recorded request outcome is retained for idempotent replay.
  1356: enum Replay {
  1365: fn replay(txn: &WriteTransaction, binding: &IdempotencyBinding, now: Timestamp) -> Result<Replay> {
  1369:             return Ok(Replay::Miss);
  1374:         return Ok(Replay::Miss);
  1377:         return Ok(Replay::Mismatch);
  1384:         return Ok(Replay::Miss);
  1397:         Replay::Miss
  1399:         Replay::Exact(record.outcome)
  1971:     reason = "creation validates admission, authority, lifetime, and replay invariants atomically"
  1977:     match replay(txn, &idempotency, now)? {
  1978:         Replay::Exact(outcome) => return Ok(outcome),
  1979:         Replay::Mismatch => return Ok(Outcome::Unavailable),
  1980:         Replay::Miss => {}
  2392:     match replay(txn, &idempotency, command.now)? {
  2393:         Replay::Exact(Outcome::Accepted { .. }) => {
  2396:         Replay::Exact(Outcome::Unavailable | Outcome::Rejected(_) | Outcome::Terminal(_))
  2397:         | Replay::Mismatch => {
  2400:         Replay::Miss => {}
  2762:     match replay(txn, &idempotency, command.now)? {
  2763:         Replay::Exact(outcome) => return Ok(outcome),
  2764:         Replay::Mismatch => return Ok(Outcome::Unavailable),
  2765:         Replay::Miss => {}
  2851:     match replay(txn, &idempotency, now)? {
  2852:         Replay::Exact(outcome) => return Ok(outcome),
  2853:         Replay::Mismatch => return Ok(Outcome::Unavailable),
  2854:         Replay::Miss => {}
  3233:     match replay(txn, &idempotency, now)? {
  3234:         Replay::Exact(outcome) => {
  3249:         Replay::Mismatch => {
  3255:         Replay::Miss => {}
  3435:         // Exact destructive resumptions must outlive any client journal. The
  3516: /// crash journal can always replay the exact signed request.
  3960:     // Recorded outcomes past their replay window.
  4000:     // Nonce ownership claims past their replay window. An old index entry may
  4183:     // Abandoned purge manifests past their replay window.
```

### lock

```text
   416: /// Anchor-specific locator fences for expired or deleted child authorizations.
   417: pub(crate) const CHILD_FENCE: TableDefinition<'static, &[u8; 64], u64> =
   418:     TableDefinition::new("child_fence_v10");
   419: /// Fence expiry index: `u64be(expiry) || anchor || child`.
   420: pub(crate) const CHILD_FENCE_EXPIRY: TableDefinition<'static, &[u8; 72], ()> =
   421:     TableDefinition::new("child_fence_expiry_v10");
   689: fn child_fence_expiry_key(expiry: Timestamp, fence_key: [u8; 64]) -> [u8; 72] {
   692:     key[8..].copy_from_slice(&fence_key);
   696: fn is_child_fenced(
   703:         .open_table(CHILD_FENCE)?
   708: fn fence_child_authorization(
   715:     let mut table = txn.open_table(CHILD_FENCE)?;
   721:         txn.open_table(CHILD_FENCE_EXPIRY)?
   722:             .remove(&child_fence_expiry_key(existing, key))?;
   726:     txn.open_table(CHILD_FENCE_EXPIRY)?
   727:         .insert(&child_fence_expiry_key(absolute_max_expiry, key), ())?;
   805:         // facade to durably fence the possible cross-shard write.
  1022:         // fence-before-retire follow-up.
  2768:         || is_child_fenced(
  3576:     let fence_absent = matches!(cause, Burial::Deleted | Burial::Expired);
  3578:         if fence_absent {
  3583:             // Unlike a locator tombstone, this fence can coexist with an
  3587:             fence_child_authorization(txn, anchor, *locator, absolute_max_expiry)?;
  3591:                 accounted &= fence_absent;
  3594:             if fence_absent && record.absolute_max_expiry != absolute_max_expiry {
  3607:                             && (!fence_absent
  3614:         if !fence_absent {
  3620:             // The anchor-specific fence installed above is sufficient. Keep
  3800: pub(crate) struct ExpiredChildFence {
  3825:     /// Internal cross-shard fences. The facade drains these before returning.
  3826:     pub(crate) expired_child_fences: Vec<ExpiredChildFence>,
  3839:             && self.expired_child_fences.is_empty()
  3860:         self.expired_child_fences
  3861:             .append(&mut other.expired_child_fences);
  3927:     // Anchor-specific child fences whose immutable lifetime boundary lapsed.
  3928:     let mut child_fence_horizon = [0u8; 72];
  3929:     child_fence_horizon[..8].copy_from_slice(&now.as_secs().to_be_bytes());
  3930:     let lapsed_child_fences: Vec<[u8; 72]> = {
  3931:         let index = txn.open_table(CHILD_FENCE_EXPIRY)?;
  3933:             .range::<&[u8; 72]>(..&child_fence_horizon)?
  3938:     report.more_work |= lapsed_child_fences.len() == budget;
  3939:     for key in lapsed_child_fences {
  3940:         let fence_key = <[u8; 64]>::try_from(key.get(8..).ok_or(StoreError::Corrupt {
  3941:             context: "child fence expiry key",
  3944:             context: "child fence expiry key",
  3947:             context: "child fence expiry",
  3950:             .open_table(CHILD_FENCE)?
  3951:             .get(&fence_key)?
  3954:             txn.open_table(CHILD_FENCE)?.remove(&fence_key)?;
  3957:         txn.open_table(CHILD_FENCE_EXPIRY)?.remove(&key)?;
  4152:                 report.expired_child_fences.push(ExpiredChildFence {
  4159:                 // target locator has been fenced or buried.
  4340:     txn.open_table(CHILD_FENCE)?;
  4341:     txn.open_table(CHILD_FENCE_EXPIRY)?;
  4350:         || txn.open_table(CHILD_FENCE)?.len()? > 0
  4839:     fn deletion_fences_an_inflight_child_locator() {
  4841:         let database = Database::create(directory.path().join("delete-fence.redb")).unwrap();
  4860:     fn an_expired_locator_collision_fences_only_the_authorizing_anchor() {
  4862:         let database = Database::create(directory.path().join("foreign-child-fence.redb")).unwrap();
  4878:         assert!(is_child_fenced(&txn, anchor, child, now).unwrap());
  4879:         assert!(!is_child_fenced(&txn, foreign_anchor, child, now).unwrap());
  4883:             txn.open_table(CHILD_FENCE)
  4892:     fn expired_unconfirmed_child_is_fenced_before_inventory_retirement() {
  4894:         let database = Database::create(directory.path().join("expired-child-fence.redb")).unwrap();
  4957:             report.expired_child_fences,
  4958:             vec![ExpiredChildFence {
```

### checkpoint

```text
  1890:     // clear commitment chain avoids leaving nested descendants live after their
```

### batch

```text
   433: /// Durable signed purge chunks, keyed by anchor, operation id, and batch index.
   434: pub(crate) const PURGE_BATCH: TableDefinition<'static, &[u8; 52], &[u8]> =
   435:     TableDefinition::new("purge_batch");
   437: pub(crate) const PURGE_BATCH_EXPIRY: TableDefinition<'static, &[u8; 60], ()> =
   438:     TableDefinition::new("purge_batch_expiry");
   458: struct PurgeBatchRecord {
   463:     batch_index: u32,
   474: impl Encode for PurgeBatchRecord {
   485:         map.key(5).uint(u64::from(self.batch_index));
   502: impl Decode for PurgeBatchRecord {
   513:         let batch_index = map.key(5)?.u32()?;
   535:             batch_index,
   557:     pub(crate) batch_index: u32,
   585: impl PurgeBatchRecord {
   593:             batch_index: self.batch_index,
   623:     batch_index: u32,
   626:     let Some(record) = load_purge_record(txn, anchor, manifest, batch_index)? else {
   653: fn purge_batch_key(anchor: Locator, operation_id: RequestNonce, batch_index: u32) -> [u8; 52] {
   657:     key[48..].copy_from_slice(&batch_index.to_be_bytes());
   661: fn purge_batch_expiry_key(expiry: Timestamp, batch_key: [u8; 52]) -> [u8; 60] {
   664:     key[8..].copy_from_slice(&batch_key);
  3204: /// Authorizes one signed purge-manifest chunk against the live Head anchor.
  3225:         command.batch_index,
  3236:                 load_purge_record(txn, command.locator, command.manifest, command.batch_index)?
  3261:         command.batch_index,
  3265:     let expected_batches = command
  3270:     let chunk_shape = if command.finalize {
  3271:         command.targets.is_empty() && command.batch_index == command.manifest.batch_count
  3273:         !command.targets.is_empty() && command.batch_index < command.manifest.batch_count
  3278:             && command.batch_index == 0
  3280:             && command.manifest.batch_count == 0);
  3289:         || command.manifest.batch_count > fubix_proto::wire::MAX_PURGE_BATCHES
  3290:         || command.manifest.batch_count != expected_batches
  3293:         || !chunk_shape
  3356:                 let key = purge_batch_key(
  3359:                     command.batch_index,
  3361:                 txn.open_table(PURGE_BATCH)?
  3398:     batch_index: u32,
  3399: ) -> Result<Option<PurgeBatchRecord>> {
  3400:     let key = purge_batch_key(anchor, manifest.operation_id, batch_index);
  3401:     txn.open_table(PURGE_BATCH)?
  3403:         .map(|stored| decode(stored.value(), "purge batch"))
  3413: ) -> Result<Option<PurgeBatchRecord>> {
  3414:     let key = purge_batch_key(
  3417:         command.batch_index,
  3422:     let expected = PurgeBatchRecord {
  3427:         batch_index: command.batch_index,
  3439:     let mut table = txn.open_table(PURGE_BATCH)?;
  3441:         let existing: PurgeBatchRecord = decode(stored.value(), "purge batch")?;
  3446:             && existing.batch_index == expected.batch_index
  3455:     txn.open_table(PURGE_BATCH_EXPIRY)?
  3456:         .insert(&purge_batch_expiry_key(expected.expires_at, key), ())?;
  3461:     let table = txn.open_table(PURGE_BATCH)?;
  3463:     for batch_index in 0..command.manifest.batch_count {
  3464:         let key = purge_batch_key(command.locator, command.manifest.operation_id, batch_index);
  3468:         let batch: PurgeBatchRecord = decode(stored.value(), "purge batch")?;
  3469:         if !batch.completed
  3470:             || batch.operation != command.request.context.operation
  3471:             || batch.expected_generation != command.request.context.expected_generation
  3472:             || Some(batch.expected_manifest) != command.request.context.expected_manifest
  3473:             || batch.manifest != command.manifest
  3474:             || batch.batch_index != batch_index
  3475:             || batch.finalize
  3479:         all_targets.extend(batch.targets);
  3486: /// Marks a fully accounted child chunk durable on the anchor shard.
  3487: pub(crate) fn complete_purge_batch(
  3494:     let key = purge_batch_key(
  3497:         execution.batch_index,
  3499:     let mut table = txn.open_table(PURGE_BATCH)?;
  3500:     let mut batch: PurgeBatchRecord = {
  3504:         decode(stored.value(), "purge batch")?
  3506:     if !batch.matches_execution(execution) {
  3509:     batch.completed = true;
  3510:     table.insert(&key, batch.to_canonical().as_slice())?;
  3521:     let key = purge_batch_key(
  3524:         execution.batch_index,
  3526:     let mut table = txn.open_table(PURGE_BATCH)?;
  3527:     let mut record: PurgeBatchRecord = {
  3564: /// Removes an already-authorized chunk, accepting only objects cryptographically
  3750:         execution.batch_index,
  3821:     /// Abandoned purge-manifest batches that were reclaimed.
  3822:     pub purge_batches_reclaimed: usize,
  3838:             && self.purge_batches_reclaimed == 0
  3857:         self.purge_batches_reclaimed = self
  3858:             .purge_batches_reclaimed
  3859:             .saturating_add(other.purge_batches_reclaimed);
  4187:         let index = txn.open_table(PURGE_BATCH_EXPIRY)?;
  4196:         let batch_key = <[u8; 52]>::try_from(key.get(8..).ok_or(StoreError::Corrupt {
  4202:         txn.open_table(PURGE_BATCH)?.remove(&batch_key)?;
  4203:         txn.open_table(PURGE_BATCH_EXPIRY)?.remove(&key)?;
  4204:         report.purge_batches_reclaimed = report.purge_batches_reclaimed.saturating_add(1);
  4345:     txn.open_table(PURGE_BATCH)?;
  4346:     txn.open_table(PURGE_BATCH_EXPIRY)?;
  4351:         || txn.open_table(PURGE_BATCH)?.len()? > 0;
```

### freeze

```text
    65:     QuarantinedPending = 4,
    66:     QuarantinedPersisted = 5,
    75:             4 => Some(Self::QuarantinedPending),
    76:             5 => Some(Self::QuarantinedPersisted),
   123:                 | ChildPersistence::QuarantinedPending
   124:                 | ChildPersistence::QuarantinedPersisted
   808:         ChildPersistence::Persisted | ChildPersistence::QuarantinedPersisted
   910: fn quarantine_prior_lineage_permits(
   940:                 ChildPersistence::QuarantinedPending | ChildPersistence::QuarantinedPersisted
   948:         let quarantined_state = if permit.state == ChildPersistence::Pending {
   951:             ChildPersistence::QuarantinedPending
   953:             ChildPersistence::QuarantinedPersisted
   956:         permit.state = quarantined_state;
   957:         indexed.state = quarantined_state;
  2296:                 | ChildPersistence::QuarantinedPending
  2297:                 | ChildPersistence::QuarantinedPersisted
  3189:         quarantine_prior_lineage_permits(txn, command.locator, lineage)?;
  4760:     fn repair_atomically_quarantines_every_prior_lineage_permit() {
  4825:         quarantine_prior_lineage_permits(&txn, anchor, 1).unwrap();
  4827:         let (_, quarantined) = load_child_permit_by_locator(&txn, anchor, child)
  4830:         assert!(quarantined.consumed);
  4831:         assert_eq!(quarantined.state, ChildPersistence::QuarantinedPersisted);
  4835:         assert_eq!(indexed[0].1.state, ChildPersistence::QuarantinedPersisted);
```

## `crates/fubix-store/src/shard.rs`

### purge

```text
    42: use crate::command::{CasCommand, CreateCommand, PurgeCommand};
    44:     self, AuthorizedPurge, ChildPermit, CollectReport, ConsistencyReport, InvitationClaim,
    45:     PurgeExecution,
   124:     AuthorizePurge(Box<PurgeCommand>, oneshot::Sender<Result<AuthorizedPurge>>),
   125:     PurgeTargets {
   133:     AccountPurgedChildren {
   139:         execution: PurgeExecution,
   142:     CompletePurgeBatch {
   143:         execution: PurgeExecution,
   146:     FinishPurge {
   147:         execution: PurgeExecution,
   169:     AuthorizedPurge(
   170:         oneshot::Sender<Result<AuthorizedPurge>>,
   171:         Box<AuthorizedPurge>,
   188:             Self::AuthorizedPurge(reply, authorization) => {
   204:             Self::AuthorizedPurge(reply, _) => {
   347:     pub(crate) async fn authorize_purge(&self, command: PurgeCommand) -> Result<AuthorizedPurge> {
   348:         self.submit(|reply| Job::AuthorizePurge(Box::new(command), reply))
   352:     pub(crate) async fn purge_targets(
   360:         self.submit(|reply| Job::PurgeTargets {
   371:     pub(crate) async fn account_purged_children(
   376:         self.submit(|reply| Job::AccountPurgedChildren {
   384:     pub(crate) async fn finalize_delete(&self, execution: PurgeExecution) -> Result<bool> {
   389:     pub(crate) async fn complete_purge_batch(&self, execution: PurgeExecution) -> Result<bool> {
   390:         self.submit(|reply| Job::CompletePurgeBatch { execution, reply })
   394:     pub(crate) async fn finish_purge(&self, execution: PurgeExecution) -> Result<bool> {
   395:         self.submit(|reply| Job::FinishPurge { execution, reply })
   492:                 Job::AuthorizePurge(_, reply) => Pending::AuthorizedPurge(
   494:                     Box::new(AuthorizedPurge {
   500:                 Job::PurgeTargets { reply, .. }
   501:                 | Job::AccountPurgedChildren { reply, .. }
   506:                 | Job::CompletePurgeBatch { reply, .. }
   507:                 | Job::FinishPurge { reply, .. } => Pending::Bool(reply, false),
   550:             Job::AuthorizePurge(command, reply) => {
   551:                 engine::authorize_purge(&txn, &command).map(|authorization| {
   553:                     Pending::AuthorizedPurge(reply, Box::new(authorization))
   556:             Job::PurgeTargets {
   563:             } => engine::purge_targets(&txn, anchor, &targets, now, cause, absolute_max_expiry)
   565:             Job::AccountPurgedChildren {
   569:             } => engine::account_purged_children(&txn, anchor, &targets)
   573:             Job::CompletePurgeBatch { execution, reply } => {
   574:                 engine::complete_purge_batch(&txn, &execution)
   577:             Job::FinishPurge { execution, reply } => engine::finish_purge(&txn, &execution)
```

### delete

```text
     9: //! reads, writes, deletes, and collection, so unrelated Drops queued behind each
   138:     FinalizeDelete {
   384:     pub(crate) async fn finalize_delete(&self, execution: PurgeExecution) -> Result<bool> {
   385:         self.submit(|reply| Job::FinalizeDelete { execution, reply })
   505:                 | Job::FinalizeDelete { reply, .. }
   571:             Job::FinalizeDelete { execution, reply } => engine::finalize_delete(&txn, &execution)
   572:                 .map(|deleted| Pending::Bool(reply, deleted)),
```

### journal

```text
    32: //! transaction journal (and therefore its crash recovery) sound.
```

### batch

```text
     1: //! One storage shard: a database, a writer thread, and a batching commit loop.
    13: //! applies **a batch of mutations inside one transaction, with one fsync**. This
    18: //!   flight. Under load the batch grows on its own, so the system gets more
    70:     /// Jobs applied across all commits, for computing mean batch size.
    71:     pub batched_jobs: AtomicU64,
   142:     CompletePurgeBatch {
   198:     /// Fails the reply when the batch could not be committed.
   227:     pub(crate) max_batch: usize,
   389:     pub(crate) async fn complete_purge_batch(&self, execution: PurgeExecution) -> Result<bool> {
   390:         self.submit(|reply| Job::CompletePurgeBatch { execution, reply })
   440:         let mut batch = Vec::with_capacity(config.max_batch);
   441:         batch.push(first);
   442:         while batch.len() < config.max_batch {
   444:                 Ok(job) => batch.push(job),
   449:         let batched = batch.len() as u64;
   450:         match apply_batch(database, batch, config, counters) {
   453:                 Counters::add(&counters.batched_jobs, batched);
   457:                 // batch is reported failed in full; nothing partial is released.
   458:                 tracing::error!(error = %error, "shard write batch failed");
   468: fn apply_batch(
   470:     batch: Vec<Job>,
   481:     let mut pending = Vec::with_capacity(batch.len());
   484:     for job in batch {
   506:                 | Job::CompletePurgeBatch { reply, .. }
   573:             Job::CompletePurgeBatch { execution, reply } => {
   574:                 engine::complete_purge_batch(&txn, &execution)
```

## `crates/fubix-store/src/lib.rs`

### purge

```text
    49: pub use command::{CasCommand, CreateCommand, PurgeCommand};
```

### delete

```text
    22: //! | `R-LIFE-03` — locator reuse is blocked through the original lifetime | [`record::Tombstone`] |
    23: //! | `R-ERROR-01` — missing, expired, deleted, and unauthorized are one answer | [`record::Outcome::Unavailable`] |
    52: pub use record::{Burial, ObjectRecord, Outcome, Tombstone};
```

### journal

```text
    38: //! means "on disk", which is what the client's crash-recovery journal depends on.
```

### batch

```text
    36: //! Mutations are batched into one durable commit per shard; reads never touch the
    55:     DEFAULT_CACHE_BYTES, DEFAULT_MAX_BATCH, DEFAULT_QUEUE_DEPTH, DEFAULT_SHARDS, FetchedObject,
```

## `crates/fubix-cli/src/app.rs`

### journal

```text
    10:     ClientError, FileMutationJournal, LocalStore, MutationJournal, MutationPhase, ShelfProfile,
    35:     journal: Option<Arc<FileMutationJournal>>,
    63:         let journal = recovery.as_ref().map(|recovery| {
    66:             FileMutationJournal::new(state_path.clone(), key, profile, Some(roots)).map(Arc::new)
    68:         let journal = journal.transpose()?;
    80:             journal,
   125:         self.journal
   132:     /// Journal installed on every mutating Drop before it can issue CAS.
   133:     pub(crate) fn mutation_journal(&self) -> Result<Arc<dyn MutationJournal>> {
   140:         let journal = Arc::clone(self.journal.as_ref().ok_or(CliError::NoRecoveryKey)?);
   141:         Ok(journal)
   167:             // Persist the post-publish dirty journal. If publishing failed, the
```

## `crates/fubix-cli/src/main.rs`

### purge

```text
    14: //! * `hide` and `purge` are separate commands with different consequences, and
   155:     Purge {
   156:         /// A fubix link carrying purge authority.
   431:         Command::Purge { link, yes } => purge(&context, &link, yes).await,
   757:                  anyone with the key can still read it — `fubix purge` is the command that \
   822: async fn purge(context: &Context, link: &str, yes: bool) -> Result<()> {
   830:     drop.purge_history().await?;
  1547:     /// F10-04: purge has no Head CAS and therefore must never finalize the Head
  1551:     fn purge_does_not_finalize_a_head_mutation() {
  1554:             .split_once("async fn purge(")
  1556:             .expect("purge and remove functions must remain auditable");
```

### delete

```text
    17: //!   unqualified delete;
   164:         /// A fubix link carrying delete authority.
   854:     let already_deleted = shelf.destructive_receipt(scope).is_some_and(|receipt| {
   855:         receipt.operation == fubix_proto::wire::Operation::Delete
   893:     let mut terminal_delete = already_deleted;
   896:         terminal_delete = operation.operation == fubix_proto::wire::Operation::Delete;
   898:     if !terminal_delete && let Some(mutation) = pending.first().cloned() {
   910:         drop.delete().await?;
   911:     } else if !terminal_delete {
   920:         deletion.delete().await?;
  1322:             receipt.operation == fubix_proto::wire::Operation::Delete
  1327:             "Drop contradicts a locally anchored terminal Delete receipt".into(),
  1364:         if operation.operation == fubix_proto::wire::Operation::Delete {
  1538:     /// The interface must never present removal as an unqualified delete.
```

### journal

```text
   292:     Journal,
   612:     // orphan the journal exists to prevent.
   613:     let journal = context.mutation_journal()?;
   629:     // The journal callback re-opens this file at the exact pre-CAS boundary.
   632:     let drop = Drop::create_journaled(
   638:         journal,
   849:     context.mutation_journal()?;
   882:             "Head and destructive journals coexist for one Drop".into(),
   892:     let journal = context.mutation_journal()?;
   895:         Drop::reconcile_destructive(&context.session, operation, journal.clone()).await?;
   905:             Some(journal.clone()),
   909:         drop.set_mutation_journal(journal.clone());
   919:         deletion.set_mutation_journal(journal);
  1049:         ShelfAction::Journal => {
  1304:     context.mutation_journal()?;
  1355:             "Head and destructive journals coexist for one Drop".into(),
  1362:         Drop::reconcile_destructive(&context.session, operation, context.mutation_journal()?)
  1382:             .then(|| context.mutation_journal())
  1399:     drop.set_mutation_journal(context.mutation_journal()?);
  1548:     /// mutation journal. Its service acknowledgement is its own completion
```

### checkpoint

```text
   886:     let checkpoints: Vec<_> = shelf
   888:         .and_then(|entry| entry.checkpoint.clone())
   903:             checkpoints.clone(),
   916:             checkpoints,
   961:     // witness deployment. This client has a local checkpoint but no configured
   963:     let witness = WitnessState::LocalCheckpoint {
  1370:     let checkpoints: Vec<_> = shelf
  1372:         .and_then(|entry| entry.checkpoint.clone())
  1379:         checkpoints,
  1389:     // The old checkpoint was enforced before `open_checked` traversed history;
```

## `crates/fubix-cli/src/render.rs`

### purge

```text
    10: //! * hide and purge are visibly different actions with different consequences;
```

### delete

```text
    11: //! * "delete from the service" is never rendered as "delete";
   325:         assert!(!text.contains("delete"));
```

### checkpoint

```text
   278:         if entry.freshness == fubix_proto::objects::CheckpointFreshness::Unanchored {
```

## `crates/fubix-proto/src/recovery.rs`

### batch

```text
   489:                 .chunks(4)
```

## `crates/fubix-proto/src/sigil.rs`

### freeze

```text
   233:     "Frozen",
```

## `crates/fubix-proto/src/ids.rs`

### journal

```text
   153:     /// A single-use request nonce, providing replay detection and idempotency.
   158:     /// A client-chosen stable operation identifier for journalled multi-step work.
```

## `crates/fubix-proto/src/witness.rs`

### checkpoint

```text
   437:         receipts: &[crate::objects::WitnessCheckpoint],
   708:     use crate::objects::WitnessCheckpoint;
   921:     fn receipt(signer: &SigningKey, generation: u64, manifest: Digest) -> WitnessCheckpoint {
   923:         log.append(&WitnessCheckpoint::leaf_bytes(generation, manifest));
   924:         WitnessCheckpoint {
```

### batch

```text
   269:     let mut cursor = proof.iter();
   273:         match cursor.next() {
   280:         let Some(sibling) = cursor.next() else {
   298:         let Some(sibling) = cursor.next() else {
   305:     cursor.next().is_none() && old_computed == old_root && new_computed == new_root
```

## `crates/fubix-proto/src/wire.rs`

### purge

```text
    17: //! POST /v10/object/purge
    74: /// Largest number of locators one purge request may name.
    75: pub const MAX_PURGE_TARGETS: usize = 256;
    76: /// Largest number of chunks one purge operation may register.
    77: pub const MAX_PURGE_BATCHES: u32 = 256;
    78: /// Largest complete target set one purge operation may register.
    79: pub const MAX_PURGE_TOTAL_TARGETS: u32 = 65_536;
    89:     /// Purge ciphertext from active storage.
    90:     pub const PURGE: &str = "/v10/object/purge";
   103:     Purge = 3,
   152:             Self::Purge => Rights::PURGE,
   173:             3 => Some(Self::Purge),
   194:             Self::Purge => "purge",
   399: /// The canonical body a purge or delete signature covers.
   401: /// A purge names other objects, so the signature must cover *which* objects, not
   405: pub fn purge_target_set_hash(targets: &[Locator]) -> Digest {
   412:     hash::tagged(labels::PURGE_TARGET_SET, &[&writer.into_vec()])
   415: /// Signed identity and full-set commitment shared by every purge chunk.
   417: pub struct PurgeManifest {
   428: impl Encode for PurgeManifest {
   439: impl Decode for PurgeManifest {
   447:         if total_targets > MAX_PURGE_TOTAL_TARGETS || batch_count > MAX_PURGE_BATCHES {
   448:             return Err(codec::CodecError::Invalid("purge manifest exceeds limits"));
   459: /// Canonical body covered by one purge-chunk request signature.
   460: pub fn purge_body(
   461:     manifest: &PurgeManifest,
   909: /// A request to purge ciphertext, or to delete an object outright.
   911: pub struct PurgeRequest {
   912:     /// The signed context, whose `operation` is [`Operation::Purge`] or [`Operation::Delete`].
   916:     /// A targeted purge commits to explicit child locators. Every child carries
   921:     pub manifest: PurgeManifest,
   928: impl Encode for PurgeRequest {
   944: impl Decode for PurgeRequest {
   950:             .array(MAX_PURGE_TARGETS)?
   952:         let manifest = PurgeManifest::decode(map.key(3)?)?;
   967: pub fn destructive_request_commitment(request: &PurgeRequest) -> Digest {
   971: /// Request-bound record of one exact purge/delete finalizer's terminal state.
   989:     pub manifest: PurgeManifest,
  1021:             .filter(|operation| matches!(operation, Operation::Purge | Operation::Delete))
  1028:         let manifest = PurgeManifest::decode(map.key(5)?)?;
  1385:     fn the_purge_body_covers_the_target_list() {
  1386:         let manifest = PurgeManifest {
  1392:         let a = purge_body(&manifest, 0, false, &[Locator::from_bytes([1; 32])]);
  1393:         let b = purge_body(
  1399:         let c = purge_body(
  1416:             purge_body(&manifest, 0, false, &[]),
  1417:             purge_body(&manifest, 0, true, &[])
  1430:         assert_eq!(Operation::Purge.required_rights(), Rights::PURGE);
  1503:         let purge = PurgeRequest {
  1504:             request: context(Operation::Purge, 3).sign(&key),
  1506:             manifest: PurgeManifest {
  1516:             PurgeRequest::from_canonical(&purge.to_canonical()).unwrap(),
  1517:             purge
  1542:                 manifest: purge.manifest,
  1543:                 request_commitment: destructive_request_commitment(&purge),
  1639:             endpoint::PURGE,
```

### delete

```text
    43: //! §16.3 and `R-ERROR-01`: missing, expired, deleted, and unauthorized must be
   105:     Delete = 4,
   153:             Self::Delete => Rights::DELETE,
   174:             4 => Some(Self::Delete),
   195:             Self::Delete => "delete",
   399: /// The canonical body a purge or delete signature covers.
   909: /// A request to purge ciphertext, or to delete an object outright.
   912:     /// The signed context, whose `operation` is [`Operation::Purge`] or [`Operation::Delete`].
   918:     /// belongs to the authorizing Head; Delete instead snapshots server inventory.
   924:     /// Whether a Delete operation may now remove its current Head anchor.
   971: /// Request-bound record of one exact purge/delete finalizer's terminal state.
   975: /// crash-surviving journal. For Delete, its commitment is also stored in the
   976: /// active store's locator tombstone through the original lifetime boundary. It
   997:     /// Canonical commitment stored in a Delete tombstone and local terminal anchor.
  1021:             .filter(|operation| matches!(operation, Operation::Purge | Operation::Delete))
  1174:     /// Missing, expired, deleted, or unauthorized — deliberately indistinguishable.
  1346:             Box::new(|c| c.operation = Operation::Delete),
  1431:         assert_eq!(Operation::Delete.required_rights(), Rights::DELETE);
  1452:         assert!(!authority.permits(Rights::DELETE, NOW));
  1538:                 operation: Operation::Delete,
  1587:         // missing from expired from deleted from unauthorized.
```

### journal

```text
   227:     /// Single-use nonce, providing replay detection and idempotency.
   459: /// Canonical body covered by one purge-chunk request signature.
   966: /// Commitment to every canonical field of one signed destructive request.
   975: /// crash-surviving journal. For Delete, its commitment is also stored in the
  1618:             QuotaRequest::from_canonical(&request.to_canonical()).unwrap(),
```

### batch

```text
    76: /// Largest number of chunks one purge operation may register.
    77: pub const MAX_PURGE_BATCHES: u32 = 256;
   415: /// Signed identity and full-set commitment shared by every purge chunk.
   422:     /// Number of targets across all chunks.
   424:     /// Number of bounded target chunks.
   425:     pub batch_count: u32,
   434:         map.key(4).uint(u64::from(self.batch_count));
   445:         let batch_count = map.key(4)?.u32()?;
   447:         if total_targets > MAX_PURGE_TOTAL_TARGETS || batch_count > MAX_PURGE_BATCHES {
   454:             batch_count,
   459: /// Canonical body covered by one purge-chunk request signature.
   462:     batch_index: u32,
   469:     map.key(2).uint(u64::from(batch_index));
   922:     /// Zero-based index of this bounded chunk.
   923:     pub batch_index: u32,
   938:         map.key(4).uint(u64::from(self.batch_index));
   953:         let batch_index = map.key(4)?.u32()?;
   960:             batch_index,
   988:     /// Complete multi-batch identity and target-set commitment.
  1390:             batch_count: 1,
  1510:                 batch_count: 1,
  1512:             batch_index: 0,
```

### freeze

```text
   122:     /// Install a controller-authorized snapshot and quarantine prior history.
```

## `crates/fubix-proto/src/rights.rs`

### purge

```text
    64:     PURGE = 9, "purge";
    98:             | Self::PURGE.0
```

### delete

```text
    65:     /// Delete the entire Drop from the active service.
    66:     DELETE = 10, "delete";
    78:     /// Deliberately excludes `DELEGATE`, `REVOKE`, `ROTATE`, and `DELETE`. An
    99:             | Self::DELETE.0,
   264:         assert!(!Rights::EDITOR.contains(Rights::DELETE));
   270:     fn an_editor_cannot_manage_grants_or_delete() {
   275:             Rights::DELETE,
```

## `crates/fubix-proto/src/capability.rs`

### purge

```text
   200:     /// Management authority over grants, rotation, expiry, visibility, and purge.
```

### journal

```text
   239:     /// Immutable trust anchor for Head authorization replay. A clean client
```

## `crates/fubix-proto/src/codec.rs`

### batch

```text
   642: /// Cursor over a definite-length map with strictly ascending integer keys.
   710: /// Cursor over a definite-length array.
```

## `crates/fubix-proto/src/labels.rs`

### purge

```text
   160: /// Commitment to the complete target set of a multi-part purge.
   161: pub const PURGE_TARGET_SET: &[u8] = b"fubix/purge-target-set-v10";
   164: /// Commitment to a durable terminal purge/delete receipt.
   212: /// Seals exact purge/delete crash-recovery journals at rest.
   285:         super::PURGE_TARGET_SET,
```

### delete

```text
   164: /// Commitment to a durable terminal purge/delete receipt.
   212: /// Seals exact purge/delete crash-recovery journals at rest.
```

### journal

```text
   208: /// Associated-data domain for encrypted local journal entries.
   209: pub const LOCAL_JOURNAL_AAD: &[u8] = b"fubix/local-journal-aad-v10";
   210: /// Encrypted exact-successor mutation journal records.
   212: /// Seals exact purge/delete crash-recovery journals at rest.
   308:         super::LOCAL_JOURNAL_AAD,
```

### checkpoint

```text
   168: /// Hash of a complete authenticated Head plaintext for local rollback checkpoints.
   169: pub const HEAD_CHECKPOINT: &[u8] = b"fubix/head-checkpoint-v10";
   289:         super::HEAD_CHECKPOINT,
```

## `crates/fubix-proto/src/objects/authorization.rs`

### journal

```text
   164: /// the authorization chain lets a clean client replay policy history without
```

### checkpoint

```text
   474:     /// revocation, scope, ancestry, epoch, and selection-lineage monotonicity.
   882: fn is_descendant_of(
   921:     if target.grant_id == revoker.grant_id || !is_descendant_of(old, target, revoker) {
   929:                 && !is_descendant_of(old, authority, target)
```

### freeze

```text
    80:     /// Quarantine prior lineage and install a recovery snapshot.
```

## `crates/fubix-proto/src/objects/catalog.rs`

### checkpoint

```text
   224:     /// This is the local checkpoint that makes server rollback detectable (§5.2.3):
   227:     pub checkpoint: Option<Checkpoint>,
   228:     /// Checkpoints recovered from mutable catalog records but not yet promoted
   230:     pub recovery_checkpoints: Vec<Checkpoint>,
   231:     /// What independently supports the trusted checkpoint's freshness.
   232:     pub freshness: CheckpointFreshness,
   235: /// Source of confidence in a Shelf checkpoint.
   237: pub enum CheckpointFreshness {
   248: impl CheckpointFreshness {
   260: impl Encode for CheckpointFreshness {
   266: impl Decode for CheckpointFreshness {
   273:             _ => Err(codec::CodecError::Invalid("unknown checkpoint freshness")),
   280: pub struct Checkpoint {
   295: impl Encode for Checkpoint {
   312: impl Decode for Checkpoint {
   392:         match &self.checkpoint {
   394:             Some(checkpoint) => checkpoint.encode(map.key(9)),
   397:             let mut checkpoints = map.key(10).array(self.recovery_checkpoints.len());
   398:             for checkpoint in &self.recovery_checkpoints {
   399:                 checkpoint.encode(checkpoints.item());
   401:             checkpoints.finish();
   427:         let checkpoint = map.key(9)?.option(Checkpoint::decode)?;
   428:         let recovery_checkpoints = map
   431:             .collect(Checkpoint::decode)?;
   432:         let freshness = CheckpointFreshness::decode(map.key(11)?)?;
   460:         let checkpoints_consistent = recovery_checkpoints.windows(2).all(|pair| {
   464:         if !authorities_canonical || !checkpoints_consistent || expiry > absolute_max_expiry {
   478:             checkpoint,
   479:             recovery_checkpoints,
   649:             checkpoint: None,
   650:             recovery_checkpoints: Vec::new(),
   651:             freshness: CheckpointFreshness::RollbackAnchored,
   837:         entry.checkpoint = Some(Checkpoint {
```

## `crates/fubix-proto/src/objects/grant.rs`

### journal

```text
   589: /// different rights bitmap, or replay a capability envelope under a new grant id.
  1793:         // Replaying the sealed envelope under a different rights claim must fail.
```

## `crates/fubix-proto/src/objects/head.rs`

### delete

```text
  1202:         assert!(head.authorises(crate::ids::ROOT_GRANT_ID, Rights::DELETE, now));
```

### checkpoint

```text
     5: //! expiry, and — when a witness is configured — the last consistency checkpoint.
    23: //! checkpoint. It does **not** let a clean client with no prior state distinguish
    27: //! local checkpoint, gossip, or an independent append-only witness — hence
    28: //! [`WitnessCheckpoint`], and hence the honest wording in the security-state panel.
   278:     /// ancestry anchor in every later manifest.
   390:     /// Digest used for predecessor CAS, cell binding, checkpoints, and witnesses.
   502: pub struct WitnessCheckpoint {
   517: impl WitnessCheckpoint {
   579: impl Encode for WitnessCheckpoint {
   600: impl Decode for WitnessCheckpoint {
   660:     pub witnesses: Vec<WitnessCheckpoint>,
   724:     /// A complete commitment for a trusted local rollback checkpoint.
   729:     pub fn checkpoint_digest(&self) -> Digest {
   730:         hash::tagged(labels::HEAD_CHECKPOINT, &[&self.to_canonical()])
   781:             .sort_unstable_by_key(|checkpoint| checkpoint.tree_head.witness.to_bytes());
   783:             .dedup_by_key(|checkpoint| checkpoint.tree_head.witness.to_bytes());
   857:                         .all(|checkpoint| checkpoint.manifest_generation < self.generation)
   865:                     && self.witnesses.iter().all(|checkpoint| {
   866:                         checkpoint.verifies_target(
   867:                             checkpoint.manifest_generation,
   869:                             checkpoint.tree_head.witness,
   956:             for checkpoint in &self.witnesses {
   957:                 checkpoint.encode(list.item());
  1009:             .collect(WitnessCheckpoint::decode)?;
  1232:     fn witness_checkpoints_verify_and_round_trip() {
  1238:         log.append(&WitnessCheckpoint::leaf_bytes(
  1242:         let checkpoint = WitnessCheckpoint {
  1250:         assert!(checkpoint.verify_for(
  1257:             WitnessCheckpoint::from_canonical(&checkpoint.to_canonical()).unwrap(),
  1258:             checkpoint
  1261:         let mut tampered = checkpoint.clone();
  1270:         witnessed.witnesses = vec![checkpoint];
```

### freeze

```text
    69:     /// replacement snapshot no parent edge into the quarantined graph.
    70:     Quarantined = 2,
    83:             2 => Ok(Self::Quarantined),
   159:                 PriorHistoryPolicy::Quarantined => {
```

## `crates/fubix-proto/src/objects/revision.rs`

### journal

```text
   127:     /// Opaque Drop scope, preventing cross-Drop replay of an attributed body.
```

### checkpoint

```text
    58: /// checkpoints cost `O(m0 + sum of patches + checkpoints)`. Checkpoints are
```

## `crates/fubix-proto/src/objects/mod.rs`

### journal

```text
    68:     Audience, VisibilityBody, VisibilityEvent, VisibilityTimeSource, replay as replay_visibility,
   465: /// authenticated, so a replay of an older generation cannot be presented as the
  2362:     /// A replayed older generation must not decrypt as the current one.
  2364:     fn a_replayed_generation_fails_authentication() {
```

### checkpoint

```text
    49:     CatalogAuthority, CatalogDescriptor, CatalogSlot, Checkpoint, CheckpointFreshness, SlotAddress,
    58:     EpochCutover, HeadManifest, HeadState, PriorHistoryPolicy, VisibilityMark, WitnessCheckpoint,
  1672:         .collect(WitnessCheckpoint::decode)?;
  2882:         log.append(&WitnessCheckpoint::leaf_bytes(
  2886:         let receipt = WitnessCheckpoint {
```

### freeze

```text
   694:     /// Controller snapshot that quarantines the prior semantic chain.
  1417:                 || cutover.prior_history != PriorHistoryPolicy::Quarantined
  1435:                 || cutover.prior_history != PriorHistoryPolicy::Quarantined
```

## `crates/fubix-proto/src/objects/document.rs`

### checkpoint

```text
   271: /// periodic checkpoints costs `O(m0 + sum of patches + checkpoints)`, which for
   349:     /// A rough size, for deciding when a checkpoint is cheaper than another patch.
```

## `crates/fubix-proto/src/objects/transition.rs`

### checkpoint

```text
    15: use super::Checkpoint;
    31: /// Maximum reconciled local/device checkpoints committed by one repair.
    32: pub const MAX_REPAIR_CHECKPOINTS: usize = 16;
    34: /// Checkpoint floor and exact quarantine interval committed by a repair.
    37:     /// Highest checkpoint retained by the repairing device.
    38:     pub local_checkpoint: Option<Checkpoint>,
    39:     /// Highest checkpoint supplied by each additional trusted device.
    40:     pub trusted_device_checkpoints: Vec<Checkpoint>,
    41:     /// Highest independently witnessed checkpoint.
    42:     pub witnessed_checkpoint: Option<Checkpoint>,
    51:     /// Semantic transition tip whose ancestry is quarantined.
    59:         self.local_checkpoint.is_some() && self.witnessed_checkpoint.is_some()
    64:         let checkpoint_count = usize::from(self.local_checkpoint.is_some())
    65:             .saturating_add(self.trusted_device_checkpoints.len())
    66:             .saturating_add(usize::from(self.witnessed_checkpoint.is_some()));
    68:             .local_checkpoint
    70:             .chain(self.trusted_device_checkpoints.iter())
    71:             .chain(self.witnessed_checkpoint.iter())
    72:             .all(|checkpoint| checkpoint.generation <= generation);
    73:         let anchored_shape = match (&self.local_checkpoint, &self.witnessed_checkpoint) {
    75:             (None, None) => self.trusted_device_checkpoints.is_empty(),
    83:             && checkpoint_count <= MAX_REPAIR_CHECKPOINTS
    84:             && self.trusted_device_checkpoints.windows(2).all(|pair| {
    96:         match &self.local_checkpoint {
    98:             Some(checkpoint) => checkpoint.encode(map.key(1)),
   100:         let mut checkpoints = map.key(2).array(self.trusted_device_checkpoints.len());
   101:         for checkpoint in &self.trusted_device_checkpoints {
   102:             checkpoint.encode(checkpoints.item());
   104:         checkpoints.finish();
   105:         match &self.witnessed_checkpoint {
   107:             Some(checkpoint) => checkpoint.encode(map.key(3)),
   121:         let local_checkpoint = map.key(1)?.option(Checkpoint::decode)?;
   122:         let trusted_device_checkpoints = map
   124:             .array(MAX_REPAIR_CHECKPOINTS)?
   125:             .collect(Checkpoint::decode)?;
   126:         let witnessed_checkpoint = map.key(3)?.option(Checkpoint::decode)?;
   134:             local_checkpoint,
   135:             trusted_device_checkpoints,
   136:             witnessed_checkpoint,
   274:     /// Present exactly for repair; records checkpoint reconciliation and the
   586:                 local_checkpoint: None,
   587:                 trusted_device_checkpoints: Vec::new(),
   588:                 witnessed_checkpoint: None,
```

### freeze

```text
    34: /// Checkpoint floor and exact quarantine interval committed by a repair.
    47:     /// First quarantined generation.
    48:     pub quarantine_start: u64,
    49:     /// Last quarantined generation.
    50:     pub quarantine_end: u64,
    51:     /// Semantic transition tip whose ancestry is quarantined.
    52:     pub quarantined_transition: TransitionRef,
    80:             && self.quarantine_start > 0
    81:             && self.quarantine_start <= self.quarantine_end
    82:             && self.quarantine_end == generation
   111:         map.key(6).uint(self.quarantine_start);
   112:         map.key(7).uint(self.quarantine_end);
   113:         self.quarantined_transition.encode(map.key(8));
   129:         let quarantine_start = map.key(6)?.uint()?;
   130:         let quarantine_end = map.key(7)?.uint()?;
   131:         let quarantined_transition = TransitionRef::decode(map.key(8)?)?;
   139:             quarantine_start,
   140:             quarantine_end,
   141:             quarantined_transition,
   196:     /// Replace the current tips with a controller snapshot and quarantine the
   275:     /// exact quarantined interval.
   306:                     || Some(evidence.quarantined_transition) != self.previous
   591:                 quarantine_start: 1,
   592:                 quarantine_end: 7,
   593:                 quarantined_transition: reference(5),
```

## `crates/fubix-proto/src/objects/visibility.rs`

### purge

```text
    21: //! * **Purge** — the server removes the ciphertext from active storage. Effective
```

### journal

```text
    11: //! restored, names the actor, and chains to the previous event. Replaying the
   135:     /// Opaque Drop scope, preventing cross-Drop event replay.
   482: /// Replays a chain of visibility events into a current-state map.
   487: pub fn replay(
   646:         assert_eq!(replay(std::slice::from_ref(&hide)).unwrap().len(), 1);
   647:         assert!(replay(&[hide.clone(), restore.clone()]).unwrap().is_empty());
   661:         replay(&[first.clone(), second.clone(), third.clone()]).unwrap();
   663:             replay(&[first, third]),
   677:     fn replay_records_the_audience_of_the_last_hide() {
   686:         let state = replay(&[first, second]).unwrap();
```

## `crates/fubix-proto/src/crypto/aead.rs`

### journal

```text
    14: //! races, journal rewrites, exports, and retries reconstructed after a crash.
   272:             // condition that broke protocol v2 journal and retry encryption.
```

## `crates/fubix-web/src/driver.rs`

### purge

```text
    45: /// Replace the encrypted pending purge/delete set.
```

### delete

```text
    45: /// Replace the encrypted pending purge/delete set.
```

### journal

```text
    47: /// Remove a destructive journal only after its terminal receipt is durable.
```

### batch

```text
    22: //! thousands of slots and issues them in batches — so the host performs a batch
   328:     fn a_batch_is_handed_out_together_and_answered_in_any_order() {
   342:             panic!("expected a batch");
```

## `crates/fubix-web/src/abi.rs`

### purge

```text
   371: /// Restores encrypted exact purge/delete journals after a browser crash.
```

### delete

```text
   371: /// Restores encrypted exact purge/delete journals after a browser crash.
```

### journal

```text
   347: /// Restores the encrypted exact-successor journal after a browser crash.
   371: /// Restores encrypted exact purge/delete journals after a browser crash.
```

### lock

```text
   308: /// Clears in-memory durable state before a fenced IndexedDB reload.
```

## `crates/fubix-web/src/engine.rs`

### purge

```text
    76:     /// The reconstructed content, absent when the history has been purged.
   265:     /// Restores crash-surviving exact purge/delete requests.
```

### delete

```text
   265:     /// Restores crash-surviving exact purge/delete requests.
   390:                 if operation.operation == fubix_proto::wire::Operation::Delete {
   550:                 if operation.operation == fubix_proto::wire::Operation::Delete {
   565:                 drop.delete().await?;
   570:                 drop.delete().await?;
  1647:     fn browser_delete_anchors_terminal_receipt_before_retiring_its_journal() {
  1678:                 fubix_proto::wire::Operation::Delete,
  1690:             operation: fubix_proto::wire::Operation::Delete,
```

### journal

```text
    24:     ClientError, Drop, MutationJournal, PendingDestructiveOperation, PendingMutation, RevisionView,
    82:     /// Exact Shelf state already committed by a recovery journal. This is not
   276:     fn mutation_journal(&self) -> Result<Arc<dyn MutationJournal>, ClientError> {
   277:         Ok(self.browser_mutation_journal()?)
   280:     fn browser_mutation_journal(&self) -> Result<Arc<BrowserMutationJournal>, ClientError> {
   286:         Ok(Arc::new(BrowserMutationJournal {
   323:         let journal = self.mutation_journal()?;
   326:                 Drop::create_journaled(&session, secrets, persona, &document, options, journal)
   370:                 "Head and destructive journals coexist for one Drop".into(),
   373:         let journal = (!pending.is_empty() || !destructive.is_empty())
   374:             .then(|| self.browser_mutation_journal())
   379:                 let recovery = Arc::clone(journal.as_ref().ok_or_else(|| {
   381:                         "destructive operation has no durability journal".into(),
   387:                     recovery as Arc<dyn MutationJournal>,
   394:             let mutation_journal = journal
   396:                 .map(|journal| Arc::clone(journal) as Arc<dyn MutationJournal>);
   403:                 mutation_journal,
   407:             if let Some(journal) = journal {
   409:                     journal
   443:         let journal = self.mutation_journal()?;
   452:                 Some(Arc::clone(&journal)),
   455:             drop.set_mutation_journal(journal);
   485:         let journal = self.mutation_journal()?;
   494:                 Some(Arc::clone(&journal)),
   497:             drop.set_mutation_journal(journal);
   542:                 "Head and destructive journals coexist for one Drop".into(),
   545:         let journal = self.browser_mutation_journal()?;
   549:                 Drop::reconcile_destructive(&session, operation, journal.clone()).await?;
   561:                     Some(journal.clone()),
   564:                 drop.set_mutation_journal(journal.clone());
   569:                 drop.set_mutation_journal(journal.clone());
   572:             journal.remove(scope).await?;
   823: struct BrowserMutationJournal {
   833: /// trip.  Browser operations own independent journal handles, so the gate must
   855: impl MutationJournal for BrowserMutationJournal {
  1035: impl BrowserMutationJournal {
  1360:         let journal = BrowserMutationJournal {
  1396:         let mut prepare = journal.prepare(&mutation);
  1401:         let mut concurrent = journal.prepare(&mutation);
  1416:         let mut accepted = journal.accept_expected_successor(&mutation);
  1440:             journal
  1453:     /// journal state.  A durable Shelf acknowledgement may advance the Shelf,
  1465:         let journal = BrowserMutationJournal {
  1500:         let mut failed_prepare = journal.prepare(&mutation);
  1521:         let mut prepare = journal.prepare(&mutation);
  1535:         let mut failed_anchor = journal.accept_expected_successor(&mutation);
  1543:             journal
  1562:             journal
  1574:         let mut failed_clear = journal.accept_expected_successor(&mutation);
  1592:             journal
  1618:         let mut accepted = journal.accept_expected_successor(&mutation);
  1640:     /// request journal is retired. A failed retirement leaves the journal
  1641:     /// replayable without losing the terminal rollback anchor.
  1647:     fn browser_delete_anchors_terminal_receipt_before_retiring_its_journal() {
  1652:         let journal = BrowserMutationJournal {
  1694:             canonical_requests: prepared.canonical_requests(),
  1701:         let mut prepare = journal.prepare_destructive(&operation);
  1718:             journal.terminal_destructive(&operation, &operation.expected_receipt);
  1726:             journal
  1741:             journal
  1751:                 "injected destructive-journal retirement failure".into(),
  1764:         let mut terminal = journal.terminal_destructive(&operation, &operation.expected_receipt);
```

### checkpoint

```text
    74:     /// Signed aggregate manifest digest for rollback checkpointing.
    80:     /// Opaque authorization-lineage proof for advancing a retained checkpoint.
   336:         let checkpoints: Vec<_> = self
   339:             .and_then(|entry| entry.checkpoint.clone())
   401:                 checkpoints,
   424:         let checkpoints: Vec<_> = self
   427:             .and_then(|entry| entry.checkpoint.clone())
   450:                 checkpoints,
   466:         let checkpoints: Vec<_> = self
   469:             .and_then(|entry| entry.checkpoint.clone())
   492:                 checkpoints,
   508:         let checkpoints: Vec<_> = self
   511:             .and_then(|entry| entry.checkpoint.clone())
   559:                     checkpoints,
   568:                     Drop::open_for_deletion(&session, capability, persona, checkpoints).await?;
   728:                 .and_then(|entry| entry.checkpoint.clone())
   729:                 .map_or(WitnessState::None, |checkpoint| {
   730:                     WitnessState::LocalCheckpoint {
   731:                         generation: checkpoint.generation,
   732:                         observed_at: checkpoint.observed_at,
  1298:     use fubix_proto::objects::{AttributionMode, Checkpoint, PayloadKind, Revision, RevisionBody};
  1375:         let successor = Checkpoint {
  1446:                 .checkpoint
  1480:         let successor = Checkpoint {
  1598:                 .checkpoint
  1667:         let predecessor = Checkpoint {
```

### freeze

```text
    24:     ClientError, Drop, MutationJournal, PendingDestructiveOperation, PendingMutation, RevisionView,
    95:     pending_destructive: Arc<Mutex<Vec<PendingDestructiveOperation>>>,
   827:     pending_destructive: Arc<Mutex<Vec<PendingDestructiveOperation>>>,
   870:                     "a destructive operation is pending for this Drop".into(),
   915:         operation: &'a PendingDestructiveOperation,
   940:                         "another destructive operation is already pending for this Drop".into(),
   969:         operation: &'a PendingDestructiveOperation,
  1688:         let operation = PendingDestructiveOperation {
```

## `crates/fubix-web/src/lib.rs`

### journal

```text
    18: //!               capability parsing, the revision DAG, visibility replay,
```

## `crates/fubix-server/tests/service.rs`

### purge

```text
    27:     Admission, CasRequest, CreateRequest, FetchRequest, Operation, PurgeManifest, PurgeRequest,
    29:     SignedRequest, body_hash, endpoint, purge_target_set_hash,
   257: fn manifest(targets: &[Locator]) -> PurgeManifest {
   258:     PurgeManifest {
   260:         target_set_hash: purge_target_set_hash(targets),
   520:     let delete_body = fubix_proto::wire::purge_body(&delete_manifest, 0, true, &[]);
   521:     let purge = PurgeRequest {
   543:     let (_, response) = call(&state, endpoint::PURGE, &purge).await;
   665:             endpoint::PURGE,
   666:             fubix_server::api::frame_request(&PurgeRequest {
   673:                     &fubix_proto::wire::purge_body(&delete_manifest, 0, true, &[]),
```

### delete

```text
   269: async fn a_drop_can_be_created_read_updated_and_deleted() {
   518:     // And it deletes, after which it is simply unavailable.
   519:     let delete_manifest = manifest(&[]);
   520:     let delete_body = fubix_proto::wire::purge_body(&delete_manifest, 0, true, &[]);
   524:             operation: Operation::Delete,
   528:             body_hash: body_hash(&delete_body),
   539:         manifest: delete_manifest,
   614:     let delete_manifest = manifest(&[]);
   662:         // A delete of a live object by a key it does not know.
   664:             "delete-unauthorized",
   668:                     Operation::Delete,
   673:                     &fubix_proto::wire::purge_body(&delete_manifest, 0, true, &[]),
   678:                 manifest: delete_manifest,
```

### batch

```text
   262:         batch_count: u32::from(!targets.is_empty()),
   540:         batch_index: 0,
   679:                 batch_index: 0,
```

## `crates/fubix-server/src/config.rs`

### delete

```text
   177:     /// §16.3 requires that missing, expired, deleted, and unauthorized be
```

### batch

```text
    95:     pub max_batch: usize,
   111:             max_batch: fubix_store::DEFAULT_MAX_BATCH,
   125:         config.max_batch = self.max_batch;
```

## `crates/fubix-server/src/admission.rs`

### journal

```text
    27: //!   and replaying across thousands of creations — the obvious attack on a
```

## `crates/fubix-server/src/main.rs`

### delete

```text
    76:             println!("tombstones         {}", report.tombstones);
```

## `crates/fubix-server/src/collector.rs`

### purge

```text
    44:                 purge_batches = report.purge_batches_reclaimed,
```

### delete

```text
    42:                 tombstones = report.tombstones_released,
```

### batch

```text
    44:                 purge_batches = report.purge_batches_reclaimed,
```

## `crates/fubix-server/src/api.rs`

### purge

```text
    15:     self, CasRequest, CreateRequest, FetchRequest, Operation, PurgeRequest, QuotaRequest,
    18: use fubix_store::{CasCommand, CreateCommand, PurgeCommand};
    36:         .route(endpoint::PURGE, post(purge))
   258: async fn purge(State(state): State<AppState>, body: Bytes) -> Response {
   260:     let Some(request) = parse::<PurgeRequest>(&body) else {
   267:         Operation::Purge | Operation::Delete
   272:     let command = PurgeCommand {
   281:     let answer = match state.store().purge(command).await {
   284:             tracing::error!(error = %error, "purge failed");
```

### delete

```text
    79: /// deleted, and unauthorized. Those four paths differ in how much work they do —
   267:         Operation::Purge | Operation::Delete
```

### batch

```text
   278:         batch_index: request.batch_index,
```

## `crates/fubix-server/src/lib.rs`

### delete

```text
    29: //! fixed class and held to a latency floor. Missing, expired, deleted, and
```
