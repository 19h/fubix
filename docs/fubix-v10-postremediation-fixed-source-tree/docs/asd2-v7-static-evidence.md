# Protocol-v7 Static Evidence Annex

## Input and extraction

- Archive: `asd2(1).zip`
- Archive SHA-256: `18882ae2db47d2ea0feef29e0265f1c064cf542ada787198600225fafc1b56c7`
- Extracted repository root: `/mnt/data/fubix-v7-src`
- ZIP entries: 723
- Duplicate names: `[]`
- Unsafe paths: `[]`
- Symlink entries: `[]`
- CRC failure: `None`
- Files under repository root: 505
- Static Rust test attributes: 474

## Command summary

| Check | Exit |
|---|---:|
| `archive_sha256` | 0 |
| `python_version` | 0 |
| `rustc_version` | 127 |
| `cargo_version` | 127 |
| `py_compile:docs/fubix-nonce-reuse-probe.py` | 0 |
| `py_compile:docs/fubix-v3-head-splice-model.py` | 0 |
| `py_compile:docs/fubix-v4-epoch-visibility-model.py` | 0 |
| `py_compile:docs/fubix-v4-nonce-confusion-model.py` | 0 |
| `py_compile:docs/fubix-v4-state-model.py` | 0 |
| `py_compile:docs/fubix-v5-authority-divergence-model.py` | 0 |
| `py_compile:docs/fubix-v5-history-pruning-model.py` | 0 |
| `py_compile:docs/fubix-v5-liveness-model.py` | 0 |
| `py_compile:docs/fubix-v5-release-quorum-toctou-model.py` | 0 |
| `py_compile:docs/fubix-v6-grant-evidence-model.py` | 0 |
| `py_compile:docs/fubix-v6-resource-deletion-model.py` | 0 |
| `py_compile:docs/fubix-v6-transition-semantic-mismatch-model.py` | 0 |
| `py_compile:formal/fubix-v5-executable-model.py` | 0 |
| `py_compile:formal/fubix-v6-executable-model.py` | 0 |
| `py_compile:formal/fubix-v7-executable-model.py` | 0 |
| `py_compile:scripts/test-release-verification.py` | 0 |
| `py_compile:scripts/verify-release.py` | 0 |
| `py_compile:scripts/verify-trusted-release.py` | 0 |
| `py_compile:scripts/write-release-manifest.py` | 0 |
| `node_check:mockup/_ds/phosphor-design-system-fb6aa4cd-3d01-4b74-821e-5d5151571665/_ds_bundle.js` | 0 |
| `node_check:mockup/ds-base.js` | 0 |
| `node_check:mockup/support.js` | 0 |
| `node_check:web/app.js` | 0 |
| `bash_n:scripts/build-web.sh` | 0 |
| `bash_n:scripts/reproducible-build.sh` | 0 |
| `bash_n:scripts/sign-release.sh` | 0 |
| `bash_n:scripts/stage-release.sh` | 0 |
| `bash_n:scripts/verify-tla-model.sh` | 0 |
| `execute:docs/fubix-v3-head-splice-model.py` | 0 |
| `execute:docs/fubix-v4-epoch-visibility-model.py` | 0 |
| `execute:docs/fubix-v4-nonce-confusion-model.py` | 0 |
| `execute:docs/fubix-v4-state-model.py` | 0 |
| `execute:docs/fubix-v5-authority-divergence-model.py` | 0 |
| `execute:docs/fubix-v5-history-pruning-model.py` | 0 |
| `execute:docs/fubix-v5-liveness-model.py` | 0 |
| `execute:docs/fubix-v5-release-quorum-toctou-model.py` | 0 |
| `execute:docs/fubix-v6-grant-evidence-model.py` | 0 |
| `execute:docs/fubix-v6-resource-deletion-model.py` | 0 |
| `execute:docs/fubix-v6-transition-semantic-mismatch-model.py` | 0 |
| `execute:formal/fubix-v5-executable-model.py` | 0 |
| `execute:formal/fubix-v6-executable-model.py` | 0 |
| `execute:formal/fubix-v7-executable-model.py` | 0 |
| `execute:scripts/verify-release.py` | 1 |
| `execute:scripts/verify-trusted-release.py` | 1 |

Complete command output: `fubix-v7-verification-command-output.txt`.

## Targeted source excerpts

These excerpts are mechanically extracted and are evidence, not a substitute for the accompanying control-flow analysis.

### repair and quarantine

Matches before overlap reduction: 44.

#### `crates/fubix-proto/src/wire.rs:122`

```text
   119:     HeadWitness = 11,
   120:     /// Replace a catalog slot at an expected generation.
   121:     CatalogCas = 12,
   122:     /// Install a controller-authorized snapshot and quarantine prior history.
   123:     HeadRepair = 13,
   124: }
   125: 
   126: impl Operation {
   127:     /// Whether this operation is a generation-bound mutable-cell transition.
```

#### `crates/fubix-proto/src/wire.rs:139`

```text
   136:                 | Self::HeadDelegate
   137:                 | Self::HeadRevoke
   138:                 | Self::HeadWitness
   139:                 | Self::HeadRepair
   140:                 | Self::CatalogCas
   141:         )
   142:     }
   143: 
   144:     /// The rights this operation requires.
```

#### `crates/fubix-proto/src/wire.rs:157`

```text
   154:             Self::HeadRotate => Rights::ROTATE,
   155:             Self::HeadDelegate => Rights::DELEGATE,
   156:             Self::HeadRevoke => Rights::REVOKE,
   157:             Self::HeadWitness | Self::HeadRepair => Rights::CONTROLLER,
   158:             Self::CatalogCas => Rights::APPEND,
   159:         }
   160:     }
   161: 
   162:     const fn code(self) -> u64 {
```

#### `crates/fubix-proto/src/wire.rs:180`

```text
   177:             10 => Some(Self::HeadRevoke),
   178:             11 => Some(Self::HeadWitness),
   179:             12 => Some(Self::CatalogCas),
   180:             13 => Some(Self::HeadRepair),
   181:             _ => None,
   182:         }
   183:     }
   184: 
   185:     /// A short name for diagnostics. Never combined with a locator in a log line.
```

#### `crates/fubix-proto/src/wire.rs:200`

```text
   197:             Self::HeadRevoke => "head-revoke",
   198:             Self::HeadWitness => "head-witness",
   199:             Self::CatalogCas => "catalog-cas",
   200:             Self::HeadRepair => "head-repair",
   201:         }
   202:     }
   203: }
   204: 
   205: impl fmt::Display for Operation {
```

#### `crates/fubix-client/src/drop.rs:171`

```text
   168: ///
   169: /// Its restricted interface prevents a caller from accidentally treating
   170: /// unverified history as an ordinary opened Drop. The only state-changing path
   171: /// is a quarantining repair, which returns a normal fully usable [`Drop`].
   172: #[derive(Debug)]
   173: pub struct RepairDrop<'a> {
   174:     drop: Drop<'a>,
   175: }
   176: 
```

#### `crates/fubix-client/src/drop.rs:178`

```text
   175: }
   176: 
   177: impl<'a> RepairDrop<'a> {
   178:     /// The authenticated Head whose selected history will be quarantined.
   179:     pub const fn head(&self) -> &HeadState {
   180:         &self.drop.head
   181:     }
   182: 
   183:     /// Writes a controller-authorized snapshot without following the damaged
```

#### `crates/fubix-client/src/drop.rs:791`

```text
   788:     }
   789: 
   790:     /// Replaces the selected revision history with a controller-authorized
   791:     /// snapshot and quarantines the exact prior transition chain.
   792:     ///
   793:     /// Repair is deliberately explicit and does not claim that the prior
   794:     /// ciphertext was valid. Readers stop semantic-chain verification at the
   795:     /// repair certificate, while the certificate retains the quarantined tip
   796:     /// for audit and purge accounting.
```

#### `crates/fubix-client/src/drop.rs:819`

```text
   816:             parent_manifest: self.head_manifest()?,
   817:             parent_generation: self.head.generation,
   818:             new_epoch: self.head.key_epoch,
   819:             prior_history: PriorHistoryPolicy::Quarantined,
   820:         };
   821:         let next = self.head.advance(|state| {
   822:             state.heads = vec![snapshot];
   823:             state.visibility_tip = None;
   824:             state.cutover = Some(cutover);
```

#### `crates/fubix-client/src/drop.rs:826`

```text
   823:             state.visibility_tip = None;
   824:             state.cutover = Some(cutover);
   825:         });
   826:         self.commit(Operation::HeadRepair, next).await?;
   827:         self.revisions.retain(|digest, _| *digest == snapshot);
   828:         self.child_evidence.retain(|digest, _| *digest == snapshot);
   829:         self.events.clear();
   830:         self.visibility.clear();
   831:         Ok(snapshot)
```

#### `crates/fubix-client/src/drop.rs:1412`

```text
  1409:                 | Operation::HeadMerge
  1410:                 | Operation::HeadVisibility
  1411:                 | Operation::HeadRotate
  1412:                 | Operation::HeadRepair
  1413:         ) {
  1414:             let reference = self.write_transition(operation, &next).await?;
  1415:             next.transition = Some(reference);
  1416:             written_transition = Some(reference.locator);
  1417:         }
```

#### `crates/fubix-client/src/drop.rs:1428`

```text
  1425:             Operation::HeadRotate => HeadChange::EpochCutover,
  1426:             Operation::HeadDelegate | Operation::HeadRevoke => HeadChange::Grants,
  1427:             Operation::HeadWitness => HeadChange::Witness,
  1428:             Operation::HeadRepair => HeadChange::Repair,
  1429:             _ => {
  1430:                 return Err(ClientError::Verification(
  1431:                     "operation is not a Head transition".into(),
  1432:                 ));
  1433:             }
```

#### `crates/fubix-client/src/drop.rs:1500`

```text
  1497:                 .iter()
  1498:                 .find(|digest| self.head.heads.binary_search(digest).is_err())
  1499:                 .copied(),
  1500:             Operation::HeadMerge | Operation::HeadRotate | Operation::HeadRepair => {
  1501:                 next.heads.first().copied()
  1502:             }
  1503:             _ => None,
  1504:         }
  1505:         .ok_or_else(|| ClientError::Verification("Head transition has no exact child".into()))?;
```

#### `crates/fubix-client/src/drop.rs:1520`

```text
  1517:             Operation::HeadMerge => TransitionKind::Merge,
  1518:             Operation::HeadRotate => TransitionKind::Rotate,
  1519:             Operation::HeadVisibility => TransitionKind::Visibility,
  1520:             Operation::HeadRepair => TransitionKind::Repair,
  1521:             _ => {
  1522:                 return Err(ClientError::Verification(
  1523:                     "operation has no semantic transition certificate".into(),
  1524:                 ));
  1525:             }
```

#### `crates/fubix-client/src/drop.rs:1662`

```text
  1659:                 let floor = cutover.as_ref().ok_or(ClientError::Tampered)?;
  1660:                 let parents_match = match floor.prior_history {
  1661:                     PriorHistoryPolicy::RootOnly => revision.body.parents == floor.previous_heads,
  1662:                     PriorHistoryPolicy::Quarantined => revision.body.parents.is_empty(),
  1663:                 };
  1664:                 if revision.body.payload_kind != PayloadKind::Snapshot
  1665:                     || revision.body.key_epoch != floor.new_epoch
  1666:                     || !parents_match
  1667:                     || revision.body.parent_manifest != floor.parent_manifest
```

#### `crates/fubix-store/src/engine.rs:1381`

```text
  1378:         Operation::HeadRotate => fubix_proto::objects::HeadChange::EpochCutover,
  1379:         Operation::HeadDelegate | Operation::HeadRevoke => fubix_proto::objects::HeadChange::Grants,
  1380:         Operation::HeadWitness => fubix_proto::objects::HeadChange::Witness,
  1381:         Operation::HeadRepair => fubix_proto::objects::HeadChange::Repair,
  1382:         _ => return false,
  1383:     };
  1384:     let witness_anchor_valid = if expected_change == fubix_proto::objects::HeadChange::Witness {
  1385:         new_manifest.witness_anchor == Some(old_manifest.commitment())
  1386:     } else {
```

#### `crates/fubix-store/src/engine.rs:1395`

```text
  1392:             | Operation::HeadMerge
  1393:             | Operation::HeadVisibility
  1394:             | Operation::HeadRotate
  1395:             | Operation::HeadRepair
  1396:     );
  1397:     let certificate_valid = if semantic_operation {
  1398:         certificate.is_some_and(|certificate| {
  1399:             let kind_matches = match operation {
  1400:                 Operation::HeadEdit => matches!(
```

#### `crates/fubix-store/src/engine.rs:1409`

```text
  1406:                 Operation::HeadMerge => certificate.kind == TransitionKind::Merge,
  1407:                 Operation::HeadVisibility => certificate.kind == TransitionKind::Visibility,
  1408:                 Operation::HeadRotate => certificate.kind == TransitionKind::Rotate,
  1409:                 Operation::HeadRepair => certificate.kind == TransitionKind::Repair,
  1410:                 _ => false,
  1411:             };
  1412:             kind_matches
  1413:                 && certificate.validate().is_ok()
  1414:                 && certificate.version == new_manifest.version
```

#### `crates/fubix-store/src/engine.rs:1530`

```text
  1527:                 && expiry_same
  1528:                 && authorities.is_none()
  1529:         }
  1530:         Operation::HeadRepair => {
  1531:             !selection_same
  1532:                 && after.selected_heads.len() == 1
  1533:                 && !visibility_same
  1534:                 && after.visibility_tip.is_none()
  1535:                 && grants_same
```

#### `crates/fubix-store/src/engine.rs:2476`

```text
  2473:                 | Operation::HeadMerge
  2474:                 | Operation::HeadVisibility
  2475:                 | Operation::HeadRotate
  2476:                 | Operation::HeadRepair
  2477:         );
  2478:     let mut transition_permit = if semantic {
  2479:         let Some(reference) = next_sealed
  2480:             .header
  2481:             .head_manifest
```

#### `crates/fubix-store/src/engine.rs:2614`

```text
  2611:     if let Some((nonce, permit)) = &mut semantic_child_permit {
  2612:         if permit.history_reserved {
  2613:             record.pending_history_objects = record.pending_history_objects.saturating_sub(1);
  2614:             record.history_objects = if context.operation == Operation::HeadRepair {
  2615:                 1
  2616:             } else {
  2617:                 record.history_objects.saturating_add(1)
  2618:             };
  2619:             permit.history_reserved = false;
```

#### `formal/fubix-v7-executable-model.py:330`

```text
   327:         "repair", "repair", repair, repair, "repair-transition", controller=True, now=4
   328:     )
   329:     assert store.repair_floor == "snapshot" and store.committed_history == 1
   330:     print("repair: controller snapshot quarantines prior history and resets the verification floor")
   331: 
   332:     abandoned = Store()
   333:     for index in range(MAX_PENDING):
   334:         assert abandoned.authorize(
   335:             Semantic("revision", f"pending-{index}", ("r0",)),
```

#### `crates/fubix-client/tests/protocol.rs:743`

```text
   740: }
   741: 
   742: /// A controller repair creates a new verification floor, clears visibility and
   743: /// rotation state inherited from the quarantined chain, and remains unavailable
   744: /// to a read-only holder.
   745: #[tokio::test]
   746: async fn controller_repair_quarantines_prior_history() {
   747:     let harness = harness();
   748:     let (_, secrets, persona) = owner_identity();
```

#### `crates/fubix-client/tests/protocol.rs:784`

```text
   781:     assert!(owner.head().visibility_tip.is_none());
   782:     assert_eq!(
   783:         owner.head().cutover.as_ref().unwrap().prior_history,
   784:         PriorHistoryPolicy::Quarantined
   785:     );
   786:     assert_eq!(owner.history().len(), 1);
   787:     assert_eq!(owner.document().unwrap(), document("repaired"));
   788: 
   789:     let reopened = Drop::open(
```

#### `crates/fubix-client/tests/protocol.rs:800`

```text
   797:     assert!(reopened.head().visibility_tip.is_none());
   798:     assert_eq!(
   799:         reopened.head().cutover.as_ref().unwrap().prior_history,
   800:         PriorHistoryPolicy::Quarantined
   801:     );
   802:     assert_eq!(reopened.history().len(), 1);
   803:     assert_eq!(reopened.document().unwrap(), document("repaired"));
   804: }
   805: 
```

#### `crates/fubix-proto/src/objects/mod.rs:624`

```text
   621:     Grants,
   622:     /// Witness receipt.
   623:     Witness,
   624:     /// Controller snapshot that quarantines the prior semantic chain.
   625:     Repair,
   626: }
   627: 
   628: impl HeadChange {
   629:     /// Stable wire code used by the signed transition manifest.
```

#### `crates/fubix-proto/src/objects/mod.rs:1309`

```text
  1306:                 || cutover.parent_manifest != previous_manifest.commitment()
  1307:                 || cutover.parent_generation != previous.generation
  1308:                 || cutover.new_epoch != previous.key_epoch
  1309:                 || cutover.prior_history != PriorHistoryPolicy::Quarantined
  1310:                 || next.visibility_tip.is_some()
  1311:         })
  1312:     {
  1313:         return Err(codec::CodecError::Invalid("invalid repair cutover transition").into());
  1314:     }
```

#### `crates/fubix-proto/src/objects/head.rs:68`

```text
    65:     /// Only a holder of the full Drop root follows links before the floor.
    66:     RootOnly = 1,
    67:     /// A controller repair records the prior tips but deliberately gives the
    68:     /// replacement snapshot no parent edge into the quarantined graph.
    69:     Quarantined = 2,
    70: }
    71: 
    72: impl Encode for PriorHistoryPolicy {
    73:     fn encode(&self, writer: &mut Writer) {
```

#### `crates/fubix-proto/src/objects/head.rs:82`

```text
    79:     fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
    80:         match reader.uint()? {
    81:             1 => Ok(Self::RootOnly),
    82:             2 => Ok(Self::Quarantined),
    83:             _ => Err(codec::CodecError::Invalid("unknown prior-history policy")),
    84:         }
    85:     }
    86: }
    87: 
```

#### `crates/fubix-proto/src/objects/head.rs:158`

```text
   155:             && self.new_epoch <= MAX_CONTENT_EPOCH
   156:             && match self.prior_history {
   157:                 PriorHistoryPolicy::RootOnly => self.new_epoch > 0,
   158:                 PriorHistoryPolicy::Quarantined => {
   159:                     self.visibility_floor.is_none() && self.visibility_snapshot.is_empty()
   160:                 }
   161:             }
   162:     }
   163: }
```

#### `crates/fubix-proto/src/objects/transition.rs:76`

```text
    73:     Rotate = 5,
    74:     /// Advance the visibility chain by its exact next event.
    75:     Visibility = 6,
    76:     /// Replace the current tips with a controller snapshot and quarantine the
    77:     /// exact prior transition chain.
    78:     Repair = 7,
    79: }
    80: 
    81: impl TransitionKind {
```

#### `docs/PROTOCOL-v7.md:60`

```text
    57: 
    58: ## 3. Controller repair
    59: 
    60: `HeadRepair` is a distinct `CONTROLLER` operation. It publishes a parentless
    61: full snapshot under the current epoch, selects only that snapshot, clears the
    62: visibility tip, and replaces any rotation cutover with a `Quarantined` floor.
    63: The repair certificate retains the prior tips and transition reference, but
    64: readers stop semantic-chain verification at the repair boundary.
    65: 
```

#### `docs/PROTOCOL-v7.md:67`

```text
    64: readers stop semantic-chain verification at the repair boundary.
    65: 
    66: Repair is visible in the signed Head manifest and cannot be exercised by an
    67: Editor or Reader. It is recovery/compaction, not proof that quarantined history
    68: was valid and not remote erasure of the prior ciphertext.
    69: 
    70: `Drop::open_for_repair` authenticates the current Head, complete public Grant
    71: evidence, and controller authority without traversing the selected history. It
    72: returns a restricted handle exposing only that Head and a consuming repair
```

#### `docs/IMPLEMENTATION.md:15`

```text
    12: | Public and private child semantics cannot disagree | Revision and Visibility topology exists once, in the authenticated public `ChildSemantic` envelope. Dedicated seal/open paths reconstruct the private object from that envelope. The semantic digest and complete sealed-object digest are separately bound by the transition. | semantic-envelope mismatch unit test; transition relation suite; end-to-end reopen tests |
    13: | Semantic Head pointers name exact durable children | A semantic CAS consumes one persisted semantic-child permit and one persisted `HeadTransition` permit. Except for controller-only repair, the public child's parents/predecessor must exactly equal the Head tips observed when its permit was issued. The certificate binds before/after tips, visibility relation, predecessor manifest/generation, Grant, epoch, public semantic digest, and complete sealed-object digest. | transition relation, impossible-parent, arbitrary-pointer, exact-child, stale-state, and rollback tests |
    14: | One semantic child cannot fund certificate spam | A transactional reservation permits only one active transition nonce per semantic child. It is removed on successful CAS, cancellation, expiry, or whole-Drop deletion. | `one_semantic_child_has_only_one_active_transition_reservation` |
    15: | A controller can recover without endorsing corrupt history | `Drop::open_for_repair` authenticates the Head, ACL, and controller authority without traversing selected history and exposes only the Head plus a consuming repair operation. `HeadRepair` then installs a parentless snapshot, resets visibility, replaces rotation state with an explicit quarantined floor, and stops subsequent verification at that certificate. | damaged-history repair/reopen; repair after visibility plus rotation; read-only rejection |
    16: | Every reachable tip set remains escapable | `MAX_PARENTS == MAX_HEADS == 32`; merge and rotation require every current tip as a parent. | exact 32-tip merge and rotation tests |
    17: | History and child storage are resource-bounded | Pending permits expire after 10 minutes. Committed and pending history are separate. Drop, Grant, byte, object, and pending-permit ceilings are enforced before persistence. Delegates cannot consume controller reserves. A refused target write is cancelled immediately; after a crash, an expired cross-shard create remains in a durable outbox/inventory state until its target has an anchor-specific fence, even when another Drop occupies the locator. | quota/reserve unit tests; crash-safe and foreign-collision permit collection; large-history integration test; executable/TLA+ models |
    18: | Delegation proves the Invitation holder accepted | Each Grant embeds the complete signed Invitation. The offer is signed by the current Grant API key. Separately domain-separated acceptance proofs come from the Invitation API key and a fresh pairwise Drop-scoped API key; Audit additionally requires a Persona signature. Issue/accept times cannot be future-dated, Invitation lifetime is bounded, and installation requires the Invitation to remain live. | signature-role tamper, future-time, lifetime, expired-install, and Grant-chain tests |
    19: | Invitations are one-use and non-global API identities | Pairwise authority is derived after scope/offer discovery. A globally sharded Invitation claim accepts exact retry but rejects a different Drop or Grant until expiry. Invitation notes are explicitly public. | `an_invitation_cannot_be_reused_across_drops`; executable v7 model |
    20: | Every attribution mode is operational and honestly bounded | API authorization is mode-neutral. Audit signs content with a Persona; Group Content Ambiguous uses a forgeable read-key-holder tag; Content Unattributed carries no content attestation. The service still sees the scoped Grant/API publisher in all modes. | delegated edit/reopen test over all three modes; mode-confusion and UI tests |
```

#### `docs/fubix-v2-security-review.md:474`

```text
   471: 
   472: For visibility events, `Attestation::GroupTag(_)` is accepted without checking a keyed tag. The non-audit event creation path uses `VisibilityEvent::unattributed`, so group-ambiguous visibility does not even consistently produce the advertised group authentication.
   473: 
   474: **Required fix:** Verify the attestation mode and signature/MAC before accepting an object into the revision DAG or visibility log. Invalid audit-mode objects must block or enter a quarantined tampered state. Implement a real keyed group tag for visibility events or state that visibility events are unattributed in group-ambiguous mode.
   475: 
   476: ---
   477: 
   478: ## H-06 — Clear per-object ACLs create a server-visible Drop cluster
   479: 
```

#### `docs/fubix-v6-security-review.md:191`

```text
   188: A second independent requirement is an owner/controller recovery transition:
   189: 
   190: ```text
   191: HeadRepair {
   192:     current_manifest,
   193:     last_verified_manifest,
   194:     repair_reason,
   195:     replacement_transition_root,
   196:     controller_signature,
```

#### `docs/fubix-v6-security-review.md:201`

```text
   198: }
   199: ```
   200: 
   201: Repair must be explicit, visible, and incapable of silently rewriting a valid history. It should quarantine the invalid forward state and permit migration to a fresh epoch/snapshot.
   202: 
   203: ## 4.6 Reproduction
   204: 
   205: The supplied executable abstraction produces:
   206: 
```

#### `docs/fubix-v6-security-review.md:934`

```text
   931: 
   932: ## Challenge: Can the owner simply overwrite the bad Head?
   933: 
   934: The owner can sign a newer Head, but the transition chain still contains the invalid certificate/child relation. Clean full-history verification follows that chain and rejects it. No shipped quarantine/repair operation cuts over from a last-known-good manifest while preserving an explicit corruption record.
   935: 
   936: ## Challenge: Does F6-02 let a grantor steal the recipient’s API key?
   937: 
   938: No. The report does not claim that. It lets the grantor fabricate countersignature/consent and Persona evidence. Future server requests still require the API private key in the ordinary path.
   939: 
```

#### `docs/FUBIX-v7-SECURITY-DISPOSITION.md:24`

```text
    21: 
    22: | Finding | v7 disposition | Evidence |
    23: |---|---|---|
    24: | F6-01 — encrypted/public transition semantics can disagree | **Resolved in v7.** There is one authoritative public `ChildSemantic` envelope; private history wire forms omit independent topology. Transitions bind its digest and the full sealed object, while non-Repair parents/predecessors must equal the Head state observed at permit issue. Restricted `open_for_repair` plus `HeadRepair` provides a controller-only quarantined floor. | semantic mismatch, impossible-parent, exact relation, and damaged-history repair/reopen tests |
    25: | F6-02 — Grant acceptance does not prove Invitation/API consent | **Resolved in v7.** Complete signed Invitation evidence is embedded. Acceptance binds the exact offer/Invitation/fresh scoped key/time and requires separately domain-separated Invitation-key and scoped-key proofs; Audit adds Persona evidence. Future issue/accept times are rejected and installation requires a live, bounded-lifetime Invitation. | signature-role tamper, future-time, expiry, offer-binding, and chain tests |
    26: | F6-03 — non-Audit delegation is impossible | **Resolved in v7.** Store authorization is scoped-API based and Persona presence is mode-specific. | delegated create/install/edit/reopen over all three modes |
    27: | F6-04 — public authorship/delegation graph conflicts with anonymity claims | **Claim corrected; metadata remains an accepted limitation.** Mode names and UI describe content evidence only. The protocol explicitly discloses that the service sees per-Drop topology and scoped Grant/API publishers. Strong server-side authorship deniability is not claimed. | `AttributionMode`, CLI/web rendering, README and `PROTOCOL-v7.md` |
    28: | F6-05 — reusable Invitation creates a cross-Drop identity | **Resolved for the bounded Invitation/Drop lifetime in v7.** Pairwise API authority is derived after scope/offer discovery; a global claim permits exact retry and rejects another Grant/Drop; installation requires the Invitation to remain live and its note is documented public. | cross-Drop reuse, expired preaccepted install, and lifetime-bound tests; executable v7 model |
    29: | F6-06 — abandoned authorization permanently consumes history | **Resolved in v7.** Pending and committed history are separate; permits expire after ten minutes; only semantic CAS commits history; delegated writers cannot consume the controller reserve. | collector logic, quota/reserve tests, executable v7 model |
```

### transition certificates and signatures

Matches before overlap reduction: 73.

#### `crates/fubix-server/src/api.rs:325`

```text
   322:             | ObjectKind::CatalogSlot
   323:             | ObjectKind::Attachment
   324:             | ObjectKind::GrantEnvelope
   325:             | ObjectKind::HeadTransition
   326:     )
   327: }
   328: 
   329: /// Re-exported for tests and for the client's transport, so that both sides
   330: /// frame requests identically.
```

#### `crates/fubix-client/src/drop.rs:47`

```text
    44: use fubix_proto::keys::{DropSecrets, LocatorKey, PersonaKeys};
    45: use fubix_proto::objects::{
    46:     AttributionMode, Audience, Checkpoint, ChildContext, Discriminator, Document, DocumentPatch,
    47:     EpochCutover, GrantAuthorityPolicy, GrantRecord, HeadChange, HeadState, HeadTransition,
    48:     MAX_HISTORY_OBJECTS, ObjectHeader, ObjectKind, PayloadKind, PriorHistoryPolicy, Revision,
    49:     RevisionBody, SealedObject, TransitionKind, TransitionRef, VisibilityBody, VisibilityEvent,
    50:     VisibilityMark, VisibilityTimeSource,
    51: };
    52: use fubix_proto::padding::Profile;
```

#### `crates/fubix-client/src/drop.rs:1528`

```text
  1525:             }
  1526:         };
  1527:         let predecessor_manifest = self.head_manifest()?;
  1528:         let transition = HeadTransition {
  1529:             version: self.head.version,
  1530:             scope: self.capability.scope,
  1531:             kind,
  1532:             predecessor_manifest,
  1533:             predecessor_generation: self.head.generation,
```

#### `crates/fubix-client/src/drop.rs:1561`

```text
  1558:         let sealed = fubix_proto::objects::seal_transition(
  1559:             ObjectHeader::new(
  1560:                 self.head.version,
  1561:                 ObjectKind::HeadTransition,
  1562:                 transition.key_epoch,
  1563:                 Discriminator::from_id(transition.nonce.to_bytes()),
  1564:             )
  1565:             .with_child_context(ChildContext {
  1566:                 anchor: self.locator()?,
```

#### `crates/fubix-client/src/drop.rs:1580`

```text
  1577:         )?;
  1578:         self.session
  1579:             .create(
  1580:                 ObjectKind::HeadTransition,
  1581:                 reference.locator,
  1582:                 sealed,
  1583:                 Vec::new(),
  1584:                 Some((self.locator()?, self.head.generation, predecessor_manifest)),
  1585:                 &self.authority_seed()?.signing_key(),
```

#### `crates/fubix-client/src/drop.rs:1839`

```text
  1836:             self.visibility = state;
  1837:         }
  1838:         self.events = events;
  1839:         self.verify_transition_chain(full_history).await?;
  1840:         Ok(())
  1841:     }
  1842: 
  1843:     #[expect(
  1844:         clippy::too_many_lines,
```

#### `crates/fubix-client/src/drop.rs:1847`

```text
  1844:         clippy::too_many_lines,
  1845:         reason = "chain verification checks every certificate, child, cutover, and repair boundary"
  1846:     )]
  1847:     async fn verify_transition_chain(&mut self, full_history: bool) -> Result<()> {
  1848:         let Some(mut cursor) = self.head.transition else {
  1849:             return if self.head.heads.is_empty() && self.head.visibility_tip.is_none() {
  1850:                 Ok(())
  1851:             } else {
  1852:                 Err(ClientError::Tampered)
```

#### `crates/fubix-client/src/drop.rs:1902`

```text
  1899:                 return Err(ClientError::Tampered);
  1900:             }
  1901:             first = false;
  1902:             if chain.last().is_some_and(|newer: &HeadTransition| {
  1903:                 newer.prior_heads != transition.next_heads
  1904:                     || newer.prior_visibility != transition.next_visibility
  1905:                     || newer.predecessor_generation <= transition.predecessor_generation
  1906:             }) {
  1907:                 return Err(ClientError::Tampered);
```

#### `crates/fubix-client/src/drop.rs:1951`

```text
  1948:         Self::verify_branch_origins(&chain)
  1949:     }
  1950: 
  1951:     fn verify_branch_origins(chain: &[HeadTransition]) -> Result<()> {
  1952:         for (index, transition) in chain.iter().enumerate() {
  1953:             if transition.kind == TransitionKind::BranchAdd
  1954:                 && !chain[index.saturating_add(1)..].iter().any(|older| {
  1955:                     older.next_heads == transition.child_parents
  1956:                         && older.predecessor_generation.saturating_add(1)
```

#### `crates/fubix-store/src/engine.rs:41`

```text
    38: use fubix_proto::objects::grant::MAX_DELEGATION_DEPTH;
    39: use fubix_proto::objects::{
    40:     AttributionMode, ChildSemantic, Discriminator, Grant, GrantAuthorityPolicy, GrantRecord,
    41:     HeadCiphertexts, HeadTransition, MAX_HISTORY_OBJECTS, ObjectKind, SealedObject, TargetScope,
    42:     TransitionKind,
    43: };
    44: use fubix_proto::rights::Rights;
    45: use fubix_proto::time::{Duration, Lifetime, MAX_LIFETIME, Timestamp};
    46: use fubix_proto::wire::{
```

#### `crates/fubix-store/src/engine.rs:102`

```text
    99:     pub(crate) permit_expiry: Timestamp,
   100:     state: ChildPersistence,
   101:     pub(crate) consumed: bool,
   102:     pub(crate) transition: Option<HeadTransition>,
   103:     pub(crate) grant_envelope: Option<Grant>,
   104:     pub(crate) payload_len: u64,
   105:     pub(crate) history_reserved: bool,
   106: }
   107: 
```

#### `crates/fubix-store/src/engine.rs:117`

```text
   114:             && self.head_generation == context.expected_generation
   115:             && self.grant_id == context.grant_id
   116:             && (Some(self.required_right) == child_right(command.kind)
   117:                 || command.kind == ObjectKind::HeadTransition)
   118:             && self.child_kind == command.kind
   119:             && self.child_locator == command.locator
   120:             && self.child_body_hash == body_hash(&command.payload)
   121:             && self.requested_expiry == context.requested_expiry
   122:             && self.request_commitment == commitment
```

#### `crates/fubix-store/src/engine.rs:228`

```text
   225:         value.observed_transition = map
   226:             .key(20)?
   227:             .option(fubix_proto::objects::TransitionRef::decode)?;
   228:         value.transition = map.key(21)?.option(HeadTransition::decode)?;
   229:         value.grant_envelope = map.key(22)?.option(Grant::decode)?;
   230:         value.child_semantic = map.key(23)?.option(ChildSemantic::decode)?;
   231:         value.child_semantic_digest = map.key(24)?.option(Digest::decode)?;
   232:         value.payload_len = map.key(25)?.uint()?;
   233:         value.history_reserved = map.key(26)?.bool()?;
```

#### `crates/fubix-store/src/engine.rs:1353`

```text
  1350:     authorities: Option<&[ServerAuthority]>,
  1351:     signer: &ServerAuthority,
  1352:     requested_expiry: Timestamp,
  1353:     certificate: Option<&HeadTransition>,
  1354: ) -> bool {
  1355:     if record.kind == ObjectKind::CatalogSlot {
  1356:         return operation == Operation::CatalogCas
  1357:             && old.header.head_manifest.is_none()
  1358:             && new.header.head_manifest.is_none();
```

#### `crates/fubix-store/src/engine.rs:1850`

```text
  1847:     }
  1848: }
  1849: 
  1850: fn child_semantics_match_transition(child: &ChildPermit, transition: &HeadTransition) -> bool {
  1851:     let Some(semantic) = child.child_semantic.as_ref() else {
  1852:         return false;
  1853:     };
  1854:     semantic_matches_observation(
  1855:         semantic,
```

#### `crates/fubix-store/src/engine.rs:2066`

```text
  2063:         .and_then(|sealed| sealed.header.child_context.as_ref());
  2064:     let transition = sealed_child
  2065:         .as_ref()
  2066:         .filter(|_| command.kind == ObjectKind::HeadTransition)
  2067:         .and_then(|sealed| HeadTransition::from_canonical(&sealed.ciphertext).ok());
  2068:     let grant_envelope = sealed_child
  2069:         .as_ref()
  2070:         .filter(|_| command.kind == ObjectKind::GrantEnvelope)
  2071:         .and_then(|sealed| Grant::from_canonical(&sealed.ciphertext).ok());
```

#### `crates/fubix-store/src/engine.rs:2321`

```text
  2318:         || load(txn, command.locator)?.is_some()
  2319:         || command.control_anchor.is_none()
  2320:         || !command.authorities.is_empty()
  2321:         || (child_right(command.kind).is_none() && command.kind != ObjectKind::HeadTransition)
  2322:         || context.body_hash != body_hash(&command.payload)
  2323:         || context.control_anchor != command.control_anchor
  2324:         || context.requested_expiry > permit.effective_expiry
  2325:         || !permit.matches(command, idempotency.request_commitment)
  2326:     {
```

#### `crates/fubix-store/src/engine.rs:2494`

```text
  2491:         let valid = permit.state == ChildPersistence::Persisted
  2492:             && !permit.consumed
  2493:             && now < permit.permit_expiry
  2494:             && permit.child_kind == ObjectKind::HeadTransition
  2495:             && permit.child_locator == reference.locator
  2496:             && permit
  2497:                 .transition
  2498:                 .as_ref()
  2499:                 .is_some_and(|certificate| certificate.commitment() == reference.commitment);
```

#### `crates/fubix-store/src/engine.rs:2550`

```text
  2547:     } else {
  2548:         None
  2549:     };
  2550:     let transition_certificate = transition_permit
  2551:         .as_ref()
  2552:         .and_then(|(_, permit)| permit.transition.clone());
  2553:     let mut semantic_child_permit = if let Some(certificate) = &transition_certificate {
  2554:         let Some((nonce, permit)) =
  2555:             load_child_permit_by_locator(txn, command.locator, certificate.child_locator)?
```

#### `crates/fubix-store/src/engine.rs:2578`

```text
  2575:         None
  2576:     };
  2577:     if let (Some((transition_nonce, _)), Some(certificate)) =
  2578:         (&transition_permit, &transition_certificate)
  2579:         && !transition_reservation_matches(
  2580:             txn,
  2581:             command.locator,
  2582:             certificate.child_locator,
  2583:             *transition_nonce,
```

#### `crates/fubix-store/src/engine.rs:2596`

```text
  2593:         command.authorities.as_deref(),
  2594:         signer,
  2595:         context.requested_expiry,
  2596:         transition_certificate.as_ref(),
  2597:     ) {
  2598:         return reject(txn, RejectionCode::NotApplicable);
  2599:     }
  2600:     let Some(expiry) = lifetime.clamp(context.requested_expiry, now) else {
  2601:         return reject(txn, RejectionCode::Expiry);
```

#### `crates/fubix-proto/src/objects/mod.rs:58`

```text
    55:     AttachmentRef, Attestation, AttributionMode, PayloadKind, Revision, RevisionBody, RevisionError,
    56: };
    57: pub use transition::{
    58:     HeadTransition, MAX_HISTORY_OBJECTS, TransitionError, TransitionKind, TransitionRef,
    59: };
    60: pub use visibility::{
    61:     Audience, VisibilityBody, VisibilityEvent, VisibilityTimeSource, replay as replay_visibility,
    62: };
    63: 
```

#### `crates/fubix-proto/src/objects/mod.rs:84`

```text
    81:     /// A Grant offer sealed to an invitation key.
    82:     GrantEnvelope = 6,
    83:     /// An immutable, server-verifiable Head semantic-transition certificate.
    84:     HeadTransition = 7,
    85: }
    86: 
    87: /// The only authoritative logical relation of an encrypted history child.
    88: ///
    89: /// Content ciphertext contains payload and mode-specific attestation only. The
```

#### `crates/fubix-proto/src/objects/mod.rs:349`

```text
   346:             4 => Some(Self::CatalogSlot),
   347:             5 => Some(Self::Attachment),
   348:             6 => Some(Self::GrantEnvelope),
   349:             7 => Some(Self::HeadTransition),
   350:             _ => None,
   351:         }
   352:     }
   353: 
   354:     /// Whether objects of this kind may ever be replaced in place.
```

#### `crates/fubix-proto/src/objects/mod.rs:373`

```text
   370:             Self::CatalogSlot => "catalog-slot",
   371:             Self::Attachment => "attachment",
   372:             Self::GrantEnvelope => "grant-envelope",
   373:             Self::HeadTransition => "head-transition",
   374:         }
   375:     }
   376: }
   377: 
   378: impl fmt::Display for ObjectKind {
```

#### `crates/fubix-proto/src/objects/mod.rs:950`

```text
   947:         ObjectKind::Visibility => crate::labels::VISIBILITY_KEY,
   948:         ObjectKind::CatalogSlot => crate::labels::CATALOG_OBJECT_KEY,
   949:         ObjectKind::GrantEnvelope => crate::labels::GRANT_ENVELOPE_KEY,
   950:         ObjectKind::HeadTransition => crate::labels::HEAD_TRANSITION_KEY,
   951:     };
   952:     crate::crypto::kdf::derive::<32>(
   953:         epoch_key,
   954:         &[
   955:             label,
```

#### `crates/fubix-proto/src/objects/mod.rs:1603`

```text
  1600:     header: ObjectHeader,
  1601:     locator: Locator,
  1602:     locator_key: &LocatorKey,
  1603:     transition: &HeadTransition,
  1604: ) -> Result<SealedObject, ObjectError> {
  1605:     transition
  1606:         .validate()
  1607:         .map_err(|_| codec::CodecError::Invalid("invalid Head-transition certificate"))?;
  1608:     if header.kind != ObjectKind::HeadTransition
```

#### `crates/fubix-proto/src/objects/mod.rs:1636`

```text
  1633:     locator_key: &LocatorKey,
  1634:     expected: TransitionRef,
  1635:     expected_scope: DropScope,
  1636: ) -> Result<HeadTransition, ObjectError> {
  1637:     if sealed.header.kind != ObjectKind::HeadTransition {
  1638:         return Err(ObjectError::WrongKind {
  1639:             expected: ObjectKind::HeadTransition,
  1640:             found: sealed.header.kind,
  1641:         });
```

#### `crates/fubix-proto/src/objects/mod.rs:1643`

```text
  1640:             found: sealed.header.kind,
  1641:         });
  1642:     }
  1643:     let transition = HeadTransition::from_canonical(&sealed.ciphertext)?;
  1644:     if transition.scope != expected_scope
  1645:         || transition.commitment() != expected.commitment
  1646:         || locator != expected.locator
  1647:         || locator_key.transition(transition.commitment()) != locator
  1648:         || sealed.header.version != transition.version
```

#### `crates/fubix-proto/src/objects/mod.rs:1763`

```text
  1760:         ObjectKind::Head
  1761:             | ObjectKind::Revision
  1762:             | ObjectKind::Visibility
  1763:             | ObjectKind::HeadTransition
  1764:             | ObjectKind::GrantEnvelope
  1765:     ) {
  1766:         return Err(
  1767:             codec::CodecError::Invalid("this object kind requires dedicated sealing").into(),
  1768:         );
```

#### `crates/fubix-proto/src/objects/mod.rs:1911`

```text
  1908:         ObjectKind::Head
  1909:             | ObjectKind::Revision
  1910:             | ObjectKind::Visibility
  1911:             | ObjectKind::HeadTransition
  1912:             | ObjectKind::GrantEnvelope
  1913:     ) {
  1914:         return Err(
  1915:             codec::CodecError::Invalid("this object kind requires dedicated opening").into(),
  1916:         );
```

#### `crates/fubix-proto/src/objects/transition.rs:103`

```text
   100: 
   101: /// One exact, immutable child-to-Head semantic transition.
   102: #[derive(Debug, Clone, PartialEq, Eq)]
   103: pub struct HeadTransition {
   104:     /// Protocol version and suite.
   105:     pub version: Version,
   106:     /// Opaque Drop scope.
   107:     pub scope: DropScope,
   108:     /// Semantic transition type.
```

#### `crates/fubix-proto/src/objects/transition.rs:153`

```text
   150:     pub nonce: RequestNonce,
   151: }
   152: 
   153: impl HeadTransition {
   154:     /// Content address of this exact certificate.
   155:     pub fn commitment(&self) -> Digest {
   156:         hash::tagged(crate::labels::HEAD_TRANSITION, &[&self.to_canonical()])
   157:     }
   158: 
```

#### `crates/fubix-proto/src/objects/transition.rs:261`

```text
   258:     }
   259: }
   260: 
   261: impl Encode for HeadTransition {
   262:     fn encode(&self, writer: &mut Writer) {
   263:         let mut map = writer.map(21);
   264:         self.version.encode(map.key(1));
   265:         self.scope.encode(map.key(2));
   266:         map.key(3).uint(self.kind.code());
```

#### `crates/fubix-proto/src/objects/transition.rs:295`

```text
   292:     }
   293: }
   294: 
   295: impl Decode for HeadTransition {
   296:     fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
   297:         let mut map = reader.map()?;
   298:         let version = Version::decode(map.key(1)?)?;
   299:         let scope = DropScope::decode(map.key(2)?)?;
   300:         let kind = TransitionKind::from_code(map.key(3)?.uint()?)
```

#### `crates/fubix-proto/src/objects/transition.rs:413`

```text
   410:         }
   411:     }
   412: 
   413:     fn revision(kind: TransitionKind, prior: Vec<Digest>, parents: Vec<Digest>) -> HeadTransition {
   414:         let child = digest(240);
   415:         let next_heads = match kind {
   416:             TransitionKind::BranchAdd => {
   417:                 let mut next = prior.clone();
   418:                 next.push(child);
```

#### `crates/fubix-proto/src/objects/transition.rs:424`

```text
   421:             }
   422:             _ => vec![child],
   423:         };
   424:         HeadTransition {
   425:             version: Version::CURRENT,
   426:             scope: DropScope::from_bytes([1; 16]),
   427:             kind,
   428:             predecessor_manifest: digest(2),
   429:             predecessor_generation: 7,
```

#### `crates/fubix-proto/src/objects/transition.rs:470`

```text
   467:         for transition in [genesis, edit, branch, merge, rotate, repair] {
   468:             transition.validate().unwrap();
   469:             assert_eq!(
   470:                 HeadTransition::from_canonical(&transition.to_canonical()).unwrap(),
   471:                 transition
   472:             );
   473:         }
   474:         let mut visibility = revision(TransitionKind::Visibility, vec![digest(1)], Vec::new());
   475:         visibility.next_heads.clone_from(&visibility.prior_heads);
```

#### `crates/fubix-proto/src/objects/transition.rs:483`

```text
   480:         visibility.visibility_target = Some(digest(11));
   481:         visibility.validate().unwrap();
   482:         assert_eq!(
   483:             HeadTransition::from_canonical(&visibility.to_canonical()).unwrap(),
   484:             visibility
   485:         );
   486:     }
   487: 
   488:     #[test]
```

#### `docs/PROTOCOL-v6.md:9`

```text
     6: 
     7: ## 1. Exact semantic Head transitions
     8: 
     9: The current Head manifest commits to the newest immutable `HeadTransition`.
    10: Each certificate is content-addressed and binds:
    11: 
    12: - the exact predecessor manifest and generation;
    13: - ordered prior and next revision-tip sets and prior/next visibility tips;
    14: - exact child kind, locator, logical digest, sealed-object hash, revision
```

#### `docs/PROTOCOL-v7.md:44`

```text
    41: 1. authorize and reserve exact child bytes against the live Head;
    42: 2. persist and confirm that child on its locator shard;
    43: 3. reserve at most one transition nonce for that semantic child;
    44: 4. persist the exact `HeadTransition` certificate;
    45: 5. compare-and-swap the Head and atomically consume both permits.
    46: 
    47: The certificate binds prior and next heads, prior and next visibility tips,
    48: child semantics, complete child ciphertext, predecessor manifest/generation,
    49: prior transition, Grant, epoch, and nonce. Reservations expire after ten
```

#### `docs/IMPLEMENTATION.md:13`

```text
    10: | Invariant | Enforcement | Regression evidence |
    11: |---|---|---|
    12: | Public and private child semantics cannot disagree | Revision and Visibility topology exists once, in the authenticated public `ChildSemantic` envelope. Dedicated seal/open paths reconstruct the private object from that envelope. The semantic digest and complete sealed-object digest are separately bound by the transition. | semantic-envelope mismatch unit test; transition relation suite; end-to-end reopen tests |
    13: | Semantic Head pointers name exact durable children | A semantic CAS consumes one persisted semantic-child permit and one persisted `HeadTransition` permit. Except for controller-only repair, the public child's parents/predecessor must exactly equal the Head tips observed when its permit was issued. The certificate binds before/after tips, visibility relation, predecessor manifest/generation, Grant, epoch, public semantic digest, and complete sealed-object digest. | transition relation, impossible-parent, arbitrary-pointer, exact-child, stale-state, and rollback tests |
    14: | One semantic child cannot fund certificate spam | A transactional reservation permits only one active transition nonce per semantic child. It is removed on successful CAS, cancellation, expiry, or whole-Drop deletion. | `one_semantic_child_has_only_one_active_transition_reservation` |
    15: | A controller can recover without endorsing corrupt history | `Drop::open_for_repair` authenticates the Head, ACL, and controller authority without traversing selected history and exposes only the Head plus a consuming repair operation. `HeadRepair` then installs a parentless snapshot, resets visibility, replaces rotation state with an explicit quarantined floor, and stops subsequent verification at that certificate. | damaged-history repair/reopen; repair after visibility plus rotation; read-only rejection |
    16: | Every reachable tip set remains escapable | `MAX_PARENTS == MAX_HEADS == 32`; merge and rotation require every current tip as a parent. | exact 32-tip merge and rotation tests |
    17: | History and child storage are resource-bounded | Pending permits expire after 10 minutes. Committed and pending history are separate. Drop, Grant, byte, object, and pending-permit ceilings are enforced before persistence. Delegates cannot consume controller reserves. A refused target write is cancelled immediately; after a crash, an expired cross-shard create remains in a durable outbox/inventory state until its target has an anchor-specific fence, even when another Drop occupies the locator. | quota/reserve unit tests; crash-safe and foreign-collision permit collection; large-history integration test; executable/TLA+ models |
    18: | Delegation proves the Invitation holder accepted | Each Grant embeds the complete signed Invitation. The offer is signed by the current Grant API key. Separately domain-separated acceptance proofs come from the Invitation API key and a fresh pairwise Drop-scoped API key; Audit additionally requires a Persona signature. Issue/accept times cannot be future-dated, Invitation lifetime is bounded, and installation requires the Invitation to remain live. | signature-role tamper, future-time, lifetime, expired-install, and Grant-chain tests |
```

#### `docs/xyy-v6-static-evidence.md:184`

```text
   181: ```text
   182:     96  /// One exact, immutable child-to-Head semantic transition.
   183:     97  #[derive(Debug, Clone, PartialEq, Eq)]
   184:     98  pub struct HeadTransition {
   185:     99      /// Protocol version and suite.
   186:    100      pub version: Version,
   187:    101      /// Opaque Drop scope.
   188:    102      pub scope: DropScope,
   189:    103      /// Semantic transition type.
```

#### `docs/xyy-v6-static-evidence.md:231`

```text
   228:    142      pub nonce: RequestNonce,
   229:    143  }
   230:    144  
   231:    145  impl HeadTransition {
   232:    146      /// Content address of this exact certificate.
   233:    147      pub fn commitment(&self) -> Digest {
   234:    148          hash::tagged(crate::labels::HEAD_TRANSITION, &[&self.to_canonical()])
   235:    149      }
   236:    150  
```

#### `docs/xyy-v6-static-evidence.md:405`

```text
   402: ### `crates/fubix-store/src/engine.rs:1768-1807`
   403: 
   404: ```text
   405:   1768      let transition_certificate = transition_permit
   406:   1769          .as_ref()
   407:   1770          .and_then(|(_, permit)| permit.transition.clone());
   408:   1771      let mut semantic_child_permit = if let Some(certificate) = &transition_certificate {
   409:   1772          let Some((nonce, permit)) =
   410:   1773              load_child_permit_by_locator(txn, command.locator, certificate.child_locator)?
```

#### `docs/xyy-v6-static-evidence.md:441`

```text
   438:   1801          command.authorities.as_deref(),
   439:   1802          signer,
   440:   1803          context.requested_expiry,
   441:   1804          transition_certificate.as_ref(),
   442:   1805      ) {
   443:   1806          return reject(txn, RejectionCode::NotApplicable);
   444:   1807      }
   445: ```
   446: 
```

#### `docs/xyy-v6-static-evidence.md:510`

```text
   507: ### `crates/fubix-client/src/drop.rs:1664-1757`
   508: 
   509: ```text
   510:   1664      async fn verify_transition_chain(&self, full_history: bool) -> Result<()> {
   511:   1665          let Some(mut cursor) = self.head.transition else {
   512:   1666              return if self.head.heads.is_empty() && self.head.visibility_tip.is_none() {
   513:   1667                  Ok(())
   514:   1668              } else {
   515:   1669                  Err(ClientError::Tampered)
```

#### `docs/xyy-v6-static-evidence.md:562`

```text
   559:   1713                  return Err(ClientError::Tampered);
   560:   1714              }
   561:   1715              first = false;
   562:   1716              if chain.last().is_some_and(|newer: &HeadTransition| {
   563:   1717                  newer.prior_heads != transition.next_heads
   564:   1718                      || newer.prior_visibility != transition.next_visibility
   565:   1719                      || newer.predecessor_generation <= transition.predecessor_generation
   566:   1720              }) {
   567:   1721                  return Err(ClientError::Tampered);
```

#### `docs/xyy-v6-static-evidence.md:1183`

```text
  1180: ### `crates/fubix-proto/src/objects/transition.rs:237-266`
  1181: 
  1182: ```text
  1183:    237  impl Encode for HeadTransition {
  1184:    238      fn encode(&self, writer: &mut Writer) {
  1185:    239          let mut map = writer.map(20);
  1186:    240          self.version.encode(map.key(1));
  1187:    241          self.scope.encode(map.key(2));
  1188:    242          map.key(3).uint(self.kind.code());
```

#### `docs/xyy-v6-static-evidence.md:1230`

```text
  1227:   1346      header: ObjectHeader,
  1228:   1347      locator: Locator,
  1229:   1348      locator_key: &LocatorKey,
  1230:   1349      transition: &HeadTransition,
  1231:   1350  ) -> Result<SealedObject, ObjectError> {
  1232:   1351      transition
  1233:   1352          .validate()
  1234:   1353          .map_err(|_| codec::CodecError::Invalid("invalid Head-transition certificate"))?;
  1235:   1354      if header.kind != ObjectKind::HeadTransition
```

#### `docs/xyy-v6-static-evidence.md:1754`

```text
  1751: 
  1752: ## 10. Source evidence: F6-07 unbounded non-history children
  1753: 
  1754: Only Revision and Visibility objects count toward `MAX_HISTORY_OBJECTS`. Attachment, GrantEnvelope, and HeadTransition creation remains authorization-gated but unmetered per Drop/Grant.
  1755: 
  1756: ### `crates/fubix-store/src/engine.rs:1198-1205`
  1757: 
  1758: ```text
  1759:   1198  fn child_right(kind: ObjectKind) -> Option<Rights> {
```

#### `docs/xyy-v6-static-evidence.md:1829`

```text
  1826: ### `crates/fubix-store/src/engine.rs:1768-1829`
  1827: 
  1828: ```text
  1829:   1768      let transition_certificate = transition_permit
  1830:   1769          .as_ref()
  1831:   1770          .and_then(|(_, permit)| permit.transition.clone());
  1832:   1771      let mut semantic_child_permit = if let Some(certificate) = &transition_certificate {
  1833:   1772          let Some((nonce, permit)) =
  1834:   1773              load_child_permit_by_locator(txn, command.locator, certificate.child_locator)?
```

#### `docs/xyy-v6-static-evidence.md:1865`

```text
  1862:   1801          command.authorities.as_deref(),
  1863:   1802          signer,
  1864:   1803          context.requested_expiry,
  1865:   1804          transition_certificate.as_ref(),
  1866:   1805      ) {
  1867:   1806          return reject(txn, RejectionCode::NotApplicable);
  1868:   1807      }
  1869:   1808      let Some(expiry) = lifetime.clamp(context.requested_expiry, now) else {
  1870:   1809          return reject(txn, RejectionCode::Expiry);
```

#### `docs/fubix-v6-security-review.md:93`

```text
    90: 
    91: - `crates/fubix-proto/src/objects/mod.rs:87-145`.
    92: 
    93: `HeadTransition` separately asserts:
    94: 
    95: ```text
    96: child_locator
    97: child_digest
    98: child_ciphertext
```

#### `docs/fubix-v6-security-review.md:127`

```text
   124:    - `parents = [X]`, where `X ≠ R0`; or
   125:    - an actual logical digest `H`, while planning to claim a different digest `D`.
   126: 3. Persist that exact sealed child under the normal child-create protocol. The service records its ciphertext hash and that the current observed Head was `[R0]`.
   127: 4. Construct a valid public `HeadTransition` referring to that exact locator and ciphertext hash, but claim:
   128:    - `child_parents = [R0]`; and/or
   129:    - `child_digest = D`, where `D` has no corresponding child at the locator derived by readers.
   130: 5. Sign and persist the transition certificate under the same legitimate Grant.
   131: 6. Submit a normally signed `HeadEdit` whose aggregate manifest selects `D` and commits to the certificate.
   132: 7. The service accepts because every value it can inspect is internally consistent with the permits and certificate.
```

#### `docs/fubix-v6-security-review.md:184`

```text
   181: 6. Do not duplicate authoritative parent/digest values inside encrypted content.
   182: 7. Have the server consume one exact child permit when the envelope is persisted, and one exact selection permit when its commitment becomes current.
   183: 
   184: This reveals no more parent topology than v6 already publishes in `HeadTransition`; it removes the contradictory hidden/public copies.
   185: 
   186: A zero-knowledge proof that encrypted semantics equal public semantics is theoretically possible but materially more complex, expensive, and difficult to audit. It is not the recommended v7 baseline.
   187: 
   188: A second independent requirement is an owner/controller recovery transition:
   189: 
```

#### `docs/fubix-v6-security-review.md:378`

```text
   375: 
   376: ## 7.1 What the server receives in clear
   377: 
   378: Each public `HeadTransition` exposes:
   379: 
   380: - prior and next selected revision digests;
   381: - prior and next visibility tips;
   382: - child kind and child locator;
   383: - child ciphertext commitment;
```

#### `docs/fubix-v6-security-review.md:560`

```text
   557: Attachment    -> APPEND
   558: Visibility    -> HIDE
   559: GrantEnvelope -> DELEGATE
   560: HeadTransition-> right selected from transition type
   561: ```
   562: 
   563: See `crates/fubix-store/src/engine.rs:1198-1205`.
   564: 
   565: The generic object framing permits approximately 4 MiB per payload. There is no per-anchor or per-Grant object/byte budget for:
```

#### `docs/fubix-v6-security-review.md:617`

```text
   614: 
   615: It omits:
   616: 
   617: - `HeadTransition` objects;
   618: - `GrantEnvelope` objects;
   619: - attachments;
   620: - abandoned revisions/visibility children not reachable from current client history;
   621: - unused transition certificates;
   622: - unused Grant envelopes;
```

#### `docs/fubix-v6-security-review.md:729`

```text
   726: Required properties include:
   727: 
   728: ```text
   729: AcceptedHeadTransition ==> ExactPersistedChildSemantics
   730: InstalledGrant ==> DelegateAPIKeyAcceptedExactOffer
   731: DeletedHead ==> NoLiveAnchorChild
   732: NonAuditMode ==> DelegationReachable
   733: ControllerReserve ==> DelegateCannotExhaustAllCapacity
   734: ```
```

#### `docs/fubix-v6-transition-semantic-mismatch-model.py:43`

```text
    40: 
    41: 
    42: @dataclass(frozen=True)
    43: class TransitionCertificate:
    44:     child_locator: str
    45:     child_ciphertext: str
    46:     claimed_child_digest: str
    47:     claimed_child_parents: tuple[str, ...]
    48:     prior_heads: tuple[str, ...]
```

#### `docs/fubix-v6-transition-semantic-mismatch-model.py:52`

```text
    49:     next_heads: tuple[str, ...]
    50: 
    51: 
    52: def v6_server_accepts(permit: ChildPermit, cert: TransitionCertificate) -> bool:
    53:     """Represents the checks available to the content-blind v6 service."""
    54:     return (
    55:         permit.persisted
    56:         and not permit.consumed
    57:         and permit.locator == cert.child_locator
```

#### `docs/fubix-v6-transition-semantic-mismatch-model.py:65`

```text
    62:     )
    63: 
    64: 
    65: def clean_reader_accepts(child: EncryptedChild, cert: TransitionCertificate) -> bool:
    66:     """Represents the later client-side cross-check after decryption."""
    67:     return (
    68:         child.locator == cert.child_locator
    69:         and child.ciphertext_commitment == cert.child_ciphertext
    70:         and child.actual_logical_digest == cert.claimed_child_digest
```

#### `docs/fubix-v6-transition-semantic-mismatch-model.py:77`

```text
    74: 
    75: def corrected_server_accepts(
    76:     permit: ChildPermit,
    77:     cert: TransitionCertificate,
    78:     authoritative_semantics_commitment: str,
    79: ) -> bool:
    80:     """One corrected shape: the signed public semantic envelope is authoritative.
    81: 
    82:     The commitment covers the exact logical identity and parent set; the encrypted body
```

#### `docs/fubix-v6-transition-semantic-mismatch-model.py:114`

```text
   111:     )
   112: 
   113:     # The public certificate claims the expected parent, but selects a nonexistent digest.
   114:     cert = TransitionCertificate(
   115:         child_locator=child.locator,
   116:         child_ciphertext=child.ciphertext_commitment,
   117:         claimed_child_digest="claimed-r1",
   118:         claimed_child_parents=prior,
   119:         prior_heads=prior,
```

### predecessor manifests

Matches before overlap reduction: 138.

#### `crates/fubix-client/src/drop.rs:131`

```text
   128:     parents: Vec<Digest>,
   129:     visibility_parent: Option<Digest>,
   130:     visibility_target: Option<Digest>,
   131:     parent_manifest: Digest,
   132:     parent_generation: u64,
   133:     grant_id: GrantId,
   134:     grant_commitment: Digest,
   135:     key_epoch: u32,
   136: }
```

#### `crates/fubix-client/src/drop.rs:816`

```text
   813:             previous_heads: self.head.heads.clone(),
   814:             visibility_floor: None,
   815:             visibility_snapshot: Vec::new(),
   816:             parent_manifest: self.head_manifest()?,
   817:             parent_generation: self.head.generation,
   818:             new_epoch: self.head.key_epoch,
   819:             prior_history: PriorHistoryPolicy::Quarantined,
   820:         };
   821:         let next = self.head.advance(|state| {
```

#### `crates/fubix-client/src/drop.rs:881`

```text
   878:                 .grant(self.grant_id())
   879:                 .ok_or(ClientError::Unauthorized)?
   880:                 .attribution_commitment(),
   881:             parent_manifest: self
   882:                 .head_sealed
   883:                 .header
   884:                 .head_manifest
   885:                 .ok_or(ClientError::Tampered)?
   886:                 .commitment(),
```

#### `crates/fubix-client/src/drop.rs:966`

```text
   963:                 parents: Vec::new(),
   964:                 visibility_parent: event.body.parent,
   965:                 visibility_target: Some(event.body.target),
   966:                 parent_manifest: event.body.parent_manifest,
   967:                 parent_generation: event.body.parent_generation,
   968:                 grant_id: event.body.grant_id,
   969:                 grant_commitment: event.body.grant_commitment,
   970:                 key_epoch: event.body.key_epoch,
   971:             },
```

#### `crates/fubix-client/src/drop.rs:1015`

```text
  1012:             } else {
  1013:                 merge_documents(&branches)
  1014:             };
  1015:             let parent_manifest = self.head_manifest()?;
  1016:             let parent_generation = self.head.generation;
  1017:             let snapshot = self
  1018:                 .write_new_revision_once(
  1019:                     parents.clone(),
  1020:                     PayloadKind::Snapshot,
```

#### `crates/fubix-client/src/drop.rs:1039`

```text
  1036:                 previous_heads: parents,
  1037:                 visibility_floor: self.head.visibility_tip,
  1038:                 visibility_snapshot,
  1039:                 parent_manifest,
  1040:                 parent_generation,
  1041:                 new_epoch: epoch,
  1042:                 prior_history: PriorHistoryPolicy::RootOnly,
  1043:             };
  1044:             let next = self.head.advance(|state| {
```

#### `crates/fubix-client/src/drop.rs:1527`

```text
  1524:                 ));
  1525:             }
  1526:         };
  1527:         let predecessor_manifest = self.head_manifest()?;
  1528:         let transition = HeadTransition {
  1529:             version: self.head.version,
  1530:             scope: self.capability.scope,
  1531:             kind,
  1532:             predecessor_manifest,
```

#### `crates/fubix-client/src/drop.rs:1545`

```text
  1542:             child_parents: evidence.parents.clone(),
  1543:             visibility_parent: evidence.visibility_parent,
  1544:             visibility_target: evidence.visibility_target,
  1545:             child_parent_manifest: evidence.parent_manifest,
  1546:             child_parent_generation: evidence.parent_generation,
  1547:             previous: self.head.transition,
  1548:             grant_id: evidence.grant_id,
  1549:             grant_commitment: evidence.grant_commitment,
  1550:             key_epoch: evidence.key_epoch,
```

#### `crates/fubix-client/src/drop.rs:1568`

```text
  1565:             .with_child_context(ChildContext {
  1566:                 anchor: self.locator()?,
  1567:                 scope: self.capability.scope,
  1568:                 head_manifest: predecessor_manifest,
  1569:                 head_generation: self.head.generation,
  1570:                 grant_id: transition.grant_id,
  1571:                 grant_commitment: transition.grant_commitment,
  1572:                 semantic: None,
  1573:             }),
```

#### `crates/fubix-client/src/drop.rs:1584`

```text
  1581:                 reference.locator,
  1582:                 sealed,
  1583:                 Vec::new(),
  1584:                 Some((self.locator()?, self.head.generation, predecessor_manifest)),
  1585:                 &self.authority_seed()?.signing_key(),
  1586:                 self.grant_id(),
  1587:                 self.head.expiry,
  1588:             )
  1589:             .await?;
```

#### `crates/fubix-client/src/drop.rs:1638`

```text
  1635:                     .is_none_or(|context| {
  1636:                         context.anchor != head_locator
  1637:                             || context.scope != revision.body.scope
  1638:                             || context.head_manifest != revision.body.parent_manifest
  1639:                             || context.head_generation != revision.body.parent_generation
  1640:                             || context.grant_id != revision.body.grant_id
  1641:                             || context.grant_commitment != revision.body.grant_commitment
  1642:                     })
  1643:             {
```

#### `crates/fubix-client/src/drop.rs:1667`

```text
  1664:                 if revision.body.payload_kind != PayloadKind::Snapshot
  1665:                     || revision.body.key_epoch != floor.new_epoch
  1666:                     || !parents_match
  1667:                     || revision.body.parent_manifest != floor.parent_manifest
  1668:                     || revision.body.parent_generation != floor.parent_generation
  1669:                 {
  1670:                     return Err(ClientError::Tampered);
  1671:                 }
  1672:                 reached_history_floor = true;
```

#### `crates/fubix-client/src/drop.rs:1685`

```text
  1682:                     parents: revision.body.parents.clone(),
  1683:                     visibility_parent: None,
  1684:                     visibility_target: None,
  1685:                     parent_manifest: revision.body.parent_manifest,
  1686:                     parent_generation: revision.body.parent_generation,
  1687:                     grant_id: revision.body.grant_id,
  1688:                     grant_commitment: revision.body.grant_commitment,
  1689:                     key_epoch: revision.body.key_epoch,
  1690:                 },
```

#### `crates/fubix-client/src/drop.rs:1735`

```text
  1732:                     .is_none_or(|context| {
  1733:                         context.anchor != head_locator
  1734:                             || context.scope != event.body.scope
  1735:                             || context.head_manifest != event.body.parent_manifest
  1736:                             || context.head_generation != event.body.parent_generation
  1737:                             || context.grant_id != event.body.grant_id
  1738:                             || context.grant_commitment != event.body.grant_commitment
  1739:                     })
  1740:             {
```

#### `crates/fubix-client/src/drop.rs:1760`

```text
  1757:                     parents: Vec::new(),
  1758:                     visibility_parent: event.body.parent,
  1759:                     visibility_target: Some(event.body.target),
  1760:                     parent_manifest: event.body.parent_manifest,
  1761:                     parent_generation: event.body.parent_generation,
  1762:                     grant_id: event.body.grant_id,
  1763:                     grant_commitment: event.body.grant_commitment,
  1764:                     key_epoch: event.body.key_epoch,
  1765:                 },
```

#### `crates/fubix-client/src/drop.rs:1895`

```text
  1892:                         | HeadChange::EpochCutover
  1893:                         | HeadChange::Repair
  1894:                 )
  1895:                 && (current_manifest.previous != Some(transition.predecessor_manifest)
  1896:                     || current_manifest.generation
  1897:                         != transition.predecessor_generation.saturating_add(1))
  1898:             {
  1899:                 return Err(ClientError::Tampered);
  1900:             }
```

#### `crates/fubix-client/src/drop.rs:1919`

```text
  1916:                 || evidence.parents != transition.child_parents
  1917:                 || evidence.visibility_parent != transition.visibility_parent
  1918:                 || evidence.visibility_target != transition.visibility_target
  1919:                 || evidence.parent_manifest != transition.child_parent_manifest
  1920:                 || evidence.parent_generation != transition.child_parent_generation
  1921:                 || evidence.grant_id != transition.grant_id
  1922:                 || evidence.grant_commitment != transition.grant_commitment
  1923:                 || evidence.key_epoch != transition.key_epoch
  1924:             {
```

#### `crates/fubix-client/src/drop.rs:2012`

```text
  2009:     grant_id: GrantId,
  2010:     scope: fubix_proto::ids::DropScope,
  2011:     grant_commitment: Digest,
  2012:     parent_manifest: Digest,
  2013:     parent_generation: u64,
  2014:     persona: &PersonaKeys,
  2015:     now: Timestamp,
  2016:     payload_kind: PayloadKind,
  2017:     payload: Vec<u8>,
```

#### `crates/fubix-client/src/drop.rs:2029`

```text
  2026:         grant_id,
  2027:         scope,
  2028:         grant_commitment,
  2029:         parent_manifest,
  2030:         parent_generation,
  2031:         persona: persona.public(),
  2032:         alias_version: 1,
  2033:         client_time: now,
  2034:         payload_kind,
```

#### `crates/fubix-client/src/drop.rs:2082`

```text
  2079:         .with_child_context(ChildContext {
  2080:             anchor: locator_key.head(),
  2081:             scope: revision.body.scope,
  2082:             head_manifest: revision.body.parent_manifest,
  2083:             head_generation: revision.body.parent_generation,
  2084:             grant_id: revision.body.grant_id,
  2085:             grant_commitment: revision.body.grant_commitment,
  2086:             semantic: Some(semantic),
  2087:         }),
```

#### `crates/fubix-client/src/drop.rs:2114`

```text
  2111:         parents: revision.body.parents.clone(),
  2112:         visibility_parent: None,
  2113:         visibility_target: None,
  2114:         parent_manifest: revision.body.parent_manifest,
  2115:         parent_generation: revision.body.parent_generation,
  2116:         grant_id: revision.body.grant_id,
  2117:         grant_commitment: revision.body.grant_commitment,
  2118:         key_epoch: revision.body.key_epoch,
  2119:     })
```

#### `crates/fubix-store/src/engine.rs:1416`

```text
  1413:                 && certificate.validate().is_ok()
  1414:                 && certificate.version == new_manifest.version
  1415:                 && certificate.scope == new_manifest.scope
  1416:                 && certificate.predecessor_manifest == old_manifest.commitment()
  1417:                 && certificate.predecessor_generation == old_manifest.generation
  1418:                 && certificate.prior_heads == before.selected_heads
  1419:                 && certificate.next_heads == after.selected_heads
  1420:                 && certificate.prior_visibility == before.visibility_tip
  1421:                 && certificate.next_visibility == after.visibility_tip
```

#### `crates/fubix-store/src/engine.rs:2251`

```text
  2248:                     && child.child_kind == certificate.child_kind
  2249:                     && child.child_body_hash == certificate.child_ciphertext
  2250:                     && child.child_semantic_digest == Some(certificate.child_digest)
  2251:                     && child.head_manifest == certificate.child_parent_manifest
  2252:                     && child.head_generation == certificate.child_parent_generation
  2253:                     && child.grant_id == certificate.grant_id
  2254:                     && child.grant_commitment == certificate.grant_commitment
  2255:                     && child_semantics_match_transition(child, certificate)
  2256:                     && candidate.head_manifest == certificate.predecessor_manifest
```

#### `crates/fubix-store/src/engine.rs:2565`

```text
  2562:             && permit.child_kind == certificate.child_kind
  2563:             && permit.child_body_hash == certificate.child_ciphertext
  2564:             && permit.child_semantic_digest == Some(certificate.child_digest)
  2565:             && permit.head_manifest == certificate.child_parent_manifest
  2566:             && permit.head_generation == certificate.child_parent_generation
  2567:             && permit.grant_id == certificate.grant_id
  2568:             && permit.grant_commitment == certificate.grant_commitment
  2569:             && child_semantics_match_transition(&permit, certificate);
  2570:         if !valid {
```

#### `formal/fubix-v5-executable-model.py:91`

```text
    88:     epoch: int
    89:     parents: tuple[str, ...]
    90:     snapshot: bool
    91:     parent_manifest: str
    92:     parent_generation: int
    93: 
    94: 
    95: @dataclass(frozen=True)
    96: class Cutover:
```

#### `formal/fubix-v5-executable-model.py:102`

```text
    99:     previous_heads: tuple[str, ...]
   100:     visibility_floor: str | None
   101:     visibility_snapshot: frozenset[str]
   102:     parent_manifest: str
   103:     parent_generation: int
   104:     epoch: int
   105: 
   106: 
   107: @dataclass(frozen=True)
```

#### `formal/fubix-v5-executable-model.py:118`

```text
   115:     grant: str
   116:     persona: str
   117:     grant_commitment: str
   118:     parent_manifest: str
   119:     parent_generation: int
   120: 
   121: 
   122: def load_scoped(
   123:     tips: tuple[str, ...], revisions: dict[str, Revision], cutover: Cutover
```

#### `formal/fubix-v5-executable-model.py:138`

```text
   135:         if name == cutover.floor:
   136:             assert revision.snapshot
   137:             assert revision.parents == cutover.previous_heads
   138:             assert revision.parent_manifest == cutover.parent_manifest
   139:             assert revision.parent_generation == cutover.parent_generation
   140:             reached = True
   141:             continue
   142:         assert revision.parents
   143:         queue.extend(revision.parents)
```

#### `formal/fubix-v5-executable-model.py:168`

```text
   165:         and event.persona == persona
   166:         and event.grant_commitment == commitment
   167:         and event.parent_generation > 0
   168:         and event.parent_manifest != ""
   169:     )
   170: 
   171: 
   172: def main() -> None:
   173:     base = Command(
```

#### `formal/fubix-v5-executable-model.py:237`

```text
   234:     assert visibility_authorized(v0, grant) and visibility_authorized(v1, grant)
   235:     for field, value in {
   236:         "scope": "drop-B", "grant": "mallory", "persona": "persona-M",
   237:         "grant_commitment": "wrong", "parent_manifest": "",
   238:         "parent_generation": 0,
   239:     }.items():
   240:         assert not visibility_authorized(replace(v1, **{field: value}), grant), field
   241:     scoped_visibility = set(cutover.visibility_snapshot)
   242:     if v1.hidden:
```

#### `formal/fubix-v6-executable-model.py:39`

```text
    36:     next_heads: tuple[str, ...]
    37:     prior_visibility: str | None
    38:     next_visibility: str | None
    39:     predecessor_manifest: str
    40:     predecessor_generation: int
    41: 
    42: 
    43: @dataclass
    44: class Head:
```

#### `formal/fubix-v6-executable-model.py:64`

```text
    61:     child = permit.child
    62:     common = (
    63:         permit.persisted
    64:         and certificate.predecessor_manifest == head.manifest
    65:         and certificate.predecessor_generation == head.generation
    66:         and certificate.prior_heads == head.heads
    67:         and certificate.prior_visibility == head.visibility
    68:         and permit.manifest == certificate.predecessor_manifest
    69:         and permit.generation == certificate.predecessor_generation
```

#### `formal/fubix-v6-executable-model.py:135`

```text
   132:     attacks = {
   133:         "random selected digest": replace(valid, next_heads=("random",)),
   134:         "parentless non-genesis": replace(valid, permit=replace(permit, child=replace(edit, parents=()))),
   135:         "stale predecessor": replace(valid, predecessor_manifest="old"),
   136:         "authorized but not durable": replace(valid, permit=replace(permit, persisted=False)),
   137:     }
   138:     for name, attack in attacks.items():
   139:         assert not valid_relation(attack, base), name
   140: 
```

#### `crates/fubix-proto/src/objects/mod.rs:1269`

```text
  1266:         );
  1267:     }
  1268:     let mut cells = HeadCiphertexts::from_canonical(&previous_sealed.ciphertext)?;
  1269:     let Some(previous_manifest) = previous_sealed.header.head_manifest else {
  1270:         return Err(codec::CodecError::Invalid("previous Head has no signed manifest").into());
  1271:     };
  1272:     if previous_sealed.header.kind != ObjectKind::Head
  1273:         || !previous_manifest.verify()
  1274:         || !cells.matches_manifest(&previous_manifest)
```

#### `crates/fubix-proto/src/objects/mod.rs:1277`

```text
  1274:         || !cells.matches_manifest(&previous_manifest)
  1275:         || cells.selected_heads != previous.heads
  1276:         || (change == HeadChange::Witness
  1277:             && (next.witness_anchor != Some(previous_manifest.commitment())
  1278:                 || next.witnesses.is_empty()
  1279:                 || next.witnesses.iter().any(|receipt| {
  1280:                     receipt.manifest_generation != previous_manifest.generation
  1281:                         || receipt.manifest_digest != previous_manifest.commitment()
  1282:                 })))
```

#### `crates/fubix-proto/src/objects/mod.rs:1288`

```text
  1285:     }
  1286:     if change == HeadChange::EpochCutover
  1287:         && next.cutover.as_ref().is_none_or(|cutover| {
  1288:             cutover.parent_manifest != previous_manifest.commitment()
  1289:                 || cutover.parent_generation != previous.generation
  1290:                 || cutover.previous_heads != previous.heads
  1291:                 || cutover.visibility_floor != previous.visibility_tip
  1292:                 || cutover.new_epoch != previous.key_epoch.saturating_add(1)
  1293:                 || cutover.new_epoch != next.key_epoch
```

#### `crates/fubix-proto/src/objects/mod.rs:1306`

```text
  1303:                 || cutover.previous_heads != previous.heads
  1304:                 || cutover.visibility_floor.is_some()
  1305:                 || !cutover.visibility_snapshot.is_empty()
  1306:                 || cutover.parent_manifest != previous_manifest.commitment()
  1307:                 || cutover.parent_generation != previous.generation
  1308:                 || cutover.new_epoch != previous.key_epoch
  1309:                 || cutover.prior_history != PriorHistoryPolicy::Quarantined
  1310:                 || next.visibility_tip.is_some()
  1311:         })
```

#### `crates/fubix-proto/src/objects/mod.rs:1429`

```text
  1426:         }
  1427:     }
  1428:     let manifest = cells.sign_manifest(
  1429:         previous_manifest.scope,
  1430:         next.version,
  1431:         next.attribution,
  1432:         next.generation,
  1433:         Some(previous_manifest.commitment()),
  1434:         change,
```

#### `crates/fubix-proto/src/objects/mod.rs:1577`

```text
  1574:         || head.cutover.as_ref().is_some_and(|cutover| {
  1575:             cutover.parent_generation >= head.generation
  1576:                 || (cutover.parent_generation.saturating_add(1) == head.generation
  1577:                     && manifest.previous != Some(cutover.parent_manifest))
  1578:         })
  1579:         || (manifest.change == HeadChange::Witness
  1580:             && (manifest.witness_anchor != manifest.previous
  1581:                 || head.witnesses.iter().any(|receipt| {
  1582:                     receipt.manifest_generation.saturating_add(1) != manifest.generation
```

#### `crates/fubix-proto/src/objects/mod.rs:1614`

```text
  1611:         || header.head_manifest.is_some()
  1612:         || header.child_context.as_ref().is_none_or(|context| {
  1613:             context.scope != transition.scope
  1614:                 || context.head_manifest != transition.predecessor_manifest
  1615:                 || context.head_generation != transition.predecessor_generation
  1616:                 || context.grant_id != transition.grant_id
  1617:                 || context.grant_commitment != transition.grant_commitment
  1618:         })
  1619:         || locator_key.transition(transition.commitment()) != locator
```

#### `crates/fubix-proto/src/objects/mod.rs:1652`

```text
  1649:         || sealed.header.key_epoch != transition.key_epoch
  1650:         || sealed.header.child_context.as_ref().is_none_or(|context| {
  1651:             context.scope != transition.scope
  1652:                 || context.head_manifest != transition.predecessor_manifest
  1653:                 || context.head_generation != transition.predecessor_generation
  1654:                 || context.grant_id != transition.grant_id
  1655:                 || context.grant_commitment != transition.grant_commitment
  1656:         })
  1657:     {
```

#### `crates/fubix-proto/src/objects/mod.rs:1804`

```text
  1801:         || header.discriminator != Discriminator::from_id(revision_id.to_bytes())
  1802:         || *revision_id != revision.body.revision_id
  1803:         || context.scope != revision.body.scope
  1804:         || context.head_manifest != revision.body.parent_manifest
  1805:         || context.head_generation != revision.body.parent_generation
  1806:         || context.grant_id != revision.body.grant_id
  1807:         || context.grant_commitment != revision.body.grant_commitment
  1808:         || context
  1809:             .semantic
```

#### `crates/fubix-proto/src/objects/mod.rs:1859`

```text
  1856:         || *target != event.body.target
  1857:         || *parent != event.body.parent
  1858:         || context.scope != event.body.scope
  1859:         || context.head_manifest != event.body.parent_manifest
  1860:         || context.head_generation != event.body.parent_generation
  1861:         || context.grant_id != event.body.grant_id
  1862:         || context.grant_commitment != event.body.grant_commitment
  1863:         || context.semantic_digest(header.version, header.kind, header.key_epoch)
  1864:             != Some(event.hash())
```

#### `crates/fubix-proto/src/objects/mod.rs:1954`

```text
  1951:             grant_id: context.grant_id,
  1952:             scope: context.scope,
  1953:             grant_commitment: context.grant_commitment,
  1954:             parent_manifest: context.head_manifest,
  1955:             parent_generation: context.head_generation,
  1956:         },
  1957:     )?;
  1958:     if context.semantic_digest(
  1959:         sealed.header.version,
```

#### `crates/fubix-proto/src/objects/mod.rs:2001`

```text
  1998:             scope: context.scope,
  1999:             key_epoch: sealed.header.key_epoch,
  2000:             grant_commitment: context.grant_commitment,
  2001:             parent_manifest: context.head_manifest,
  2002:             parent_generation: context.head_generation,
  2003:             parent: *parent,
  2004:         },
  2005:     )?;
  2006:     if context.semantic_digest(
```

#### `crates/fubix-proto/src/objects/mod.rs:2399`

```text
  2396:             crate::ids::ROOT_GRANT_ID,
  2397:         )
  2398:         .unwrap();
  2399:         let parent_manifest = previous_sealed.header.head_manifest.unwrap().commitment();
  2400:         let snapshot = Digest::from_bytes([0x6A; 32]);
  2401:         let cutover = EpochCutover {
  2402:             snapshot,
  2403:             history_floor: snapshot,
  2404:             previous_heads: vec![previous_tip],
```

#### `crates/fubix-proto/src/objects/mod.rs:2407`

```text
  2404:             previous_heads: vec![previous_tip],
  2405:             visibility_floor: None,
  2406:             visibility_snapshot: Vec::new(),
  2407:             parent_manifest,
  2408:             parent_generation: previous.generation,
  2409:             new_epoch: 1,
  2410:             prior_history: PriorHistoryPolicy::RootOnly,
  2411:         };
  2412:         let next = previous.advance(|state| {
```

#### `crates/fubix-proto/src/objects/mod.rs:2435`

```text
  2432: 
  2433:         let mut forgeries = Vec::new();
  2434:         let mut wrong = cutover.clone();
  2435:         wrong.parent_manifest = Digest::from_bytes([0x70; 32]);
  2436:         forgeries.push(wrong);
  2437:         let mut wrong = cutover.clone();
  2438:         wrong.parent_generation = previous.generation.saturating_sub(1);
  2439:         forgeries.push(wrong);
  2440:         let mut wrong = cutover.clone();
```

#### `crates/fubix-proto/src/objects/mod.rs:2603`

```text
  2600:     }
  2601: 
  2602:     #[test]
  2603:     fn witness_receipts_bind_the_exact_predecessor_manifest() {
  2604:         let locator_key = LocatorKey::from_secret(SymmetricKey::new([0x5C; 32]));
  2605:         let locator = locator_key.head();
  2606:         let previous = head();
  2607:         let previous_sealed = seal_head(
  2608:             locator,
```

#### `crates/fubix-proto/src/objects/head.rs:132`

```text
   129:     /// Resolved visibility state at `visibility_floor`, sorted by target.
   130:     pub visibility_snapshot: Vec<VisibilityMark>,
   131:     /// Signed Head manifest that authorized the snapshot child.
   132:     pub parent_manifest: Digest,
   133:     /// Generation of that parent Head.
   134:     pub parent_generation: u64,
   135:     /// Epoch that encrypts the full snapshot.
   136:     pub new_epoch: u32,
   137:     /// Explicit policy for links before either floor.
```

#### `crates/fubix-proto/src/objects/head.rs:153`

```text
   150:                 .visibility_snapshot
   151:                 .windows(2)
   152:                 .all(|pair| pair[0].target < pair[1].target)
   153:             && self.parent_manifest != Digest::default()
   154:             && self.parent_generation > 0
   155:             && self.new_epoch <= MAX_CONTENT_EPOCH
   156:             && match self.prior_history {
   157:                 PriorHistoryPolicy::RootOnly => self.new_epoch > 0,
   158:                 PriorHistoryPolicy::Quarantined => {
```

#### `crates/fubix-proto/src/objects/head.rs:184`

```text
   181:             mark.encode(visibility.item());
   182:         }
   183:         visibility.finish();
   184:         self.parent_manifest.encode(map.key(6));
   185:         map.key(7).uint(self.parent_generation);
   186:         map.key(8).uint(u64::from(self.new_epoch));
   187:         self.prior_history.encode(map.key(9));
   188:         map.finish();
   189:     }
```

#### `crates/fubix-proto/src/objects/head.rs:203`

```text
   200:             .key(5)?
   201:             .array(MAX_VISIBILITY_SNAPSHOT)?
   202:             .collect(VisibilityMark::decode)?;
   203:         let parent_manifest = Digest::decode(map.key(6)?)?;
   204:         let parent_generation = map.key(7)?.uint()?;
   205:         let new_epoch = map.key(8)?.u32()?;
   206:         let prior_history = PriorHistoryPolicy::decode(map.key(9)?)?;
   207:         map.end()?;
   208:         let value = Self {
```

#### `crates/fubix-proto/src/objects/head.rs:214`

```text
   211:             previous_heads,
   212:             visibility_floor,
   213:             visibility_snapshot,
   214:             parent_manifest,
   215:             parent_generation,
   216:             new_epoch,
   217:             prior_history,
   218:         };
   219:         if !value.validate() {
```

#### `crates/fubix-proto/src/objects/revision.rs:130`

```text
   127:     /// Stable commitment to the exact Grant/Persona/rights tuple used to write.
   128:     pub grant_commitment: Digest,
   129:     /// Signed Head manifest that was current when this child was authorized.
   130:     pub parent_manifest: Digest,
   131:     /// Generation of that parent Head state.
   132:     pub parent_generation: u64,
   133:     /// The author's per-Drop Persona public key.
   134:     ///
   135:     /// §6.2.8 records why this field must exist: the reviewed prototype stored a
```

#### `crates/fubix-proto/src/objects/revision.rs:170`

```text
   167: 
   168:     /// Checks the structural invariants that the DAG relies on.
   169:     pub fn validate(&self) -> Result<(), RevisionError> {
   170:         if self.parent_generation == 0 || self.parent_manifest == Digest::default() {
   171:             return Err(RevisionError::WrongHeadContext);
   172:         }
   173:         if self.parents.len() > MAX_PARENTS {
   174:             return Err(RevisionError::TooManyParents);
   175:         }
```

#### `crates/fubix-proto/src/objects/revision.rs:219`

```text
   216:         self.grant_id.encode(map.key(5));
   217:         self.scope.encode(map.key(6));
   218:         self.grant_commitment.encode(map.key(7));
   219:         self.parent_manifest.encode(map.key(8));
   220:         map.key(9).uint(self.parent_generation);
   221:         self.persona.encode(map.key(10));
   222:         map.key(11).uint(u64::from(self.alias_version));
   223:         self.client_time.encode(map.key(12));
   224:         {
```

#### `crates/fubix-proto/src/objects/revision.rs:251`

```text
   248:         let grant_id = GrantId::decode(map.key(5)?)?;
   249:         let scope = DropScope::decode(map.key(6)?)?;
   250:         let grant_commitment = Digest::decode(map.key(7)?)?;
   251:         let parent_manifest = Digest::decode(map.key(8)?)?;
   252:         let parent_generation = map.key(9)?.uint()?;
   253:         let persona = VerifyingKey::decode(map.key(10)?)?;
   254:         let alias_version = map.key(11)?.u16()?;
   255:         let client_time = Timestamp::decode(map.key(12)?)?;
   256:         let (payload_kind, payload) = {
```

#### `crates/fubix-proto/src/objects/revision.rs:279`

```text
   276:             grant_id,
   277:             scope,
   278:             grant_commitment,
   279:             parent_manifest,
   280:             parent_generation,
   281:             persona,
   282:             alias_version,
   283:             client_time,
   284:             payload_kind,
```

#### `crates/fubix-proto/src/objects/revision.rs:476`

```text
   473:         super::ChildContext {
   474:             anchor: Locator::from_bytes([0; 32]),
   475:             scope: self.body.scope,
   476:             head_manifest: self.body.parent_manifest,
   477:             head_generation: self.body.parent_generation,
   478:             grant_id: self.body.grant_id,
   479:             grant_commitment: self.body.grant_commitment,
   480:             semantic: Some(semantic),
   481:         }
```

#### `crates/fubix-proto/src/objects/revision.rs:596`

```text
   593:     pub(crate) grant_id: GrantId,
   594:     pub(crate) scope: DropScope,
   595:     pub(crate) grant_commitment: Digest,
   596:     pub(crate) parent_manifest: Digest,
   597:     pub(crate) parent_generation: u64,
   598: }
   599: 
   600: #[derive(Debug, Clone, PartialEq, Eq)]
   601: struct RevisionPrivate {
```

#### `crates/fubix-proto/src/objects/revision.rs:683`

```text
   680:             grant_id: semantic.grant_id,
   681:             scope: semantic.scope,
   682:             grant_commitment: semantic.grant_commitment,
   683:             parent_manifest: semantic.parent_manifest,
   684:             parent_generation: semantic.parent_generation,
   685:             persona: private.persona,
   686:             alias_version: private.alias_version,
   687:             client_time: private.client_time,
   688:             payload_kind: private.payload_kind,
```

#### `crates/fubix-proto/src/objects/revision.rs:768`

```text
   765:             grant_id: crate::ids::ROOT_GRANT_ID,
   766:             scope: DropScope::from_bytes([4; 16]),
   767:             grant_commitment: Digest::from_bytes([5; 32]),
   768:             parent_manifest: Digest::from_bytes([6; 32]),
   769:             parent_generation: 1,
   770:             persona: persona_key.verifying_key(),
   771:             alias_version: 1,
   772:             client_time: Timestamp::from_secs(1_700_000_000),
   773:             payload_kind: PayloadKind::Snapshot,
```

#### `crates/fubix-proto/src/objects/revision.rs:809`

```text
   806:             Box::new(|b| b.key_epoch = 7),
   807:             Box::new(|b| b.grant_id = GrantId::from_bytes([4; 16])),
   808:             Box::new(|b| b.grant_commitment = Digest::from_bytes([7; 32])),
   809:             Box::new(|b| b.parent_manifest = Digest::from_bytes([8; 32])),
   810:             Box::new(|b| b.parent_generation = 2),
   811:             Box::new(|b| b.persona = persona(9).verifying_key()),
   812:             Box::new(|b| b.alias_version = 99),
   813:             Box::new(|b| b.client_time = Timestamp::from_secs(0)),
   814:             Box::new(|b| b.payload_kind = PayloadKind::Patch),
```

#### `crates/fubix-proto/src/objects/revision.rs:949`

```text
   946:         .with_child_context(crate::objects::ChildContext {
   947:             anchor: Locator::from_bytes([8; 32]),
   948:             scope: revision.body.scope,
   949:             head_manifest: revision.body.parent_manifest,
   950:             head_generation: revision.body.parent_generation,
   951:             grant_id: revision.body.grant_id,
   952:             grant_commitment: revision.body.grant_commitment,
   953:             semantic: Some(semantic),
   954:         });
```

#### `crates/fubix-proto/src/objects/transition.rs:111`

```text
   108:     /// Semantic transition type.
   109:     pub kind: TransitionKind,
   110:     /// Exact predecessor Head manifest.
   111:     pub predecessor_manifest: Digest,
   112:     /// Exact predecessor Head generation.
   113:     pub predecessor_generation: u64,
   114:     /// Selected tips immediately before this transition.
   115:     pub prior_heads: Vec<Digest>,
   116:     /// Selected tips immediately after this transition.
```

#### `crates/fubix-proto/src/objects/transition.rs:138`

```text
   135:     /// absent for revisions.
   136:     pub visibility_target: Option<Digest>,
   137:     /// Head manifest against which the child create permit was issued.
   138:     pub child_parent_manifest: Digest,
   139:     /// Head generation against which the child create permit was issued.
   140:     pub child_parent_generation: u64,
   141:     /// Prior semantic certificate, if any.
   142:     pub previous: Option<TransitionRef>,
   143:     /// Grant authorizing both child creation and publication.
```

#### `crates/fubix-proto/src/objects/transition.rs:162`

```text
   159:     /// Validates shape and the complete before/after relation.
   160:     pub fn validate(&self) -> Result<(), TransitionError> {
   161:         let ordered = |values: &[Digest]| values.windows(2).all(|pair| pair[0] < pair[1]);
   162:         if self.predecessor_manifest == Digest::default()
   163:             || self.predecessor_generation == 0
   164:             || self.child_digest == Digest::default()
   165:             || self.child_ciphertext == Digest::default()
   166:             || self.child_parent_manifest == Digest::default()
   167:             || self.child_parent_generation == 0
```

#### `crates/fubix-proto/src/objects/transition.rs:199`

```text
   196:                     && self.child_parents.is_empty()
   197:                     && self.next_heads == [self.child_digest]
   198:                     && self.previous.is_none()
   199:                     && self.child_parent_manifest == self.predecessor_manifest
   200:                     && self.child_parent_generation == self.predecessor_generation
   201:             }
   202:             TransitionKind::Edit => {
   203:                 revision
   204:                     && self.prior_heads.len() == 1
```

#### `crates/fubix-proto/src/objects/transition.rs:207`

```text
   204:                     && self.prior_heads.len() == 1
   205:                     && self.child_parents == self.prior_heads
   206:                     && self.next_heads == [self.child_digest]
   207:                     && self.child_parent_manifest == self.predecessor_manifest
   208:                     && self.child_parent_generation == self.predecessor_generation
   209:             }
   210:             TransitionKind::BranchAdd => {
   211:                 let mut expected = self.prior_heads.clone();
   212:                 expected.push(self.child_digest);
```

#### `crates/fubix-proto/src/objects/transition.rs:225`

```text
   222:                     && !self.prior_heads.is_empty()
   223:                     && self.child_parents == self.prior_heads
   224:                     && self.next_heads == [self.child_digest]
   225:                     && self.child_parent_manifest == self.predecessor_manifest
   226:                     && self.child_parent_generation == self.predecessor_generation
   227:             }
   228:             TransitionKind::Visibility => {
   229:                 visibility
   230:                     && self.child_parent_manifest == self.predecessor_manifest
```

#### `crates/fubix-proto/src/objects/transition.rs:241`

```text
   238:                     && self.child_parents.is_empty()
   239:                     && self.next_heads == [self.child_digest]
   240:                     && self.next_visibility.is_none()
   241:                     && self.child_parent_manifest == self.predecessor_manifest
   242:                     && self.child_parent_generation == self.predecessor_generation
   243:                     && self.previous.is_some()
   244:             }
   245:         };
   246:         if !relation {
```

#### `crates/fubix-proto/src/objects/transition.rs:267`

```text
   264:         self.version.encode(map.key(1));
   265:         self.scope.encode(map.key(2));
   266:         map.key(3).uint(self.kind.code());
   267:         self.predecessor_manifest.encode(map.key(4));
   268:         map.key(5).uint(self.predecessor_generation);
   269:         encode_digests(map.key(6), &self.prior_heads);
   270:         encode_digests(map.key(7), &self.next_heads);
   271:         encode_optional_digest(map.key(8), self.prior_visibility);
   272:         encode_optional_digest(map.key(9), self.next_visibility);
```

#### `crates/fubix-proto/src/objects/transition.rs:279`

```text
   276:         self.child_ciphertext.encode(map.key(13));
   277:         encode_digests(map.key(14), &self.child_parents);
   278:         encode_optional_digest(map.key(15), self.visibility_parent);
   279:         self.child_parent_manifest.encode(map.key(16));
   280:         map.key(17).uint(self.child_parent_generation);
   281:         {
   282:             let mut auth = map.key(18).map(3);
   283:             self.grant_id.encode(auth.key(1));
   284:             self.grant_commitment.encode(auth.key(2));
```

#### `crates/fubix-proto/src/objects/transition.rs:302`

```text
   299:         let scope = DropScope::decode(map.key(2)?)?;
   300:         let kind = TransitionKind::from_code(map.key(3)?.uint()?)
   301:             .ok_or(codec::CodecError::Invalid("unknown Head-transition kind"))?;
   302:         let predecessor_manifest = Digest::decode(map.key(4)?)?;
   303:         let predecessor_generation = map.key(5)?.uint()?;
   304:         let prior_heads = decode_digests(map.key(6)?)?;
   305:         let next_heads = decode_digests(map.key(7)?)?;
   306:         let prior_visibility = map.key(8)?.option(Digest::decode)?;
   307:         let next_visibility = map.key(9)?.option(Digest::decode)?;
```

#### `crates/fubix-proto/src/objects/transition.rs:314`

```text
   311:         let child_ciphertext = Digest::decode(map.key(13)?)?;
   312:         let child_parents = decode_digests(map.key(14)?)?;
   313:         let visibility_parent = map.key(15)?.option(Digest::decode)?;
   314:         let child_parent_manifest = Digest::decode(map.key(16)?)?;
   315:         let child_parent_generation = map.key(17)?.uint()?;
   316:         let (grant_id, grant_commitment, previous) = {
   317:             let mut auth = map.key(18)?.map()?;
   318:             let grant_id = GrantId::decode(auth.key(1)?)?;
   319:             let grant_commitment = Digest::decode(auth.key(2)?)?;
```

#### `crates/fubix-proto/src/objects/transition.rs:332`

```text
   329:             version,
   330:             scope,
   331:             kind,
   332:             predecessor_manifest,
   333:             predecessor_generation,
   334:             prior_heads,
   335:             next_heads,
   336:             prior_visibility,
   337:             next_visibility,
```

#### `crates/fubix-proto/src/objects/transition.rs:345`

```text
   342:             child_parents,
   343:             visibility_parent,
   344:             visibility_target,
   345:             child_parent_manifest,
   346:             child_parent_generation,
   347:             previous,
   348:             grant_id,
   349:             grant_commitment,
   350:             key_epoch,
```

#### `crates/fubix-proto/src/objects/transition.rs:428`

```text
   425:             version: Version::CURRENT,
   426:             scope: DropScope::from_bytes([1; 16]),
   427:             kind,
   428:             predecessor_manifest: digest(2),
   429:             predecessor_generation: 7,
   430:             prior_heads: prior,
   431:             next_heads,
   432:             prior_visibility: None,
   433:             next_visibility: None,
```

#### `crates/fubix-proto/src/objects/transition.rs:441`

```text
   438:             child_parents: parents,
   439:             visibility_parent: None,
   440:             visibility_target: None,
   441:             child_parent_manifest: digest(2),
   442:             child_parent_generation: 7,
   443:             previous: (kind != TransitionKind::GenesisRevision).then(|| reference(5)),
   444:             grant_id: GrantId::from_bytes([6; 16]),
   445:             grant_commitment: digest(7),
   446:             key_epoch: 0,
```

### authority validation

Matches before overlap reduction: 1842.

#### `formal/FubixV4.tla:22`

```text
    19:    cells |-> h.cells,
    20:    effectiveExpiry |-> h.effectiveExpiry,
    21:    maximumExpiry |-> h.maximumExpiry,
    22:    authorizer |-> h.authorizer]
    23: 
    24: Init ==
    25:   /\ head = [scope |-> "drop-A",
    26:               generation |-> 1,
    27:               previous |-> "genesis",
```

#### `formal/FubixV4.tla:33`

```text
    30:               cells |-> [c \in Cells |-> "old"],
    31:               effectiveExpiry |-> MaxExpiry,
    32:               maximumExpiry |-> MaxExpiry,
    33:               authorizer |-> "root"]
    34:   /\ children = {}
    35:   /\ usedNonces = {"n0"}
    36: 
    37: HeadStep ==
    38:   \E cell \in Cells, value \in Values, grant \in Grants, nonce \in Values:
```

#### `formal/FubixV4.tla:51`

```text
    48:              !.change = cell,
    49:              !.cells[cell] = value,
    50:              !.effectiveExpiry = nextExpiry,
    51:              !.authorizer = grant]
    52:     /\ children' = children
    53:     /\ usedNonces' = usedNonces \cup {nonce}
    54: 
    55: ChildCreate ==
    56:   \E grant \in Grants, nonce \in Values, requestedExpiry \in 1..MaxExpiry:
```

#### `formal/FubixV5.tla:7`

```text
     4: (***************************************************************************)
     5: (* Protocol-v5 safety model. This deliberately includes the state omitted by *)
     6: (* the v4 model: exact command/response nonce binding, durable purge          *)
     7: (* authorization, epoch cutovers, visibility attribution, revocation, and a  *)
     8: (* server that may serve an older valid Head.                                 *)
     9: (***************************************************************************)
    10: 
    11: CONSTANTS Objects, Events, Grants, Nonces, Digests, Manifests,
    12:           MaxGeneration, MaxEpoch
```

#### `formal/FubixV5.tla:14`

```text
    11: CONSTANTS Objects, Events, Grants, Nonces, Digests, Manifests,
    12:           MaxGeneration, MaxEpoch
    13: 
    14: VARIABLES head, liveGrants, revokedGrants, children, visibilityEvents,
    15:           nonceClaims, changedRejected, purgeAuthorizations, deletions,
    16:           localCheckpoint, servedGeneration, rollbackDetected
    17: 
    18: vars == <<head, liveGrants, revokedGrants, children, visibilityEvents,
    19:           nonceClaims, changedRejected, purgeAuthorizations, deletions,
```

#### `formal/FubixV5.tla:22`

```text
    19:           nonceClaims, changedRejected, purgeAuthorizations, deletions,
    20:           localCheckpoint, servedGeneration, rollbackDetected>>
    21: 
    22: Can(g, right) == g \in liveGrants /\ g \notin revokedGrants /\
    23:   (g = "root" \/ (g = "editor" /\ right \in {"read", "append", "hide"}))
    24: 
    25: Init ==
    26:   /\ head = [generation |-> 1,
    27:               manifest |-> "m0",
```

#### `formal/FubixV5.tla:43`

```text
    40:                             parentGeneration |-> 1,
    41:                             newEpoch |-> 0]]
    42:   /\ liveGrants = Grants
    43:   /\ revokedGrants = {}
    44:   /\ children = {
    45:        [object |-> "o0", epoch |-> 0, parents |-> {}, snapshot |-> TRUE,
    46:         grant |-> "root", persona |-> "root", grantCommitment |-> "root",
    47:         parentManifest |-> "m0", parentGeneration |-> 1,
    48:         authorizedWhileLive |-> TRUE]}
```

#### `formal/FubixV5.tla:52`

```text
    49:   /\ visibilityEvents = {}
    50:   /\ nonceClaims = {}
    51:   /\ changedRejected = {}
    52:   /\ purgeAuthorizations = {}
    53:   /\ deletions = {}
    54:   /\ localCheckpoint = 1
    55:   /\ servedGeneration = 1
    56:   /\ rollbackDetected = FALSE
    57: 
```

#### `formal/FubixV5.tla:62`

```text
    59:   \E n \in Nonces, d \in Digests:
    60:     /\ n \notin {claim.nonce : claim \in nonceClaims}
    61:     /\ nonceClaims' = nonceClaims \cup {[nonce |-> n, digest |-> d]}
    62:     /\ UNCHANGED <<head, liveGrants, revokedGrants, children,
    63:                     visibilityEvents, changedRejected, purgeAuthorizations,
    64:                     deletions, localCheckpoint, servedGeneration,
    65:                     rollbackDetected>>
    66: 
    67: RejectChangedCommand ==
```

#### `formal/FubixV5.tla:71`

```text
    68:   \E claim \in nonceClaims, d \in Digests:
    69:     /\ d # claim.digest
    70:     /\ changedRejected' = changedRejected \cup {[nonce |-> claim.nonce, digest |-> d]}
    71:     /\ UNCHANGED <<head, liveGrants, revokedGrants, children,
    72:                     visibilityEvents, nonceClaims, purgeAuthorizations,
    73:                     deletions, localCheckpoint, servedGeneration,
    74:                     rollbackDetected>>
    75: 
    76: CreateChild ==
```

#### `formal/FubixV5.tla:85`

```text
    82:           snapshot |-> FALSE, grant |-> grant, persona |-> grant,
    83:           grantCommitment |-> grant, parentManifest |-> head.manifest,
    84:           parentGeneration |-> head.generation,
    85:           authorizedWhileLive |-> grant \notin revokedGrants]}
    86:     /\ UNCHANGED <<head, liveGrants, revokedGrants, visibilityEvents,
    87:                     nonceClaims, changedRejected, purgeAuthorizations,
    88:                     deletions, localCheckpoint, servedGeneration,
    89:                     rollbackDetected>>
    90: 
```

#### `formal/FubixV5.tla:93`

```text
    90: 
    91: Revoke ==
    92:   \E grant \in liveGrants \ {"root"}:
    93:     /\ revokedGrants' = revokedGrants \cup {grant}
    94:     /\ UNCHANGED <<head, liveGrants, children, visibilityEvents, nonceClaims,
    95:                     changedRejected, purgeAuthorizations, deletions,
    96:                     localCheckpoint, servedGeneration, rollbackDetected>>
    97: 
    98: AppendVisibility ==
```

#### `formal/FubixV5.tla:109`

```text
   106:           epoch |-> head.epoch, grant |-> grant, persona |-> grant,
   107:           grantCommitment |-> grant, parentManifest |-> head.manifest,
   108:           parentGeneration |-> head.generation,
   109:           authorizedWhileLive |-> grant \notin revokedGrants]}
   110:     /\ head' = [head EXCEPT
   111:          !.generation = @ + 1,
   112:          !.manifest = nextManifest,
   113:          !.visibilityTip = event,
   114:          !.visibilityState = @ \cup {target}]
```

#### `formal/FubixV5.tla:116`

```text
   113:          !.visibilityTip = event,
   114:          !.visibilityState = @ \cup {target}]
   115:     /\ head'.generation <= MaxGeneration
   116:     /\ UNCHANGED <<liveGrants, revokedGrants, children, nonceClaims,
   117:                     changedRejected, purgeAuthorizations, deletions,
   118:                     localCheckpoint, servedGeneration, rollbackDetected>>
   119: 
   120: Rotate ==
   121:   \E snapshot \in Objects, nextManifest \in Manifests:
```

#### `formal/FubixV5.tla:132`

```text
   129:           persona |-> "root", grantCommitment |-> "root",
   130:           parentManifest |-> head.manifest,
   131:           parentGeneration |-> head.generation,
   132:           authorizedWhileLive |-> TRUE]}
   133:     /\ head' = [head EXCEPT
   134:          !.generation = @ + 1,
   135:          !.manifest = nextManifest,
   136:          !.epoch = @ + 1,
   137:          !.heads = {snapshot},
```

#### `formal/FubixV5.tla:147`

```text
   144:                        parentManifest |-> head.manifest,
   145:                        parentGeneration |-> head.generation,
   146:                        newEpoch |-> head.epoch + 1]]
   147:     /\ UNCHANGED <<liveGrants, revokedGrants, visibilityEvents, nonceClaims,
   148:                     changedRejected, purgeAuthorizations, deletions,
   149:                     localCheckpoint, servedGeneration, rollbackDetected>>
   150: 
   151: AuthorizePurge ==
   152:   \E d \in Digests,
```

#### `formal/FubixV5.tla:155`

```text
   152:   \E d \in Digests,
   153:       operation \in {"purge", "delete"}, final \in BOOLEAN:
   154:     /\ Can("root", operation)
   155:     /\ purgeAuthorizations' = purgeAuthorizations \cup {
   156:          [anchor |-> head.anchor, digest |-> d, manifest |-> head.manifest,
   157:           generation |-> head.generation, operation |-> operation,
   158:           final |-> final, durable |-> TRUE]}
   159:     /\ UNCHANGED <<head, liveGrants, revokedGrants, children,
   160:                     visibilityEvents, nonceClaims, changedRejected, deletions,
```

#### `formal/FubixV5.tla:164`

```text
   161:                     localCheckpoint, servedGeneration, rollbackDetected>>
   162: 
   163: FinalizeDelete ==
   164:   \E authorization \in purgeAuthorizations:
   165:     /\ authorization.durable
   166:     /\ authorization.final
   167:     /\ authorization.operation = "delete"
   168:     /\ authorization.generation = head.generation
   169:     /\ authorization.manifest = head.manifest
```

#### `formal/FubixV5.tla:171`

```text
   168:     /\ authorization.generation = head.generation
   169:     /\ authorization.manifest = head.manifest
   170:     /\ deletions' = deletions \cup {
   171:          [anchor |-> authorization.anchor,
   172:           digest |-> authorization.digest,
   173:           manifest |-> authorization.manifest,
   174:           generation |-> authorization.generation]}
   175:     /\ UNCHANGED <<head, liveGrants, revokedGrants, children,
   176:                     visibilityEvents, nonceClaims, changedRejected,
```

#### `formal/FubixV5.tla:184`

```text
   181:   /\ localCheckpoint' = head.generation
   182:   /\ servedGeneration' = head.generation
   183:   /\ rollbackDetected' = FALSE
   184:   /\ UNCHANGED <<head, liveGrants, revokedGrants, children,
   185:                   visibilityEvents, nonceClaims, changedRejected,
   186:                   purgeAuthorizations, deletions>>
   187: 
   188: MaliciousServeOld ==
   189:   \E generation \in 1..head.generation:
```

#### `formal/FubixV5.tla:192`

```text
   189:   \E generation \in 1..head.generation:
   190:     /\ servedGeneration' = generation
   191:     /\ rollbackDetected' = (generation < localCheckpoint)
   192:     /\ UNCHANGED <<head, liveGrants, revokedGrants, children,
   193:                     visibilityEvents, nonceClaims, changedRejected,
   194:                     purgeAuthorizations, deletions, localCheckpoint>>
   195: 
   196: Next == ClaimCommand \/ RejectChangedCommand \/ CreateChild \/ Revoke \/
   197:         AppendVisibility \/ Rotate \/ AuthorizePurge \/ FinalizeDelete \/
```

#### `formal/FubixV5.tla:206`

```text
   203:   /\ head.anchor \in Objects
   204:   /\ head.epoch \in 0..MaxEpoch
   205:   /\ liveGrants \subseteq Grants
   206:   /\ revokedGrants \subseteq Grants
   207:   /\ IsFiniteSet(children)
   208:   /\ IsFiniteSet(visibilityEvents)
   209:   /\ IsFiniteSet(purgeAuthorizations)
   210:   /\ IsFiniteSet(deletions)
   211: 
```

#### `formal/FubixV5.tla:217`

```text
   214:     \E claim \in nonceClaims:
   215:       claim.nonce = rejected.nonce /\ rejected.digest # claim.digest
   216: 
   217: DeleteRequiresExactDurableAuthorization ==
   218:   \A deletion \in deletions:
   219:     \E authorization \in purgeAuthorizations:
   220:       /\ authorization.durable
   221:       /\ authorization.final
   222:       /\ authorization.operation = "delete"
```

#### `formal/FubixV5.tla:224`

```text
   221:       /\ authorization.final
   222:       /\ authorization.operation = "delete"
   223:       /\ authorization.anchor = deletion.anchor
   224:       /\ authorization.digest = deletion.digest
   225:       /\ authorization.manifest = deletion.manifest
   226:       /\ authorization.generation = deletion.generation
   227: 
   228: AuthenticatedCurrentEpochCutover ==
   229:   head.epoch = 0 \/
```

#### `formal/FubixV5.tla:243`

```text
   240: 
   241: VisibilityIsGrantPersonaAndEpochBound ==
   242:   \A event \in visibilityEvents:
   243:     /\ event.authorizedWhileLive
   244:     /\ event.grant = event.persona
   245:     /\ event.grantCommitment = event.grant
   246:     /\ event.parentManifest \in Manifests
   247:     /\ event.parentGeneration > 0
   248:     /\ event.epoch <= head.epoch
```

#### `formal/FubixV5.tla:250`

```text
   247:     /\ event.parentGeneration > 0
   248:     /\ event.epoch <= head.epoch
   249: 
   250: RevokedGrantCannotAuthorizeNewState ==
   251:   (\A child \in children:
   252:     /\ child.authorizedWhileLive
   253:     /\ child.persona = child.grant
   254:     /\ child.grantCommitment = child.grant
   255:     /\ child.parentManifest \in Manifests
```

#### `formal/FubixV5.tla:257`

```text
   254:     /\ child.grantCommitment = child.grant
   255:     /\ child.parentManifest \in Manifests
   256:     /\ child.parentGeneration > 0) /\
   257:   (\A event \in visibilityEvents: event.authorizedWhileLive)
   258: 
   259: RollbackAgainstCheckpointIsDetected ==
   260:   servedGeneration < localCheckpoint => rollbackDetected
   261: 
   262: Safety == TypeOK /\ ExactNonceBinding /\ DeleteRequiresExactDurableAuthorization /\
```

#### `formal/FubixV5.tla:265`

```text
   262: Safety == TypeOK /\ ExactNonceBinding /\ DeleteRequiresExactDurableAuthorization /\
   263:           AuthenticatedCurrentEpochCutover /\
   264:           VisibilityIsGrantPersonaAndEpochBound /\
   265:           RevokedGrantCannotAuthorizeNewState /\
   266:           RollbackAgainstCheckpointIsDetected
   267: 
   268: (* One representative instance of each replay/purge class is enough for this *)
   269: (* finite check; identities and values remain nondeterministic.                *)
   270: ModelBound ==
```

#### `formal/FubixV5.tla:273`

```text
   270: ModelBound ==
   271:   /\ Cardinality(nonceClaims) <= 1
   272:   /\ Cardinality(changedRejected) <= 1
   273:   /\ Cardinality(purgeAuthorizations) <= 1
   274:   /\ Cardinality(deletions) <= 1
   275: 
   276: Spec == Init /\ [][Next]_vars
   277: 
   278: =============================================================================
```

#### `formal/FubixV6.tla:5`

```text
     2: EXTENDS Naturals, FiniteSets, TLC
     3: 
     4: (***************************************************************************)
     5: (* Authorized clients may propose arbitrary objects and pointer messages.   *)
     6: (* Only a durable permit plus the typed exact before/after relation changes  *)
     7: (* the Head. The encrypted Grant cache is deliberately outside authority.    *)
     8: (***************************************************************************)
     9: 
    10: CONSTANTS Objects, Grants, MaxHeads, MaxHistory, MaxGeneration
```

#### `formal/FubixV6.tla:100`

```text
    97:       \/ (kind \in {"merge", "rotate"} /\ ValidMerge(p, nextHeads) /\ nextVisibility = head.visibility)
    98:       \/ (kind = "visibility" /\ ValidVisibility(p, nextHeads, nextVisibility)))
    99: 
   100: PublishAuthorizedProposal ==
   101:   \E p \in permits, kind \in {"edit", "branch", "merge", "rotate", "visibility"},
   102:       nextHeads \in SUBSET Objects, nextVisibility \in Objects \cup {"none"}:
   103:     /\ head.generation < MaxGeneration
   104:     /\ Valid(p, kind, nextHeads, nextVisibility)
   105:     /\ head' = [generation |-> head.generation + 1,
```

#### `formal/FubixV6.tla:136`

```text
   133:     /\ UNCHANGED <<head, children, permits, transitions, historyCount,
   134:                     clearACL, authorityCommitment, envelopes, rejected>>
   135: 
   136: Next == CreateArbitraryChild \/ PersistExactChildPermit \/ PublishAuthorizedProposal \/
   137:         RejectInvalidProposal \/ InstallGrantEnvelope \/ MutateIgnoredEncryptedCache
   138: 
   139: TypeOK ==
   140:   /\ head.generation \in 1..MaxGeneration
   141:   /\ head.heads \subseteq Objects
```

#### `formal/fubix-v4-auth.pv:1`

```text
     1: (* Symbolic correspondence model for v4 child authorization and audit Persona binding. *)
     2: 
     3: type key.
     4: type pubkey.
     5: type bitstring.
     6: 
```

#### `formal/fubix-v4-auth.pv:17`

```text
    14: 
    15: event HeadCurrent(bitstring, bitstring).
    16: event GrantCurrent(bitstring, pubkey, pubkey).
    17: event ChildAuthorized(bitstring, bitstring, pubkey).
    18: event ChildStored(bitstring, bitstring, pubkey).
    19: event RevisionAccepted(bitstring, pubkey).
    20: 
    21: free net: channel.
    22: free server_state: channel [private].
```

#### `formal/fubix-v4-auth.pv:34`

```text
    31:   event GrantCurrent(grant_id, api, persona);
    32:   in(net, (body: bitstring, signature: bitstring));
    33:   let (=childreq(scope, current_manifest, grant_id, api, body)) = checksign(signature, api) in
    34:   event ChildAuthorized(body, current_manifest, api);
    35:   event ChildStored(body, current_manifest, api);
    36:   in(net, (revision_body: bitstring, revision_signature: bitstring));
    37:   let (=revision(grant_id, persona, revision_body)) = checksign(revision_signature, persona) in
    38:   event RevisionAccepted(grant_id, persona).
    39: 
```

#### `formal/fubix-v4-auth.pv:47`

```text
    44:   out(net, current_manifest)
    45: 
    46: query body: bitstring, m: bitstring, api: pubkey;
    47:   event(ChildStored(body, m, api)) ==> event(ChildAuthorized(body, m, api)).
    48: query grant_id: bitstring, persona: pubkey;
    49:   event(RevisionAccepted(grant_id, persona)) ==> event(GrantCurrent(grant_id, pk(root_api), persona)).
    50: 
    51: process (!Server | Honest)
```

#### `formal/fubix-v5-auth.pv:17`

```text
    14: 
    15: event NonceClaimed(bitstring, bitstring).
    16: event ExactResponseReplayed(bitstring, bitstring).
    17: event PurgeAuthorized(bitstring, bitstring, bitstring, bitstring).
    18: event DeleteFinalized(bitstring, bitstring, bitstring, bitstring).
    19: event HeadCurrent(bitstring, bitstring).
    20: event GrantCurrent(bitstring, pubkey, pubkey).
    21: event ChildAuthorized(bitstring, bitstring, pubkey).
    22: event ChildStored(bitstring, bitstring, pubkey).
```

#### `formal/fubix-v5-auth.pv:50`

```text
    47:   in(net, (child_body: bitstring, child_signature: bitstring));
    48:   let (=child(scope, current_manifest, grant_id, persona, child_body)) =
    49:       checksign(child_signature, api) in
    50:   event ChildAuthorized(child_body, grant_id, persona);
    51:   out(durable, (child_body, grant_id, persona));
    52: 
    53:   in(durable, (=child_body, =grant_id, =persona));
    54:   event ChildStored(child_body, grant_id, persona);
    55: 
```

#### `formal/fubix-v5-auth.pv:60`

```text
    57:            purge_digest: bitstring, purge_signature: bitstring));
    58:   let (=command(anchor, current_manifest, purge_digest, purge_manifest)) =
    59:       checksign(purge_signature, api) in
    60:   event PurgeAuthorized(anchor, purge_manifest, purge_digest, current_manifest);
    61:   out(durable, (anchor, purge_manifest, purge_digest, current_manifest));
    62: 
    63:   in(durable, (=anchor, =purge_manifest, =purge_digest, =current_manifest));
    64:   event DeleteFinalized(anchor, purge_manifest, purge_digest, current_manifest);
    65: 
```

#### `formal/fubix-v5-auth.pv:108`

```text
   105: query n: bitstring, d: bitstring;
   106:   event(ExactResponseReplayed(n, d)) ==> event(NonceClaimed(n, d)).
   107: query a: bitstring, m: bitstring, d: bitstring, h: bitstring;
   108:   event(DeleteFinalized(a, m, d, h)) ==> event(PurgeAuthorized(a, m, d, h)).
   109: query b: bitstring, g: bitstring, p: pubkey;
   110:   event(ChildStored(b, g, p)) ==> event(ChildAuthorized(b, g, p)).
   111: query b: bitstring, g: bitstring, p: pubkey;
   112:   event(ChildAuthorized(b, g, p)) ==> event(GrantCurrent(g, pk(root_api), p)).
   113: query s: bitstring, f: bitstring, e: bitstring, h: bitstring;
```

#### `formal/fubix-v6-auth.pv:1`

```text
     1: (* Protocol-v6 correspondence model: arbitrary authorized inputs are accepted
     2:    only after exact durable child, transition, ACL, and Grant-envelope checks. *)
     3: 
     4: type key.
     5: type pubkey.
     6: 
```

#### `crates/fubix-cli/src/main.rs:41`

```text
    38: use fubix_proto::keys::RecoveryKey;
    39: use fubix_proto::objects::{AttributionMode, Audience, Document, DocumentFile, MediaKind};
    40: use fubix_proto::recovery;
    41: use fubix_proto::rights::Rights;
    42: use fubix_proto::sigil::Sigil;
    43: use fubix_proto::time::{Duration, MAX_LIFETIME, Timestamp};
    44: use zeroize::Zeroizing;
    45: 
    46: use app::{Context, Options};
```

#### `crates/fubix-cli/src/main.rs:196`

```text
   193:     /// Create an invitation to be granted access to someone else's Drop.
   194:     Invite {
   195:         /// What to ask for.
   196:         #[arg(long, value_enum, default_value_t = GrantRights::Read)]
   197:         rights: GrantRights,
   198:         /// How long the invitation stays usable.
   199:         #[arg(long, default_value = "1d")]
   200:         ttl: String,
   201:         /// A note shown to whoever grants it.
```

#### `crates/fubix-cli/src/main.rs:212`

```text
   209:         /// An invitation token.
   210:         invitation: String,
   211:         /// What to grant.
   212:         #[arg(long, value_enum, default_value_t = GrantRights::Read)]
   213:         rights: GrantRights,
   214:         /// How long the Grant stays valid.
   215:         #[arg(long, default_value = "30d")]
   216:         ttl: String,
   217:     },
```

#### `crates/fubix-cli/src/main.rs:223`

```text
   220:         /// A grant-offer token.
   221:         offer: String,
   222:     },
   223:     /// Revoke a Grant. Stops future writes; retracts nothing already read.
   224:     Revoke {
   225:         /// A fubix link carrying revoke authority.
   226:         link: String,
   227:         /// The Grant identifier, as shown by `fubix status`.
   228:         grant: String,
```

#### `crates/fubix-cli/src/main.rs:315`

```text
   312: }
   313: 
   314: #[derive(Debug, Clone, Copy, ValueEnum)]
   315: enum GrantRights {
   316:     /// Decrypt only.
   317:     Read,
   318:     /// Decrypt, append, edit, merge, and hide.
   319:     Edit,
   320: }
```

#### `crates/fubix-cli/src/main.rs:322`

```text
   319:     Edit,
   320: }
   321: 
   322: impl From<GrantRights> for Rights {
   323:     fn from(value: GrantRights) -> Self {
   324:         match value {
   325:             GrantRights::Read => Self::READER,
   326:             GrantRights::Edit => Self::EDITOR,
   327:         }
```

#### `crates/fubix-cli/src/main.rs:396`

```text
   393:         Command::Status { link } => status(&context, &link).await,
   394:         Command::Sigil { link } => sigil(&context, &link),
   395:         Command::Shelf { action } => shelf(&context, action).await,
   396:         Command::Invite { rights, ttl, note } => invite(&context, rights.into(), &ttl, &note),
   397:         Command::Grant {
   398:             link,
   399:             invitation,
   400:             rights,
   401:             ttl,
```

#### `crates/fubix-cli/src/main.rs:404`

```text
   401:             ttl,
   402:         } => grant(&context, &link, &invitation, rights.into(), &ttl).await,
   403:         Command::Countersign { offer } => countersign(&context, &offer),
   404:         Command::Revoke { link, grant } => revoke(&context, &link, &grant).await,
   405:     }
   406: }
   407: 
   408: // ---------------------------------------------------------------------------
   409: // Identity
```

#### `crates/fubix-cli/src/main.rs:797`

```text
   794:         ShareTier::Control => {
   795:             // An editor key cannot be relabelled as control. Scoped edit access
   796:             // is issued only through the countersigned Grant workflow.
   797:             capability.require(Rights::CONTROLLER)?;
   798:             capability
   799:         }
   800:     };
   801:     print!(
   802:         "{}",
```

#### `crates/fubix-cli/src/main.rs:836`

```text
   833:                 context.style.dim(&record.grant_id.short()),
   834:                 context
   835:                     .style
   836:                     .accent(&format!("{:<24}", record.rights.to_string())),
   837:                 if record.revoked {
   838:                     context.style.warn("revoked")
   839:                 } else {
   840:                     String::new()
   841:                 }
```

#### `crates/fubix-cli/src/main.rs:943`

```text
   940: // Grants
   941: // ---------------------------------------------------------------------------
   942: 
   943: fn invite(context: &Context, rights: Rights, ttl: &str, note: &str) -> Result<()> {
   944:     let roots = context.roots()?;
   945:     let invitation_id = InvitationId::random()?;
   946:     let delegate = Delegate::invite(
   947:         &roots.device_root,
   948:         invitation_id,
```

#### `crates/fubix-cli/src/main.rs:950`

```text
   947:         &roots.device_root,
   948:         invitation_id,
   949:         Context::SUITE,
   950:         rights,
   951:         context.now().saturating_add(parse_ttl(ttl)?),
   952:         note,
   953:     );
   954: 
   955:     println!("{}", context.style.strong("Invitation"));
```

#### `crates/fubix-cli/src/main.rs:985`

```text
   982:     context: &Context,
   983:     link: &str,
   984:     invitation: &str,
   985:     rights: Rights,
   986:     ttl: &str,
   987: ) -> Result<()> {
   988:     let invitation: fubix_proto::objects::Invitation =
   989:         envelope::decode(envelope::INVITATION, invitation)?;
   990:     let drop = open_drop(context, link).await?;
```

#### `crates/fubix-cli/src/main.rs:993`

```text
   990:     let drop = open_drop(context, link).await?;
   991: 
   992:     let terms = OfferTerms {
   993:         rights,
   994:         valid_from: Timestamp::EPOCH,
   995:         valid_until: context.now().saturating_add(parse_ttl(ttl)?),
   996:         max_delegation_depth: 0,
   997:         epochs: vec![drop.head().key_epoch],
   998:     };
```

#### `crates/fubix-cli/src/main.rs:1030`

```text
  1027:         &roots.device_root,
  1028:         invitation.invitation_id,
  1029:         signed.offer.version.suite,
  1030:         invitation.requested_rights,
  1031:         invitation.expiry,
  1032:         invitation.note,
  1033:     );
  1034: 
  1035:     // The Persona is per-Drop, so it can only be derived once the offer's scope
```

#### `crates/fubix-cli/src/main.rs:1043`

```text
  1040:     let (grant, capability) = delegate.countersign(
  1041:         signed.offer,
  1042:         signed.signature,
  1043:         Rights::CONTROLLER,
  1044:         context.now(),
  1045:         &persona,
  1046:     )?;
  1047: 
  1048:     println!("{}", context.style.strong("Countersigned"));
```

#### `crates/fubix-cli/src/main.rs:1066`

```text
  1063:     Ok(())
  1064: }
  1065: 
  1066: async fn revoke(context: &Context, link: &str, grant: &str) -> Result<()> {
  1067:     let grant_id = GrantId::from_base32(grant)
  1068:         .ok_or_else(|| CliError::Usage("that is not a grant identifier".into()))?;
  1069:     let mut drop = open_drop(context, link).await?;
  1070:     drop.revoke_grant(grant_id).await?;
  1071:     println!("Revoked.");
```

#### `crates/fubix-cli/src/main.rs:1262`

```text
  1259: 
  1260:     #[test]
  1261:     fn share_tiers_map_to_capability_tiers() {
  1262:         assert_eq!(Rights::from(GrantRights::Read), Rights::READER);
  1263:         assert_eq!(Rights::from(GrantRights::Edit), Rights::EDITOR);
  1264:         assert_eq!(
  1265:             AttributionMode::from(Attribution::Audit),
  1266:             AttributionMode::Audit
  1267:         );
```

#### `crates/fubix-proto/src/ids.rs:126`

```text
   123: opaque_id! {
   124:     /// The per-Drop scope nonce, written `D` in §12.
   125:     ///
   126:     /// Every per-Drop key — Persona, content root, authorization — descends from
   127:     /// the root hierarchy through this value, so two Drops share no key material
   128:     /// and expose no common public value to the server (`R-ID-02`).
   129:     DropScope, 16
   130: }
   131: 
```

#### `crates/fubix-proto/src/ids.rs:143`

```text
   140: }
   141: 
   142: opaque_id! {
   143:     /// Identifies a Grant, and is the handle through which it is revoked.
   144:     GrantId, 16
   145: }
   146: 
   147: opaque_id! {
   148:     /// Identifies a one-time invitation.
```

#### `crates/fubix-proto/src/lib.rs:35`

```text
    32: //! | [`suite`] | Authenticated version and algorithm-suite identifiers | `R-CRYPTO-02/03` |
    33: //! | [`time`] | Immutable lifetime boundaries and coarse buckets | §17, `R-LIFE-01` |
    34: //! | [`ids`] | Non-interchangeable opaque identifiers | §16 |
    35: //! | [`rights`] | The Grant rights bitmap | §15.4 |
    36: //! | [`keys`] | The Recovery-Key hierarchy and per-Drop derivation | §8, §12 |
    37: //! | [`recovery`] | Recovery-Key encoding, checksums, and passphrase wrapping | §8.1 |
    38: //! | [`sigil`] | Deterministic local identicons and aliases | §12 |
    39: //! | [`capability`] | Read / Edit / Control capabilities and link handling | §10 |
    40: //! | [`padding`] | Length-class padding for stored objects and network frames | §20 |
```

#### `crates/fubix-proto/src/lib.rs:64`

```text
    61: pub mod objects;
    62: pub mod padding;
    63: pub mod recovery;
    64: pub mod rights;
    65: pub mod sigil;
    66: pub mod suite;
    67: pub mod time;
    68: 
    69: pub mod wire;
```

#### `crates/fubix-proto/src/lib.rs:85`

```text
    82:     SealedObject, VisibilityEvent,
    83: };
    84: pub use padding::Profile as PaddingProfile;
    85: pub use rights::Rights;
    86: pub use sigil::Sigil;
    87: pub use suite::{PROTOCOL_VERSION, Suite, Version};
    88: pub use time::{Duration, Lifetime, MAX_LIFETIME, MAX_LIFETIME_SECS, Timestamp};
```

#### `crates/fubix-store/src/lib.rs:9`

```text
     6: //!
     7: //! The store holds an opaque locator, padded ciphertext (split into semantic
     8: //! cells for a Head), and a policy record: kind, generation, coarse timestamps,
     9: //! expiry, immutable boundary, an attenuated authorization graph, and an optional
    10: //! control anchor. It has no account or Shelf and receives no plaintext or keys.
    11: //! The control anchor deliberately lets it group immutable children with their
    12: //! current Head; selected revision digests and authority-parent shape are also
    13: //! visible. Those disclosures are the cost of server-enforced semantic rights,
    14: //! current revocation, and safe destructive authorization.
```

#### `crates/fubix-store/src/lib.rs:23`

```text
    20: //! | `R-LIFE-01` — the maximum expiry is immutable from creation | [`record::ObjectRecord::lifetime`] |
    21: //! | `R-LIFE-02` — expired records cannot be mutated or resurrected | [`engine`] check order |
    22: //! | `R-LIFE-03` — locator reuse is blocked through the original lifetime | [`record::Tombstone`] |
    23: //! | `R-ERROR-01` — missing, expired, deleted, and unauthorized are one answer | [`record::Outcome::Unavailable`] |
    24: //! | `R-STORAGE-01` — durable, atomic, repairable, crash-tested | [`shard`], [`Store::check`] |
    25: //! | §13.3 — compare-and-swap on a monotonic generation | [`engine::compare_and_swap`] |
    26: //! | §16.4 — idempotent operations, indexed expiry, sharded concurrency | [`engine`], [`shard`] |
    27: //!
    28: //! ## Shape
```

#### `crates/fubix-cli/src/render.rs:106`

```text
   103:     let _ = writeln!(out, "{} link", style.strong(tier.name()));
   104:     let _ = writeln!(out, "    {}", style.accent(&capability.to_link(origin)));
   105:     let _ = writeln!(out);
   106:     let _ = writeln!(out, "    carries      {}", capability.rights);
   107:     let _ = writeln!(
   108:         out,
   109:         "    key          {}",
   110:         if capability.content.is_complete() {
   111:             "in the link"
```

#### `crates/fubix-cli/src/render.rs:264`

```text
   261: 
   262: fn entry_line(entry: &CatalogDescriptor, now: Timestamp, style: Style) -> String {
   263:     let title = entry.title.as_deref().unwrap_or("untitled");
   264:     let tier = fubix_proto::capability::Tier::of(entry.authority.rights);
   265:     format!(
   266:         "  {}  {}  {}  {}",
   267:         style.dim(&entry.scope.short()),
   268:         style.accent(&format!("{title:<28}")),
   269:         style.dim(&format!("{:<8}", tier.name())),
```

#### `crates/fubix-client/src/lib.rs:24`

```text
    21: //! ## What this client is careful about
    22: //!
    23: //! * **It never invents a distinction the protocol refuses to make.** Missing,
    24: //!   expired, deleted, and unauthorized arrive as one answer, and
    25: //!   [`error::ClientError::Unavailable`] says all four.
    26: //! * **It fails closed.** Local state that does not decrypt poisons the store
    27: //!   rather than being replaced with an empty one (§6.2.19), and an object that
    28: //!   does not authenticate is [`error::ClientError::Tampered`], not a warning.
    29: //! * **It never silently loses an edit.** Concurrent writes become branches; a
```

#### `crates/fubix-proto/src/keys.rs:26`

```text
    23: //!    that consumes it is [`RecoveryKey::roots`].
    24: //! 4. No value derived globally from `R` is sent to the server — `K_check` exists
    25: //!    solely to compare a re-entered Recovery Key against local state.
    26: //! 5. Every Drop receives independent random content and authorization material —
    27: //!    [`DropSecrets::generate`] draws from the CSPRNG; nothing about a Drop is
    28: //!    derived from `R` except its Persona.
    29: //! 6. Every protocol object carries an authenticated version and suite.
    30: //! 7. Recovery input is checksummed locally before network access.
    31: //! 8. A user phrase may wrap `R` locally, but never replaces it.
```

#### `crates/fubix-proto/src/keys.rs:199`

```text
   196: /// Holding it confers the ability to derive every locator and every content
   197: /// epoch key of a Drop, past and future. It is therefore the material behind a
   198: /// Read *or* Edit link, and it is deliberately *not* sufficient to mutate
   199: /// anything: server authorization lives in a separate, independent key.
   200: #[derive(Clone, PartialEq, Eq)]
   201: pub struct DropRoot(SymmetricKey);
   202: 
   203: impl DropRoot {
   204:     /// Generates a fresh Drop root.
```

#### `crates/fubix-proto/src/keys.rs:361`

```text
   358:     }
   359: }
   360: 
   361: /// The private half of a server authorization identity.
   362: ///
   363: /// This is the key that signs mutation requests (§16.2). It is generated
   364: /// independently of every content key, which is the whole reason a Read
   365: /// capability cannot be escalated into an Edit capability: a reader holds
   366: /// material that decrypts, and no material that authorizes.
```

#### `crates/fubix-proto/src/keys.rs:371`

```text
   368: pub struct AuthoritySeed(SymmetricKey);
   369: 
   370: impl AuthoritySeed {
   371:     /// Generates a fresh authorization identity.
   372:     pub fn generate() -> Result<Self, random::RandomError> {
   373:         SymmetricKey::random().map(Self)
   374:     }
   375: 
   376:     /// Wraps existing material.
```

#### `crates/fubix-proto/src/keys.rs:386`

```text
   383:         self.0.expose()
   384:     }
   385: 
   386:     /// The signing key used for request authorization.
   387:     pub fn signing_key(&self) -> SigningKey {
   388:         SigningKey::from_seed(&kdf::derive::<32>(&self.0, &[labels::API_KEY_SEED]))
   389:     }
   390: 
   391:     /// The public key the server stores and checks against.
```

#### `crates/fubix-proto/src/keys.rs:409`

```text
   406:     pub scope: DropScope,
   407:     /// Content and locator material.
   408:     pub root: DropRoot,
   409:     /// The creator's server authorization identity.
   410:     pub authority: AuthoritySeed,
   411: }
   412: 
   413: impl DropSecrets {
   414:     /// Generates independent material for a new Drop (§8 rule 5).
```

#### `crates/fubix-proto/src/keys.rs:596`

```text
   593: 
   594:     /// A Read capability must not be escalatable into an Edit capability.
   595:     #[test]
   596:     fn content_material_does_not_yield_authorization_material() {
   597:         let secrets = DropSecrets::generate().unwrap();
   598:         // Everything a reader holds:
   599:         let locator_key = secrets.root.locator_key();
   600:         let content = secrets.root.content_root();
   601:         // None of it equals, or derives, the authorization seed.
```

#### `crates/fubix-proto/src/wire.rs:43`

```text
    40: //!
    41: //! # Uniform failure
    42: //!
    43: //! §16.3 and `R-ERROR-01`: missing, expired, deleted, and unauthorized must be
    44: //! indistinguishable in status, body class, and coarse timing. The rule that makes
    45: //! this implementable without also destroying diagnosability is stated once here
    46: //! and enforced by the server:
    47: //!
    48: //! > **Every failure that occurs before request authorization succeeds collapses
```

#### `crates/fubix-proto/src/wire.rs:53`

```text
    50: //! > a registered authority may a response be specific.**
    51: //!
    52: //! An unauthenticated prober therefore learns one bit — "the server is up" — from
    53: //! every locator it tries, while an authorized client still gets a usable
    54: //! conflict or quota error.
    55: 
    56: use core::fmt;
    57: 
    58: use crate::codec::{self, Decode, Encode, Reader, Writer};
```

#### `crates/fubix-proto/src/wire.rs:64`

```text
    61: use crate::labels;
    62: use crate::objects::{ObjectKind, SealedObject};
    63: use crate::padding::{self, Profile};
    64: use crate::rights::Rights;
    65: use crate::suite::PROTOCOL_VERSION;
    66: use crate::time::Timestamp;
    67: 
    68: /// Largest request or response frame, before padding.
    69: pub const MAX_FRAME: usize = padding::MAX_PAYLOAD;
```

#### `crates/fubix-proto/src/wire.rs:116`

```text
   113:     HeadRotate = 8,
   114:     /// Add an authority without changing existing authorities.
   115:     HeadDelegate = 9,
   116:     /// Revoke existing authorities without adding or broadening any.
   117:     HeadRevoke = 10,
   118:     /// Update only the consistency-witness cell.
   119:     HeadWitness = 11,
   120:     /// Replace a catalog slot at an expected generation.
   121:     CatalogCas = 12,
```

### epoch binding

Matches before overlap reduction: 1148.

#### `formal/FubixV5.tla:7`

```text
     4: (***************************************************************************)
     5: (* Protocol-v5 safety model. This deliberately includes the state omitted by *)
     6: (* the v4 model: exact command/response nonce binding, durable purge          *)
     7: (* authorization, epoch cutovers, visibility attribution, revocation, and a  *)
     8: (* server that may serve an older valid Head.                                 *)
     9: (***************************************************************************)
    10: 
    11: CONSTANTS Objects, Events, Grants, Nonces, Digests, Manifests,
    12:           MaxGeneration, MaxEpoch
```

#### `formal/FubixV5.tla:29`

```text
    26:   /\ head = [generation |-> 1,
    27:               manifest |-> "m0",
    28:               anchor |-> "o0",
    29:               epoch |-> 0,
    30:               heads |-> {"o0"},
    31:               visibilityTip |-> "none",
    32:               visibilityState |-> {},
    33:               cutover |-> [active |-> FALSE,
    34:                             snapshot |-> "o0",
```

#### `formal/FubixV5.tla:41`

```text
    38:                             visibilitySnapshot |-> {},
    39:                             parentManifest |-> "m0",
    40:                             parentGeneration |-> 1,
    41:                             newEpoch |-> 0]]
    42:   /\ liveGrants = Grants
    43:   /\ revokedGrants = {}
    44:   /\ children = {
    45:        [object |-> "o0", epoch |-> 0, parents |-> {}, snapshot |-> TRUE,
    46:         grant |-> "root", persona |-> "root", grantCommitment |-> "root",
```

#### `formal/FubixV5.tla:81`

```text
    78:     /\ object \notin {child.object : child \in children}
    79:     /\ Can(grant, "append")
    80:     /\ children' = children \cup {
    81:          [object |-> object, epoch |-> head.epoch, parents |-> head.heads,
    82:           snapshot |-> FALSE, grant |-> grant, persona |-> grant,
    83:           grantCommitment |-> grant, parentManifest |-> head.manifest,
    84:           parentGeneration |-> head.generation,
    85:           authorizedWhileLive |-> grant \notin revokedGrants]}
    86:     /\ UNCHANGED <<head, liveGrants, revokedGrants, visibilityEvents,
```

#### `formal/FubixV5.tla:106`

```text
   103:     /\ Can(grant, "hide")
   104:     /\ visibilityEvents' = visibilityEvents \cup {
   105:          [event |-> event, target |-> target, parent |-> head.visibilityTip,
   106:           epoch |-> head.epoch, grant |-> grant, persona |-> grant,
   107:           grantCommitment |-> grant, parentManifest |-> head.manifest,
   108:           parentGeneration |-> head.generation,
   109:           authorizedWhileLive |-> grant \notin revokedGrants]}
   110:     /\ head' = [head EXCEPT
   111:          !.generation = @ + 1,
```

#### `formal/FubixV5.tla:123`

```text
   120: Rotate ==
   121:   \E snapshot \in Objects, nextManifest \in Manifests:
   122:     /\ Can("root", "rotate")
   123:     /\ head.epoch < MaxEpoch
   124:     /\ head.generation < MaxGeneration
   125:     /\ snapshot \notin {child.object : child \in children}
   126:     /\ children' = children \cup {
   127:          [object |-> snapshot, epoch |-> head.epoch + 1,
   128:           parents |-> head.heads, snapshot |-> TRUE, grant |-> "root",
```

#### `formal/FubixV5.tla:136`

```text
   133:     /\ head' = [head EXCEPT
   134:          !.generation = @ + 1,
   135:          !.manifest = nextManifest,
   136:          !.epoch = @ + 1,
   137:          !.heads = {snapshot},
   138:          !.cutover = [active |-> TRUE,
   139:                        snapshot |-> snapshot,
   140:                        historyFloor |-> snapshot,
   141:                        previousHeads |-> head.heads,
```

#### `formal/FubixV5.tla:146`

```text
   143:                        visibilitySnapshot |-> head.visibilityState,
   144:                        parentManifest |-> head.manifest,
   145:                        parentGeneration |-> head.generation,
   146:                        newEpoch |-> head.epoch + 1]]
   147:     /\ UNCHANGED <<liveGrants, revokedGrants, visibilityEvents, nonceClaims,
   148:                     changedRejected, purgeAuthorizations, deletions,
   149:                     localCheckpoint, servedGeneration, rollbackDetected>>
   150: 
   151: AuthorizePurge ==
```

#### `formal/FubixV5.tla:204`

```text
   201:   /\ head.generation \in 1..MaxGeneration
   202:   /\ head.manifest \in Manifests
   203:   /\ head.anchor \in Objects
   204:   /\ head.epoch \in 0..MaxEpoch
   205:   /\ liveGrants \subseteq Grants
   206:   /\ revokedGrants \subseteq Grants
   207:   /\ IsFiniteSet(children)
   208:   /\ IsFiniteSet(visibilityEvents)
   209:   /\ IsFiniteSet(purgeAuthorizations)
```

#### `formal/FubixV5.tla:228`

```text
   225:       /\ authorization.manifest = deletion.manifest
   226:       /\ authorization.generation = deletion.generation
   227: 
   228: AuthenticatedCurrentEpochCutover ==
   229:   head.epoch = 0 \/
   230:     /\ head.cutover.active
   231:     /\ head.cutover.snapshot = head.cutover.historyFloor
   232:     /\ head.cutover.newEpoch = head.epoch
   233:     /\ head.cutover.parentGeneration < head.generation
```

#### `formal/FubixV5.tla:238`

```text
   235:     /\ \E child \in children:
   236:          /\ child.object = head.cutover.snapshot
   237:          /\ child.snapshot
   238:          /\ child.epoch = head.epoch
   239:          /\ child.parents = head.cutover.previousHeads
   240: 
   241: VisibilityIsGrantPersonaAndEpochBound ==
   242:   \A event \in visibilityEvents:
   243:     /\ event.authorizedWhileLive
```

#### `formal/FubixV5.tla:248`

```text
   245:     /\ event.grantCommitment = event.grant
   246:     /\ event.parentManifest \in Manifests
   247:     /\ event.parentGeneration > 0
   248:     /\ event.epoch <= head.epoch
   249: 
   250: RevokedGrantCannotAuthorizeNewState ==
   251:   (\A child \in children:
   252:     /\ child.authorizedWhileLive
   253:     /\ child.persona = child.grant
```

#### `formal/FubixV5.tla:263`

```text
   260:   servedGeneration < localCheckpoint => rollbackDetected
   261: 
   262: Safety == TypeOK /\ ExactNonceBinding /\ DeleteRequiresExactDurableAuthorization /\
   263:           AuthenticatedCurrentEpochCutover /\
   264:           VisibilityIsGrantPersonaAndEpochBound /\
   265:           RevokedGrantCannotAuthorizeNewState /\
   266:           RollbackAgainstCheckpointIsDetected
   267: 
   268: (* One representative instance of each replay/purge class is enough for this *)
```

#### `formal/fubix-v5-auth.pv:66`

```text
    63:   in(durable, (=anchor, =purge_manifest, =purge_digest, =current_manifest));
    64:   event DeleteFinalized(anchor, purge_manifest, purge_digest, current_manifest);
    65: 
    66:   in(net, (snapshot: bitstring, floor: bitstring, epoch: bitstring,
    67:            cutover_signature: bitstring));
    68:   let (=cutover(scope, current_manifest, snapshot, floor, epoch)) =
    69:       checksign(cutover_signature, api) in
    70:   if floor = snapshot then
    71:     event CutoverAccepted(snapshot, floor, epoch, current_manifest);
```

#### `formal/fubix-v5-auth.pv:97`

```text
    94:             sign(command(scope, current_manifest, purge_digest, purge_manifest),
    95:                  root_api)));
    96:   new snapshot: bitstring;
    97:   new epoch: bitstring;
    98:   out(net, (snapshot, snapshot, epoch,
    99:             sign(cutover(scope, current_manifest, snapshot, snapshot, epoch), root_api)));
   100:   new visibility_body: bitstring;
   101:   out(net, (visibility_body,
   102:             sign(visibility(scope, current_manifest, grant_id,
```

#### `crates/fubix-cli/src/main.rs:713`

```text
   710: 
   711: async fn rotate(context: &Context, link: &str) -> Result<()> {
   712:     let mut drop = open_drop(context, link).await?;
   713:     let epoch = drop.rotate().await?;
   714:     println!("Rotated to content epoch {epoch}.");
   715:     println!(
   716:         "{}",
   717:         context.style.dim(
   718:             "Grants issued from now on reach only this epoch and later ones. Anyone who already \
```

#### `crates/fubix-cli/src/main.rs:792`

```text
   789:     let derived = match tier {
   790:         ShareTier::Read => {
   791:             let drop = open_drop(context, link).await?;
   792:             drop.capability().to_read_only(drop.head().key_epoch)?
   793:         }
   794:         ShareTier::Control => {
   795:             // An editor key cannot be relabelled as control. Scoped edit access
   796:             // is issued only through the countersigned Grant workflow.
   797:             capability.require(Rights::CONTROLLER)?;
```

#### `crates/fubix-cli/src/main.rs:994`

```text
   991: 
   992:     let terms = OfferTerms {
   993:         rights,
   994:         valid_from: Timestamp::EPOCH,
   995:         valid_until: context.now().saturating_add(parse_ttl(ttl)?),
   996:         max_delegation_depth: 0,
   997:         epochs: vec![drop.head().key_epoch],
   998:     };
   999:     let grant_id = GrantId::random()?;
```

#### `crates/fubix-cli/src/render.rs:322`

```text
   319: 
   320:     #[test]
   321:     fn timestamps_are_labelled_as_claimed_by_their_author() {
   322:         let text = history(&[], Timestamp::EPOCH, Style::plain());
   323:         assert!(text.contains("not evidence"));
   324:     }
   325: 
   326:     #[test]
   327:     fn a_sigil_is_labelled_as_a_recognition_aid() {
```

#### `crates/fubix-proto/src/keys.rs:197`

```text
   194: /// The per-Drop root secret, written `K_drop`.
   195: ///
   196: /// Holding it confers the ability to derive every locator and every content
   197: /// epoch key of a Drop, past and future. It is therefore the material behind a
   198: /// Read *or* Edit link, and it is deliberately *not* sufficient to mutate
   199: /// anything: server authorization lives in a separate, independent key.
   200: #[derive(Clone, PartialEq, Eq)]
   201: pub struct DropRoot(SymmetricKey);
   202: 
```

#### `crates/fubix-proto/src/keys.rs:242`

```text
   239:         LocatorKey(kdf::derive::<32>(&self.0, &[labels::OBJECT_LOCATOR]))
   240:     }
   241: 
   242:     /// The content root, from which every epoch key descends.
   243:     pub fn content_root(&self) -> ContentRoot {
   244:         ContentRoot(kdf::derive::<32>(&self.0, &[labels::DROP_CONTENT_ROOT]))
   245:     }
   246: 
   247:     /// The content key for one epoch.
```

#### `crates/fubix-proto/src/keys.rs:249`

```text
   246: 
   247:     /// The content key for one epoch.
   248:     pub fn epoch_key(&self, epoch: u32) -> SymmetricKey {
   249:         self.content_root().epoch_key(epoch)
   250:     }
   251: }
   252: 
   253: impl fmt::Debug for DropRoot {
   254:     fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
```

#### `crates/fubix-proto/src/keys.rs:259`

```text
   256:     }
   257: }
   258: 
   259: /// The content root of one Drop, from which per-epoch keys descend.
   260: #[derive(Clone, PartialEq, Eq)]
   261: pub struct ContentRoot(SymmetricKey);
   262: 
   263: impl ContentRoot {
   264:     /// Wraps existing material.
```

#### `crates/fubix-proto/src/keys.rs:274`

```text
   271:         self.0.expose()
   272:     }
   273: 
   274:     /// Derives the content key for `epoch`.
   275:     ///
   276:     /// Rotation increments the epoch. Because a Grant may convey individual epoch
   277:     /// keys rather than this root, a recipient added after a rotation can be
   278:     /// denied every prior epoch — the "future-key redaction" of §13.5. It does
   279:     /// not, and cannot, retract plaintext a prior reader already holds.
```

#### `crates/fubix-proto/src/keys.rs:281`

```text
   278:     /// denied every prior epoch — the "future-key redaction" of §13.5. It does
   279:     /// not, and cannot, retract plaintext a prior reader already holds.
   280:     pub fn epoch_key(&self, epoch: u32) -> SymmetricKey {
   281:         kdf::derive::<32>(&self.0, &[labels::CONTENT_EPOCH_KEY, &epoch.to_be_bytes()])
   282:     }
   283: }
   284: 
   285: impl fmt::Debug for ContentRoot {
   286:     fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
```

#### `crates/fubix-proto/src/keys.rs:591`

```text
   588:         assert_ne!(first.scope, second.scope);
   589:         assert_ne!(first.head_locator(), second.head_locator());
   590:         assert_ne!(first.authority.public(), second.authority.public());
   591:         assert_ne!(first.root.epoch_key(0), second.root.epoch_key(0));
   592:     }
   593: 
   594:     /// A Read capability must not be escalatable into an Edit capability.
   595:     #[test]
   596:     fn content_material_does_not_yield_authorization_material() {
```

#### `crates/fubix-proto/src/keys.rs:608`

```text
   605:     }
   606: 
   607:     #[test]
   608:     fn epoch_keys_are_independent_across_epochs() {
   609:         let root = DropRoot::generate().unwrap();
   610:         let keys: Vec<_> = (0..8).map(|epoch| root.epoch_key(epoch)).collect();
   611:         for (index, left) in keys.iter().enumerate() {
   612:             for right in keys.iter().skip(index + 1) {
   613:                 assert_ne!(left, right);
```

#### `crates/fubix-proto/src/time.rs:33`

```text
    30: /// Tolerance applied when comparing a client-supplied expiry against server time.
    31: pub const CLOCK_SKEW_TOLERANCE_SECS: u64 = 300;
    32: 
    33: /// A point in time, in whole seconds since the Unix epoch.
    34: #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
    35: pub struct Timestamp(u64);
    36: 
    37: impl Timestamp {
    38:     /// The Unix epoch.
```

#### `crates/fubix-proto/src/time.rs:43`

```text
    40:     /// The largest representable timestamp.
    41:     pub const MAX: Self = Self(u64::MAX);
    42: 
    43:     /// Constructs a timestamp from whole seconds since the Unix epoch.
    44:     pub const fn from_secs(secs: u64) -> Self {
    45:         Self(secs)
    46:     }
    47: 
    48:     /// Returns whole seconds since the Unix epoch.
```

#### `crates/fubix-proto/src/time.rs:204`

```text
   201:     /// specified maximum retention period.
   202:     ///
   203:     /// Drop objects use [`Lifetime::new`]. Catalog slots use this constructor so
   204:     /// their descriptor can outlive the newest Drop in an epoch by one complete
   205:     /// catalog epoch; the store selects that policy from the authenticated object
   206:     /// kind, never from a client-supplied duration.
   207:     pub fn with_maximum(created_at: Timestamp, maximum: Duration) -> Self {
   208:         let created_at = created_at.coarse();
   209:         Self {
```

#### `crates/fubix-proto/src/time.rs:277`

```text
   274:         let t = Timestamp::from_secs(3600 * 5 + 1799);
   275:         assert_eq!(t.coarse().as_secs(), 3600 * 5);
   276:         assert_eq!(t.coarse().coarse(), t.coarse());
   277:         assert_eq!(Timestamp::from_secs(3599).coarse(), Timestamp::EPOCH);
   278:     }
   279: 
   280:     #[test]
   281:     fn arbitrary_buckets_truncate() {
   282:         let t = Timestamp::from_secs(1_000_000);
```

#### `crates/fubix-proto/src/time.rs:347`

```text
   344:         assert_eq!(Timestamp::MAX.saturating_add(MAX_LIFETIME), Timestamp::MAX);
   345:         assert_eq!(Timestamp::MAX.checked_add(Duration::from_secs(1)), None);
   346:         assert_eq!(
   347:             Timestamp::EPOCH.saturating_since(Timestamp::MAX),
   348:             Duration::ZERO
   349:         );
   350:         assert_eq!(Duration::from_days(u64::MAX).as_secs(), u64::MAX);
   351:     }
   352: 
```

#### `crates/fubix-proto/src/wire.rs:32`

```text
    29: //! reusable private secret. Here the server stores only public keys, and each
    30: //! mutation carries a signature over a [`RequestContext`] that names the
    31: //! operation, the object, the expected generation, a single-use nonce, the body
    32: //! hash, the requested expiry, the Grant, and the key epoch:
    33: //!
    34: //! ```text
    35: //! request_signature = Sign(sk_grant_api, "drop-api-request-v7" || RequestContext)
    36: //! ```
    37: //!
```

#### `crates/fubix-proto/src/wire.rs:112`

```text
   109:     HeadVisibility = 6,
   110:     /// Change only the current expiry.
   111:     HeadExpiry = 7,
   112:     /// Advance only the content-key epoch.
   113:     HeadRotate = 8,
   114:     /// Add an authority without changing existing authorities.
   115:     HeadDelegate = 9,
   116:     /// Revoke existing authorities without adding or broadening any.
   117:     HeadRevoke = 10,
```

#### `crates/fubix-proto/src/wire.rs:233`

```text
   230:     pub requested_expiry: Timestamp,
   231:     /// The Grant whose key signs this request.
   232:     pub grant_id: GrantId,
   233:     /// The content epoch this transition applies to.
   234:     pub key_epoch: u32,
   235:     /// Stable management anchor for a newly created immutable child, if any.
   236:     pub control_anchor: Option<Locator>,
   237:     /// Exact current Head manifest expected by a Head mutation or child create.
   238:     pub expected_manifest: Option<Digest>,
```

#### `crates/fubix-proto/src/wire.rs:265`

```text
   262:         self.body_hash.encode(map.key(6));
   263:         self.requested_expiry.encode(map.key(7));
   264:         self.grant_id.encode(map.key(8));
   265:         map.key(9).uint(u64::from(self.key_epoch));
   266:         self.authority_set_hash.encode(map.key(10));
   267:         match self.control_anchor {
   268:             None => map.key(11).null(),
   269:             Some(locator) => locator.encode(map.key(11)),
   270:         }
```

#### `crates/fubix-proto/src/wire.rs:292`

```text
   289:         let body_hash = Digest::decode(map.key(6)?)?;
   290:         let requested_expiry = Timestamp::decode(map.key(7)?)?;
   291:         let grant_id = GrantId::decode(map.key(8)?)?;
   292:         let key_epoch = map.key(9)?.u32()?;
   293:         let authority_set_hash = Digest::decode(map.key(10)?)?;
   294:         let control_anchor = map.key(11)?.option(Locator::decode)?;
   295:         let expected_manifest = map.key(12)?.option(Digest::decode)?;
   296:         let object_kind = ObjectKind::decode(map.key(13)?)?;
   297:         map.end()?;
```

#### `crates/fubix-proto/src/wire.rs:311`

```text
   308:             authority_set_hash,
   309:             requested_expiry,
   310:             grant_id,
   311:             key_epoch,
   312:             control_anchor,
   313:             expected_manifest,
   314:             object_kind,
   315:         })
   316:     }
```

#### `crates/fubix-proto/src/wire.rs:1216`

```text
  1213:             authority_set_hash: authority_set_hash(None),
  1214:             requested_expiry: NOW,
  1215:             grant_id: crate::ids::ROOT_GRANT_ID,
  1216:             key_epoch: 0,
  1217:             control_anchor: None,
  1218:             expected_manifest: None,
  1219:             object_kind: ObjectKind::CatalogSlot,
  1220:         }
  1221:     }
```

#### `crates/fubix-proto/src/wire.rs:1257`

```text
  1254:             Box::new(|c| c.body_hash = body_hash(b"other")),
  1255:             Box::new(|c| c.requested_expiry = Timestamp::MAX),
  1256:             Box::new(|c| c.grant_id = GrantId::from_bytes([9; 16])),
  1257:             Box::new(|c| c.key_epoch = 3),
  1258:             Box::new(|c| c.control_anchor = Some(Locator::from_bytes([8; 32]))),
  1259:         ];
  1260:         for (index, mutate) in mutations.iter().enumerate() {
  1261:             let mut tampered = signed;
  1262:             mutate(&mut tampered.context);
```

#### `crates/fubix-proto/src/wire.rs:1500`

```text
  1497:         map.key(4).uint(0);
  1498:         RequestNonce::from_bytes([1; 16]).encode(map.key(5));
  1499:         Digest::default().encode(map.key(6));
  1500:         Timestamp::EPOCH.encode(map.key(7));
  1501:         crate::ids::ROOT_GRANT_ID.encode(map.key(8));
  1502:         map.key(9).uint(0);
  1503:         map.finish();
  1504:         assert!(RequestContext::from_canonical(&writer.into_vec()).is_err());
  1505:     }
```

#### `crates/fubix-server/src/api.rs:152`

```text
   149:     let now = state.now();
   150: 
   151:     let create_header_valid = request.kind == request.payload.header.kind
   152:         && request.request.context.key_epoch == request.payload.header.key_epoch
   153:         && (!request.kind.is_mutable()
   154:             || request.payload.header.discriminator == Discriminator::from_generation(1));
   155:     if request.request.context.operation != Operation::Create
   156:         || !is_creatable(request.kind)
   157:         || !create_header_valid
```

#### `crates/fubix-server/src/api.rs:230`

```text
   227:         .expected_generation
   228:         .saturating_add(1);
   229:     let cas_header_valid = request.payload.header.kind.is_mutable()
   230:         && request.request.context.key_epoch == request.payload.header.key_epoch
   231:         && request.payload.header.discriminator == Discriminator::from_generation(next_generation);
   232:     if !request.request.context.operation.is_compare_and_swap() || !cas_header_valid {
   233:         return respond(&state, started, Answer::uniform(&ResponseKind::Unavailable)).await;
   234:     }
   235: 
```

#### `crates/fubix-client/src/drop.rs:9`

```text
     6: //! Head        independently encrypted cells, compare-and-swapped as one bundle
     7: //!   ├─ heads[]           hashes of the current revision tips
     8: //!   ├─ visibility_tip    hash of the newest visibility event
     9: //!   ├─ key_epoch         which content key seals everything at this epoch
    10: //!   └─ grants[]          the authority set, mirrored to the service
    11: //!
    12: //! Revision    immutable, addressed by its own hash, parents named by hash
    13: //! Visibility  immutable, append-only chain, addressed by its own hash
    14: //! ```
```

#### `crates/fubix-client/src/drop.rs:47`

```text
    44: use fubix_proto::keys::{DropSecrets, LocatorKey, PersonaKeys};
    45: use fubix_proto::objects::{
    46:     AttributionMode, Audience, Checkpoint, ChildContext, Discriminator, Document, DocumentPatch,
    47:     EpochCutover, GrantAuthorityPolicy, GrantRecord, HeadChange, HeadState, HeadTransition,
    48:     MAX_HISTORY_OBJECTS, ObjectHeader, ObjectKind, PayloadKind, PriorHistoryPolicy, Revision,
    49:     RevisionBody, SealedObject, TransitionKind, TransitionRef, VisibilityBody, VisibilityEvent,
    50:     VisibilityMark, VisibilityTimeSource,
    51: };
    52: use fubix_proto::padding::Profile;
```

#### `crates/fubix-client/src/drop.rs:135`

```text
   132:     parent_generation: u64,
   133:     grant_id: GrantId,
   134:     grant_commitment: Digest,
   135:     key_epoch: u32,
   136: }
   137: 
   138: impl RevisionView {
   139:     /// The author's claimed time. Client-asserted and forgeable by the author.
   140:     pub const fn client_time(&self) -> Timestamp {
```

#### `crates/fubix-client/src/drop.rs:313`

```text
   310:             .as_ref()
   311:             .ok_or(ClientError::Unauthorized)?;
   312:         if capability.version != head.version
   313:             || capability.content.epoch_key(head.key_epoch).is_err()
   314:             || head.grant(authority.grant).is_none_or(|record| {
   315:                 record.api_public_key != authority.seed.public()
   316:                     || !record.authorises(Rights::CONTROLLER, session.now())
   317:             })
   318:         {
```

#### `crates/fubix-client/src/drop.rs:506`

```text
   503:                 attested: revision
   504:                     .verify(
   505:                         self.head.attribution,
   506:                         self.epoch_key(revision.body.key_epoch).ok().as_ref(),
   507:                     )
   508:                     .is_ok(),
   509:                 hidden: self.visibility.get(hash).copied(),
   510:                 is_head: self.head.heads.contains(hash),
   511:                 revision: revision.clone(),
```

#### `crates/fubix-client/src/drop.rs:686`

```text
   683:                     parents.clone(),
   684:                     kind,
   685:                     payload.clone(),
   686:                     self.head.key_epoch,
   687:                 )
   688:                 .await
   689:             {
   690:                 Ok(hash) => return Ok(hash),
   691:                 Err(ClientError::Unavailable) if attempt == 0 => {
```

#### `crates/fubix-client/src/drop.rs:711`

```text
   708:         parents: Vec<Digest>,
   709:         kind: PayloadKind,
   710:         payload: Vec<u8>,
   711:         key_epoch: u32,
   712:     ) -> Result<Digest> {
   713:         let epoch_key = self.epoch_key(key_epoch)?;
   714:         let grant = self
   715:             .head
   716:             .grant(self.grant_id())
```

#### `crates/fubix-client/src/drop.rs:728`

```text
   725:         let revision = build_revision(
   726:             self.head.version,
   727:             parents,
   728:             key_epoch,
   729:             self.grant_id(),
   730:             self.capability.scope,
   731:             grant.attribution_commitment(),
   732:             manifest,
   733:             self.head.generation,
```

#### `crates/fubix-client/src/drop.rs:739`

```text
   736:             kind,
   737:             payload,
   738:             self.head.attribution,
   739:             &epoch_key,
   740:         )?;
   741:         let hash = revision.hash();
   742:         let evidence = write_revision(
   743:             self.session,
   744:             &self.locator_key()?,
```

#### `crates/fubix-client/src/drop.rs:746`

```text
   743:             self.session,
   744:             &self.locator_key()?,
   745:             &revision,
   746:             &epoch_key,
   747:             self.head.padding,
   748:             self.authority_seed()?,
   749:             self.grant_id(),
   750:             self.head.expiry,
   751:             self.head.generation,
```

#### `crates/fubix-client/src/drop.rs:807`

```text
   804:                 Vec::new(),
   805:                 PayloadKind::Snapshot,
   806:                 document.to_canonical(),
   807:                 self.head.key_epoch,
   808:             )
   809:             .await?;
   810:         let cutover = EpochCutover {
   811:             snapshot,
   812:             history_floor: snapshot,
```

#### `crates/fubix-client/src/drop.rs:818`

```text
   815:             visibility_snapshot: Vec::new(),
   816:             parent_manifest: self.head_manifest()?,
   817:             parent_generation: self.head.generation,
   818:             new_epoch: self.head.key_epoch,
   819:             prior_history: PriorHistoryPolicy::Quarantined,
   820:         };
   821:         let next = self.head.advance(|state| {
   822:             state.heads = vec![snapshot];
   823:             state.visibility_tip = None;
```

#### `crates/fubix-client/src/drop.rs:865`

```text
   862:                 "no such revision in this Drop".into(),
   863:             ));
   864:         }
   865:         let epoch_key = self.epoch_key(self.head.key_epoch)?;
   866:         let body = VisibilityBody {
   867:             version: self.head.version,
   868:             event_id: EventId::random()?,
   869:             target,
   870:             hidden,
```

#### `crates/fubix-client/src/drop.rs:875`

```text
   872:             actor: self.persona.public(),
   873:             grant_id: self.grant_id(),
   874:             scope: self.capability.scope,
   875:             key_epoch: self.head.key_epoch,
   876:             grant_commitment: self
   877:                 .head
   878:                 .grant(self.grant_id())
   879:                 .ok_or(ClientError::Unauthorized)?
   880:                 .attribution_commitment(),
```

#### `crates/fubix-client/src/drop.rs:894`

```text
   891:         };
   892:         let event = match self.head.attribution {
   893:             AttributionMode::Audit => VisibilityEvent::sign(body, self.persona.signing_key()),
   894:             AttributionMode::GroupAmbiguous => VisibilityEvent::tag_group(body, &epoch_key),
   895:             _ => VisibilityEvent::unattributed(body),
   896:         };
   897:         let hash = event.hash();
   898: 
   899:         let locator_key = self.locator_key()?;
```

#### `crates/fubix-client/src/drop.rs:905`

```text
   902:             ObjectHeader::new(
   903:                 self.head.version,
   904:                 ObjectKind::Visibility,
   905:                 self.head.key_epoch,
   906:                 Discriminator::from_id(event.body.event_id.to_bytes()),
   907:             )
   908:             .with_child_context(ChildContext {
   909:                 anchor: self.locator()?,
   910:                 scope: self.capability.scope,
```

#### `crates/fubix-client/src/drop.rs:931`

```text
   928:                 )),
   929:             }),
   930:             locator,
   931:             &epoch_key,
   932:             self.head.padding,
   933:             0,
   934:             &event,
   935:         )?;
   936:         let ciphertext = body_hash(&sealed.to_canonical());
```

#### `crates/fubix-client/src/drop.rs:970`

```text
   967:                 parent_generation: event.body.parent_generation,
   968:                 grant_id: event.body.grant_id,
   969:                 grant_commitment: event.body.grant_commitment,
   970:                 key_epoch: event.body.key_epoch,
   971:             },
   972:         );
   973: 
   974:         let next = self.head.advance(|state| state.visibility_tip = Some(hash));
   975:         self.commit(Operation::HeadVisibility, next).await?;
```

#### `crates/fubix-client/src/drop.rs:985`

```text
   982:         Ok(hash)
   983:     }
   984: 
   985:     /// Rotates to a new content epoch.
   986:     ///
   987:     /// Everything written afterwards is sealed under a new key. A Grant issued
   988:     /// after a rotation conveys only the epochs it names, so a recipient added
   989:     /// later can be denied every prior epoch — the future-key redaction of §13.5.
   990:     /// It does not retract anything a prior reader already holds.
```

#### `crates/fubix-client/src/drop.rs:994`

```text
   991:     pub async fn rotate(&mut self) -> Result<u32> {
   992:         self.capability.require(Rights::ROTATE)?;
   993:         for _ in 0..4 {
   994:             let epoch = self
   995:                 .head
   996:                 .key_epoch
   997:                 .checked_add(1)
   998:                 .filter(|epoch| *epoch <= fubix_proto::objects::head::MAX_CONTENT_EPOCH)
   999:                 .ok_or_else(|| {
```

#### `crates/fubix-client/src/drop.rs:1022`

```text
  1019:                     parents.clone(),
  1020:                     PayloadKind::Snapshot,
  1021:                     document.to_canonical(),
  1022:                     epoch,
  1023:                 )
  1024:                 .await?;
  1025:             let visibility_snapshot = self
  1026:                 .visibility
  1027:                 .iter()
```

#### `crates/fubix-client/src/drop.rs:1033`

```text
  1030:                     audience: *audience,
  1031:                 })
  1032:                 .collect();
  1033:             let cutover = EpochCutover {
  1034:                 snapshot,
  1035:                 history_floor: snapshot,
  1036:                 previous_heads: parents,
  1037:                 visibility_floor: self.head.visibility_tip,
  1038:                 visibility_snapshot,
```

#### `crates/fubix-client/src/drop.rs:1041`

```text
  1038:                 visibility_snapshot,
  1039:                 parent_manifest,
  1040:                 parent_generation,
  1041:                 new_epoch: epoch,
  1042:                 prior_history: PriorHistoryPolicy::RootOnly,
  1043:             };
  1044:             let next = self.head.advance(|state| {
  1045:                 state.heads = vec![snapshot];
  1046:                 state.key_epoch = epoch;
```

#### `crates/fubix-client/src/drop.rs:1050`

```text
  1047:                 state.cutover = Some(cutover);
  1048:             });
  1049:             match self.commit(Operation::HeadRotate, next).await {
  1050:                 Ok(_) => return Ok(epoch),
  1051:                 Err(ClientError::Conflict) => self.refresh().await?,
  1052:                 Err(error) => return Err(error),
  1053:             }
  1054:         }
  1055:         Err(ClientError::Conflict)
```

#### `crates/fubix-client/src/drop.rs:1071`

```text
  1068:     ///
  1069:     /// The offer is attenuated to the rights this capability actually holds, so a
  1070:     /// grantor cannot delegate authority it does not have, and it carries only
  1071:     /// the content epochs named in `terms` — never the content root — so a
  1072:     /// delegate added after a rotation is denied every prior epoch (§13.5).
  1073:     pub fn offer_grant(
  1074:         &self,
  1075:         invitation: &fubix_proto::objects::Invitation,
  1076:         terms: &crate::grants::OfferTerms,
```

#### `crates/fubix-client/src/drop.rs:1083`

```text
  1080:         fubix_proto::crypto::Signature,
  1081:     )> {
  1082:         self.capability.require(Rights::DELEGATE)?;
  1083:         let mut epoch_keys = BTreeMap::new();
  1084:         for epoch in &terms.epochs {
  1085:             epoch_keys.insert(*epoch, self.epoch_key(*epoch)?);
  1086:         }
  1087:         // §17: a Grant may never outlive the Drop it grants access to.
  1088:         let terms = crate::grants::OfferTerms {
```

#### `crates/fubix-client/src/drop.rs:1097`

```text
  1094:             grant_id,
  1095:             self.capability.scope,
  1096:             &self.locator_key()?,
  1097:             &epoch_keys,
  1098:             self.head.attribution,
  1099:             invitation,
  1100:             &terms,
  1101:             self.capability.rights,
  1102:             self.head.key_epoch,
```

#### `crates/fubix-client/src/drop.rs:1132`

```text
  1129:         if self.grant_id() != parent_record.grant_id {
  1130:             return Err(ClientError::Unauthorized);
  1131:         }
  1132:         let mut epoch_keys = BTreeMap::new();
  1133:         for epoch in &terms.epochs {
  1134:             epoch_keys.insert(*epoch, self.epoch_key(*epoch)?);
  1135:         }
  1136:         let terms = crate::grants::OfferTerms {
  1137:             valid_until: terms
```

#### `crates/fubix-client/src/drop.rs:1148`

```text
  1145:             grant_id,
  1146:             self.capability.scope,
  1147:             &self.locator_key()?,
  1148:             &epoch_keys,
  1149:             self.head.attribution,
  1150:             invitation,
  1151:             &terms,
  1152:             self.capability.rights,
  1153:             self.head.key_epoch,
```

#### `crates/fubix-client/src/drop.rs:1168`

```text
  1165:         if grant.offer.version != self.head.version
  1166:             || grant.offer.target != fubix_proto::objects::TargetScope::Drop(self.capability.scope)
  1167:             || grant.offer.attribution != self.head.attribution
  1168:             || grant.offer.content_key_epoch != self.head.key_epoch
  1169:         {
  1170:             return Err(ClientError::Verification(
  1171:                 "Grant policy does not match the current Drop".into(),
  1172:             ));
  1173:         }
```

#### `crates/fubix-client/src/drop.rs:1190`

```text
  1187:         if grant.offer.version != self.head.version
  1188:             || grant.offer.target != fubix_proto::objects::TargetScope::Drop(self.capability.scope)
  1189:             || grant.offer.attribution != self.head.attribution
  1190:             || grant.offer.content_key_epoch != self.head.key_epoch
  1191:         {
  1192:             return Err(ClientError::Verification(
  1193:                 "Grant policy does not match the current Drop".into(),
  1194:             ));
  1195:         }
```

#### `crates/fubix-client/src/drop.rs:1222`

```text
  1219:             ObjectHeader::new(
  1220:                 grant.offer.version,
  1221:                 ObjectKind::GrantEnvelope,
  1222:                 grant.offer.content_key_epoch,
  1223:                 Discriminator::from_id(grant.offer.grant_id.to_bytes()),
  1224:             )
  1225:             .with_child_context(ChildContext {
  1226:                 anchor: self.locator()?,
  1227:                 scope: self.capability.scope,
```

#### `crates/fubix-client/src/drop.rs:1258`

```text
  1255:     /// Revokes a Grant.
  1256:     ///
  1257:     /// §15.6: this prevents future authorized writes, future delegation, and
  1258:     /// receipt of future content epochs. It cannot erase prior plaintext,
  1259:     /// screenshots, exports, or a key the delegate already copied. Rotating after
  1260:     /// revoking is what denies future content.
  1261:     pub async fn revoke_grant(&mut self, grant: GrantId) -> Result<()> {
  1262:         self.capability.require(Rights::REVOKE)?;
  1263:         if !self
```

#### `crates/fubix-client/src/drop.rs:1425`

```text
  1422:             Operation::HeadEdit | Operation::HeadMerge => HeadChange::Selection,
  1423:             Operation::HeadVisibility => HeadChange::Visibility,
  1424:             Operation::HeadExpiry => HeadChange::Expiry,
  1425:             Operation::HeadRotate => HeadChange::EpochCutover,
  1426:             Operation::HeadDelegate | Operation::HeadRevoke => HeadChange::Grants,
  1427:             Operation::HeadWitness => HeadChange::Witness,
  1428:             Operation::HeadRepair => HeadChange::Repair,
  1429:             _ => {
  1430:                 return Err(ClientError::Verification(
```

#### `crates/fubix-client/src/drop.rs:1550`

```text
  1547:             previous: self.head.transition,
  1548:             grant_id: evidence.grant_id,
  1549:             grant_commitment: evidence.grant_commitment,
  1550:             key_epoch: evidence.key_epoch,
  1551:             nonce: fubix_proto::ids::RequestNonce::random()?,
  1552:         };
  1553:         transition
  1554:             .validate()
  1555:             .map_err(|error| ClientError::Verification(error.to_string()))?;
```

#### `crates/fubix-client/src/drop.rs:1562`

```text
  1559:             ObjectHeader::new(
  1560:                 self.head.version,
  1561:                 ObjectKind::HeadTransition,
  1562:                 transition.key_epoch,
  1563:                 Discriminator::from_id(transition.nonce.to_bytes()),
  1564:             )
  1565:             .with_child_context(ChildContext {
  1566:                 anchor: self.locator()?,
  1567:                 scope: self.capability.scope,
```

#### `crates/fubix-client/src/drop.rs:1620`

```text
  1617:             let Some(stored) = self.session.fetch(locator).await? else {
  1618:                 return Err(ClientError::IncompleteHistory);
  1619:             };
  1620:             let epoch_key = self.epoch_key(stored.payload.header.key_epoch)?;
  1621:             let revision =
  1622:                 fubix_proto::objects::open_revision(&stored.payload, locator, &epoch_key)?;
  1623:             // The address was derived from the hash, so a mismatch means the
  1624:             // service served something other than what was asked for.
  1625:             if revision.hash() != hash {
```

### permits and reservations

Matches before overlap reduction: 1027.

#### `formal/FubixV6.tla:6`

```text
     3: 
     4: (***************************************************************************)
     5: (* Authorized clients may propose arbitrary objects and pointer messages.   *)
     6: (* Only a durable permit plus the typed exact before/after relation changes  *)
     7: (* the Head. The encrypted Grant cache is deliberately outside authority.    *)
     8: (***************************************************************************)
     9: 
    10: CONSTANTS Objects, Grants, MaxHeads, MaxHistory, MaxGeneration
    11: 
```

#### `formal/FubixV6.tla:16`

```text
    13:           clearACL, authorityCommitment, encryptedGrantCache, envelopes,
    14:           rejected
    15: 
    16: vars == <<head, children, permits, transitions, historyCount,
    17:           clearACL, authorityCommitment, encryptedGrantCache, envelopes,
    18:           rejected>>
    19: 
    20: ChildIds == {child.id : child \in children}
    21: PermitIds == {permit.child : permit \in permits}
```

#### `formal/FubixV6.tla:28`

```text
    25:               visibility |-> "none"]
    26:   /\ children = {[id |-> "o0", kind |-> "revision", parents |-> {},
    27:                    visibilityParent |-> "none"]}
    28:   /\ permits = {}
    29:   /\ transitions = {}
    30:   /\ historyCount = 1
    31:   /\ clearACL = {"root"}
    32:   /\ authorityCommitment = {"root"}
    33:   /\ encryptedGrantCache = {"root"}
```

#### `formal/FubixV6.tla:45`

```text
    42:     /\ children' = children \cup {
    43:          [id |-> object, kind |-> kind, parents |-> parents,
    44:           visibilityParent |-> visibilityParent]}
    45:     /\ UNCHANGED <<head, permits, transitions, historyCount, clearACL,
    46:                     authorityCommitment, encryptedGrantCache, envelopes, rejected>>
    47: 
    48: PersistExactChildPermit ==
    49:   \E child \in children:
    50:     /\ child.id \notin PermitIds
```

#### `formal/FubixV6.tla:52`

```text
    49:   \E child \in children:
    50:     /\ child.id \notin PermitIds
    51:     /\ historyCount < MaxHistory
    52:     /\ permits' = permits \cup {
    53:          [child |-> child.id, kind |-> child.kind, parents |-> child.parents,
    54:           visibilityParent |-> child.visibilityParent,
    55:           observedHeads |-> head.heads,
    56:           observedVisibility |-> head.visibility,
    57:           manifest |-> head.manifest, generation |-> head.generation,
```

#### `formal/FubixV6.tla:101`

```text
    98:       \/ (kind = "visibility" /\ ValidVisibility(p, nextHeads, nextVisibility)))
    99: 
   100: PublishAuthorizedProposal ==
   101:   \E p \in permits, kind \in {"edit", "branch", "merge", "rotate", "visibility"},
   102:       nextHeads \in SUBSET Objects, nextVisibility \in Objects \cup {"none"}:
   103:     /\ head.generation < MaxGeneration
   104:     /\ Valid(p, kind, nextHeads, nextVisibility)
   105:     /\ head' = [generation |-> head.generation + 1,
   106:                  manifest |-> IF head.manifest = "m0" THEN "m1" ELSE "m0",
```

#### `formal/FubixV6.tla:111`

```text
   108:     /\ transitions' = transitions \cup {
   109:          [child |-> p.child, kind |-> kind, before |-> head.heads,
   110:           after |-> nextHeads, relationChecked |-> TRUE]}
   111:     /\ UNCHANGED <<children, permits, historyCount, clearACL,
   112:                     authorityCommitment, encryptedGrantCache, envelopes, rejected>>
   113: 
   114: RejectInvalidProposal ==
   115:   \E p \in permits, kind \in {"edit", "branch", "merge", "rotate", "visibility"},
   116:       nextHeads \in SUBSET Objects, nextVisibility \in Objects \cup {"none"}:
```

#### `formal/FubixV6.tla:119`

```text
   116:       nextHeads \in SUBSET Objects, nextVisibility \in Objects \cup {"none"}:
   117:     /\ ~Valid(p, kind, nextHeads, nextVisibility)
   118:     /\ rejected' = TRUE
   119:     /\ UNCHANGED <<head, children, permits, transitions, historyCount,
   120:                     clearACL, authorityCommitment, encryptedGrantCache, envelopes>>
   121: 
   122: InstallGrantEnvelope ==
   123:   \E grant \in Grants \ clearACL:
   124:     /\ envelopes' = envelopes \cup {grant}
```

#### `formal/FubixV6.tla:127`

```text
   124:     /\ envelopes' = envelopes \cup {grant}
   125:     /\ clearACL' = clearACL \cup {grant}
   126:     /\ authorityCommitment' = clearACL \cup {grant}
   127:     /\ UNCHANGED <<head, children, permits, transitions, historyCount,
   128:                     encryptedGrantCache, rejected>>
   129: 
   130: MutateIgnoredEncryptedCache ==
   131:   \E cache \in SUBSET Grants:
   132:     /\ encryptedGrantCache' = cache
```

#### `formal/FubixV6.tla:136`

```text
   133:     /\ UNCHANGED <<head, children, permits, transitions, historyCount,
   134:                     clearACL, authorityCommitment, envelopes, rejected>>
   135: 
   136: Next == CreateArbitraryChild \/ PersistExactChildPermit \/ PublishAuthorizedProposal \/
   137:         RejectInvalidProposal \/ InstallGrantEnvelope \/ MutateIgnoredEncryptedCache
   138: 
   139: TypeOK ==
   140:   /\ head.generation \in 1..MaxGeneration
   141:   /\ head.heads \subseteq Objects
```

#### `formal/FubixV7.tla:6`

```text
     3: 
     4: (***************************************************************************)
     5: (* Protocol-v7 boundary model. Public child semantics are authoritative;    *)
     6: (* permit observations bind publication; reservations are bounded and use a *)
     7: (* fence-before-retire expiry path; repair is controller-only; Grant install *)
     8: (* follows dual acceptance; deletion consumes the server inventory.          *)
     9: (***************************************************************************)
    10: 
    11: CONSTANTS Objects, Grants, Invitations, Drops,
```

#### `formal/FubixV7.tla:13`

```text
    10: 
    11: CONSTANTS Objects, Grants, Invitations, Drops,
    12:           MaxObjects, MaxBytes, MaxPending, MaxHistory,
    13:           ControllerReserveObjects, ControllerReserveBytes, ControllerReserveHistory, UnitBytes,
    14:           MaxGeneration
    15: 
    16: VARIABLES head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
    17:           pendingObjects, pendingBytes, pendingHistory, committedHistory,
    18:           transitionReservations, transitions, acceptedGrants, installedGrants, claims,
```

#### `formal/FubixV7.tla:21`

```text
    18:           transitionReservations, transitions, acceptedGrants, installedGrants, claims,
    19:           deleting, deleted, deleteInventory, fences, rejected
    20: 
    21: vars == <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
    22:           pendingObjects, pendingBytes, pendingHistory, committedHistory,
    23:           transitionReservations, transitions, acceptedGrants, installedGrants, claims,
    24:           deleting, deleted, deleteInventory, fences, rejected>>
    25: 
    26: Init ==
```

#### `formal/FubixV7.tla:28`

```text
    25: 
    26: Init ==
    27:   /\ head = [generation |-> 1, selected |-> {"o0"}, repairFloor |-> "none"]
    28:   /\ permits = {}
    29:   /\ permitHeads = [object \in Objects |-> {}]
    30:   /\ persisted = {}
    31:   /\ inventory = {}
    32:   /\ expiredFenceOutbox = {}
    33:   /\ pendingObjects = 0
```

#### `formal/FubixV7.tla:37`

```text
    34:   /\ pendingBytes = 0
    35:   /\ pendingHistory = 0
    36:   /\ committedHistory = 1
    37:   /\ transitionReservations = {}
    38:   /\ transitions = {}
    39:   /\ acceptedGrants = {"root"}
    40:   /\ installedGrants = {"root"}
    41:   /\ claims = {}
    42:   /\ deleting = FALSE
```

#### `formal/FubixV7.tla:48`

```text
    45:   /\ fences = {}
    46:   /\ rejected = FALSE
    47: 
    48: ReserveDelegated ==
    49:   \E object \in Objects \ inventory:
    50:     /\ ~deleting /\ ~deleted
    51:     /\ pendingObjects < MaxPending
    52:     /\ Cardinality(inventory) < MaxObjects - ControllerReserveObjects
    53:     /\ Cardinality(inventory) * UnitBytes + UnitBytes
```

#### `formal/FubixV7.tla:55`

```text
    52:     /\ Cardinality(inventory) < MaxObjects - ControllerReserveObjects
    53:     /\ Cardinality(inventory) * UnitBytes + UnitBytes
    54:          <= MaxBytes - ControllerReserveBytes
    55:     /\ committedHistory + pendingHistory < MaxHistory - ControllerReserveHistory
    56:     /\ permits' = permits \cup {object}
    57:     /\ permitHeads' = [permitHeads EXCEPT ![object] = head.selected]
    58:     /\ inventory' = inventory \cup {object}
    59:     /\ pendingObjects' = pendingObjects + 1
    60:     /\ pendingBytes' = pendingBytes + UnitBytes
```

#### `formal/FubixV7.tla:62`

```text
    59:     /\ pendingObjects' = pendingObjects + 1
    60:     /\ pendingBytes' = pendingBytes + UnitBytes
    61:     /\ pendingHistory' = pendingHistory + 1
    62:     /\ UNCHANGED <<head, persisted, expiredFenceOutbox, committedHistory, transitionReservations, transitions,
    63:                     acceptedGrants, installedGrants, claims,
    64:                     deleting, deleted, deleteInventory, fences, rejected>>
    65: 
    66: ReserveController ==
    67:   \E object \in Objects \ inventory:
```

#### `formal/FubixV7.tla:72`

```text
    69:     /\ Cardinality(inventory) < MaxObjects
    70:     /\ Cardinality(inventory) * UnitBytes + UnitBytes <= MaxBytes
    71:     /\ committedHistory + pendingHistory < MaxHistory
    72:     /\ permits' = permits \cup {object}
    73:     /\ permitHeads' = [permitHeads EXCEPT ![object] = head.selected]
    74:     /\ inventory' = inventory \cup {object}
    75:     /\ pendingObjects' = pendingObjects + 1
    76:     /\ pendingBytes' = pendingBytes + UnitBytes
    77:     /\ pendingHistory' = pendingHistory + 1
```

#### `formal/FubixV7.tla:83`

```text
    80:                     deleting, deleted, deleteInventory, fences, rejected>>
    81: 
    82: Persist ==
    83:   \E object \in permits \ (persisted \cup expiredFenceOutbox):
    84:     /\ persisted' = persisted \cup {object}
    85:     /\ pendingObjects' = pendingObjects - 1
    86:     /\ pendingBytes' = pendingBytes - UnitBytes
    87:     /\ UNCHANGED <<head, permits, permitHeads, inventory, expiredFenceOutbox,
    88:                     pendingHistory, committedHistory,
```

#### `formal/FubixV7.tla:92`

```text
    89:                     transitionReservations, transitions, acceptedGrants, installedGrants, claims,
    90:                     deleting, deleted, deleteInventory, fences, rejected>>
    91: 
    92: ReserveTransition ==
    93:   \E object \in persisted \ transitionReservations:
    94:     /\ ~deleting /\ ~deleted
    95:     /\ transitionReservations' = transitionReservations \cup {object}
    96:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
    97:                     pendingObjects, pendingBytes, pendingHistory, committedHistory,
```

#### `formal/FubixV7.tla:102`

```text
    99:                     deleting, deleted, deleteInventory, fences, rejected>>
   100: 
   101: ExpireTransition ==
   102:   \E object \in transitionReservations:
   103:     /\ transitionReservations' = transitionReservations \ {object}
   104:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
   105:                     pendingObjects, pendingBytes, pendingHistory, committedHistory,
   106:                     transitions, acceptedGrants, installedGrants, claims,
   107:                     deleting, deleted, deleteInventory, fences, rejected>>
```

#### `formal/FubixV7.tla:110`

```text
   107:                     deleting, deleted, deleteInventory, fences, rejected>>
   108: 
   109: PublishSemantic ==
   110:   \E object \in transitionReservations:
   111:     /\ ~deleting /\ ~deleted
   112:     /\ head.generation < MaxGeneration
   113:     /\ permitHeads[object] = head.selected
   114:     /\ head' = [generation |-> head.generation + 1,
   115:                  selected |-> {object}, repairFloor |-> head.repairFloor]
```

#### `formal/FubixV7.tla:117`

```text
   114:     /\ head' = [generation |-> head.generation + 1,
   115:                  selected |-> {object}, repairFloor |-> head.repairFloor]
   116:     /\ permits' = permits \ {object}
   117:     /\ permitHeads' = [permitHeads EXCEPT ![object] = {}]
   118:     /\ persisted' = persisted \ {object}
   119:     /\ transitionReservations' = transitionReservations \ {object}
   120:     /\ pendingHistory' = pendingHistory - 1
   121:     /\ committedHistory' = committedHistory + 1
   122:     /\ transitions' = transitions \cup {
```

#### `formal/FubixV7.tla:131`

```text
   128:                     deleting, deleted, deleteInventory, fences, rejected>>
   129: 
   130: Repair ==
   131:   \E object \in transitionReservations:
   132:     /\ ~deleting /\ ~deleted
   133:     /\ head.generation < MaxGeneration
   134:     /\ head' = [generation |-> head.generation + 1,
   135:                  selected |-> {object}, repairFloor |-> object]
   136:     /\ permits' = permits \ {object}
```

#### `formal/FubixV7.tla:139`

```text
   136:     /\ permits' = permits \ {object}
   137:     /\ permitHeads' = [permitHeads EXCEPT ![object] = {}]
   138:     /\ persisted' = persisted \ {object}
   139:     /\ transitionReservations' = transitionReservations \ {object}
   140:     /\ pendingHistory' = pendingHistory - 1
   141:     /\ committedHistory' = 1
   142:     /\ transitions' = transitions \cup {
   143:          [child |-> object, kind |-> "repair", publicEnvelopeChecked |-> TRUE,
   144:           privateTopologyAuthoritative |-> FALSE, controllerChecked |-> TRUE,
```

#### `formal/FubixV7.tla:152`

```text
   149: 
   150: RejectNonControllerRepair ==
   151:   /\ rejected' = TRUE
   152:   /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
   153:                   pendingObjects, pendingBytes, pendingHistory, committedHistory,
   154:                   transitionReservations, transitions, acceptedGrants, installedGrants, claims,
   155:                   deleting, deleted, deleteInventory, fences>>
   156: 
   157: ExpireAbandoned ==
```

#### `formal/FubixV7.tla:163`

```text
   160:     /\ pendingObjects' = pendingObjects - 1
   161:     /\ pendingBytes' = pendingBytes - UnitBytes
   162:     /\ pendingHistory' = pendingHistory - 1
   163:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory,
   164:                     committedHistory, transitionReservations, transitions,
   165:                     acceptedGrants, installedGrants, claims,
   166:                     deleting, deleted, deleteInventory, fences, rejected>>
   167: 
   168: FenceExpired ==
```

#### `formal/FubixV7.tla:171`

```text
   168: FenceExpired ==
   169:   \E object \in expiredFenceOutbox:
   170:     /\ expiredFenceOutbox' = expiredFenceOutbox \ {object}
   171:     /\ permits' = permits \ {object}
   172:     /\ permitHeads' = [permitHeads EXCEPT ![object] = {}]
   173:     /\ inventory' = inventory \ {object}
   174:     /\ fences' = fences \cup {object}
   175:     /\ UNCHANGED <<head, persisted, pendingObjects, pendingBytes,
   176:                     pendingHistory, committedHistory, transitionReservations, transitions,
```

#### `formal/FubixV7.tla:183`

```text
   180: AcceptDualEvidenceGrant ==
   181:   \E grant \in Grants \ acceptedGrants:
   182:     /\ acceptedGrants' = acceptedGrants \cup {grant}
   183:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
   184:                     pendingObjects, pendingBytes, pendingHistory, committedHistory,
   185:                     transitionReservations, transitions, installedGrants, claims,
   186:                     deleting, deleted, deleteInventory, fences, rejected>>
   187: 
   188: InstallAcceptedGrant ==
```

#### `formal/FubixV7.tla:191`

```text
   188: InstallAcceptedGrant ==
   189:   \E grant \in acceptedGrants \ installedGrants:
   190:     /\ installedGrants' = installedGrants \cup {grant}
   191:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
   192:                     pendingObjects, pendingBytes, pendingHistory, committedHistory,
   193:                     transitionReservations, transitions, acceptedGrants, claims,
   194:                     deleting, deleted, deleteInventory, fences, rejected>>
   195: 
   196: ClaimInvitation ==
```

#### `formal/FubixV7.tla:203`

```text
   200:     /\ ~\E existing \in claims: existing.invitation = invitation
   201:     /\ claims' = claims \cup {
   202:          [invitation |-> invitation, drop |-> drop, grant |-> grant]}
   203:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
   204:                     pendingObjects, pendingBytes, pendingHistory, committedHistory,
   205:                     transitionReservations, transitions, acceptedGrants, installedGrants,
   206:                     deleting, deleted, deleteInventory, fences, rejected>>
   207: 
   208: BeginDelete ==
```

#### `formal/FubixV7.tla:212`

```text
   209:   /\ ~deleting /\ ~deleted
   210:   /\ deleting' = TRUE
   211:   /\ deleteInventory' = inventory
   212:   /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
   213:                   pendingObjects, pendingBytes, pendingHistory, committedHistory,
   214:                   transitionReservations, transitions, acceptedGrants, installedGrants, claims,
   215:                   deleted, fences, rejected>>
   216: 
   217: FinishInventoryDelete ==
```

#### `formal/FubixV7.tla:220`

```text
   217: FinishInventoryDelete ==
   218:   /\ deleting /\ ~deleted
   219:   /\ inventory' = {}
   220:   /\ permits' = {}
   221:   /\ permitHeads' = [object \in Objects |-> {}]
   222:   /\ persisted' = {}
   223:   /\ expiredFenceOutbox' = {}
   224:   /\ transitionReservations' = {}
   225:   /\ pendingObjects' = 0
```

#### `formal/FubixV7.tla:234`

```text
   231:                   acceptedGrants, installedGrants, claims,
   232:                   deleting, deleteInventory, rejected>>
   233: 
   234: Next == ReserveDelegated \/ ReserveController \/ Persist \/
   235:         ReserveTransition \/ ExpireTransition \/
   236:         PublishSemantic \/ Repair \/ RejectNonControllerRepair \/
   237:         ExpireAbandoned \/ FenceExpired \/ AcceptDualEvidenceGrant \/ InstallAcceptedGrant \/
   238:         ClaimInvitation \/ BeginDelete \/ FinishInventoryDelete
   239: 
```

#### `formal/FubixV7.tla:243`

```text
   240: TypeOK ==
   241:   /\ head.generation \in 1..MaxGeneration
   242:   /\ head.selected \subseteq Objects
   243:   /\ permits \subseteq inventory
   244:   /\ permitHeads \in [Objects -> SUBSET Objects]
   245:   /\ persisted \subseteq permits
   246:   /\ expiredFenceOutbox \subseteq (permits \ persisted)
   247:   /\ transitionReservations \subseteq persisted
   248:   /\ inventory \subseteq Objects
```

#### `formal/FubixV7.tla:282`

```text
   279:   \A left \in claims, right \in claims:
   280:     left.invitation = right.invitation => left = right
   281: 
   282: DeleteComplete == deleted => inventory = {} /\ permits = {} /\ persisted = {}
   283:                             /\ expiredFenceOutbox = {}
   284:                             /\ transitionReservations = {}
   285:                             /\ deleteInventory \subseteq fences
   286: 
   287: FenceBeforeRetire == expiredFenceOutbox \subseteq inventory
```

#### `formal/fubix-v6-auth.pv:15`

```text
    12: fun authoritySet(bitstring, bitstring): bitstring.
    13: reduc forall m: bitstring, k: key; checksign(sign(m, k), pk(k)) = m.
    14: 
    15: event ChildPermitted(bitstring, bitstring, bitstring, bitstring).
    16: event ChildPersisted(bitstring, bitstring, bitstring, bitstring).
    17: event TransitionAccepted(bitstring, bitstring, bitstring, bitstring, bitstring, bitstring).
    18: event GrantCountersigned(bitstring, bitstring, pubkey, pubkey).
    19: event GrantInstalled(bitstring, bitstring, pubkey, pubkey).
    20: event AuthorityCommitted(bitstring, bitstring, bitstring, pubkey, pubkey).
```

#### `formal/fubix-v6-auth.pv:32`

```text
    29:   in(durable, (manifest: bitstring, heads: bitstring, visibility: bitstring));
    30: 
    31:   (* The adversary controls every proposed child field. The request signature
    32:      proves authority, while the durable permit records the exact observed Head. *)
    33:   in(net, (childId: bitstring, parents: bitstring, childBody: bitstring,
    34:            childSignature: bitstring));
    35:   let (=child(scope, manifest, parents, childBody)) =
    36:       checksign(childSignature, pk(rootApi)) in
    37:   event ChildPermitted(childId, parents, heads, manifest);
```

#### `formal/fubix-v6-auth.pv:43`

```text
    40:   in(durable, (=childId, =parents, =heads, =visibility, =manifest, =childBody));
    41:   event ChildPersisted(childId, parents, heads, manifest);
    42: 
    43:   (* A Head change consumes that same durable child and exact before/after
    44:      relation token. Random tips, parentless edits, omitted merge parents, and
    45:      stale visibility parents cannot match this pattern. *)
    46:   in(net, (kind: bitstring, nextHeads: bitstring, nextVisibility: bitstring,
    47:            relation: bitstring, transitionSignature: bitstring));
    48:   let (=transition(childId, manifest, heads, nextHeads, relation)) =
```

#### `formal/fubix-v6-auth.pv:93`

```text
    90:   out(net, (acl, authoritySet(acl, grantHash))).
    91: 
    92: query c: bitstring, p: bitstring, h: bitstring, m: bitstring;
    93:   event(ChildPersisted(c, p, h, m)) ==> event(ChildPermitted(c, p, h, m)).
    94: query c: bitstring, p: bitstring, m: bitstring, h: bitstring,
    95:       n: bitstring, r: bitstring;
    96:   event(TransitionAccepted(c, p, m, h, n, r)) ==> event(ChildPersisted(c, p, h, m)).
    97: query g: bitstring, d: bitstring, a: pubkey, p: pubkey;
    98:   event(GrantInstalled(g, d, a, p)) ==> event(GrantCountersigned(g, d, a, p)).
```

#### `formal/fubix-v7-auth.pv:3`

```text
     1: (* Protocol-v7 correspondence model. The public child semantic envelope is the
     2:    sole topology authority; Grant acceptance requires both the original
     3:    Invitation key and a fresh pairwise per-Drop API key; deletion consumes the
     4:    durable server inventory. Time and bounded-lifetime checks are exercised by
     5:    the executable model because ProVerif has no native wall-clock ordering. *)
     6: 
     7: type key.
     8: type pubkey.
```

#### `formal/fubix-v7-auth.pv:20`

```text
    17: fun inventory(bitstring, bitstring): bitstring.
    18: reduc forall m: bitstring, k: key; checksign(sign(m, k), pk(k)) = m.
    19: 
    20: event ChildPermitted(bitstring, bitstring, bitstring, bitstring).
    21: event ChildPersisted(bitstring, bitstring, bitstring, bitstring).
    22: event TransitionAccepted(bitstring, bitstring, bitstring, bitstring, bitstring).
    23: event OfferVerified(bitstring, bitstring).
    24: event InvitationVerified(bitstring, bitstring, pubkey).
    25: event InvitationAccepted(bitstring, bitstring, pubkey).
```

#### `formal/fubix-v7-auth.pv:47`

```text
    44:   let (=heads) = parents in
    45:   let (=semantic(scope, manifest, childId, publicSemantic, heads)) =
    46:       checksign(childSignature, pk(rootApi)) in
    47:   event ChildPermitted(childId, publicSemantic, heads, manifest);
    48:   out(durable, (childId, publicSemantic, heads, manifest, privateCiphertext));
    49:   event ChildPersisted(childId, publicSemantic, heads, manifest);
    50:   event InventoryRegistered(scope, childId);
    51: 
    52:   in(net, (nextHeads: bitstring, transitionSignature: bitstring));
```

#### `formal/fubix-v7-auth.pv:111`

```text
   108:   out(durable, (scope, inventoryToken)).
   109: 
   110: query c: bitstring, s: bitstring, h: bitstring, m: bitstring;
   111:   event(ChildPersisted(c, s, h, m)) ==> event(ChildPermitted(c, s, h, m)).
   112: query c: bitstring, s: bitstring, h: bitstring, n: bitstring, m: bitstring;
   113:   event(TransitionAccepted(c, s, h, n, m)) ==> event(ChildPersisted(c, s, h, m)).
   114: query g: bitstring, o: bitstring, v: bitstring, a: pubkey, i: pubkey;
   115:   event(GrantInstalled(g, o, v, i, a)) ==>
   116:     event(OfferVerified(g, o)) && event(InvitationVerified(g, v, i)) &&
```

#### `crates/fubix-cli/src/main.rs:784`

```text
   781: const fn residual_removal_statement() -> &'static str {
   782:     "This removes bytes from this service. It does not reach anything a reader already \
   783:      downloaded, screenshotted, or copied, and it cannot reach backups the operator may still \
   784:      hold. The address stays reserved until the original 180-day boundary."
   785: }
   786: 
   787: async fn share(context: &Context, link: &str, tier: ShareTier) -> Result<()> {
   788:     let capability = app::capability(link)?;
   789:     let derived = match tier {
```

#### `crates/fubix-proto/src/ids.rs:162`

```text
   159:     OperationId, 16
   160: }
   161: 
   162: /// The Grant identifier reserved for authority held directly by a Drop's creator.
   163: ///
   164: /// The root authority is not delegated, so it has no Grant object; it needs an
   165: /// identifier nonetheless, because every mutation request names the grant whose
   166: /// key signed it.
   167: pub const ROOT_GRANT_ID: GrantId = GrantId::from_bytes([0u8; 16]);
```

#### `crates/fubix-client/src/lib.rs:30`

```text
    27: //!   rather than being replaced with an empty one (§6.2.19), and an object that
    28: //!   does not authenticate is [`error::ClientError::Tampered`], not a warning.
    29: //! * **It never silently loses an edit.** Concurrent writes become branches; a
    30: //!   merge preserves every version; a stale write is reported (§6.2.5).
    31: //! * **It says what it cannot do.** [`status::SecurityState`] reports seven
    32: //!   independent properties and one non-dismissible statement, because §18.1 is
    33: //!   right that none of them implies another.
    34: //!
    35: //! ## What it cannot do
```

#### `crates/fubix-proto/src/keys.rs:23`

```text
    20: //! 2. `R` never appears in a shared Drop URL — [`crate::capability`] cannot be
    21: //!    constructed from a `RecoveryKey`.
    22: //! 3. `R` is never a direct encryption, MAC, or signing key — the only method
    23: //!    that consumes it is [`RecoveryKey::roots`].
    24: //! 4. No value derived globally from `R` is sent to the server — `K_check` exists
    25: //!    solely to compare a re-entered Recovery Key against local state.
    26: //! 5. Every Drop receives independent random content and authorization material —
    27: //!    [`DropSecrets::generate`] draws from the CSPRNG; nothing about a Drop is
    28: //!    derived from `R` except its Persona.
```

#### `crates/fubix-proto/src/keys.rs:464`

```text
   461:         match self {
   462:             Self::Ephemeral => "nothing persists; closing the client loses all authority",
   463:             Self::Reader => "compromise exposes readable Drops, not management authority",
   464:             Self::Editor => "compromise permits scoped mutation of selected Drops",
   465:             Self::RootEnabled => "compromise exposes the Recovery Key and every Drop it reaches",
   466:         }
   467:     }
   468: 
   469:     /// Whether this level may hold material that can mutate a Drop.
```

#### `crates/fubix-proto/src/keys.rs:659`

```text
   656: 
   657:     #[test]
   658:     fn persistence_levels_are_ordered_by_consequence() {
   659:         assert!(!PersistenceLevel::Ephemeral.permits_mutation());
   660:         assert!(!PersistenceLevel::Reader.permits_mutation());
   661:         assert!(PersistenceLevel::Editor.permits_mutation());
   662:         assert!(PersistenceLevel::RootEnabled.permits_mutation());
   663:         assert!(PersistenceLevel::Reader < PersistenceLevel::RootEnabled);
   664:     }
```

#### `crates/fubix-proto/src/time.rs:218`

```text
   215:     /// Reconstructs a lifetime from stored fields, validating the invariant.
   216:     ///
   217:     /// Used on the storage read path so that a corrupted or tampered record
   218:     /// cannot present a boundary beyond what its creation time permits.
   219:     pub fn restore(created_at: Timestamp, absolute_max_expiry: Timestamp) -> Option<Self> {
   220:         Self::restore_with_maximum(created_at, absolute_max_expiry, MAX_LIFETIME)
   221:     }
   222: 
   223:     /// Reconstructs a boundary created by [`Lifetime::with_maximum`].
```

#### `crates/fubix-proto/src/time.rs:258`

```text
   255:     }
   256: 
   257:     /// Whether a requested expiry is within the immutable boundary.
   258:     pub const fn permits(self, requested: Timestamp) -> bool {
   259:         requested.0 <= self.absolute_max_expiry.0
   260:     }
   261: }
   262: 
   263: #[cfg(test)]
```

#### `crates/fubix-proto/src/wire.rs:509`

```text
   506: }
   507: 
   508: impl ServerAuthority {
   509:     /// Whether this authority permits `required` at `now`.
   510:     pub fn permits(&self, required: Rights, now: Timestamp) -> bool {
   511:         !self.revoked
   512:             && now >= self.valid_from
   513:             && !now.is_at_or_after(self.valid_until)
   514:             && self.rights.contains(required)
```

#### `crates/fubix-proto/src/wire.rs:576`

```text
   573:     }
   574: }
   575: 
   576: /// How a create request pays for the storage it consumes (§21).
   577: #[derive(Debug, Clone, PartialEq, Eq)]
   578: pub enum Admission {
   579:     /// A solved bounded BLAKE3 CPU puzzle. No issuer, therefore no issuance metadata.
   580:     ProofOfWork {
   581:         /// The challenge the server issued.
```

#### `crates/fubix-proto/src/wire.rs:586`

```text
   583:         /// The solution.
   584:         solution: pow::Solution,
   585:     },
   586:     /// No admission material; accepted only where the deployment permits it.
   587:     None,
   588: }
   589: 
   590: impl Admission {
   591:     const fn tag(&self) -> u64 {
```

#### `crates/fubix-proto/src/wire.rs:691`

```text
   688: /// The quota endpoint's answer.
   689: #[derive(Debug, Clone, PartialEq, Eq)]
   690: pub enum QuotaResponse {
   691:     /// Free creation is permitted; no admission material is required.
   692:     Open,
   693:     /// Creation requires a solved puzzle at this exact difficulty.
   694:     ProofOfWork {
   695:         /// The current difficulty, in leading zero bits.
   696:         difficulty: u8,
```

#### `crates/fubix-proto/src/wire.rs:1046`

```text
  1043:     #[error("rate limited")]
  1044:     RateLimited = 5,
  1045:     /// The requested expiry is not permissible for this object.
  1046:     #[error("requested expiry is outside the permitted range")]
  1047:     Expiry = 6,
  1048:     /// The operation is not defined for this object kind.
  1049:     #[error("operation is not defined for this object kind")]
  1050:     NotApplicable = 7,
  1051: }
```

#### `crates/fubix-proto/src/wire.rs:1354`

```text
  1351:             valid_until: Timestamp::from_secs(NOW.as_secs() + 100),
  1352:             revoked: false,
  1353:         };
  1354:         assert!(authority.permits(Rights::EDIT, NOW));
  1355:         assert!(!authority.permits(Rights::DELETE, NOW));
  1356:         assert!(!authority.permits(Rights::EDIT, Timestamp::from_secs(NOW.as_secs() + 100)));
  1357:         assert!(!authority.permits(Rights::EDIT, Timestamp::from_secs(NOW.as_secs() - 1)));
  1358:         authority.revoked = true;
  1359:         assert!(!authority.permits(Rights::READ, NOW));
```

#### `crates/fubix-client/src/drop.rs:618`

```text
   615:                 state.heads = vec![hash];
   616:             } else {
   617:                 // Authorization may have observed a newer Head than the caller
   618:                 // originally edited. Preserve those concurrent tips and publish
   619:                 // this revision as a sibling branch.
   620:                 state.heads.push(hash);
   621:             }
   622:         });
   623:         match self.commit(Operation::HeadEdit, next).await {
```

#### `crates/fubix-client/src/drop.rs:626`

```text
   623:         match self.commit(Operation::HeadEdit, next).await {
   624:             Ok(_) => {}
   625:             Err(ClientError::Conflict) => {
   626:                 // The immutable revision already exists. Preserve that exact
   627:                 // hash while repeatedly reconciling with the current Head; a
   628:                 // fresh edit would orphan the losing ciphertext.
   629:                 let orphan = self
   630:                     .revisions
   631:                     .get(&hash)
```

#### `crates/fubix-client/src/drop.rs:763`

```text
   760:     /// Merges every current branch into one revision.
   761:     ///
   762:     /// The merged document takes, for each file name, the version from the
   763:     /// greatest branch hash, and preserves every differing version alongside it
   764:     /// as `<name>.conflict-<branch>`. Deterministic, lossless, and it never
   765:     /// silently discards an edit — which is the property §6.2.5 says a
   766:     /// last-writer-wins design fails to provide.
   767:     pub async fn merge(&mut self) -> Result<Digest> {
   768:         self.capability.require(Rights::MERGE)?;
```

#### `crates/fubix-client/src/drop.rs:2291`

```text
  2288: 
  2289:     /// §6.2.5: a merge must never silently discard a branch's work.
  2290:     #[test]
  2291:     fn merging_divergent_branches_preserves_both() {
  2292:         let left = document("a.txt", "left");
  2293:         let right = document("a.txt", "right");
  2294:         let merged = merge_documents(&[
  2295:             (Digest::from_bytes([1; 32]), left),
  2296:             (Digest::from_bytes([2; 32]), right),
```

#### `crates/fubix-proto/src/codec.rs:91`

```text
    88:         /// Byte offset of the key.
    89:         offset: usize,
    90:     },
    91:     /// A value outside the range the schema permits.
    92:     #[error("value out of range at offset {offset}: {reason}")]
    93:     Range {
    94:         /// Why the value was rejected.
    95:         reason: &'static str,
    96:         /// Byte offset of the value.
```

#### `crates/fubix-proto/src/codec.rs:124`

```text
   121:     /// Bytes remained after a complete top-level item.
   122:     #[error("{count} trailing byte(s) after top-level item")]
   123:     Trailing {
   124:         /// Number of unconsumed bytes.
   125:         count: usize,
   126:     },
   127:     /// A structurally valid object that violates a semantic invariant.
   128:     #[error("invalid object: {0}")]
   129:     Invalid(&'static str),
```

#### `crates/fubix-proto/src/codec.rs:163`

```text
   160:         }
   161:     }
   162: 
   163:     /// Consumes the encoder and returns the encoded bytes.
   164:     pub fn into_vec(self) -> Vec<u8> {
   165:         self.buf
   166:     }
   167: 
   168:     /// Borrows the bytes written so far.
```

#### `crates/fubix-proto/src/codec.rs:337`

```text
   334:         self.pos
   335:     }
   336: 
   337:     /// Consumes the decoder, requiring that the whole buffer was used.
   338:     pub fn finish(self) -> Result<()> {
   339:         let count = self.buf.len().saturating_sub(self.pos);
   340:         if count == 0 {
   341:             Ok(())
   342:         } else {
```

#### `crates/fubix-proto/src/codec.rs:423`

```text
   420:             }
   421:             _ => {
   422:                 return Err(CodecError::NonCanonical {
   423:                     reason: "reserved additional-information value",
   424:                     offset: at,
   425:                 });
   426:             }
   427:         };
   428:         Ok((major, argument, at))
```

#### `crates/fubix-proto/src/codec.rs:651`

```text
   648: }
   649: 
   650: impl<'a> MapReader<'a, '_> {
   651:     /// Consumes the next key, which must equal `expected`, and returns the
   652:     /// decoder positioned at its value.
   653:     ///
   654:     /// Because the schema is closed and keys are canonically ordered, requiring
   655:     /// the exact next key is equivalent to a field lookup and rejects unknown,
   656:     /// reordered, duplicated, and omitted fields in one check.
```

#### `crates/fubix-proto/src/codec.rs:686`

```text
   683:         Ok(self.reader)
   684:     }
   685: 
   686:     /// Requires that every declared entry was consumed.
   687:     pub fn end(self) -> Result<()> {
   688:         if self.remaining == 0 {
   689:             Ok(())
   690:         } else {
   691:             Err(CodecError::Invalid(
```

#### `crates/fubix-proto/src/codec.rs:712`

```text
   709: }
   710: 
   711: impl<'a> ArrayReader<'a, '_> {
   712:     /// Number of items not yet consumed.
   713:     pub fn remaining(&self) -> usize {
   714:         self.remaining
   715:     }
   716: 
   717:     /// Returns the decoder positioned at the next item, or `None` when exhausted.
```

#### `crates/fubix-store/src/shard.rs:5`

```text
     2: //!
     3: //! # Why a writer thread and not a lock
     4: //!
     5: //! redb permits one writer and many concurrent readers. The naive way to expose
     6: //! that from async code is a mutex around `begin_write`, which serialises every
     7: //! mutation *and* parks an async task on a blocking lock. §6.2.25 records the
     8: //! shape of that failure in the reviewed prototype: one process-wide mutex around
     9: //! reads, writes, deletes, and collection, so unrelated Drops queued behind each
    10: //! other and collection latency became API latency.
```

#### `crates/fubix-store/src/shard.rs:44`

```text
    41: 
    42: use crate::command::{CasCommand, CreateCommand, PurgeCommand};
    43: use crate::engine::{
    44:     self, AuthorizedPurge, ChildPermit, CollectReport, ConsistencyReport, InvitationClaim,
    45:     PurgeExecution,
    46: };
    47: use crate::error::{Result, StoreError};
    48: use crate::record::{Burial, Outcome};
    49: 
```

#### `crates/fubix-store/src/shard.rs:100`

```text
    97:     Create(Box<CreateCommand>, oneshot::Sender<Result<Outcome>>),
    98:     AuthorizeChild(
    99:         Box<CreateCommand>,
   100:         oneshot::Sender<Result<Option<ChildPermit>>>,
   101:     ),
   102:     CreateAuthorizedChild(
   103:         Box<CreateCommand>,
   104:         Box<ChildPermit>,
   105:         oneshot::Sender<Result<Outcome>>,
```

#### `crates/fubix-store/src/shard.rs:120`

```text
   117:         reply: oneshot::Sender<Result<bool>>,
   118:     },
   119:     CancelChildAuthorization {
   120:         permit: Box<ChildPermit>,
   121:         reply: oneshot::Sender<Result<bool>>,
   122:     },
   123:     Cas(Box<CasCommand>, oneshot::Sender<Result<Outcome>>),
   124:     AuthorizePurge(Box<PurgeCommand>, oneshot::Sender<Result<AuthorizedPurge>>),
   125:     PurgeTargets {
```

#### `crates/fubix-store/src/shard.rs:165`

```text
   162: /// A reply that has been computed but not yet released to its caller.
   163: enum Pending {
   164:     Outcome(oneshot::Sender<Result<Outcome>>, Outcome),
   165:     Permit(
   166:         oneshot::Sender<Result<Option<ChildPermit>>>,
   167:         Option<Box<ChildPermit>>,
   168:     ),
   169:     AuthorizedPurge(oneshot::Sender<Result<AuthorizedPurge>>, AuthorizedPurge),
   170:     Collect(oneshot::Sender<Result<CollectReport>>, CollectReport),
```

#### `crates/fubix-store/src/shard.rs:184`

```text
   181:     fn release(self) {
   182:         match self {
   183:             Self::Outcome(reply, outcome) => drop(reply.send(Ok(outcome))),
   184:             Self::Permit(reply, permit) => drop(reply.send(Ok(permit.map(|permit| *permit)))),
   185:             Self::AuthorizedPurge(reply, authorization) => {
   186:                 drop(reply.send(Ok(authorization)));
   187:             }
   188:             Self::Collect(reply, report) => drop(reply.send(Ok(report))),
   189:             Self::Check(reply, report) => drop(reply.send(Ok(report))),
```

#### `crates/fubix-store/src/shard.rs:200`

```text
   197:         let message = error.to_string();
   198:         match self {
   199:             Self::Outcome(reply, _) => drop(reply.send(Err(StoreError::Engine(message)))),
   200:             Self::Permit(reply, _) => drop(reply.send(Err(StoreError::Engine(message)))),
   201:             Self::AuthorizedPurge(reply, _) => {
   202:                 drop(reply.send(Err(StoreError::Engine(message))));
   203:             }
   204:             Self::Collect(reply, _) => drop(reply.send(Err(StoreError::Engine(message)))),
   205:             Self::Check(reply, _) => drop(reply.send(Err(StoreError::Engine(message)))),
```

#### `crates/fubix-store/src/shard.rs:287`

```text
   284:     pub(crate) async fn authorize_child(
   285:         &self,
   286:         command: CreateCommand,
   287:     ) -> Result<Option<ChildPermit>> {
   288:         self.submit(|reply| Job::AuthorizeChild(Box::new(command), reply))
   289:             .await
   290:     }
   291: 
   292:     pub(crate) async fn create_authorized_child(
```

#### `crates/fubix-store/src/shard.rs:295`

```text
   292:     pub(crate) async fn create_authorized_child(
   293:         &self,
   294:         command: CreateCommand,
   295:         permit: ChildPermit,
   296:     ) -> Result<Outcome> {
   297:         self.submit(|reply| Job::CreateAuthorizedChild(Box::new(command), Box::new(permit), reply))
   298:             .await
   299:     }
   300: 
```

### witness and checkpoints

Matches before overlap reduction: 873.

#### `formal/FubixV5.tla:16`

```text
    13: 
    14: VARIABLES head, liveGrants, revokedGrants, children, visibilityEvents,
    15:           nonceClaims, changedRejected, purgeAuthorizations, deletions,
    16:           localCheckpoint, servedGeneration, rollbackDetected
    17: 
    18: vars == <<head, liveGrants, revokedGrants, children, visibilityEvents,
    19:           nonceClaims, changedRejected, purgeAuthorizations, deletions,
    20:           localCheckpoint, servedGeneration, rollbackDetected>>
    21: 
```

#### `formal/FubixV5.tla:54`

```text
    51:   /\ changedRejected = {}
    52:   /\ purgeAuthorizations = {}
    53:   /\ deletions = {}
    54:   /\ localCheckpoint = 1
    55:   /\ servedGeneration = 1
    56:   /\ rollbackDetected = FALSE
    57: 
    58: ClaimCommand ==
    59:   \E n \in Nonces, d \in Digests:
```

#### `formal/FubixV5.tla:64`

```text
    61:     /\ nonceClaims' = nonceClaims \cup {[nonce |-> n, digest |-> d]}
    62:     /\ UNCHANGED <<head, liveGrants, revokedGrants, children,
    63:                     visibilityEvents, changedRejected, purgeAuthorizations,
    64:                     deletions, localCheckpoint, servedGeneration,
    65:                     rollbackDetected>>
    66: 
    67: RejectChangedCommand ==
    68:   \E claim \in nonceClaims, d \in Digests:
    69:     /\ d # claim.digest
```

#### `formal/FubixV5.tla:73`

```text
    70:     /\ changedRejected' = changedRejected \cup {[nonce |-> claim.nonce, digest |-> d]}
    71:     /\ UNCHANGED <<head, liveGrants, revokedGrants, children,
    72:                     visibilityEvents, nonceClaims, purgeAuthorizations,
    73:                     deletions, localCheckpoint, servedGeneration,
    74:                     rollbackDetected>>
    75: 
    76: CreateChild ==
    77:   \E object \in Objects, grant \in Grants:
    78:     /\ object \notin {child.object : child \in children}
```

#### `formal/FubixV5.tla:88`

```text
    85:           authorizedWhileLive |-> grant \notin revokedGrants]}
    86:     /\ UNCHANGED <<head, liveGrants, revokedGrants, visibilityEvents,
    87:                     nonceClaims, changedRejected, purgeAuthorizations,
    88:                     deletions, localCheckpoint, servedGeneration,
    89:                     rollbackDetected>>
    90: 
    91: Revoke ==
    92:   \E grant \in liveGrants \ {"root"}:
    93:     /\ revokedGrants' = revokedGrants \cup {grant}
```

#### `formal/FubixV5.tla:96`

```text
    93:     /\ revokedGrants' = revokedGrants \cup {grant}
    94:     /\ UNCHANGED <<head, liveGrants, children, visibilityEvents, nonceClaims,
    95:                     changedRejected, purgeAuthorizations, deletions,
    96:                     localCheckpoint, servedGeneration, rollbackDetected>>
    97: 
    98: AppendVisibility ==
    99:   \E event \in Events, target \in Objects, grant \in Grants,
   100:       nextManifest \in Manifests:
   101:     /\ event \notin {entry.event : entry \in visibilityEvents}
```

#### `formal/FubixV5.tla:118`

```text
   115:     /\ head'.generation <= MaxGeneration
   116:     /\ UNCHANGED <<liveGrants, revokedGrants, children, nonceClaims,
   117:                     changedRejected, purgeAuthorizations, deletions,
   118:                     localCheckpoint, servedGeneration, rollbackDetected>>
   119: 
   120: Rotate ==
   121:   \E snapshot \in Objects, nextManifest \in Manifests:
   122:     /\ Can("root", "rotate")
   123:     /\ head.epoch < MaxEpoch
```

#### `formal/FubixV5.tla:149`

```text
   146:                        newEpoch |-> head.epoch + 1]]
   147:     /\ UNCHANGED <<liveGrants, revokedGrants, visibilityEvents, nonceClaims,
   148:                     changedRejected, purgeAuthorizations, deletions,
   149:                     localCheckpoint, servedGeneration, rollbackDetected>>
   150: 
   151: AuthorizePurge ==
   152:   \E d \in Digests,
   153:       operation \in {"purge", "delete"}, final \in BOOLEAN:
   154:     /\ Can("root", operation)
```

#### `formal/FubixV5.tla:161`

```text
   158:           final |-> final, durable |-> TRUE]}
   159:     /\ UNCHANGED <<head, liveGrants, revokedGrants, children,
   160:                     visibilityEvents, nonceClaims, changedRejected, deletions,
   161:                     localCheckpoint, servedGeneration, rollbackDetected>>
   162: 
   163: FinalizeDelete ==
   164:   \E authorization \in purgeAuthorizations:
   165:     /\ authorization.durable
   166:     /\ authorization.final
```

#### `formal/FubixV5.tla:177`

```text
   174:           generation |-> authorization.generation]}
   175:     /\ UNCHANGED <<head, liveGrants, revokedGrants, children,
   176:                     visibilityEvents, nonceClaims, changedRejected,
   177:                     purgeAuthorizations, localCheckpoint, servedGeneration,
   178:                     rollbackDetected>>
   179: 
   180: ObserveCurrent ==
   181:   /\ localCheckpoint' = head.generation
   182:   /\ servedGeneration' = head.generation
```

#### `formal/FubixV5.tla:191`

```text
   188: MaliciousServeOld ==
   189:   \E generation \in 1..head.generation:
   190:     /\ servedGeneration' = generation
   191:     /\ rollbackDetected' = (generation < localCheckpoint)
   192:     /\ UNCHANGED <<head, liveGrants, revokedGrants, children,
   193:                     visibilityEvents, nonceClaims, changedRejected,
   194:                     purgeAuthorizations, deletions, localCheckpoint>>
   195: 
   196: Next == ClaimCommand \/ RejectChangedCommand \/ CreateChild \/ Revoke \/
```

#### `formal/FubixV5.tla:259`

```text
   256:     /\ child.parentGeneration > 0) /\
   257:   (\A event \in visibilityEvents: event.authorizedWhileLive)
   258: 
   259: RollbackAgainstCheckpointIsDetected ==
   260:   servedGeneration < localCheckpoint => rollbackDetected
   261: 
   262: Safety == TypeOK /\ ExactNonceBinding /\ DeleteRequiresExactDurableAuthorization /\
   263:           AuthenticatedCurrentEpochCutover /\
   264:           VisibilityIsGrantPersonaAndEpochBound /\
```

#### `formal/FubixV5.tla:266`

```text
   263:           AuthenticatedCurrentEpochCutover /\
   264:           VisibilityIsGrantPersonaAndEpochBound /\
   265:           RevokedGrantCannotAuthorizeNewState /\
   266:           RollbackAgainstCheckpointIsDetected
   267: 
   268: (* One representative instance of each replay/purge class is enough for this *)
   269: (* finite check; identities and values remain nondeterministic.                *)
   270: ModelBound ==
   271:   /\ Cardinality(nonceClaims) <= 1
```

#### `crates/fubix-cli/src/main.rs:34`

```text
    31: use fubix_client::drop::DropOptions;
    32: use fubix_client::grants::{Delegate, OfferTerms};
    33: use fubix_client::shelf::Shelf;
    34: use fubix_client::status::{ClientIntegrity, SecurityState, WitnessState};
    35: use fubix_client::{Drop, ShelfProfile};
    36: use fubix_proto::crypto::Digest;
    37: use fubix_proto::ids::{GrantId, InvitationId};
    38: use fubix_proto::keys::RecoveryKey;
    39: use fubix_proto::objects::{AttributionMode, Audience, Document, DocumentFile, MediaKind};
```

#### `crates/fubix-cli/src/main.rs:811`

```text
   808: async fn status(context: &Context, link: &str) -> Result<()> {
   809:     let drop = open_drop(context, link).await?;
   810:     // A cryptographically valid receipt is not enough to claim an independent
   811:     // witness deployment. This client has a local checkpoint but no configured
   812:     // out-of-band witness operator/pin.
   813:     let witness = WitnessState::LocalCheckpoint {
   814:         generation: drop.head().generation,
   815:         observed_at: context.now(),
   816:     };
```

#### `crates/fubix-cli/src/main.rs:823`

```text
   820:         context.session.network_profile(),
   821:         context.profile(),
   822:         ClientIntegrity::NativeUnverified,
   823:         witness,
   824:     );
   825:     print!("{}", render::security(&state, context.style));
   826: 
   827:     if !drop.head().grants.is_empty() {
   828:         println!();
```

#### `crates/fubix-cli/src/main.rs:1098`

```text
  1095: 
  1096:     let mut local = context.local()?;
  1097:     let mut shelf = context.load_shelf(&mut local)?;
  1098:     let checkpoint = shelf
  1099:         .get(capability.scope)
  1100:         .and_then(|entry| entry.checkpoint.clone());
  1101:     let drop = Drop::open_checked(&context.session, capability, persona, checkpoint)
  1102:         .await
  1103:         .map_err(CliError::from)?;
```

#### `crates/fubix-proto/src/lib.rs:43`

```text
    40: //! | [`padding`] | Length-class padding for stored objects and network frames | §20 |
    41: //! | [`objects`] | Revisions, Heads, visibility events, Grants, catalog slots | §13, §15 |
    42: //! | [`wire`] | Request contexts, signed mutations, uniform responses | §16 |
    43: //! | [`witness`] | Append-only Merkle consistency witness | §13.3, RFC 9162 |
    44: //!
    45: //! ## Honesty
    46: //!
    47: //! The protocol does not claim absolute anonymity, guaranteed recipient-side
    48: //! deletion, universal non-attribution, or warrant immunity (§26.20). Where an
```

#### `crates/fubix-proto/src/lib.rs:70`

```text
    67: pub mod time;
    68: 
    69: pub mod wire;
    70: pub mod witness;
    71: 
    72: pub use capability::{Capability, CapabilityError, ContentAccess, Tier};
    73: pub use codec::{Decode, Encode};
    74: pub use crypto::{Digest, Secret, Signature, SigningKey, SymmetricKey, VerifyingKey};
    75: pub use ids::{
```

#### `crates/fubix-client/src/lib.rs:39`

```text
    36: //!
    37: //! It cannot make a hostile application origin safe (§5.1.3). It cannot detect a
    38: //! service that withholds the newest Head from a device that has never seen this
    39: //! Drop before (§5.2.3) — for that it needs a local checkpoint, which the Shelf
    40: //! keeps, or an independent witness. It cannot retract plaintext a reader already
    41: //! holds (§15.6). Each of these is stated at the API that would otherwise seem to
    42: //! promise it.
    43: 
    44: #![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
```

#### `crates/fubix-client/src/lib.rs:65`

```text
    62: pub use local::{JournalEntry, LocalStore, Phase};
    63: pub use session::{Accepted, Clock, Session};
    64: pub use shelf::{Shelf, ShelfProfile};
    65: pub use status::{ClientIntegrity, SecurityState, StatusRow, WitnessState};
    66: #[cfg(not(target_family = "wasm"))]
    67: pub use transport::{HttpConfig, HttpTransport};
    68: pub use transport::{NetworkProfile, Transport, TransportError};
```

#### `crates/fubix-proto/src/wire.rs:118`

```text
   115:     HeadDelegate = 9,
   116:     /// Revoke existing authorities without adding or broadening any.
   117:     HeadRevoke = 10,
   118:     /// Update only the consistency-witness cell.
   119:     HeadWitness = 11,
   120:     /// Replace a catalog slot at an expected generation.
   121:     CatalogCas = 12,
   122:     /// Install a controller-authorized snapshot and quarantine prior history.
   123:     HeadRepair = 13,
```

#### `crates/fubix-proto/src/wire.rs:138`

```text
   135:                 | Self::HeadRotate
   136:                 | Self::HeadDelegate
   137:                 | Self::HeadRevoke
   138:                 | Self::HeadWitness
   139:                 | Self::HeadRepair
   140:                 | Self::CatalogCas
   141:         )
   142:     }
   143: 
```

#### `crates/fubix-proto/src/wire.rs:157`

```text
   154:             Self::HeadRotate => Rights::ROTATE,
   155:             Self::HeadDelegate => Rights::DELEGATE,
   156:             Self::HeadRevoke => Rights::REVOKE,
   157:             Self::HeadWitness | Self::HeadRepair => Rights::CONTROLLER,
   158:             Self::CatalogCas => Rights::APPEND,
   159:         }
   160:     }
   161: 
   162:     const fn code(self) -> u64 {
```

#### `crates/fubix-proto/src/wire.rs:178`

```text
   175:             8 => Some(Self::HeadRotate),
   176:             9 => Some(Self::HeadDelegate),
   177:             10 => Some(Self::HeadRevoke),
   178:             11 => Some(Self::HeadWitness),
   179:             12 => Some(Self::CatalogCas),
   180:             13 => Some(Self::HeadRepair),
   181:             _ => None,
   182:         }
   183:     }
```

#### `crates/fubix-proto/src/wire.rs:198`

```text
   195:             Self::HeadRotate => "head-rotate",
   196:             Self::HeadDelegate => "head-delegate",
   197:             Self::HeadRevoke => "head-revoke",
   198:             Self::HeadWitness => "head-witness",
   199:             Self::CatalogCas => "catalog-cas",
   200:             Self::HeadRepair => "head-repair",
   201:         }
   202:     }
   203: }
```

#### `crates/fubix-client/src/drop.rs:27`

```text
    24: //! Tampering, reordering, and deletion within the history are detectable, because
    25: //! each is a hash mismatch. **Withholding the tip is not** (§5.2.3): a service can
    26: //! serve an older, internally consistent Head, and no amount of hashing inside
    27: //! that Head reveals it. Detection needs a local checkpoint — which the Shelf
    28: //! keeps — or an independent witness. The API surfaces both rather than implying
    29: //! the chain alone is sufficient.
    30: //!
    31: //! # Lifetime of the parts
    32: //!
```

#### `crates/fubix-client/src/drop.rs:46`

```text
    43: use fubix_proto::ids::{EventId, GrantId, Locator, ROOT_GRANT_ID, RevisionId};
    44: use fubix_proto::keys::{DropSecrets, LocatorKey, PersonaKeys};
    45: use fubix_proto::objects::{
    46:     AttributionMode, Audience, Checkpoint, ChildContext, Discriminator, Document, DocumentPatch,
    47:     EpochCutover, GrantAuthorityPolicy, GrantRecord, HeadChange, HeadState, HeadTransition,
    48:     MAX_HISTORY_OBJECTS, ObjectHeader, ObjectKind, PayloadKind, PriorHistoryPolicy, Revision,
    49:     RevisionBody, SealedObject, TransitionKind, TransitionRef, VisibilityBody, VisibilityEvent,
    50:     VisibilityMark, VisibilityTimeSource,
    51: };
```

#### `crates/fubix-client/src/drop.rs:75`

```text
    72: /// costs a fetch per revision. Sixteen keeps the worst-case read at seventeen
    73: /// fetches while still saving most of the storage a snapshot-per-revision design
    74: /// would spend.
    75: pub const DEFAULT_CHECKPOINT_INTERVAL: usize = 16;
    76: 
    77: /// How a new Drop is configured.
    78: #[derive(Debug, Clone)]
    79: pub struct DropOptions {
    80:     /// Protocol version and algorithm suite.
```

#### `crates/fubix-client/src/drop.rs:89`

```text
    86:     /// The requested lifetime, clamped to the protocol maximum.
    87:     pub lifetime: Duration,
    88:     /// Revisions between full snapshots.
    89:     pub checkpoint_interval: usize,
    90: }
    91: 
    92: impl Default for DropOptions {
    93:     fn default() -> Self {
    94:         Self {
```

#### `crates/fubix-client/src/drop.rs:99`

```text
    96:             attribution: AttributionMode::Audit,
    97:             padding: Profile::PowerOfTwo,
    98:             lifetime: Duration::from_days(30),
    99:             checkpoint_interval: DEFAULT_CHECKPOINT_INTERVAL,
   100:         }
   101:     }
   102: }
   103: 
   104: /// One revision, as a reader sees it.
```

#### `crates/fubix-client/src/drop.rs:326`

```text
   323:             attribution: head.attribution,
   324:             padding: head.padding,
   325:             lifetime: head.expiry.saturating_since(session.now()),
   326:             checkpoint_interval: DEFAULT_CHECKPOINT_INTERVAL,
   327:         };
   328:         Ok(RepairDrop {
   329:             drop: Self {
   330:                 session,
   331:                 capability,
```

#### `crates/fubix-client/src/drop.rs:346`

```text
   343:     }
   344: 
   345:     /// Opens a Drop only after comparing its Head with a locally pinned
   346:     /// checkpoint. The check happens before following any history links.
   347:     pub async fn open_checked(
   348:         session: &'a Session,
   349:         capability: Capability,
   350:         persona: PersonaKeys,
   351:         checkpoint: Option<Checkpoint>,
```

#### `crates/fubix-client/src/drop.rs:354`

```text
   351:         checkpoint: Option<Checkpoint>,
   352:     ) -> Result<Self> {
   353:         let (head, head_sealed) = fetch_head(session, &capability).await?;
   354:         if let Some(previous) = checkpoint {
   355:             let manifest = head_sealed
   356:                 .header
   357:                 .head_manifest
   358:                 .ok_or(ClientError::Tampered)?
   359:                 .commitment();
```

#### `crates/fubix-client/src/drop.rs:367`

```text
   364:             attribution: head.attribution,
   365:             padding: head.padding,
   366:             lifetime: head.expiry.saturating_since(session.now()),
   367:             checkpoint_interval: DEFAULT_CHECKPOINT_INTERVAL,
   368:         };
   369:         let mut drop = Self {
   370:             session,
   371:             capability,
   372:             persona,
```

#### `crates/fubix-client/src/drop.rs:560`

```text
   557:         // otherwise, so that reconstruction never walks an unbounded chain.
   558:         let (kind, payload) = match (&base, parents.len()) {
   559:             (Some(base_document), 1)
   560:                 if self.patch_chain_length(parents[0]) < self.options.checkpoint_interval =>
   561:             {
   562:                 let patch = DocumentPatch::between(base_document, document);
   563:                 (PayloadKind::Patch, patch.to_canonical())
   564:             }
   565:             _ => (PayloadKind::Snapshot, document.to_canonical()),
```

#### `crates/fubix-client/src/drop.rs:1427`

```text
  1424:             Operation::HeadExpiry => HeadChange::Expiry,
  1425:             Operation::HeadRotate => HeadChange::EpochCutover,
  1426:             Operation::HeadDelegate | Operation::HeadRevoke => HeadChange::Grants,
  1427:             Operation::HeadWitness => HeadChange::Witness,
  1428:             Operation::HeadRepair => HeadChange::Repair,
  1429:             _ => {
  1430:                 return Err(ClientError::Verification(
  1431:                     "operation is not a Head transition".into(),
  1432:                 ));
```

#### `crates/fubix-client/src/shelf.rs:40`

```text
    37: use fubix_proto::keys::{AuthoritySeed, RecoveryKey, RootKeys};
    38: use fubix_proto::objects::catalog::EPOCH_SECS;
    39: use fubix_proto::objects::{
    40:     CatalogAuthority, CatalogDescriptor, CatalogSlot, Checkpoint, Discriminator, HeadState,
    41:     ObjectHeader, ObjectKind, SlotAddress,
    42: };
    43: use fubix_proto::padding::Profile;
    44: use fubix_proto::rights::Rights;
    45: use fubix_proto::suite::Version;
```

#### `crates/fubix-client/src/shelf.rs:202`

```text
   199:         }
   200:         self.verify_observation(head, manifest, capability.scope)?;
   201:         let head_locator = capability.head_locator()?;
   202:         let checkpoint = Some(Self::checkpoint(head, manifest, now));
   203:         let descriptor = if let Some(existing) = self.entries.get(&capability.scope) {
   204:             if existing.head_locator != head_locator
   205:                 || existing.absolute_max_expiry != head.absolute_max_expiry
   206:             {
   207:                 return Err(ClientError::Tampered);
```

#### `crates/fubix-client/src/shelf.rs:225`

```text
   222:                 created_at: existing.created_at,
   223:                 expiry: head.expiry,
   224:                 absolute_max_expiry: existing.absolute_max_expiry,
   225:                 checkpoint,
   226:             }
   227:         } else {
   228:             CatalogDescriptor {
   229:                 scope: capability.scope,
   230:                 head_locator,
```

#### `crates/fubix-client/src/shelf.rs:246`

```text
   243:                 // as "now + 180 days" on import.
   244:                 expiry: head.expiry,
   245:                 absolute_max_expiry: head.absolute_max_expiry,
   246:                 checkpoint,
   247:             }
   248:         };
   249:         let created_at = descriptor.created_at;
   250:         self.entries.insert(capability.scope, descriptor);
   251:         self.mark_dirty(capability.scope, created_at);
```

#### `crates/fubix-client/src/shelf.rs:255`

```text
   252:         Ok(())
   253:     }
   254: 
   255:     /// Updates the local checkpoint after observing a Head.
   256:     ///
   257:     /// This is the record that makes a rollback detectable (§5.2.3): a service
   258:     /// that later serves an older generation contradicts a value this device has
   259:     /// already written down.
   260:     pub fn observe(
```

#### `crates/fubix-client/src/shelf.rs:272`

```text
   269:             return Ok(());
   270:         };
   271:         entry.expiry = head.expiry;
   272:         entry.checkpoint = Some(Self::checkpoint(head, manifest, now));
   273:         let created_at = entry.created_at;
   274:         self.mark_dirty(scope, created_at);
   275:         Ok(())
   276:     }
   277: 
```

#### `crates/fubix-client/src/shelf.rs:288`

```text
   285:         let Some(previous) = self
   286:             .entries
   287:             .get(&scope)
   288:             .and_then(|entry| entry.checkpoint.clone())
   289:         else {
   290:             return Ok(());
   291:         };
   292:         Self::verify_checkpoint(head, manifest, &previous)
   293:     }
```

#### `crates/fubix-client/src/shelf.rs:295`

```text
   292:         Self::verify_checkpoint(head, manifest, &previous)
   293:     }
   294: 
   295:     /// Checks a freshly authenticated Head against a checkpoint before any
   296:     /// history reachable from that Head is accepted or rendered.
   297:     pub fn verify_checkpoint(
   298:         head: &HeadState,
   299:         manifest: Digest,
   300:         previous: &Checkpoint,
```

#### `crates/fubix-client/src/shelf.rs:319`

```text
   316:                 "the service returned a different Head at an already observed generation".into(),
   317:             ));
   318:         }
   319:         for prior_tree_head in &previous.witness_tree_heads {
   320:             let Some(anchor) = head.witness_anchor else {
   321:                 return Err(ClientError::Verification(
   322:                     "the service removed a previously pinned witness receipt".into(),
   323:                 ));
   324:             };
```

#### `crates/fubix-client/src/shelf.rs:326`

```text
   323:                 ));
   324:             };
   325:             let Some(receipt) = head
   326:                 .witnesses
   327:                 .iter()
   328:                 .find(|receipt| receipt.tree_head.witness == prior_tree_head.witness)
   329:             else {
   330:                 return Err(ClientError::Verification(
   331:                     "the service removed a previously pinned witness operator".into(),
```

#### `crates/fubix-client/src/shelf.rs:337`

```text
   334:             if !receipt.verify_for(
   335:                 receipt.manifest_generation,
   336:                 anchor,
   337:                 prior_tree_head.witness,
   338:                 Some(prior_tree_head),
   339:             ) {
   340:                 return Err(ClientError::Verification(
   341:                     "the witness receipt is not consistent with the previously pinned tree head"
   342:                         .into(),
```

#### `crates/fubix-client/src/shelf.rs:349`

```text
   346:         Ok(())
   347:     }
   348: 
   349:     fn checkpoint(head: &HeadState, manifest: Digest, now: Timestamp) -> Checkpoint {
   350:         Checkpoint {
   351:             generation: head.generation,
   352:             manifest_digest: manifest,
   353:             grant_state_hash: head.grant_state_hash(),
   354:             absolute_max_expiry: head.absolute_max_expiry,
```

#### `crates/fubix-client/src/shelf.rs:356`

```text
   353:             grant_state_hash: head.grant_state_hash(),
   354:             absolute_max_expiry: head.absolute_max_expiry,
   355:             observed_at: now,
   356:             witness_tree_heads: head
   357:                 .witnesses
   358:                 .iter()
   359:                 .map(|receipt| receipt.tree_head)
   360:                 .collect(),
   361:         }
```

#### `crates/fubix-client/src/shelf.rs:374`

```text
   371:         }
   372:     }
   373: 
   374:     /// Folds a descriptor in without overwriting a newer local checkpoint.
   375:     ///
   376:     /// Used when merging a recovered Shelf into a live one: the recovered copy
   377:     /// may be older than what this device has already seen, and a checkpoint that
   378:     /// moved backwards would disarm the rollback check that depends on it.
   379:     pub fn merge_entry(&mut self, incoming: CatalogDescriptor) {
```

#### `crates/fubix-client/src/shelf.rs:383`

```text
   380:         let keep_local = self
   381:             .entries
   382:             .get(&incoming.scope)
   383:             .and_then(|existing| existing.checkpoint.clone())
   384:             .zip(incoming.checkpoint.clone())
   385:             .is_some_and(|(existing, incoming)| existing.generation >= incoming.generation);
   386:         if keep_local {
   387:             return;
   388:         }
```

#### `crates/fubix-client/src/shelf.rs:848`

```text
   845:         );
   846:         let head = head(NOW, secrets.authority.public());
   847:         shelf
   848:             .record(&capability, &head, head.checkpoint_digest(), NOW)
   849:             .unwrap();
   850:         (capability, head)
   851:     }
   852: 
   853:     #[test]
```

#### `crates/fubix-client/src/shelf.rs:878`

```text
   875:         let head = head(NOW, secrets.authority.public());
   876: 
   877:         shelf
   878:             .record(&reader, &head, head.checkpoint_digest(), NOW)
   879:             .unwrap();
   880:         let entry = shelf.get(secrets.scope).unwrap();
   881:         assert_eq!(entry.authority.rights, Rights::READER);
   882:         assert!(!entry.authority.capability.is_empty());
   883:     }
```

#### `crates/fubix-client/src/shelf.rs:917`

```text
   914: 
   915:         let later = NOW.saturating_add(Duration::from_days(8));
   916:         shelf
   917:             .record(&capability, &head, head.checkpoint_digest(), later)
   918:             .unwrap();
   919:         let reopened = shelf.get(capability.scope).unwrap();
   920:         assert_eq!(reopened.title.as_deref(), Some("kept title"));
   921:         assert_eq!(reopened.tags, vec!["kept-tag"]);
   922:         assert_eq!(reopened.created_at, original.created_at);
```

#### `crates/fubix-client/src/shelf.rs:926`

```text
   923:         assert!(shelf.dirty.contains_key(&old_address));
   924:     }
   925: 
   926:     /// §5.2.3: a local checkpoint is what makes a rollback detectable.
   927:     #[test]
   928:     fn an_older_generation_than_the_local_checkpoint_is_refused() {
   929:         let recovery = RecoveryKey::generate().unwrap();
   930:         let mut shelf = Shelf::recoverable(&recovery);
   931:         let (capability, mut head) = recorded(&mut shelf);
```

#### `crates/fubix-client/src/shelf.rs:934`

```text
   931:         let (capability, mut head) = recorded(&mut shelf);
   932: 
   933:         head.generation = 9;
   934:         let manifest = head.checkpoint_digest();
   935:         shelf
   936:             .observe(&head, manifest, capability.scope, NOW)
   937:             .unwrap();
   938: 
   939:         let mut rolled_back = head.clone();
```

#### `crates/fubix-client/src/shelf.rs:944`

```text
   941:         let error = shelf
   942:             .observe(
   943:                 &rolled_back,
   944:                 rolled_back.checkpoint_digest(),
   945:                 capability.scope,
   946:                 NOW,
   947:             )
   948:             .unwrap_err();
   949:         assert!(matches!(error, ClientError::Verification(_)));
```

#### `crates/fubix-client/src/shelf.rs:960`

```text
   957:             shelf
   958:                 .get(capability.scope)
   959:                 .unwrap()
   960:                 .checkpoint
   961:                 .as_ref()
   962:                 .unwrap()
   963:                 .generation,
   964:             10
   965:         );
```

#### `crates/fubix-proto/src/labels.rs:158`

```text
   155: pub const PURGE_TARGET_SET: &[u8] = b"fubix/purge-target-set-v7";
   156: /// Exact command binding for durable idempotency records.
   157: pub const IDEMPOTENCY: &[u8] = b"fubix/idempotency-v7";
   158: /// Hash of a complete authenticated Head plaintext for local rollback checkpoints.
   159: pub const HEAD_CHECKPOINT: &[u8] = b"fubix/head-checkpoint-v7";
   160: /// Hash of the encrypted Head generation cell.
   161: pub const HEAD_GENERATION: &[u8] = b"fubix/head-generation-v7";
   162: /// Hash of the revision-selection logical Head cell.
   163: pub const HEAD_SELECTION: &[u8] = b"fubix/head-selection-v7";
```

#### `crates/fubix-proto/src/labels.rs:168`

```text
   165: pub const HEAD_VISIBILITY: &[u8] = b"fubix/head-visibility-v7";
   166: /// Hash of the encrypted Grant-state Head cell.
   167: pub const HEAD_GRANTS: &[u8] = b"fubix/head-grants-v7";
   168: /// Hash of the witness logical Head cell.
   169: pub const HEAD_WITNESS: &[u8] = b"fubix/head-witness-v7";
   170: /// Hash of immutable Head policy and lifetime fields.
   171: pub const HEAD_IMMUTABLE: &[u8] = b"fubix/head-immutable-v7";
   172: /// Hash of the encrypted content-epoch Head cell.
   173: pub const HEAD_EPOCH: &[u8] = b"fubix/head-epoch-v7";
```

#### `crates/fubix-proto/src/labels.rs:179`

```text
   176: /// Stable commitment to a Grant's attribution and authority tuple.
   177: pub const GRANT_RECORD: &[u8] = b"fubix/grant-record-v7";
   178: 
   179: /// Merkle leaf prefix for the consistency witness (RFC 9162 §2.1.1).
   180: pub const WITNESS_LEAF: &[u8] = b"fubix/witness-leaf-v7";
   181: /// Merkle interior-node prefix for the consistency witness.
   182: pub const WITNESS_NODE: &[u8] = b"fubix/witness-node-v7";
   183: /// Signature over a signed tree head.
   184: pub const WITNESS_TREE_HEAD: &[u8] = b"fubix/witness-sth-v7";
```

#### `crates/fubix-proto/src/labels.rs:186`

```text
   183: /// Signature over a signed tree head.
   184: pub const WITNESS_TREE_HEAD: &[u8] = b"fubix/witness-sth-v7";
   185: /// Cross-signature authorizing a pinned witness-key rotation.
   186: pub const WITNESS_KEY_ROTATION: &[u8] = b"fubix/witness-key-rotation-v7";
   187: 
   188: /// Server-side proof-of-work challenge seed derivation.
   189: pub const POW_CHALLENGE: &[u8] = b"fubix/pow-challenge-v7";
   190: /// One fixed-cost BLAKE3 admission-puzzle evaluation.
   191: pub const POW_WORK: &[u8] = b"fubix/pow-work-v7";
```

#### `crates/fubix-proto/src/labels.rs:270`

```text
   267:         super::BODY_HASH,
   268:         super::PURGE_TARGET_SET,
   269:         super::IDEMPOTENCY,
   270:         super::HEAD_CHECKPOINT,
   271:         super::HEAD_GENERATION,
   272:         super::HEAD_SELECTION,
   273:         super::HEAD_VISIBILITY,
   274:         super::HEAD_GRANTS,
   275:         super::HEAD_WITNESS,
```

#### `crates/fubix-proto/src/labels.rs:280`

```text
   277:         super::HEAD_EPOCH,
   278:         super::HEAD_EXPIRY,
   279:         super::GRANT_RECORD,
   280:         super::WITNESS_LEAF,
   281:         super::WITNESS_NODE,
   282:         super::WITNESS_TREE_HEAD,
   283:         super::WITNESS_KEY_ROTATION,
   284:         super::POW_CHALLENGE,
   285:         super::POW_WORK,
```

#### `crates/fubix-store/src/engine.rs:1380`

```text
  1377:         Operation::HeadExpiry => fubix_proto::objects::HeadChange::Expiry,
  1378:         Operation::HeadRotate => fubix_proto::objects::HeadChange::EpochCutover,
  1379:         Operation::HeadDelegate | Operation::HeadRevoke => fubix_proto::objects::HeadChange::Grants,
  1380:         Operation::HeadWitness => fubix_proto::objects::HeadChange::Witness,
  1381:         Operation::HeadRepair => fubix_proto::objects::HeadChange::Repair,
  1382:         _ => return false,
  1383:     };
  1384:     let witness_anchor_valid = if expected_change == fubix_proto::objects::HeadChange::Witness {
  1385:         new_manifest.witness_anchor == Some(old_manifest.commitment())
```

#### `crates/fubix-store/src/engine.rs:1387`

```text
  1384:     let witness_anchor_valid = if expected_change == fubix_proto::objects::HeadChange::Witness {
  1385:         new_manifest.witness_anchor == Some(old_manifest.commitment())
  1386:     } else {
  1387:         new_manifest.witness_anchor == old_manifest.witness_anchor
  1388:     };
  1389:     let semantic_operation = matches!(
  1390:         operation,
  1391:         Operation::HeadEdit
  1392:             | Operation::HeadMerge
```

#### `crates/fubix-store/src/engine.rs:1451`

```text
  1448:         || new_manifest.generation != record.generation.saturating_add(1)
  1449:         || new_manifest.previous != Some(old_manifest.commitment())
  1450:         || new_manifest.change != expected_change
  1451:         || !witness_anchor_valid
  1452:         || !certificate_valid
  1453:         || new_manifest.authorizer != signer.grant_id
  1454:         || new_manifest.authorizer_key != signer.public_key
  1455:         || old_manifest.effective_expiry != record.expiry
  1456:         || new_manifest.effective_expiry != requested_expiry.min(record.absolute_max_expiry)
```

#### `crates/fubix-store/src/engine.rs:1471`

```text
  1468:         before.selected_heads == after.selected_heads && before.selection == after.selection;
  1469:     let visibility_same = before.visibility == after.visibility;
  1470:     let grants_same = before.grants == after.grants;
  1471:     let witness_same = before.witness == after.witness;
  1472:     let epoch_header_same = old.header.key_epoch == new.header.key_epoch;
  1473:     let epoch_cell_same = before.epoch == after.epoch;
  1474:     let epoch_same = epoch_header_same && epoch_cell_same;
  1475:     let requested_expiry_same = requested_expiry == record.expiry;
  1476:     let expiry_cell_same = before.expiry == after.expiry;
```

#### `crates/fubix-store/src/engine.rs:1483`

```text
  1480:             !selection_same
  1481:                 && visibility_same
  1482:                 && grants_same
  1483:                 && witness_same
  1484:                 && epoch_same
  1485:                 && expiry_same
  1486:                 && authorities.is_none()
  1487:         }
  1488:         Operation::HeadMerge => {
```

#### `crates/fubix-store/src/engine.rs:1494`

```text
  1491:                 && after.selected_heads.len() == 1
  1492:                 && visibility_same
  1493:                 && grants_same
  1494:                 && witness_same
  1495:                 && epoch_same
  1496:                 && expiry_same
  1497:                 && authorities.is_none()
  1498:         }
  1499:         Operation::HeadVisibility => {
```

#### `crates/fubix-store/src/engine.rs:1503`

```text
  1500:             selection_same
  1501:                 && !visibility_same
  1502:                 && grants_same
  1503:                 && witness_same
  1504:                 && epoch_same
  1505:                 && expiry_same
  1506:                 && authorities.is_none()
  1507:         }
  1508:         Operation::HeadExpiry => {
```

#### `crates/fubix-store/src/engine.rs:1512`

```text
  1509:             selection_same
  1510:                 && visibility_same
  1511:                 && grants_same
  1512:                 && witness_same
  1513:                 && epoch_same
  1514:                 && !requested_expiry_same
  1515:                 && !expiry_cell_same
  1516:                 && authorities.is_none()
  1517:         }
```

#### `crates/fubix-store/src/engine.rs:1523`

```text
  1520:                 && after.selected_heads.len() == 1
  1521:                 && visibility_same
  1522:                 && grants_same
  1523:                 && witness_same
  1524:                 && !epoch_header_same
  1525:                 && !epoch_cell_same
  1526:                 && new.header.key_epoch == old.header.key_epoch.saturating_add(1)
  1527:                 && expiry_same
  1528:                 && authorities.is_none()
```

#### `crates/fubix-store/src/engine.rs:1536`

```text
  1533:                 && !visibility_same
  1534:                 && after.visibility_tip.is_none()
  1535:                 && grants_same
  1536:                 && witness_same
  1537:                 && epoch_header_same
  1538:                 && !epoch_cell_same
  1539:                 && expiry_same
  1540:                 && authorities.is_none()
  1541:         }
```

#### `crates/fubix-store/src/engine.rs:1545`

```text
  1542:         Operation::HeadDelegate => {
  1543:             selection_same
  1544:                 && visibility_same
  1545:                 && witness_same
  1546:                 && epoch_same
  1547:                 && expiry_same
  1548:                 && !grants_same
  1549:                 && authorities.is_some_and(|next| {
  1550:                     delegated_authorities(
```

#### `crates/fubix-store/src/engine.rs:1561`

```text
  1558:         Operation::HeadRevoke => {
  1559:             selection_same
  1560:                 && visibility_same
  1561:                 && witness_same
  1562:                 && epoch_same
  1563:                 && expiry_same
  1564:                 && !grants_same
  1565:                 && authorities.is_some_and(|next| {
  1566:                     revoked_authorities(&record.authorities, next, signer, new_manifest.attribution)
```

#### `crates/fubix-store/src/engine.rs:1569`

```text
  1566:                     revoked_authorities(&record.authorities, next, signer, new_manifest.attribution)
  1567:                 })
  1568:         }
  1569:         Operation::HeadWitness => {
  1570:             selection_same
  1571:                 && visibility_same
  1572:                 && grants_same
  1573:                 && !witness_same
  1574:                 && epoch_same
```

#### `crates/fubix-client/src/status.rs:115`

```text
   112:     }
   113: }
   114: 
   115: /// Whether an independent consistency witness is in use (§13.3).
   116: #[derive(Debug, Clone, Copy, PartialEq, Eq)]
   117: #[non_exhaustive]
   118: pub enum WitnessState {
   119:     /// No witness. Rollback and equivocation are detectable only against a local
   120:     /// checkpoint, and only for state this device has seen before.
```

#### `crates/fubix-client/src/status.rs:122`

```text
   119:     /// No witness. Rollback and equivocation are detectable only against a local
   120:     /// checkpoint, and only for state this device has seen before.
   121:     None,
   122:     /// A local checkpoint exists from a previous visit.
   123:     LocalCheckpoint {
   124:         /// The generation last observed.
   125:         generation: u64,
   126:         /// When it was observed, by this device's clock.
   127:         observed_at: Timestamp,
```

### grants and invitations

Matches before overlap reduction: 1508.

#### `formal/FubixV6.tla:122`

```text
   119:     /\ UNCHANGED <<head, children, permits, transitions, historyCount,
   120:                     clearACL, authorityCommitment, encryptedGrantCache, envelopes>>
   121: 
   122: InstallGrantEnvelope ==
   123:   \E grant \in Grants \ clearACL:
   124:     /\ envelopes' = envelopes \cup {grant}
   125:     /\ clearACL' = clearACL \cup {grant}
   126:     /\ authorityCommitment' = clearACL \cup {grant}
   127:     /\ UNCHANGED <<head, children, permits, transitions, historyCount,
```

#### `formal/FubixV6.tla:137`

```text
   134:                     clearACL, authorityCommitment, envelopes, rejected>>
   135: 
   136: Next == CreateArbitraryChild \/ PersistExactChildPermit \/ PublishAuthorizedProposal \/
   137:         RejectInvalidProposal \/ InstallGrantEnvelope \/ MutateIgnoredEncryptedCache
   138: 
   139: TypeOK ==
   140:   /\ head.generation \in 1..MaxGeneration
   141:   /\ head.heads \subseteq Objects
   142:   /\ historyCount \in 0..MaxHistory
```

#### `formal/FubixV6.tla:152`

```text
   149: BoundedReachableState == Cardinality(head.heads) <= MaxHeads /\ historyCount <= MaxHistory
   150: EveryAcceptedTransitionChecked == \A transition \in transitions: transition.relationChecked
   151: CanonicalAuthority == authorityCommitment = clearACL
   152: EveryDelegatedAuthorityHasEnvelope == clearACL \ {"root"} \subseteq envelopes
   153: 
   154: Safety == TypeOK /\ SelectedChildrenExist /\ BoundedReachableState /\
   155:           EveryAcceptedTransitionChecked /\ CanonicalAuthority /\
   156:           EveryDelegatedAuthorityHasEnvelope
   157: 
```

#### `formal/FubixV7.tla:8`

```text
     5: (* Protocol-v7 boundary model. Public child semantics are authoritative;    *)
     6: (* permit observations bind publication; reservations are bounded and use a *)
     7: (* fence-before-retire expiry path; repair is controller-only; Grant install *)
     8: (* follows dual acceptance; deletion consumes the server inventory.          *)
     9: (***************************************************************************)
    10: 
    11: CONSTANTS Objects, Grants, Invitations, Drops,
    12:           MaxObjects, MaxBytes, MaxPending, MaxHistory,
    13:           ControllerReserveObjects, ControllerReserveBytes, ControllerReserveHistory, UnitBytes,
```

#### `formal/FubixV7.tla:48`

```text
    45:   /\ fences = {}
    46:   /\ rejected = FALSE
    47: 
    48: ReserveDelegated ==
    49:   \E object \in Objects \ inventory:
    50:     /\ ~deleting /\ ~deleted
    51:     /\ pendingObjects < MaxPending
    52:     /\ Cardinality(inventory) < MaxObjects - ControllerReserveObjects
    53:     /\ Cardinality(inventory) * UnitBytes + UnitBytes
```

#### `formal/FubixV7.tla:196`

```text
   193:                     transitionReservations, transitions, acceptedGrants, claims,
   194:                     deleting, deleted, deleteInventory, fences, rejected>>
   195: 
   196: ClaimInvitation ==
   197:   \E invitation \in Invitations,
   198:       drop \in Drops,
   199:       grant \in Grants:
   200:     /\ ~\E existing \in claims: existing.invitation = invitation
   201:     /\ claims' = claims \cup {
```

#### `formal/FubixV7.tla:234`

```text
   231:                   acceptedGrants, installedGrants, claims,
   232:                   deleting, deleteInventory, rejected>>
   233: 
   234: Next == ReserveDelegated \/ ReserveController \/ Persist \/
   235:         ReserveTransition \/ ExpireTransition \/
   236:         PublishSemantic \/ Repair \/ RejectNonControllerRepair \/
   237:         ExpireAbandoned \/ FenceExpired \/ AcceptDualEvidenceGrant \/ InstallAcceptedGrant \/
   238:         ClaimInvitation \/ BeginDelete \/ FinishInventoryDelete
   239: 
```

#### `formal/FubixV7.tla:278`

```text
   275: 
   276: AcceptedBeforeInstalled == installedGrants \subseteq acceptedGrants
   277: 
   278: InvitationOneUse ==
   279:   \A left \in claims, right \in claims:
   280:     left.invitation = right.invitation => left = right
   281: 
   282: DeleteComplete == deleted => inventory = {} /\ permits = {} /\ persisted = {}
   283:                             /\ expiredFenceOutbox = {}
```

#### `formal/FubixV7.tla:291`

```text
   288: 
   289: Safety == TypeOK /\ ResourceBound /\ AuthoritativeSemantics /\ ObservedStateBinding /\
   290:           ControllerRepairOnly /\ AcceptedBeforeInstalled /\
   291:           InvitationOneUse /\ FenceBeforeRetire /\ DeleteComplete
   292: 
   293: Spec == Init /\ [][Next]_vars
   294: 
   295: =============================================================================
```

#### `formal/fubix-v6-auth.pv:11`

```text
     8: fun sign(bitstring, key): bitstring.
     9: fun child(bitstring, bitstring, bitstring, bitstring): bitstring.
    10: fun transition(bitstring, bitstring, bitstring, bitstring, bitstring): bitstring.
    11: fun grantEnvelope(bitstring, bitstring, pubkey, pubkey): bitstring.
    12: fun authoritySet(bitstring, bitstring): bitstring.
    13: reduc forall m: bitstring, k: key; checksign(sign(m, k), pk(k)) = m.
    14: 
    15: event ChildPermitted(bitstring, bitstring, bitstring, bitstring).
    16: event ChildPersisted(bitstring, bitstring, bitstring, bitstring).
```

#### `formal/fubix-v6-auth.pv:54`

```text
    51: 
    52:   (* Full public countersigned evidence precedes the one canonical ACL
    53:      commitment. A bare authority summary has no matching durable envelope. *)
    54:   in(net, (grantId: bitstring, grantHash: bitstring, delegateApi: pubkey,
    55:            delegatePersona: pubkey, acceptance: bitstring));
    56:   let (=grantEnvelope(grantId, grantHash, delegateApi, delegatePersona)) =
    57:       checksign(acceptance, delegatePersona) in
    58:   event GrantCountersigned(grantId, grantHash, delegateApi, delegatePersona);
    59:   out(durable, (grantId, grantHash, delegateApi, delegatePersona));
```

#### `formal/fubix-v6-auth.pv:61`

```text
    58:   event GrantCountersigned(grantId, grantHash, delegateApi, delegatePersona);
    59:   out(durable, (grantId, grantHash, delegateApi, delegatePersona));
    60: 
    61:   in(durable, (=grantId, =grantHash, =delegateApi, =delegatePersona));
    62:   event GrantInstalled(grantId, grantHash, delegateApi, delegatePersona);
    63:   in(net, (acl: bitstring, aclCommitment: bitstring));
    64:   let (=authoritySet(acl, grantHash)) = aclCommitment in
    65:   event AuthorityCommitted(acl, grantId, grantHash, delegateApi, delegatePersona).
    66: 
```

#### `formal/fubix-v6-auth.pv:84`

```text
    81:             sign(transition(childId, manifest, heads, nextHeads, relation), rootApi)));
    82:   new grantId: bitstring;
    83:   new grantHash: bitstring;
    84:   new delegateApiKey: key;
    85:   new delegatePersonaKey: key;
    86:   out(net, (grantId, grantHash, pk(delegateApiKey), pk(delegatePersonaKey),
    87:             sign(grantEnvelope(grantId, grantHash, pk(delegateApiKey),
    88:                                pk(delegatePersonaKey)), delegatePersonaKey)));
    89:   new acl: bitstring;
```

#### `formal/fubix-v7-auth.pv:2`

```text
     1: (* Protocol-v7 correspondence model. The public child semantic envelope is the
     2:    sole topology authority; Grant acceptance requires both the original
     3:    Invitation key and a fresh pairwise per-Drop API key; deletion consumes the
     4:    durable server inventory. Time and bounded-lifetime checks are exercised by
     5:    the executable model because ProVerif has no native wall-clock ordering. *)
     6: 
     7: type key.
```

#### `formal/fubix-v7-auth.pv:12`

```text
     9: 
    10: fun pk(key): pubkey.
    11: fun sign(bitstring, key): bitstring.
    12: fun invitation(bitstring, pubkey): bitstring.
    13: fun semantic(bitstring, bitstring, bitstring, bitstring, bitstring): bitstring.
    14: fun transition(bitstring, bitstring, bitstring, bitstring): bitstring.
    15: fun acceptance(bitstring, bitstring, pubkey, bitstring): bitstring.
    16: fun offer(bitstring, bitstring, bitstring, pubkey, pubkey, bitstring): bitstring.
    17: fun inventory(bitstring, bitstring): bitstring.
```

#### `formal/fubix-v7-auth.pv:24`

```text
    21: event ChildPersisted(bitstring, bitstring, bitstring, bitstring).
    22: event TransitionAccepted(bitstring, bitstring, bitstring, bitstring, bitstring).
    23: event OfferVerified(bitstring, bitstring).
    24: event InvitationVerified(bitstring, bitstring, pubkey).
    25: event InvitationAccepted(bitstring, bitstring, pubkey).
    26: event ScopedApiAccepted(bitstring, bitstring, pubkey).
    27: event GrantInstalled(bitstring, bitstring, bitstring, pubkey, pubkey).
    28: event InventoryRegistered(bitstring, bitstring).
    29: event InventoryDeleted(bitstring).
```

#### `formal/fubix-v7-auth.pv:57`

```text
    54:       checksign(transitionSignature, pk(rootApi)) in
    55:   event TransitionAccepted(childId, publicSemantic, heads, nextHeads, manifest);
    56: 
    57:   (* Both proofs cover the same complete offer/Invitation/scoped-key tuple. *)
    58:   in(net, (grantId: bitstring, offerHash: bitstring, invitationId: bitstring,
    59:            invitationApi: pubkey, scopedApi: pubkey, mode: bitstring,
    60:            offerProof: bitstring, invitationSeedProof: bitstring,
    61:            invitationProof: bitstring, scopedProof: bitstring));
    62:   let (=offer(grantId, offerHash, invitationId, invitationApi, scopedApi, mode)) =
```

#### `formal/fubix-v7-auth.pv:65`

```text
    62:   let (=offer(grantId, offerHash, invitationId, invitationApi, scopedApi, mode)) =
    63:       checksign(offerProof, pk(rootApi)) in
    64:   event OfferVerified(grantId, offerHash);
    65:   let (=invitation(invitationId, invitationApi)) =
    66:       checksign(invitationSeedProof, invitationApi) in
    67:   event InvitationVerified(grantId, invitationId, invitationApi);
    68:   let accepted = acceptance(offerHash, invitationId, scopedApi, mode) in
    69:   let (=accepted) = checksign(invitationProof, invitationApi) in
    70:   event InvitationAccepted(grantId, offerHash, invitationApi);
```

#### `formal/fubix-v7-auth.pv:73`

```text
    70:   event InvitationAccepted(grantId, offerHash, invitationApi);
    71:   let (=accepted) = checksign(scopedProof, scopedApi) in
    72:   event ScopedApiAccepted(grantId, offerHash, scopedApi);
    73:   out(durable, (grantId, offerHash, invitationId, scopedApi));
    74:   event GrantInstalled(grantId, offerHash, invitationId, invitationApi, scopedApi);
    75: 
    76:   (* The server supplies its durable inventory token; no client target list is
    77:      an input to whole-Drop finalization. *)
    78:   in(durable, (=scope, inventoryToken: bitstring));
```

#### `formal/fubix-v7-auth.pv:96`

```text
    93:             sign(transition(childId, publicSemantic, heads, nextHeads), rootApi)));
    94:   new grantId: bitstring;
    95:   new offerHash: bitstring;
    96:   new invitationId: bitstring;
    97:   new invitationKey: key;
    98:   new scopedKey: key;
    99:   new mode: bitstring;
   100:   let accepted = acceptance(offerHash, invitationId, pk(scopedKey), mode) in
   101:   out(net, (grantId, offerHash, invitationId, pk(invitationKey), pk(scopedKey), mode,
```

#### `formal/fubix-v7-auth.pv:104`

```text
   101:   out(net, (grantId, offerHash, invitationId, pk(invitationKey), pk(scopedKey), mode,
   102:             sign(offer(grantId, offerHash, invitationId, pk(invitationKey),
   103:                        pk(scopedKey), mode), rootApi),
   104:             sign(invitation(invitationId, pk(invitationKey)), invitationKey),
   105:             sign(accepted, invitationKey), sign(accepted, scopedKey)));
   106:   new inventoryToken: bitstring;
   107:   event InventoryRegistered(scope, inventoryToken);
   108:   out(durable, (scope, inventoryToken)).
   109: 
```

#### `formal/fubix-v7-auth.pv:116`

```text
   113:   event(TransitionAccepted(c, s, h, n, m)) ==> event(ChildPersisted(c, s, h, m)).
   114: query g: bitstring, o: bitstring, v: bitstring, a: pubkey, i: pubkey;
   115:   event(GrantInstalled(g, o, v, i, a)) ==>
   116:     event(OfferVerified(g, o)) && event(InvitationVerified(g, v, i)) &&
   117:     event(InvitationAccepted(g, o, i)) && event(ScopedApiAccepted(g, o, a)).
   118: query d: bitstring;
   119:   event(DropDeleted(d)) ==> event(InventoryDeleted(d)).
   120: 
   121: process (!Store | !Honest)
```

#### `crates/fubix-cli/src/main.rs:32`

```text
    29: 
    30: use clap::{Parser, Subcommand, ValueEnum};
    31: use fubix_client::drop::DropOptions;
    32: use fubix_client::grants::{Delegate, OfferTerms};
    33: use fubix_client::shelf::Shelf;
    34: use fubix_client::status::{ClientIntegrity, SecurityState, WitnessState};
    35: use fubix_client::{Drop, ShelfProfile};
    36: use fubix_proto::crypto::Digest;
    37: use fubix_proto::ids::{GrantId, InvitationId};
```

#### `crates/fubix-cli/src/main.rs:193`

```text
   190:         #[command(subcommand)]
   191:         action: ShelfAction,
   192:     },
   193:     /// Create an invitation to be granted access to someone else's Drop.
   194:     Invite {
   195:         /// What to ask for.
   196:         #[arg(long, value_enum, default_value_t = GrantRights::Read)]
   197:         rights: GrantRights,
   198:         /// How long the invitation stays usable.
```

#### `crates/fubix-cli/src/main.rs:205`

```text
   202:         #[arg(long, default_value = "")]
   203:         note: String,
   204:     },
   205:     /// Offer a Grant against a Drop, in answer to an invitation.
   206:     Grant {
   207:         /// A fubix link carrying delegate authority.
   208:         link: String,
   209:         /// An invitation token.
   210:         invitation: String,
```

#### `crates/fubix-cli/src/main.rs:399`

```text
   396:         Command::Invite { rights, ttl, note } => invite(&context, rights.into(), &ttl, &note),
   397:         Command::Grant {
   398:             link,
   399:             invitation,
   400:             rights,
   401:             ttl,
   402:         } => grant(&context, &link, &invitation, rights.into(), &ttl).await,
   403:         Command::Countersign { offer } => countersign(&context, &offer),
   404:         Command::Revoke { link, grant } => revoke(&context, &link, &grant).await,
```

#### `crates/fubix-cli/src/main.rs:945`

```text
   942: 
   943: fn invite(context: &Context, rights: Rights, ttl: &str, note: &str) -> Result<()> {
   944:     let roots = context.roots()?;
   945:     let invitation_id = InvitationId::random()?;
   946:     let delegate = Delegate::invite(
   947:         &roots.device_root,
   948:         invitation_id,
   949:         Context::SUITE,
   950:         rights,
```

#### `crates/fubix-cli/src/main.rs:955`

```text
   952:         note,
   953:     );
   954: 
   955:     println!("{}", context.style.strong("Invitation"));
   956:     println!();
   957:     println!(
   958:         "  {}",
   959:         context.style.accent(&envelope::encode(
   960:             envelope::INVITATION,
```

#### `crates/fubix-cli/src/main.rs:967`

```text
   964:     println!();
   965:     println!(
   966:         "  fingerprint  {}",
   967:         context.style.accent(&delegate.fingerprint().label())
   968:     );
   969:     println!();
   970:     println!(
   971:         "{}",
   972:         context.style.dim(
```

#### `crates/fubix-cli/src/main.rs:974`

```text
   971:         "{}",
   972:         context.style.dim(
   973:             "Send this to whoever will grant you access, and read the fingerprint to them out of \
   974:              band. An invitation is not secret, but a substituted one receives the Grant instead \
   975:              of you."
   976:         )
   977:     );
   978:     Ok(())
   979: }
```

#### `crates/fubix-cli/src/main.rs:984`

```text
   981: async fn grant(
   982:     context: &Context,
   983:     link: &str,
   984:     invitation: &str,
   985:     rights: Rights,
   986:     ttl: &str,
   987: ) -> Result<()> {
   988:     let invitation: fubix_proto::objects::Invitation =
   989:         envelope::decode(envelope::INVITATION, invitation)?;
```

#### `crates/fubix-cli/src/main.rs:1000`

```text
   997:         epochs: vec![drop.head().key_epoch],
   998:     };
   999:     let grant_id = GrantId::random()?;
  1000:     let (offer, signature) = drop.offer_grant(&invitation, &terms, grant_id)?;
  1001:     let signed = envelope::SignedOffer { offer, signature };
  1002: 
  1003:     println!("{}", context.style.strong("Grant offer"));
  1004:     println!();
  1005:     println!(
```

#### `crates/fubix-cli/src/main.rs:1025`

```text
  1022: fn countersign(context: &Context, offer: &str) -> Result<()> {
  1023:     let signed: envelope::SignedOffer = envelope::decode(envelope::OFFER, offer)?;
  1024:     let roots = context.roots()?;
  1025:     let invitation = signed.offer.invitation.clone();
  1026:     let delegate = Delegate::invite(
  1027:         &roots.device_root,
  1028:         invitation.invitation_id,
  1029:         signed.offer.version.suite,
  1030:         invitation.requested_rights,
```

#### `crates/fubix-cli/src/main.rs:1032`

```text
  1029:         signed.offer.version.suite,
  1030:         invitation.requested_rights,
  1031:         invitation.expiry,
  1032:         invitation.note,
  1033:     );
  1034: 
  1035:     // The Persona is per-Drop, so it can only be derived once the offer's scope
  1036:     // is known (§12).
  1037:     let scope = delegate.inspect(&signed.offer)?.scope;
```

#### `crates/fubix-cli/src/main.rs:1040`

```text
  1037:     let scope = delegate.inspect(&signed.offer)?.scope;
  1038:     let persona = context.persona(scope)?;
  1039: 
  1040:     let (grant, capability) = delegate.countersign(
  1041:         signed.offer,
  1042:         signed.signature,
  1043:         Rights::CONTROLLER,
  1044:         context.now(),
  1045:         &persona,
```

#### `crates/fubix-cli/src/main.rs:1055`

```text
  1052:         render::share(&capability, &context.origin, context.style)
  1053:     );
  1054:     println!();
  1055:     println!("Send this back so the grantor can install it:");
  1056:     println!();
  1057:     println!(
  1058:         "  {}",
  1059:         context
  1060:             .style
```

#### `crates/fubix-proto/src/ids.rs:148`

```text
   145: }
   146: 
   147: opaque_id! {
   148:     /// Identifies a one-time invitation.
   149:     InvitationId, 16
   150: }
   151: 
   152: opaque_id! {
   153:     /// A single-use request nonce, providing replay detection and idempotency.
```

#### `crates/fubix-proto/src/ids.rs:164`

```text
   161: 
   162: /// The Grant identifier reserved for authority held directly by a Drop's creator.
   163: ///
   164: /// The root authority is not delegated, so it has no Grant object; it needs an
   165: /// identifier nonetheless, because every mutation request names the grant whose
   166: /// key signed it.
   167: pub const ROOT_GRANT_ID: GrantId = GrantId::from_bytes([0u8; 16]);
   168: 
   169: #[cfg(test)]
```

#### `crates/fubix-proto/src/lib.rs:76`

```text
    73: pub use codec::{Decode, Encode};
    74: pub use crypto::{Digest, Secret, Signature, SigningKey, SymmetricKey, VerifyingKey};
    75: pub use ids::{
    76:     DropScope, EventId, GrantId, InvitationId, Locator, OperationId, ROOT_GRANT_ID, RequestNonce,
    77:     RevisionId,
    78: };
    79: pub use keys::{DropRoot, DropSecrets, PersonaKeys, RecoveryKey, RootKeys};
    80: pub use objects::{
    81:     AttributionMode, Document, DocumentFile, Grant, HeadState, MediaKind, ObjectKind, Revision,
```

#### `crates/fubix-client/src/lib.rs:11`

```text
     8: //! transport   how bytes reach the service, and what that says about your address
     9: //! session     five protocol calls; locators, sealed objects, signed requests
    10: //! drop        revisions, the DAG, visibility, merges, rotation, purge
    11: //! grants      invitation, offer, countersigned acceptance
    12: //! shelf       the collection of Drops, and how it is recovered
    13: //! local       encrypted device state and the transaction journal
    14: //! status      what the interface must say about all of the above
    15: //! ```
    16: //!
```

#### `crates/fubix-client/src/lib.rs:60`

```text
    57: 
    58: pub use drop::{Drop, DropOptions, RevisionView};
    59: pub use error::{ClientError, Result};
    60: pub use grants::{Delegate, OfferTerms};
    61: #[cfg(not(target_family = "wasm"))]
    62: pub use local::{JournalEntry, LocalStore, Phase};
    63: pub use session::{Accepted, Clock, Session};
    64: pub use shelf::{Shelf, ShelfProfile};
    65: pub use status::{ClientIntegrity, SecurityState, StatusRow, WitnessState};
```

#### `crates/fubix-proto/src/wire.rs:115`

```text
   112:     /// Advance only the content-key epoch.
   113:     HeadRotate = 8,
   114:     /// Add an authority without changing existing authorities.
   115:     HeadDelegate = 9,
   116:     /// Revoke existing authorities without adding or broadening any.
   117:     HeadRevoke = 10,
   118:     /// Update only the consistency-witness cell.
   119:     HeadWitness = 11,
   120:     /// Replace a catalog slot at an expected generation.
```

#### `crates/fubix-proto/src/wire.rs:136`

```text
   133:                 | Self::HeadVisibility
   134:                 | Self::HeadExpiry
   135:                 | Self::HeadRotate
   136:                 | Self::HeadDelegate
   137:                 | Self::HeadRevoke
   138:                 | Self::HeadWitness
   139:                 | Self::HeadRepair
   140:                 | Self::CatalogCas
   141:         )
```

#### `crates/fubix-proto/src/wire.rs:155`

```text
   152:             Self::HeadVisibility => Rights::HIDE,
   153:             Self::HeadExpiry => Rights::EXPIRY,
   154:             Self::HeadRotate => Rights::ROTATE,
   155:             Self::HeadDelegate => Rights::DELEGATE,
   156:             Self::HeadRevoke => Rights::REVOKE,
   157:             Self::HeadWitness | Self::HeadRepair => Rights::CONTROLLER,
   158:             Self::CatalogCas => Rights::APPEND,
   159:         }
   160:     }
```

#### `crates/fubix-proto/src/wire.rs:176`

```text
   173:             6 => Some(Self::HeadVisibility),
   174:             7 => Some(Self::HeadExpiry),
   175:             8 => Some(Self::HeadRotate),
   176:             9 => Some(Self::HeadDelegate),
   177:             10 => Some(Self::HeadRevoke),
   178:             11 => Some(Self::HeadWitness),
   179:             12 => Some(Self::CatalogCas),
   180:             13 => Some(Self::HeadRepair),
   181:             _ => None,
```

#### `crates/fubix-proto/src/wire.rs:196`

```text
   193:             Self::HeadVisibility => "head-visibility",
   194:             Self::HeadExpiry => "head-expiry",
   195:             Self::HeadRotate => "head-rotate",
   196:             Self::HeadDelegate => "head-delegate",
   197:             Self::HeadRevoke => "head-revoke",
   198:             Self::HeadWitness => "head-witness",
   199:             Self::CatalogCas => "catalog-cas",
   200:             Self::HeadRepair => "head-repair",
   201:         }
```

#### `crates/fubix-proto/src/wire.rs:478`

```text
   475: /// An authorization key registered against an object.
   476: ///
   477: /// This is the server's canonical authorization summary. The immutable public
   478: /// Grant envelope additionally exposes the signed Invitation, policy, optional
   479: /// Audit Persona, and countersignatures; only the HPKE-wrapped capabilities stay
   480: /// confidential. Protocol v7 does not claim to hide the delegation graph from
   481: /// the service.
   482: #[derive(Debug, Clone, Copy, PartialEq, Eq)]
   483: pub struct ServerAuthority {
```

#### `crates/fubix-proto/src/wire.rs:496`

```text
   493:     pub depth: u8,
   494:     /// The public key request signatures are checked against.
   495:     pub public_key: VerifyingKey,
   496:     /// Delegate Persona committed by the countersignature.
   497:     pub delegate_persona: Option<VerifyingKey>,
   498:     /// Exactly what this key may do.
   499:     pub rights: Rights,
   500:     /// Not valid before.
   501:     pub valid_from: Timestamp,
```

#### `crates/fubix-proto/src/wire.rs:537`

```text
   534:             None => map.key(10).null(),
   535:             Some(locator) => locator.encode(map.key(10)),
   536:         }
   537:         match self.delegate_persona {
   538:             None => map.key(11).null(),
   539:             Some(persona) => persona.encode(map.key(11)),
   540:         }
   541:         map.finish();
   542:     }
```

#### `crates/fubix-proto/src/wire.rs:558`

```text
   555:         let valid_until = Timestamp::decode(map.key(8)?)?;
   556:         let revoked = map.key(9)?.bool()?;
   557:         let envelope = map.key(10)?.option(Locator::decode)?;
   558:         let delegate_persona = map.key(11)?.option(VerifyingKey::decode)?;
   559:         map.end()?;
   560:         Ok(Self {
   561:             grant_id,
   562:             grant_hash,
   563:             envelope,
```

#### `crates/fubix-proto/src/wire.rs:567`

```text
   564:             parent_grant_hash,
   565:             depth,
   566:             public_key,
   567:             delegate_persona,
   568:             rights,
   569:             valid_from,
   570:             valid_until,
   571:             revoked,
   572:         })
```

#### `crates/fubix-proto/src/wire.rs:1332`

```text
  1329:         assert_eq!(Operation::HeadVisibility.required_rights(), Rights::HIDE);
  1330:         assert_eq!(Operation::HeadExpiry.required_rights(), Rights::EXPIRY);
  1331:         assert_eq!(Operation::HeadRotate.required_rights(), Rights::ROTATE);
  1332:         assert_eq!(Operation::HeadDelegate.required_rights(), Rights::DELEGATE);
  1333:         assert_eq!(Operation::HeadRevoke.required_rights(), Rights::REVOKE);
  1334:         assert_eq!(Operation::Purge.required_rights(), Rights::PURGE);
  1335:         assert_eq!(Operation::Delete.required_rights(), Rights::DELETE);
  1336:         assert_eq!(Operation::Create.required_rights(), Rights::NONE);
  1337:     }
```

#### `crates/fubix-proto/src/wire.rs:1348`

```text
  1345:             parent_grant_hash: None,
  1346:             depth: crate::objects::grant::MAX_DELEGATION_DEPTH,
  1347:             public_key: signing_key(1).verifying_key(),
  1348:             delegate_persona: Some(signing_key(1).verifying_key()),
  1349:             rights: Rights::EDITOR,
  1350:             valid_from: NOW,
  1351:             valid_until: Timestamp::from_secs(NOW.as_secs() + 100),
  1352:             revoked: false,
  1353:         };
```

#### `crates/fubix-proto/src/wire.rs:1372`

```text
  1369:             parent_grant_hash: None,
  1370:             depth: crate::objects::grant::MAX_DELEGATION_DEPTH,
  1371:             public_key: key.verifying_key(),
  1372:             delegate_persona: Some(key.verifying_key()),
  1373:             rights: Rights::CONTROLLER,
  1374:             valid_from: NOW,
  1375:             valid_until: Timestamp::from_secs(NOW.as_secs() + 100),
  1376:             revoked: false,
  1377:         };
```

#### `crates/fubix-proto/src/wire.rs:1396`

```text
  1393:         );
  1394: 
  1395:         let cas = CasRequest {
  1396:             request: context(Operation::HeadDelegate, 3).sign(&key),
  1397:             payload: sealed(),
  1398:             authorities: Some(vec![authority]),
  1399:         };
  1400:         assert_eq!(
  1401:             CasRequest::from_canonical(&cas.to_canonical()).unwrap(),
```

#### `crates/fubix-server/src/api.rs:324`

```text
   321:             | ObjectKind::Visibility
   322:             | ObjectKind::CatalogSlot
   323:             | ObjectKind::Attachment
   324:             | ObjectKind::GrantEnvelope
   325:             | ObjectKind::HeadTransition
   326:     )
   327: }
   328: 
   329: /// Re-exported for tests and for the client's transport, so that both sides
```

#### `crates/fubix-server/src/lib.rs:11`

```text
     8: //!
     9: //! It sees opaque 32-byte locators, padded content ciphertext, current selected
    10: //! revision digests, the public semantic transition graph, complete public Grant
    11: //! evidence (including signed Invitations, policy, and optional Audit Personas),
    12: //! coarse timestamps, padded request sizes, and the control anchor binding every
    13: //! immutable child to its Head. These fields deliberately reveal within-Drop
    14: //! membership and publisher/delegation metadata so revocation, transition
    15: //! integrity, quotas, and deletion can be enforced. It does not receive content
    16: //! plaintext, decryption keys, or the secret digest-to-locator mapping.
```

#### `crates/fubix-client/src/drop.rs:720`

```text
   717:             .ok_or(ClientError::Unauthorized)?;
   718:         if !grant.rights.contains(Rights::APPEND)
   719:             || (self.head.attribution == AttributionMode::Audit
   720:                 && grant.delegate_persona != Some(self.persona.public()))
   721:         {
   722:             return Err(ClientError::Unauthorized);
   723:         }
   724:         let manifest = self.head_manifest()?;
   725:         let revision = build_revision(
```

#### `crates/fubix-client/src/drop.rs:1070`

```text
  1067:     /// Builds and signs a Grant offer against this Drop.
  1068:     ///
  1069:     /// The offer is attenuated to the rights this capability actually holds, so a
  1070:     /// grantor cannot delegate authority it does not have, and it carries only
  1071:     /// the content epochs named in `terms` — never the content root — so a
  1072:     /// delegate added after a rotation is denied every prior epoch (§13.5).
  1073:     pub fn offer_grant(
  1074:         &self,
  1075:         invitation: &fubix_proto::objects::Invitation,
```

#### `crates/fubix-client/src/drop.rs:1082`

```text
  1079:         fubix_proto::objects::GrantOffer,
  1080:         fubix_proto::crypto::Signature,
  1081:     )> {
  1082:         self.capability.require(Rights::DELEGATE)?;
  1083:         let mut epoch_keys = BTreeMap::new();
  1084:         for epoch in &terms.epochs {
  1085:             epoch_keys.insert(*epoch, self.epoch_key(*epoch)?);
  1086:         }
  1087:         // §17: a Grant may never outlive the Drop it grants access to.
```

#### `crates/fubix-client/src/drop.rs:1099`

```text
  1096:             &self.locator_key()?,
  1097:             &epoch_keys,
  1098:             self.head.attribution,
  1099:             invitation,
  1100:             &terms,
  1101:             self.capability.rights,
  1102:             self.head.key_epoch,
  1103:             self.authority_seed()?,
  1104:             self.session.now(),
```

#### `crates/fubix-client/src/drop.rs:1114`

```text
  1111:     pub fn offer_subgrant(
  1112:         &self,
  1113:         parent: &fubix_proto::objects::Grant,
  1114:         invitation: &fubix_proto::objects::Invitation,
  1115:         terms: &crate::grants::OfferTerms,
  1116:         grant_id: GrantId,
  1117:     ) -> Result<(
  1118:         fubix_proto::objects::GrantOffer,
  1119:         fubix_proto::crypto::Signature,
```

#### `crates/fubix-client/src/drop.rs:1121`

```text
  1118:         fubix_proto::objects::GrantOffer,
  1119:         fubix_proto::crypto::Signature,
  1120:     )> {
  1121:         self.capability.require(Rights::DELEGATE)?;
  1122:         let parent_record = self
  1123:             .head
  1124:             .grant(parent.record().grant_id)
  1125:             .filter(|record| !record.revoked && record.grant_hash == parent.hash())
  1126:             .ok_or_else(|| {
```

#### `crates/fubix-client/src/drop.rs:1150`

```text
  1147:             &self.locator_key()?,
  1148:             &epoch_keys,
  1149:             self.head.attribution,
  1150:             invitation,
  1151:             &terms,
  1152:             self.capability.rights,
  1153:             self.head.key_epoch,
  1154:             self.authority_seed()?,
  1155:             self.session.now(),
```

#### `crates/fubix-client/src/drop.rs:1174`

```text
  1171:                 "Grant policy does not match the current Drop".into(),
  1172:             ));
  1173:         }
  1174:         grant.offer.invitation.verify(self.session.now())?;
  1175:         grant.verify(None, self.capability.rights, self.session.now())?;
  1176:         self.install_verified_grant(grant).await
  1177:     }
  1178: 
  1179:     /// Installs a nested Grant after verifying it against its authenticated,
```

#### `crates/fubix-client/src/drop.rs:1186`

```text
  1183:         grant: &fubix_proto::objects::Grant,
  1184:         parent: &fubix_proto::objects::Grant,
  1185:     ) -> Result<()> {
  1186:         self.capability.require(Rights::DELEGATE)?;
  1187:         if grant.offer.version != self.head.version
  1188:             || grant.offer.target != fubix_proto::objects::TargetScope::Drop(self.capability.scope)
  1189:             || grant.offer.attribution != self.head.attribution
  1190:             || grant.offer.content_key_epoch != self.head.key_epoch
  1191:         {
```

#### `crates/fubix-client/src/drop.rs:1196`

```text
  1193:                 "Grant policy does not match the current Drop".into(),
  1194:             ));
  1195:         }
  1196:         grant.offer.invitation.verify(self.session.now())?;
  1197:         self.head
  1198:             .grant(parent.record().grant_id)
  1199:             .filter(|record| !record.revoked && record.grant_hash == parent.hash())
  1200:             .ok_or_else(|| {
  1201:                 ClientError::Verification("parent Grant is not current on this Drop".into())
```

#### `crates/fubix-client/src/drop.rs:1210`

```text
  1207:     /// Persists the exact countersigned evidence before registering its derived
  1208:     /// authority. No API accepts a caller-constructed summary record.
  1209:     async fn install_verified_grant(&mut self, grant: &fubix_proto::objects::Grant) -> Result<()> {
  1210:         self.capability.require(Rights::DELEGATE)?;
  1211:         let manifest = self.head_manifest()?;
  1212:         let locator_key = self.locator_key()?;
  1213:         let locator = locator_key.grant(grant.hash());
  1214:         let authorizer = self
  1215:             .head
```

#### `crates/fubix-client/src/drop.rs:1221`

```text
  1218:         let sealed = fubix_proto::objects::seal_grant_envelope(
  1219:             ObjectHeader::new(
  1220:                 grant.offer.version,
  1221:                 ObjectKind::GrantEnvelope,
  1222:                 grant.offer.content_key_epoch,
  1223:                 Discriminator::from_id(grant.offer.grant_id.to_bytes()),
  1224:             )
  1225:             .with_child_context(ChildContext {
  1226:                 anchor: self.locator()?,
```

#### `crates/fubix-client/src/drop.rs:1240`

```text
  1237:         )?;
  1238:         self.session
  1239:             .create(
  1240:                 ObjectKind::GrantEnvelope,
  1241:                 locator,
  1242:                 sealed,
  1243:                 Vec::new(),
  1244:                 Some((self.locator()?, self.head.generation, manifest)),
  1245:                 &self.authority_seed()?.signing_key(),
```

#### `crates/fubix-client/src/drop.rs:1252`

```text
  1249:             .await?;
  1250:         let record = grant.record().with_envelope(locator);
  1251:         let next = self.head.advance(|state| state.grants.push(record));
  1252:         self.commit(Operation::HeadDelegate, next).await.map(|_| ())
  1253:     }
  1254: 
  1255:     /// Revokes a Grant.
  1256:     ///
  1257:     /// §15.6: this prevents future authorized writes, future delegation, and
```

#### `crates/fubix-client/src/drop.rs:1259`

```text
  1256:     ///
  1257:     /// §15.6: this prevents future authorized writes, future delegation, and
  1258:     /// receipt of future content epochs. It cannot erase prior plaintext,
  1259:     /// screenshots, exports, or a key the delegate already copied. Rotating after
  1260:     /// revoking is what denies future content.
  1261:     pub async fn revoke_grant(&mut self, grant: GrantId) -> Result<()> {
  1262:         self.capability.require(Rights::REVOKE)?;
  1263:         if !self
  1264:             .head
```

#### `crates/fubix-client/src/drop.rs:1426`

```text
  1423:             Operation::HeadVisibility => HeadChange::Visibility,
  1424:             Operation::HeadExpiry => HeadChange::Expiry,
  1425:             Operation::HeadRotate => HeadChange::EpochCutover,
  1426:             Operation::HeadDelegate | Operation::HeadRevoke => HeadChange::Grants,
  1427:             Operation::HeadWitness => HeadChange::Witness,
  1428:             Operation::HeadRepair => HeadChange::Repair,
  1429:             _ => {
  1430:                 return Err(ClientError::Verification(
  1431:                     "operation is not a Head transition".into(),
```

#### `crates/fubix-client/src/drop.rs:1449`

```text
  1446: 
  1447:         // The authority set is sent only when it actually changed. Sending it on
  1448:         // every write would make every ordinary edit require management
  1449:         // authority, since replacing the set is what `DELEGATE` gates — an
  1450:         // editor would be unable to edit.
  1451:         let authorities: Option<Vec<ServerAuthority>> = (next.grant_state_hash()
  1452:             != self.head.grant_state_hash())
  1453:         .then(|| next.grants.iter().map(authority_from).collect());
  1454:         let accepted = self
```

#### `crates/fubix-client/src/drop.rs:2217`

```text
  2214:                     scope: capability.scope,
  2215:                     attribution: head.attribution,
  2216:                     current_epoch: head.key_epoch,
  2217:                     now: grant.acceptance.accepted_at,
  2218:                 },
  2219:             )?;
  2220:             if grant.offer.grantor_api_public_key != parent.public_key {
  2221:                 return Err(ClientError::Tampered);
  2222:             }
```

#### `crates/fubix-store/src/shard.rs:44`

```text
    41: 
    42: use crate::command::{CasCommand, CreateCommand, PurgeCommand};
    43: use crate::engine::{
    44:     self, AuthorizedPurge, ChildPermit, CollectReport, ConsistencyReport, InvitationClaim,
    45:     PurgeExecution,
    46: };
    47: use crate::error::{Result, StoreError};
    48: use crate::record::{Burial, Outcome};
    49: 
```

#### `crates/fubix-store/src/shard.rs:114`

```text
   111:         now: Timestamp,
   112:         reply: oneshot::Sender<Result<bool>>,
   113:     },
   114:     ClaimInvitation {
   115:         invitation: fubix_proto::ids::InvitationId,
   116:         claim: InvitationClaim,
   117:         reply: oneshot::Sender<Result<bool>>,
   118:     },
   119:     CancelChildAuthorization {
```

#### `crates/fubix-store/src/shard.rs:318`

```text
   315:         .await
   316:     }
   317: 
   318:     pub(crate) async fn claim_invitation(
   319:         &self,
   320:         invitation: fubix_proto::ids::InvitationId,
   321:         claim: InvitationClaim,
   322:     ) -> Result<bool> {
   323:         self.submit(|reply| Job::ClaimInvitation {
```

#### `crates/fubix-store/src/shard.rs:500`

```text
   497:                 Job::PurgeTargets { reply, .. }
   498:                 | Job::AccountPurgedChildren { reply, .. }
   499:                 | Job::ConfirmChild { reply, .. }
   500:                 | Job::ClaimInvitation { reply, .. }
   501:                 | Job::CancelChildAuthorization { reply, .. }
   502:                 | Job::FinalizeDelete { reply, .. }
   503:                 | Job::CompletePurgeBatch { reply, .. }
   504:                 | Job::FinishPurge { reply, .. } => Pending::Bool(reply, false),
   505:                 Job::Collect { reply, .. } => Pending::Collect(reply, CollectReport::default()),
```

#### `crates/fubix-store/src/shard.rs:533`

```text
   530:                 reply,
   531:             } => engine::confirm_child(&txn, anchor, child, body, now)
   532:                 .map(|confirmed| Pending::Bool(reply, confirmed)),
   533:             Job::ClaimInvitation {
   534:                 invitation,
   535:                 claim,
   536:                 reply,
   537:             } => engine::claim_invitation(&txn, invitation, claim)
   538:                 .map(|claimed| Pending::Bool(reply, claimed)),
```

### inventory deletion quotas

Matches before overlap reduction: 1125.

#### `formal/FubixV5.tla:6`

```text
     3: 
     4: (***************************************************************************)
     5: (* Protocol-v5 safety model. This deliberately includes the state omitted by *)
     6: (* the v4 model: exact command/response nonce binding, durable purge          *)
     7: (* authorization, epoch cutovers, visibility attribution, revocation, and a  *)
     8: (* server that may serve an older valid Head.                                 *)
     9: (***************************************************************************)
    10: 
    11: CONSTANTS Objects, Events, Grants, Nonces, Digests, Manifests,
```

#### `formal/FubixV5.tla:15`

```text
    12:           MaxGeneration, MaxEpoch
    13: 
    14: VARIABLES head, liveGrants, revokedGrants, children, visibilityEvents,
    15:           nonceClaims, changedRejected, purgeAuthorizations, deletions,
    16:           localCheckpoint, servedGeneration, rollbackDetected
    17: 
    18: vars == <<head, liveGrants, revokedGrants, children, visibilityEvents,
    19:           nonceClaims, changedRejected, purgeAuthorizations, deletions,
    20:           localCheckpoint, servedGeneration, rollbackDetected>>
```

#### `formal/FubixV5.tla:52`

```text
    49:   /\ visibilityEvents = {}
    50:   /\ nonceClaims = {}
    51:   /\ changedRejected = {}
    52:   /\ purgeAuthorizations = {}
    53:   /\ deletions = {}
    54:   /\ localCheckpoint = 1
    55:   /\ servedGeneration = 1
    56:   /\ rollbackDetected = FALSE
    57: 
```

#### `formal/FubixV5.tla:63`

```text
    60:     /\ n \notin {claim.nonce : claim \in nonceClaims}
    61:     /\ nonceClaims' = nonceClaims \cup {[nonce |-> n, digest |-> d]}
    62:     /\ UNCHANGED <<head, liveGrants, revokedGrants, children,
    63:                     visibilityEvents, changedRejected, purgeAuthorizations,
    64:                     deletions, localCheckpoint, servedGeneration,
    65:                     rollbackDetected>>
    66: 
    67: RejectChangedCommand ==
    68:   \E claim \in nonceClaims, d \in Digests:
```

#### `formal/FubixV5.tla:72`

```text
    69:     /\ d # claim.digest
    70:     /\ changedRejected' = changedRejected \cup {[nonce |-> claim.nonce, digest |-> d]}
    71:     /\ UNCHANGED <<head, liveGrants, revokedGrants, children,
    72:                     visibilityEvents, nonceClaims, purgeAuthorizations,
    73:                     deletions, localCheckpoint, servedGeneration,
    74:                     rollbackDetected>>
    75: 
    76: CreateChild ==
    77:   \E object \in Objects, grant \in Grants:
```

#### `formal/FubixV5.tla:87`

```text
    84:           parentGeneration |-> head.generation,
    85:           authorizedWhileLive |-> grant \notin revokedGrants]}
    86:     /\ UNCHANGED <<head, liveGrants, revokedGrants, visibilityEvents,
    87:                     nonceClaims, changedRejected, purgeAuthorizations,
    88:                     deletions, localCheckpoint, servedGeneration,
    89:                     rollbackDetected>>
    90: 
    91: Revoke ==
    92:   \E grant \in liveGrants \ {"root"}:
```

#### `formal/FubixV5.tla:95`

```text
    92:   \E grant \in liveGrants \ {"root"}:
    93:     /\ revokedGrants' = revokedGrants \cup {grant}
    94:     /\ UNCHANGED <<head, liveGrants, children, visibilityEvents, nonceClaims,
    95:                     changedRejected, purgeAuthorizations, deletions,
    96:                     localCheckpoint, servedGeneration, rollbackDetected>>
    97: 
    98: AppendVisibility ==
    99:   \E event \in Events, target \in Objects, grant \in Grants,
   100:       nextManifest \in Manifests:
```

#### `formal/FubixV5.tla:117`

```text
   114:          !.visibilityState = @ \cup {target}]
   115:     /\ head'.generation <= MaxGeneration
   116:     /\ UNCHANGED <<liveGrants, revokedGrants, children, nonceClaims,
   117:                     changedRejected, purgeAuthorizations, deletions,
   118:                     localCheckpoint, servedGeneration, rollbackDetected>>
   119: 
   120: Rotate ==
   121:   \E snapshot \in Objects, nextManifest \in Manifests:
   122:     /\ Can("root", "rotate")
```

#### `formal/FubixV5.tla:148`

```text
   145:                        parentGeneration |-> head.generation,
   146:                        newEpoch |-> head.epoch + 1]]
   147:     /\ UNCHANGED <<liveGrants, revokedGrants, visibilityEvents, nonceClaims,
   148:                     changedRejected, purgeAuthorizations, deletions,
   149:                     localCheckpoint, servedGeneration, rollbackDetected>>
   150: 
   151: AuthorizePurge ==
   152:   \E d \in Digests,
   153:       operation \in {"purge", "delete"}, final \in BOOLEAN:
```

#### `formal/FubixV5.tla:155`

```text
   152:   \E d \in Digests,
   153:       operation \in {"purge", "delete"}, final \in BOOLEAN:
   154:     /\ Can("root", operation)
   155:     /\ purgeAuthorizations' = purgeAuthorizations \cup {
   156:          [anchor |-> head.anchor, digest |-> d, manifest |-> head.manifest,
   157:           generation |-> head.generation, operation |-> operation,
   158:           final |-> final, durable |-> TRUE]}
   159:     /\ UNCHANGED <<head, liveGrants, revokedGrants, children,
   160:                     visibilityEvents, nonceClaims, changedRejected, deletions,
```

#### `formal/FubixV5.tla:163`

```text
   160:                     visibilityEvents, nonceClaims, changedRejected, deletions,
   161:                     localCheckpoint, servedGeneration, rollbackDetected>>
   162: 
   163: FinalizeDelete ==
   164:   \E authorization \in purgeAuthorizations:
   165:     /\ authorization.durable
   166:     /\ authorization.final
   167:     /\ authorization.operation = "delete"
   168:     /\ authorization.generation = head.generation
```

#### `formal/FubixV5.tla:177`

```text
   174:           generation |-> authorization.generation]}
   175:     /\ UNCHANGED <<head, liveGrants, revokedGrants, children,
   176:                     visibilityEvents, nonceClaims, changedRejected,
   177:                     purgeAuthorizations, localCheckpoint, servedGeneration,
   178:                     rollbackDetected>>
   179: 
   180: ObserveCurrent ==
   181:   /\ localCheckpoint' = head.generation
   182:   /\ servedGeneration' = head.generation
```

#### `formal/FubixV5.tla:186`

```text
   183:   /\ rollbackDetected' = FALSE
   184:   /\ UNCHANGED <<head, liveGrants, revokedGrants, children,
   185:                   visibilityEvents, nonceClaims, changedRejected,
   186:                   purgeAuthorizations, deletions>>
   187: 
   188: MaliciousServeOld ==
   189:   \E generation \in 1..head.generation:
   190:     /\ servedGeneration' = generation
   191:     /\ rollbackDetected' = (generation < localCheckpoint)
```

#### `formal/FubixV5.tla:194`

```text
   191:     /\ rollbackDetected' = (generation < localCheckpoint)
   192:     /\ UNCHANGED <<head, liveGrants, revokedGrants, children,
   193:                     visibilityEvents, nonceClaims, changedRejected,
   194:                     purgeAuthorizations, deletions, localCheckpoint>>
   195: 
   196: Next == ClaimCommand \/ RejectChangedCommand \/ CreateChild \/ Revoke \/
   197:         AppendVisibility \/ Rotate \/ AuthorizePurge \/ FinalizeDelete \/
   198:         ObserveCurrent \/ MaliciousServeOld
   199: 
```

#### `formal/FubixV5.tla:209`

```text
   206:   /\ revokedGrants \subseteq Grants
   207:   /\ IsFiniteSet(children)
   208:   /\ IsFiniteSet(visibilityEvents)
   209:   /\ IsFiniteSet(purgeAuthorizations)
   210:   /\ IsFiniteSet(deletions)
   211: 
   212: ExactNonceBinding ==
   213:   \A rejected \in changedRejected:
   214:     \E claim \in nonceClaims:
```

#### `formal/FubixV5.tla:217`

```text
   214:     \E claim \in nonceClaims:
   215:       claim.nonce = rejected.nonce /\ rejected.digest # claim.digest
   216: 
   217: DeleteRequiresExactDurableAuthorization ==
   218:   \A deletion \in deletions:
   219:     \E authorization \in purgeAuthorizations:
   220:       /\ authorization.durable
   221:       /\ authorization.final
   222:       /\ authorization.operation = "delete"
```

#### `formal/FubixV5.tla:262`

```text
   259: RollbackAgainstCheckpointIsDetected ==
   260:   servedGeneration < localCheckpoint => rollbackDetected
   261: 
   262: Safety == TypeOK /\ ExactNonceBinding /\ DeleteRequiresExactDurableAuthorization /\
   263:           AuthenticatedCurrentEpochCutover /\
   264:           VisibilityIsGrantPersonaAndEpochBound /\
   265:           RevokedGrantCannotAuthorizeNewState /\
   266:           RollbackAgainstCheckpointIsDetected
   267: 
```

#### `formal/FubixV5.tla:273`

```text
   270: ModelBound ==
   271:   /\ Cardinality(nonceClaims) <= 1
   272:   /\ Cardinality(changedRejected) <= 1
   273:   /\ Cardinality(purgeAuthorizations) <= 1
   274:   /\ Cardinality(deletions) <= 1
   275: 
   276: Spec == Init /\ [][Next]_vars
   277: 
   278: =============================================================================
```

#### `formal/FubixV7.tla:8`

```text
     5: (* Protocol-v7 boundary model. Public child semantics are authoritative;    *)
     6: (* permit observations bind publication; reservations are bounded and use a *)
     7: (* fence-before-retire expiry path; repair is controller-only; Grant install *)
     8: (* follows dual acceptance; deletion consumes the server inventory.          *)
     9: (***************************************************************************)
    10: 
    11: CONSTANTS Objects, Grants, Invitations, Drops,
    12:           MaxObjects, MaxBytes, MaxPending, MaxHistory,
    13:           ControllerReserveObjects, ControllerReserveBytes, ControllerReserveHistory, UnitBytes,
```

#### `formal/FubixV7.tla:16`

```text
    13:           ControllerReserveObjects, ControllerReserveBytes, ControllerReserveHistory, UnitBytes,
    14:           MaxGeneration
    15: 
    16: VARIABLES head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
    17:           pendingObjects, pendingBytes, pendingHistory, committedHistory,
    18:           transitionReservations, transitions, acceptedGrants, installedGrants, claims,
    19:           deleting, deleted, deleteInventory, fences, rejected
    20: 
    21: vars == <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
```

#### `formal/FubixV7.tla:24`

```text
    21: vars == <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
    22:           pendingObjects, pendingBytes, pendingHistory, committedHistory,
    23:           transitionReservations, transitions, acceptedGrants, installedGrants, claims,
    24:           deleting, deleted, deleteInventory, fences, rejected>>
    25: 
    26: Init ==
    27:   /\ head = [generation |-> 1, selected |-> {"o0"}, repairFloor |-> "none"]
    28:   /\ permits = {}
    29:   /\ permitHeads = [object \in Objects |-> {}]
```

#### `formal/FubixV7.tla:31`

```text
    28:   /\ permits = {}
    29:   /\ permitHeads = [object \in Objects |-> {}]
    30:   /\ persisted = {}
    31:   /\ inventory = {}
    32:   /\ expiredFenceOutbox = {}
    33:   /\ pendingObjects = 0
    34:   /\ pendingBytes = 0
    35:   /\ pendingHistory = 0
    36:   /\ committedHistory = 1
```

#### `formal/FubixV7.tla:43`

```text
    40:   /\ installedGrants = {"root"}
    41:   /\ claims = {}
    42:   /\ deleting = FALSE
    43:   /\ deleted = FALSE
    44:   /\ deleteInventory = {}
    45:   /\ fences = {}
    46:   /\ rejected = FALSE
    47: 
    48: ReserveDelegated ==
```

#### `formal/FubixV7.tla:50`

```text
    47: 
    48: ReserveDelegated ==
    49:   \E object \in Objects \ inventory:
    50:     /\ ~deleting /\ ~deleted
    51:     /\ pendingObjects < MaxPending
    52:     /\ Cardinality(inventory) < MaxObjects - ControllerReserveObjects
    53:     /\ Cardinality(inventory) * UnitBytes + UnitBytes
    54:          <= MaxBytes - ControllerReserveBytes
    55:     /\ committedHistory + pendingHistory < MaxHistory - ControllerReserveHistory
```

#### `formal/FubixV7.tla:58`

```text
    55:     /\ committedHistory + pendingHistory < MaxHistory - ControllerReserveHistory
    56:     /\ permits' = permits \cup {object}
    57:     /\ permitHeads' = [permitHeads EXCEPT ![object] = head.selected]
    58:     /\ inventory' = inventory \cup {object}
    59:     /\ pendingObjects' = pendingObjects + 1
    60:     /\ pendingBytes' = pendingBytes + UnitBytes
    61:     /\ pendingHistory' = pendingHistory + 1
    62:     /\ UNCHANGED <<head, persisted, expiredFenceOutbox, committedHistory, transitionReservations, transitions,
    63:                     acceptedGrants, installedGrants, claims,
```

#### `formal/FubixV7.tla:67`

```text
    64:                     deleting, deleted, deleteInventory, fences, rejected>>
    65: 
    66: ReserveController ==
    67:   \E object \in Objects \ inventory:
    68:     /\ ~deleting /\ ~deleted
    69:     /\ Cardinality(inventory) < MaxObjects
    70:     /\ Cardinality(inventory) * UnitBytes + UnitBytes <= MaxBytes
    71:     /\ committedHistory + pendingHistory < MaxHistory
    72:     /\ permits' = permits \cup {object}
```

#### `formal/FubixV7.tla:74`

```text
    71:     /\ committedHistory + pendingHistory < MaxHistory
    72:     /\ permits' = permits \cup {object}
    73:     /\ permitHeads' = [permitHeads EXCEPT ![object] = head.selected]
    74:     /\ inventory' = inventory \cup {object}
    75:     /\ pendingObjects' = pendingObjects + 1
    76:     /\ pendingBytes' = pendingBytes + UnitBytes
    77:     /\ pendingHistory' = pendingHistory + 1
    78:     /\ UNCHANGED <<head, persisted, expiredFenceOutbox, committedHistory, transitionReservations, transitions,
    79:                     acceptedGrants, installedGrants, claims,
```

#### `formal/FubixV7.tla:87`

```text
    84:     /\ persisted' = persisted \cup {object}
    85:     /\ pendingObjects' = pendingObjects - 1
    86:     /\ pendingBytes' = pendingBytes - UnitBytes
    87:     /\ UNCHANGED <<head, permits, permitHeads, inventory, expiredFenceOutbox,
    88:                     pendingHistory, committedHistory,
    89:                     transitionReservations, transitions, acceptedGrants, installedGrants, claims,
    90:                     deleting, deleted, deleteInventory, fences, rejected>>
    91: 
    92: ReserveTransition ==
```

#### `formal/FubixV7.tla:94`

```text
    91: 
    92: ReserveTransition ==
    93:   \E object \in persisted \ transitionReservations:
    94:     /\ ~deleting /\ ~deleted
    95:     /\ transitionReservations' = transitionReservations \cup {object}
    96:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
    97:                     pendingObjects, pendingBytes, pendingHistory, committedHistory,
    98:                     transitions, acceptedGrants, installedGrants, claims,
    99:                     deleting, deleted, deleteInventory, fences, rejected>>
```

#### `formal/FubixV7.tla:104`

```text
   101: ExpireTransition ==
   102:   \E object \in transitionReservations:
   103:     /\ transitionReservations' = transitionReservations \ {object}
   104:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
   105:                     pendingObjects, pendingBytes, pendingHistory, committedHistory,
   106:                     transitions, acceptedGrants, installedGrants, claims,
   107:                     deleting, deleted, deleteInventory, fences, rejected>>
   108: 
   109: PublishSemantic ==
```

#### `formal/FubixV7.tla:111`

```text
   108: 
   109: PublishSemantic ==
   110:   \E object \in transitionReservations:
   111:     /\ ~deleting /\ ~deleted
   112:     /\ head.generation < MaxGeneration
   113:     /\ permitHeads[object] = head.selected
   114:     /\ head' = [generation |-> head.generation + 1,
   115:                  selected |-> {object}, repairFloor |-> head.repairFloor]
   116:     /\ permits' = permits \ {object}
```

#### `formal/FubixV7.tla:126`

```text
   123:          [child |-> object, kind |-> "semantic", publicEnvelopeChecked |-> TRUE,
   124:           privateTopologyAuthoritative |-> FALSE, controllerChecked |-> TRUE,
   125:           observedStateChecked |-> TRUE]}
   126:     /\ UNCHANGED <<inventory, expiredFenceOutbox, pendingObjects, pendingBytes,
   127:                     acceptedGrants, installedGrants, claims,
   128:                     deleting, deleted, deleteInventory, fences, rejected>>
   129: 
   130: Repair ==
   131:   \E object \in transitionReservations:
```

#### `formal/FubixV7.tla:146`

```text
   143:          [child |-> object, kind |-> "repair", publicEnvelopeChecked |-> TRUE,
   144:           privateTopologyAuthoritative |-> FALSE, controllerChecked |-> TRUE,
   145:           observedStateChecked |-> FALSE]}
   146:     /\ UNCHANGED <<inventory, expiredFenceOutbox, pendingObjects, pendingBytes,
   147:                     acceptedGrants, installedGrants, claims,
   148:                     deleting, deleted, deleteInventory, fences, rejected>>
   149: 
   150: RejectNonControllerRepair ==
   151:   /\ rejected' = TRUE
```

#### `formal/FubixV7.tla:155`

```text
   152:   /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
   153:                   pendingObjects, pendingBytes, pendingHistory, committedHistory,
   154:                   transitionReservations, transitions, acceptedGrants, installedGrants, claims,
   155:                   deleting, deleted, deleteInventory, fences>>
   156: 
   157: ExpireAbandoned ==
   158:   \E object \in permits \ (persisted \cup expiredFenceOutbox):
   159:     /\ expiredFenceOutbox' = expiredFenceOutbox \cup {object}
   160:     /\ pendingObjects' = pendingObjects - 1
```

#### `formal/FubixV7.tla:163`

```text
   160:     /\ pendingObjects' = pendingObjects - 1
   161:     /\ pendingBytes' = pendingBytes - UnitBytes
   162:     /\ pendingHistory' = pendingHistory - 1
   163:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory,
   164:                     committedHistory, transitionReservations, transitions,
   165:                     acceptedGrants, installedGrants, claims,
   166:                     deleting, deleted, deleteInventory, fences, rejected>>
   167: 
   168: FenceExpired ==
```

#### `formal/FubixV7.tla:173`

```text
   170:     /\ expiredFenceOutbox' = expiredFenceOutbox \ {object}
   171:     /\ permits' = permits \ {object}
   172:     /\ permitHeads' = [permitHeads EXCEPT ![object] = {}]
   173:     /\ inventory' = inventory \ {object}
   174:     /\ fences' = fences \cup {object}
   175:     /\ UNCHANGED <<head, persisted, pendingObjects, pendingBytes,
   176:                     pendingHistory, committedHistory, transitionReservations, transitions,
   177:                     acceptedGrants, installedGrants, claims,
   178:                     deleting, deleted, deleteInventory, rejected>>
```

#### `formal/FubixV7.tla:183`

```text
   180: AcceptDualEvidenceGrant ==
   181:   \E grant \in Grants \ acceptedGrants:
   182:     /\ acceptedGrants' = acceptedGrants \cup {grant}
   183:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
   184:                     pendingObjects, pendingBytes, pendingHistory, committedHistory,
   185:                     transitionReservations, transitions, installedGrants, claims,
   186:                     deleting, deleted, deleteInventory, fences, rejected>>
   187: 
   188: InstallAcceptedGrant ==
```

#### `formal/FubixV7.tla:191`

```text
   188: InstallAcceptedGrant ==
   189:   \E grant \in acceptedGrants \ installedGrants:
   190:     /\ installedGrants' = installedGrants \cup {grant}
   191:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
   192:                     pendingObjects, pendingBytes, pendingHistory, committedHistory,
   193:                     transitionReservations, transitions, acceptedGrants, claims,
   194:                     deleting, deleted, deleteInventory, fences, rejected>>
   195: 
   196: ClaimInvitation ==
```

#### `formal/FubixV7.tla:203`

```text
   200:     /\ ~\E existing \in claims: existing.invitation = invitation
   201:     /\ claims' = claims \cup {
   202:          [invitation |-> invitation, drop |-> drop, grant |-> grant]}
   203:     /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
   204:                     pendingObjects, pendingBytes, pendingHistory, committedHistory,
   205:                     transitionReservations, transitions, acceptedGrants, installedGrants,
   206:                     deleting, deleted, deleteInventory, fences, rejected>>
   207: 
   208: BeginDelete ==
```

#### `formal/FubixV7.tla:211`

```text
   208: BeginDelete ==
   209:   /\ ~deleting /\ ~deleted
   210:   /\ deleting' = TRUE
   211:   /\ deleteInventory' = inventory
   212:   /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
   213:                   pendingObjects, pendingBytes, pendingHistory, committedHistory,
   214:                   transitionReservations, transitions, acceptedGrants, installedGrants, claims,
   215:                   deleted, fences, rejected>>
   216: 
```

#### `formal/FubixV7.tla:218`

```text
   215:                   deleted, fences, rejected>>
   216: 
   217: FinishInventoryDelete ==
   218:   /\ deleting /\ ~deleted
   219:   /\ inventory' = {}
   220:   /\ permits' = {}
   221:   /\ permitHeads' = [object \in Objects |-> {}]
   222:   /\ persisted' = {}
   223:   /\ expiredFenceOutbox' = {}
```

#### `formal/FubixV7.tla:228`

```text
   225:   /\ pendingObjects' = 0
   226:   /\ pendingBytes' = 0
   227:   /\ pendingHistory' = 0
   228:   /\ fences' = fences \cup deleteInventory
   229:   /\ deleted' = TRUE
   230:   /\ UNCHANGED <<head, committedHistory, transitions,
   231:                   acceptedGrants, installedGrants, claims,
   232:                   deleting, deleteInventory, rejected>>
   233: 
```

#### `formal/FubixV7.tla:238`

```text
   235:         ReserveTransition \/ ExpireTransition \/
   236:         PublishSemantic \/ Repair \/ RejectNonControllerRepair \/
   237:         ExpireAbandoned \/ FenceExpired \/ AcceptDualEvidenceGrant \/ InstallAcceptedGrant \/
   238:         ClaimInvitation \/ BeginDelete \/ FinishInventoryDelete
   239: 
   240: TypeOK ==
   241:   /\ head.generation \in 1..MaxGeneration
   242:   /\ head.selected \subseteq Objects
   243:   /\ permits \subseteq inventory
```

#### `formal/FubixV7.tla:248`

```text
   245:   /\ persisted \subseteq permits
   246:   /\ expiredFenceOutbox \subseteq (permits \ persisted)
   247:   /\ transitionReservations \subseteq persisted
   248:   /\ inventory \subseteq Objects
   249:   /\ pendingObjects \in 0..MaxObjects
   250:   /\ pendingBytes \in 0..MaxBytes
   251:   /\ pendingHistory \in 0..MaxHistory
   252:   /\ committedHistory \in 0..MaxHistory
   253:   /\ acceptedGrants \subseteq Grants
```

#### `formal/FubixV7.tla:255`

```text
   252:   /\ committedHistory \in 0..MaxHistory
   253:   /\ acceptedGrants \subseteq Grants
   254:   /\ installedGrants \subseteq Grants
   255:   /\ deleting \in BOOLEAN /\ deleted \in BOOLEAN /\ rejected \in BOOLEAN
   256:   /\ deleteInventory \subseteq Objects
   257:   /\ fences \subseteq Objects
   258: 
   259: ResourceBound ==
   260:   /\ Cardinality(inventory) <= MaxObjects
```

#### `formal/FubixV7.tla:282`

```text
   279:   \A left \in claims, right \in claims:
   280:     left.invitation = right.invitation => left = right
   281: 
   282: DeleteComplete == deleted => inventory = {} /\ permits = {} /\ persisted = {}
   283:                             /\ expiredFenceOutbox = {}
   284:                             /\ transitionReservations = {}
   285:                             /\ deleteInventory \subseteq fences
   286: 
   287: FenceBeforeRetire == expiredFenceOutbox \subseteq inventory
```

#### `formal/FubixV7.tla:291`

```text
   288: 
   289: Safety == TypeOK /\ ResourceBound /\ AuthoritativeSemantics /\ ObservedStateBinding /\
   290:           ControllerRepairOnly /\ AcceptedBeforeInstalled /\
   291:           InvitationOneUse /\ FenceBeforeRetire /\ DeleteComplete
   292: 
   293: Spec == Init /\ [][Next]_vars
   294: 
   295: =============================================================================
```

#### `formal/fubix-v5-auth.pv:1`

```text
     1: (* Correspondence model for v5 nonce, purge, cutover, revision, and visibility binding. *)
     2: 
     3: type key.
     4: type pubkey.
     5: 
     6: fun pk(key): pubkey.
```

#### `formal/fubix-v5-auth.pv:17`

```text
    14: 
    15: event NonceClaimed(bitstring, bitstring).
    16: event ExactResponseReplayed(bitstring, bitstring).
    17: event PurgeAuthorized(bitstring, bitstring, bitstring, bitstring).
    18: event DeleteFinalized(bitstring, bitstring, bitstring, bitstring).
    19: event HeadCurrent(bitstring, bitstring).
    20: event GrantCurrent(bitstring, pubkey, pubkey).
    21: event ChildAuthorized(bitstring, bitstring, pubkey).
    22: event ChildStored(bitstring, bitstring, pubkey).
```

#### `formal/fubix-v5-auth.pv:56`

```text
    53:   in(durable, (=child_body, =grant_id, =persona));
    54:   event ChildStored(child_body, grant_id, persona);
    55: 
    56:   in(net, (anchor: bitstring, purge_manifest: bitstring,
    57:            purge_digest: bitstring, purge_signature: bitstring));
    58:   let (=command(anchor, current_manifest, purge_digest, purge_manifest)) =
    59:       checksign(purge_signature, api) in
    60:   event PurgeAuthorized(anchor, purge_manifest, purge_digest, current_manifest);
    61:   out(durable, (anchor, purge_manifest, purge_digest, current_manifest));
```

#### `formal/fubix-v5-auth.pv:63`

```text
    60:   event PurgeAuthorized(anchor, purge_manifest, purge_digest, current_manifest);
    61:   out(durable, (anchor, purge_manifest, purge_digest, current_manifest));
    62: 
    63:   in(durable, (=anchor, =purge_manifest, =purge_digest, =current_manifest));
    64:   event DeleteFinalized(anchor, purge_manifest, purge_digest, current_manifest);
    65: 
    66:   in(net, (snapshot: bitstring, floor: bitstring, epoch: bitstring,
    67:            cutover_signature: bitstring));
    68:   let (=cutover(scope, current_manifest, snapshot, floor, epoch)) =
```

#### `formal/fubix-v5-auth.pv:91`

```text
    88:   out(net, (child_body,
    89:             sign(child(scope, current_manifest, grant_id, pk(root_persona), child_body),
    90:                  root_api)));
    91:   new purge_manifest: bitstring;
    92:   new purge_digest: bitstring;
    93:   out(net, (scope, purge_manifest, purge_digest,
    94:             sign(command(scope, current_manifest, purge_digest, purge_manifest),
    95:                  root_api)));
    96:   new snapshot: bitstring;
```

#### `formal/fubix-v5-auth.pv:108`

```text
   105: query n: bitstring, d: bitstring;
   106:   event(ExactResponseReplayed(n, d)) ==> event(NonceClaimed(n, d)).
   107: query a: bitstring, m: bitstring, d: bitstring, h: bitstring;
   108:   event(DeleteFinalized(a, m, d, h)) ==> event(PurgeAuthorized(a, m, d, h)).
   109: query b: bitstring, g: bitstring, p: pubkey;
   110:   event(ChildStored(b, g, p)) ==> event(ChildAuthorized(b, g, p)).
   111: query b: bitstring, g: bitstring, p: pubkey;
   112:   event(ChildAuthorized(b, g, p)) ==> event(GrantCurrent(g, pk(root_api), p)).
   113: query s: bitstring, f: bitstring, e: bitstring, h: bitstring;
```

#### `formal/fubix-v7-auth.pv:4`

```text
     1: (* Protocol-v7 correspondence model. The public child semantic envelope is the
     2:    sole topology authority; Grant acceptance requires both the original
     3:    Invitation key and a fresh pairwise per-Drop API key; deletion consumes the
     4:    durable server inventory. Time and bounded-lifetime checks are exercised by
     5:    the executable model because ProVerif has no native wall-clock ordering. *)
     6: 
     7: type key.
     8: type pubkey.
     9: 
```

#### `formal/fubix-v7-auth.pv:17`

```text
    14: fun transition(bitstring, bitstring, bitstring, bitstring): bitstring.
    15: fun acceptance(bitstring, bitstring, pubkey, bitstring): bitstring.
    16: fun offer(bitstring, bitstring, bitstring, pubkey, pubkey, bitstring): bitstring.
    17: fun inventory(bitstring, bitstring): bitstring.
    18: reduc forall m: bitstring, k: key; checksign(sign(m, k), pk(k)) = m.
    19: 
    20: event ChildPermitted(bitstring, bitstring, bitstring, bitstring).
    21: event ChildPersisted(bitstring, bitstring, bitstring, bitstring).
    22: event TransitionAccepted(bitstring, bitstring, bitstring, bitstring, bitstring).
```

#### `formal/fubix-v7-auth.pv:28`

```text
    25: event InvitationAccepted(bitstring, bitstring, pubkey).
    26: event ScopedApiAccepted(bitstring, bitstring, pubkey).
    27: event GrantInstalled(bitstring, bitstring, bitstring, pubkey, pubkey).
    28: event InventoryRegistered(bitstring, bitstring).
    29: event InventoryDeleted(bitstring).
    30: event DropDeleted(bitstring).
    31: 
    32: free net: channel.
    33: free durable: channel [private].
```

#### `formal/fubix-v7-auth.pv:50`

```text
    47:   event ChildPermitted(childId, publicSemantic, heads, manifest);
    48:   out(durable, (childId, publicSemantic, heads, manifest, privateCiphertext));
    49:   event ChildPersisted(childId, publicSemantic, heads, manifest);
    50:   event InventoryRegistered(scope, childId);
    51: 
    52:   in(net, (nextHeads: bitstring, transitionSignature: bitstring));
    53:   let (=transition(childId, publicSemantic, heads, nextHeads)) =
    54:       checksign(transitionSignature, pk(rootApi)) in
    55:   event TransitionAccepted(childId, publicSemantic, heads, nextHeads, manifest);
```

#### `formal/fubix-v7-auth.pv:76`

```text
    73:   out(durable, (grantId, offerHash, invitationId, scopedApi));
    74:   event GrantInstalled(grantId, offerHash, invitationId, invitationApi, scopedApi);
    75: 
    76:   (* The server supplies its durable inventory token; no client target list is
    77:      an input to whole-Drop finalization. *)
    78:   in(durable, (=scope, inventoryToken: bitstring));
    79:   event InventoryDeleted(scope);
    80:   event DropDeleted(scope).
    81: 
```

#### `formal/fubix-v7-auth.pv:106`

```text
   103:                        pk(scopedKey), mode), rootApi),
   104:             sign(invitation(invitationId, pk(invitationKey)), invitationKey),
   105:             sign(accepted, invitationKey), sign(accepted, scopedKey)));
   106:   new inventoryToken: bitstring;
   107:   event InventoryRegistered(scope, inventoryToken);
   108:   out(durable, (scope, inventoryToken)).
   109: 
   110: query c: bitstring, s: bitstring, h: bitstring, m: bitstring;
   111:   event(ChildPersisted(c, s, h, m)) ==> event(ChildPermitted(c, s, h, m)).
```

#### `formal/fubix-v7-auth.pv:119`

```text
   116:     event(OfferVerified(g, o)) && event(InvitationVerified(g, v, i)) &&
   117:     event(InvitationAccepted(g, o, i)) && event(ScopedApiAccepted(g, o, a)).
   118: query d: bitstring;
   119:   event(DropDeleted(d)) ==> event(InventoryDeleted(d)).
   120: 
   121: process (!Store | !Honest)
```

#### `crates/fubix-cli/src/main.rs:14`

```text
    11: //! * the Recovery Key appears behind an unskippable loss-is-permanent gate;
    12: //! * `share` distinguishes a link that carries the key from one that does not,
    13: //!   and states the residual risk at the moment of copying;
    14: //! * `hide` and `purge` are separate commands with different consequences, and
    15: //!   each says what it does not do;
    16: //! * removal is `remove`, described as removal *from the service*, never as an
    17: //!   unqualified delete;
    18: //! * `status` is always available and never reduces to one word.
    19: 
```

#### `crates/fubix-cli/src/main.rs:155`

```text
   152:         ttl: String,
   153:     },
   154:     /// Remove revision ciphertext from the service, keeping the Drop.
   155:     Purge {
   156:         /// A fubix link carrying purge authority.
   157:         link: String,
   158:         /// Confirm; this cannot be undone.
   159:         #[arg(long)]
   160:         yes: bool,
```

#### `crates/fubix-cli/src/main.rs:164`

```text
   161:     },
   162:     /// Remove a Drop and its history from the service.
   163:     Remove {
   164:         /// A fubix link carrying delete authority.
   165:         link: String,
   166:         /// Confirm; this cannot be undone.
   167:         #[arg(long)]
   168:         yes: bool,
   169:     },
```

#### `crates/fubix-cli/src/main.rs:390`

```text
   387:         Command::Merge { link } => merge(&context, &link).await,
   388:         Command::Rotate { link } => rotate(&context, &link).await,
   389:         Command::Expiry { link, ttl } => expiry(&context, &link, &ttl).await,
   390:         Command::Purge { link, yes } => purge(&context, &link, yes).await,
   391:         Command::Remove { link, yes } => remove(&context, &link, yes).await,
   392:         Command::Share { link, tier } => share(&context, &link, tier).await,
   393:         Command::Status { link } => status(&context, &link).await,
   394:         Command::Sigil { link } => sigil(&context, &link),
   395:         Command::Shelf { action } => shelf(&context, action).await,
```

#### `crates/fubix-cli/src/main.rs:683`

```text
   680:             "{}",
   681:             context.style.warn(
   682:                 "Hidden from ordinary listings. The ciphertext is still on the service and \
   683:                  anyone with the key can still read it — `fubix purge` is the command that \
   684:                  removes bytes."
   685:             )
   686:         );
   687:     } else {
   688:         drop.restore(target).await?;
```

#### `crates/fubix-cli/src/main.rs:744`

```text
   741:     Ok(())
   742: }
   743: 
   744: async fn purge(context: &Context, link: &str, yes: bool) -> Result<()> {
   745:     if !yes {
   746:         return Err(CliError::NotConfirmed(
   747:             "this removes every revision's ciphertext from the service and cannot be undone; \
   748:              pass --yes",
   749:         ));
```

#### `crates/fubix-cli/src/main.rs:752`

```text
   749:         ));
   750:     }
   751:     let mut drop = open_drop(context, link).await?;
   752:     drop.purge_history().await?;
   753:     println!("Revision ciphertext removed from the service.");
   754:     println!("{}", context.style.dim(residual_removal_statement()));
   755:     Ok(())
   756: }
   757: 
```

#### `crates/fubix-cli/src/main.rs:767`

```text
   764:     }
   765:     let mut drop = open_drop(context, link).await?;
   766:     let scope = drop.capability().scope;
   767:     drop.delete().await?;
   768: 
   769:     if context.profile() != ShelfProfile::Ephemeral {
   770:         let mut local = context.local()?;
   771:         let mut shelf = context.load_shelf(&mut local)?;
   772:         shelf.forget(scope);
```

#### `crates/fubix-cli/src/main.rs:1251`

```text
  1248:         assert!(!media_kind("archive.zip").is_renderable());
  1249:     }
  1250: 
  1251:     /// The interface must never present removal as an unqualified delete.
  1252:     #[test]
  1253:     fn removal_is_described_as_removal_from_the_service() {
  1254:         let statement = residual_removal_statement();
  1255:         assert!(statement.contains("this service"));
  1256:         assert!(statement.contains("does not reach"));
```

#### `crates/fubix-store/src/lib.rs:23`

```text
    20: //! | `R-LIFE-01` — the maximum expiry is immutable from creation | [`record::ObjectRecord::lifetime`] |
    21: //! | `R-LIFE-02` — expired records cannot be mutated or resurrected | [`engine`] check order |
    22: //! | `R-LIFE-03` — locator reuse is blocked through the original lifetime | [`record::Tombstone`] |
    23: //! | `R-ERROR-01` — missing, expired, deleted, and unauthorized are one answer | [`record::Outcome::Unavailable`] |
    24: //! | `R-STORAGE-01` — durable, atomic, repairable, crash-tested | [`shard`], [`Store::check`] |
    25: //! | §13.3 — compare-and-swap on a monotonic generation | [`engine::compare_and_swap`] |
    26: //! | §16.4 — idempotent operations, indexed expiry, sharded concurrency | [`engine`], [`shard`] |
    27: //!
    28: //! ## Shape
```

#### `crates/fubix-store/src/lib.rs:49`

```text
    46: mod shard;
    47: mod store;
    48: 
    49: pub use command::{CasCommand, CreateCommand, PurgeCommand};
    50: pub use engine::{CollectReport, ConsistencyReport, NONCE_RETENTION};
    51: pub use error::{Result, StoreError};
    52: pub use record::{Burial, ObjectRecord, Outcome, Tombstone};
    53: pub use shard::Counters;
    54: pub use store::{
```

#### `crates/fubix-cli/src/render.rs:10`

```text
     7: //!   skippable;
     8: //! * the share output distinguishes a link that carries the key from one that
     9: //!   does not, and states the residual risk at the moment of copying;
    10: //! * hide and purge are visibly different actions with different consequences;
    11: //! * "delete from the service" is never rendered as "delete";
    12: //! * the security-state panel is always available and never reduced to one word.
    13: 
    14: use core::fmt::Write as _;
    15: 
```

#### `crates/fubix-cli/src/render.rs:317`

```text
   314:         let reader = capability.to_read_only(0).unwrap();
   315:         let text = share(&reader, "https://drop.example", Style::plain());
   316:         assert!(text.starts_with("read link"));
   317:         assert!(!text.contains("delete"));
   318:     }
   319: 
   320:     #[test]
   321:     fn timestamps_are_labelled_as_claimed_by_their_author() {
   322:         let text = history(&[], Timestamp::EPOCH, Style::plain());
```

#### `crates/fubix-client/src/lib.rs:10`

```text
     7: //! ```text
     8: //! transport   how bytes reach the service, and what that says about your address
     9: //! session     five protocol calls; locators, sealed objects, signed requests
    10: //! drop        revisions, the DAG, visibility, merges, rotation, purge
    11: //! grants      invitation, offer, countersigned acceptance
    12: //! shelf       the collection of Drops, and how it is recovered
    13: //! local       encrypted device state and the transaction journal
    14: //! status      what the interface must say about all of the above
    15: //! ```
```

#### `crates/fubix-client/src/lib.rs:24`

```text
    21: //! ## What this client is careful about
    22: //!
    23: //! * **It never invents a distinction the protocol refuses to make.** Missing,
    24: //!   expired, deleted, and unauthorized arrive as one answer, and
    25: //!   [`error::ClientError::Unavailable`] says all four.
    26: //! * **It fails closed.** Local state that does not decrypt poisons the store
    27: //!   rather than being replaced with an empty one (§6.2.19), and an object that
    28: //!   does not authenticate is [`error::ClientError::Tampered`], not a warning.
    29: //! * **It never silently loses an edit.** Concurrent writes become branches; a
```

#### `crates/fubix-proto/src/wire.rs:17`

```text
    14: //! POST /v7/object/fetch
    15: //! POST /v7/object/create
    16: //! POST /v7/object/cas
    17: //! POST /v7/object/purge
    18: //! POST /v7/quota/redeem
    19: //! ```
    20: //!
    21: //! This reduces accidental retention. It does not hide anything from the running
    22: //! service, and the deployment guidance that accompanies it — disable request-body
```

#### `crates/fubix-proto/src/wire.rs:43`

```text
    40: //!
    41: //! # Uniform failure
    42: //!
    43: //! §16.3 and `R-ERROR-01`: missing, expired, deleted, and unauthorized must be
    44: //! indistinguishable in status, body class, and coarse timing. The rule that makes
    45: //! this implementable without also destroying diagnosability is stated once here
    46: //! and enforced by the server:
    47: //!
    48: //! > **Every failure that occurs before request authorization succeeds collapses
```

#### `crates/fubix-proto/src/wire.rs:54`

```text
    51: //!
    52: //! An unauthenticated prober therefore learns one bit — "the server is up" — from
    53: //! every locator it tries, while an authorized client still gets a usable
    54: //! conflict or quota error.
    55: 
    56: use core::fmt;
    57: 
    58: use crate::codec::{self, Decode, Encode, Reader, Writer};
    59: use crate::crypto::{Digest, Signature, SigningKey, VerifyingKey, hash, pow};
```

#### `crates/fubix-proto/src/wire.rs:74`

```text
    71: /// Largest number of authorities registered against one object.
    72: pub const MAX_AUTHORITIES: usize = 256;
    73: 
    74: /// Largest number of locators one purge request may name.
    75: pub const MAX_PURGE_TARGETS: usize = 256;
    76: /// Largest number of chunks one purge operation may register.
    77: pub const MAX_PURGE_BATCHES: u32 = 256;
    78: /// Largest complete target set one purge operation may register.
    79: pub const MAX_PURGE_TOTAL_TARGETS: u32 = 65_536;
```

#### `crates/fubix-proto/src/wire.rs:89`

```text
    86:     pub const CREATE: &str = "/v7/object/create";
    87:     /// Compare-and-swap a mutable object.
    88:     pub const CAS: &str = "/v7/object/cas";
    89:     /// Purge ciphertext from active storage.
    90:     pub const PURGE: &str = "/v7/object/purge";
    91:     /// Obtain the deployment's proof-of-work admission policy.
    92:     pub const QUOTA: &str = "/v7/quota/redeem";
    93: }
    94: 
```

## Identifier-centred implementation windows

### `key_epoch` — `crates/fubix-cli/src/main.rs:792`

```text
   780: 
   781: const fn residual_removal_statement() -> &'static str {
   782:     "This removes bytes from this service. It does not reach anything a reader already \
   783:      downloaded, screenshotted, or copied, and it cannot reach backups the operator may still \
   784:      hold. The address stays reserved until the original 180-day boundary."
   785: }
   786: 
   787: async fn share(context: &Context, link: &str, tier: ShareTier) -> Result<()> {
   788:     let capability = app::capability(link)?;
   789:     let derived = match tier {
   790:         ShareTier::Read => {
   791:             let drop = open_drop(context, link).await?;
   792:             drop.capability().to_read_only(drop.head().key_epoch)?
   793:         }
   794:         ShareTier::Control => {
   795:             // An editor key cannot be relabelled as control. Scoped edit access
   796:             // is issued only through the countersigned Grant workflow.
   797:             capability.require(Rights::CONTROLLER)?;
   798:             capability
   799:         }
   800:     };
   801:     print!(
   802:         "{}",
   803:         render::share(&derived, &context.origin, context.style)
   804:     );
   805:     Ok(())
   806: }
   807: 
   808: async fn status(context: &Context, link: &str) -> Result<()> {
   809:     let drop = open_drop(context, link).await?;
   810:     // A cryptographically valid receipt is not enough to claim an independent
   811:     // witness deployment. This client has a local checkpoint but no configured
   812:     // out-of-band witness operator/pin.
   813:     let witness = WitnessState::LocalCheckpoint {
   814:         generation: drop.head().generation,
   815:         observed_at: context.now(),
   816:     };
   817:     let state = SecurityState::of(
   818:         drop.capability(),
   819:         drop.head(),
   820:         context.session.network_profile(),
   821:         context.profile(),
   822:         ClientIntegrity::NativeUnverified,
   823:         witness,
   824:     );
   825:     print!("{}", render::security(&state, context.style));
   826: 
```

### `open_drop` — `crates/fubix-cli/src/main.rs:598`

```text
   586:     println!();
   587:     println!(
   588:         "{}",
   589:         context.style.dim(&format!(
   590:             "expires in {} at the latest; the 180-day maximum was fixed when it was created",
   591:             render::humanize(drop.head().expiry.saturating_since(context.now()))
   592:         ))
   593:     );
   594:     Ok(())
   595: }
   596: 
   597: async fn open(context: &Context, link: &str, file: Option<&str>) -> Result<()> {
   598:     let drop = open_drop(context, link).await?;
   599:     let document = drop.document()?;
   600:     match file {
   601:         Some(name) => {
   602:             let found = document
   603:                 .files
   604:                 .iter()
   605:                 .find(|entry| entry.name == name)
   606:                 .ok_or_else(|| CliError::Usage(format!("this Drop has no file named `{name}`")))?;
   607:             print!("{}", String::from_utf8_lossy(&found.content));
   608:         }
   609:         None => {
   610:             for (index, entry) in document.files.iter().enumerate() {
   611:                 if document.files.len() > 1 {
   612:                     if index > 0 {
   613:                         println!();
   614:                     }
   615:                     println!(
   616:                         "{}",
   617:                         context.style.strong(&format!("--- {} ---", entry.name))
   618:                     );
   619:                 }
   620:                 print!("{}", String::from_utf8_lossy(&entry.content));
   621:             }
   622:         }
   623:     }
   624:     if drop.is_forked() {
   625:         eprintln!();
   626:         eprintln!(
   627:             "{}",
   628:             context.style.warn(
   629:                 "This Drop has more than one current version: two editors wrote at once and \
   630:                  neither was discarded. Run `fubix merge` to combine them."
   631:             )
   632:         );
```

### `HeadRepair` — `crates/fubix-proto/src/wire.rs:123`

```text
   111:     HeadExpiry = 7,
   112:     /// Advance only the content-key epoch.
   113:     HeadRotate = 8,
   114:     /// Add an authority without changing existing authorities.
   115:     HeadDelegate = 9,
   116:     /// Revoke existing authorities without adding or broadening any.
   117:     HeadRevoke = 10,
   118:     /// Update only the consistency-witness cell.
   119:     HeadWitness = 11,
   120:     /// Replace a catalog slot at an expected generation.
   121:     CatalogCas = 12,
   122:     /// Install a controller-authorized snapshot and quarantine prior history.
   123:     HeadRepair = 13,
   124: }
   125: 
   126: impl Operation {
   127:     /// Whether this operation is a generation-bound mutable-cell transition.
   128:     pub const fn is_compare_and_swap(self) -> bool {
   129:         matches!(
   130:             self,
   131:             Self::HeadEdit
   132:                 | Self::HeadMerge
   133:                 | Self::HeadVisibility
   134:                 | Self::HeadExpiry
   135:                 | Self::HeadRotate
   136:                 | Self::HeadDelegate
   137:                 | Self::HeadRevoke
   138:                 | Self::HeadWitness
   139:                 | Self::HeadRepair
   140:                 | Self::CatalogCas
   141:         )
   142:     }
   143: 
   144:     /// The rights this operation requires.
   145:     pub const fn required_rights(self) -> Rights {
   146:         match self {
   147:             Self::Create => Rights::NONE,
   148:             Self::HeadEdit => Rights::EDIT,
   149:             Self::Purge => Rights::PURGE,
   150:             Self::Delete => Rights::DELETE,
   151:             Self::HeadMerge => Rights::MERGE,
   152:             Self::HeadVisibility => Rights::HIDE,
   153:             Self::HeadExpiry => Rights::EXPIRY,
   154:             Self::HeadRotate => Rights::ROTATE,
   155:             Self::HeadDelegate => Rights::DELEGATE,
   156:             Self::HeadRevoke => Rights::REVOKE,
   157:             Self::HeadWitness | Self::HeadRepair => Rights::CONTROLLER,
```

### `key_epoch` — `crates/fubix-proto/src/wire.rs:234`

```text
   222:     /// Single-use nonce, providing replay detection and idempotency.
   223:     pub request_nonce: RequestNonce,
   224:     /// Hash of the request body, binding the signature to the payload.
   225:     pub body_hash: Digest,
   226:     /// Canonical hash of the complete replacement authority set, including the
   227:     /// distinction between no replacement and an explicitly empty set.
   228:     pub authority_set_hash: Digest,
   229:     /// The expiry the client is asking for, always clamped by the server.
   230:     pub requested_expiry: Timestamp,
   231:     /// The Grant whose key signs this request.
   232:     pub grant_id: GrantId,
   233:     /// The content epoch this transition applies to.
   234:     pub key_epoch: u32,
   235:     /// Stable management anchor for a newly created immutable child, if any.
   236:     pub control_anchor: Option<Locator>,
   237:     /// Exact current Head manifest expected by a Head mutation or child create.
   238:     pub expected_manifest: Option<Digest>,
   239:     /// Authenticated target object type; never inferred from an unsigned wrapper.
   240:     pub object_kind: ObjectKind,
   241: }
   242: 
   243: impl RequestContext {
   244:     /// Signs this context with a Grant's authorization key.
   245:     pub fn sign(&self, key: &SigningKey) -> SignedRequest {
   246:         let signature = key.sign(labels::API_REQUEST_SIGNATURE, &self.to_canonical());
   247:         SignedRequest {
   248:             context: *self,
   249:             signature,
   250:         }
   251:     }
   252: }
   253: 
   254: impl Encode for RequestContext {
   255:     fn encode(&self, writer: &mut Writer) {
   256:         let mut map = writer.map(13);
   257:         map.key(1).uint(u64::from(self.protocol_version));
   258:         map.key(2).uint(self.operation.code());
   259:         self.locator.encode(map.key(3));
   260:         map.key(4).uint(self.expected_generation);
   261:         self.request_nonce.encode(map.key(5));
   262:         self.body_hash.encode(map.key(6));
   263:         self.requested_expiry.encode(map.key(7));
   264:         self.grant_id.encode(map.key(8));
   265:         map.key(9).uint(u64::from(self.key_epoch));
   266:         self.authority_set_hash.encode(map.key(10));
   267:         match self.control_anchor {
   268:             None => map.key(11).null(),
```

### `HeadTransition` — `crates/fubix-server/src/api.rs:325`

```text
   313: ///
   314: /// Written as an explicit allowlist so that a kind added to the protocol later
   315: /// is *not* publicly creatable until someone decides that it should be.
   316: const fn is_creatable(kind: ObjectKind) -> bool {
   317:     matches!(
   318:         kind,
   319:         ObjectKind::Head
   320:             | ObjectKind::Revision
   321:             | ObjectKind::Visibility
   322:             | ObjectKind::CatalogSlot
   323:             | ObjectKind::Attachment
   324:             | ObjectKind::GrantEnvelope
   325:             | ObjectKind::HeadTransition
   326:     )
   327: }
   328: 
   329: /// Re-exported for tests and for the client's transport, so that both sides
   330: /// frame requests identically.
   331: pub const fn frame_profile() -> Profile {
   332:     FRAME_PROFILE
   333: }
   334: 
   335: /// Frames a request body exactly as the server expects it.
   336: pub fn frame_request<T: Encode>(value: &T) -> Result<Vec<u8>, padding::PaddingError> {
   337:     wire::frame(FRAME_PROFILE, value)
   338: }
   339: 
   340: /// Parses a response body produced by this server.
   341: pub fn parse_response(body: &[u8]) -> Result<ResponseKind, fubix_proto::codec::CodecError> {
   342:     wire::unframe(body)
   343: }
```

### `key_epoch` — `crates/fubix-server/src/api.rs:152`

```text
   140:     };
   141:     respond(&state, started, answer).await
   142: }
   143: 
   144: async fn create(State(state): State<AppState>, body: Bytes) -> Response {
   145:     let started = Instant::now();
   146:     let Some(request) = parse::<CreateRequest>(&body) else {
   147:         return malformed();
   148:     };
   149:     let now = state.now();
   150: 
   151:     let create_header_valid = request.kind == request.payload.header.kind
   152:         && request.request.context.key_epoch == request.payload.header.key_epoch
   153:         && (!request.kind.is_mutable()
   154:             || request.payload.header.discriminator == Discriminator::from_generation(1));
   155:     if request.request.context.operation != Operation::Create
   156:         || !is_creatable(request.kind)
   157:         || !create_header_valid
   158:     {
   159:         return respond(&state, started, Answer::uniform(&ResponseKind::Unavailable)).await;
   160:     }
   161: 
   162:     let payload = request.payload.to_canonical();
   163:     if payload.len() > state.config().limits.max_body_bytes {
   164:         return respond(
   165:             &state,
   166:             started,
   167:             Answer::ok(&ResponseKind::Rejected(RejectionCode::TooLarge)),
   168:         )
   169:         .await;
   170:     }
   171:     if request.request.context.body_hash != body_hash(&payload) {
   172:         return respond(&state, started, Answer::uniform(&ResponseKind::Unavailable)).await;
   173:     }
   174: 
   175:     // Admission is evaluated before any storage work, so an unadmitted request
   176:     // costs the server one MAC and one bounded BLAKE3 verification at most (§16.4).
   177:     match state.admission().evaluate_for_size(
   178:         &request.admission,
   179:         request.request.context.locator,
   180:         request.request.context.body_hash,
   181:         payload.len(),
   182:         now,
   183:     ) {
   184:         Verdict::Admitted => {}
   185:         Verdict::Challenge(challenge) => {
   186:             return respond(
```

### `HeadRepair` — `crates/fubix-client/src/drop.rs:826`

```text
   814:             visibility_floor: None,
   815:             visibility_snapshot: Vec::new(),
   816:             parent_manifest: self.head_manifest()?,
   817:             parent_generation: self.head.generation,
   818:             new_epoch: self.head.key_epoch,
   819:             prior_history: PriorHistoryPolicy::Quarantined,
   820:         };
   821:         let next = self.head.advance(|state| {
   822:             state.heads = vec![snapshot];
   823:             state.visibility_tip = None;
   824:             state.cutover = Some(cutover);
   825:         });
   826:         self.commit(Operation::HeadRepair, next).await?;
   827:         self.revisions.retain(|digest, _| *digest == snapshot);
   828:         self.child_evidence.retain(|digest, _| *digest == snapshot);
   829:         self.events.clear();
   830:         self.visibility.clear();
   831:         Ok(snapshot)
   832:     }
   833: 
   834:     /// Hides a revision from ordinary interfaces.
   835:     ///
   836:     /// Cosmetic, and the interface must say so: the ciphertext remains, and
   837:     /// anyone holding the key and a client that ignores the flag still reads it.
   838:     /// [`Drop::purge`] is the operation that removes ciphertext.
   839:     pub async fn hide(&mut self, target: Digest, audience: Audience) -> Result<Digest> {
   840:         self.append_visibility(target, true, audience).await
   841:     }
   842: 
   843:     /// Restores a previously hidden revision.
   844:     pub async fn restore(&mut self, target: Digest) -> Result<Digest> {
   845:         self.append_visibility(target, false, Audience::Everyone)
   846:             .await
   847:     }
   848: 
   849:     #[expect(
   850:         clippy::too_many_lines,
   851:         reason = "the append path constructs, authorizes, stores, and selects one exact event"
   852:     )]
   853:     async fn append_visibility(
   854:         &mut self,
   855:         target: Digest,
   856:         hidden: bool,
   857:         audience: Audience,
   858:     ) -> Result<Digest> {
   859:         self.capability.require(Rights::HIDE)?;
   860:         if !self.revisions.contains_key(&target) {
```

### `HeadTransition` — `crates/fubix-client/src/drop.rs:47`

```text
    35: //! extension, but every fetch checks the Head's current effective expiry; a
    36: //! shortened Drop therefore makes all existing children unavailable atomically.
    37: 
    38: use std::collections::{BTreeMap, BTreeSet, VecDeque};
    39: 
    40: use fubix_proto::capability::{Capability, ContentAccess};
    41: use fubix_proto::codec::{Decode, Encode};
    42: use fubix_proto::crypto::{Digest, SymmetricKey};
    43: use fubix_proto::ids::{EventId, GrantId, Locator, ROOT_GRANT_ID, RevisionId};
    44: use fubix_proto::keys::{DropSecrets, LocatorKey, PersonaKeys};
    45: use fubix_proto::objects::{
    46:     AttributionMode, Audience, Checkpoint, ChildContext, Discriminator, Document, DocumentPatch,
    47:     EpochCutover, GrantAuthorityPolicy, GrantRecord, HeadChange, HeadState, HeadTransition,
    48:     MAX_HISTORY_OBJECTS, ObjectHeader, ObjectKind, PayloadKind, PriorHistoryPolicy, Revision,
    49:     RevisionBody, SealedObject, TransitionKind, TransitionRef, VisibilityBody, VisibilityEvent,
    50:     VisibilityMark, VisibilityTimeSource,
    51: };
    52: use fubix_proto::padding::Profile;
    53: use fubix_proto::rights::Rights;
    54: use fubix_proto::sigil::Sigil;
    55: use fubix_proto::suite::Version;
    56: use fubix_proto::time::{Duration, Lifetime, MAX_LIFETIME, Timestamp};
    57: use fubix_proto::wire::{Operation, ServerAuthority, StoredObject, body_hash};
    58: 
    59: use crate::error::{ClientError, Result};
    60: use crate::session::Session;
    61: 
    62: /// Largest number of revisions a single traversal will visit.
    63: ///
    64: /// A bound, not a limit on history: it stops a hostile or corrupt graph from
    65: /// making a client walk forever, and it is far above any history a 180-day Drop
    66: /// can accumulate at a sane edit rate.
    67: pub const MAX_TRAVERSAL: usize = MAX_HISTORY_OBJECTS as usize;
    68: 
    69: /// Revisions between full snapshots.
    70: ///
    71: /// §13.6: a patch chain must be capped, or reconstructing the current document
    72: /// costs a fetch per revision. Sixteen keeps the worst-case read at seventeen
    73: /// fetches while still saving most of the storage a snapshot-per-revision design
    74: /// would spend.
    75: pub const DEFAULT_CHECKPOINT_INTERVAL: usize = 16;
    76: 
    77: /// How a new Drop is configured.
    78: #[derive(Debug, Clone)]
    79: pub struct DropOptions {
    80:     /// Protocol version and algorithm suite.
    81:     pub version: Version,
```

### `verify_authorized` — `crates/fubix-client/src/drop.rs:1647`

```text
  1635:                     .is_none_or(|context| {
  1636:                         context.anchor != head_locator
  1637:                             || context.scope != revision.body.scope
  1638:                             || context.head_manifest != revision.body.parent_manifest
  1639:                             || context.head_generation != revision.body.parent_generation
  1640:                             || context.grant_id != revision.body.grant_id
  1641:                             || context.grant_commitment != revision.body.grant_commitment
  1642:                     })
  1643:             {
  1644:                 return Err(ClientError::Tampered);
  1645:             }
  1646:             revision
  1647:                 .verify_authorized(
  1648:                     self.head.attribution,
  1649:                     Some(&epoch_key),
  1650:                     self.capability.scope,
  1651:                     &self.head.grants,
  1652:                 )
  1653:                 .map_err(|error| ClientError::Verification(error.to_string()))?;
  1654:             if !full_history && revision.body.key_epoch != self.head.key_epoch {
  1655:                 return Err(ClientError::Tampered);
  1656:             }
  1657:             let at_floor = Some(hash) == history_floor;
  1658:             if at_floor {
  1659:                 let floor = cutover.as_ref().ok_or(ClientError::Tampered)?;
  1660:                 let parents_match = match floor.prior_history {
  1661:                     PriorHistoryPolicy::RootOnly => revision.body.parents == floor.previous_heads,
  1662:                     PriorHistoryPolicy::Quarantined => revision.body.parents.is_empty(),
  1663:                 };
  1664:                 if revision.body.payload_kind != PayloadKind::Snapshot
  1665:                     || revision.body.key_epoch != floor.new_epoch
  1666:                     || !parents_match
  1667:                     || revision.body.parent_manifest != floor.parent_manifest
  1668:                     || revision.body.parent_generation != floor.parent_generation
  1669:                 {
  1670:                     return Err(ClientError::Tampered);
  1671:                 }
  1672:                 reached_history_floor = true;
  1673:             } else if !full_history && history_floor.is_some() && revision.body.parents.is_empty() {
  1674:                 return Err(ClientError::Tampered);
  1675:             }
  1676:             self.child_evidence.insert(
  1677:                 hash,
  1678:                 ChildEvidence {
  1679:                     kind: ObjectKind::Revision,
  1680:                     locator,
  1681:                     ciphertext: body_hash(&stored.payload.to_canonical()),
```

### `key_epoch` — `crates/fubix-client/src/drop.rs:9`

```text
     1: //! Drop operations: the revision DAG, visibility, merges, rotation, and purge.
     2: //!
     3: //! # The shape of a Drop on the wire
     4: //!
     5: //! ```text
     6: //! Head        independently encrypted cells, compare-and-swapped as one bundle
     7: //!   ├─ heads[]           hashes of the current revision tips
     8: //!   ├─ visibility_tip    hash of the newest visibility event
     9: //!   ├─ key_epoch         which content key seals everything at this epoch
    10: //!   └─ grants[]          the authority set, mirrored to the service
    11: //!
    12: //! Revision    immutable, addressed by its own hash, parents named by hash
    13: //! Visibility  immutable, append-only chain, addressed by its own hash
    14: //! ```
    15: //!
    16: //! Addressing immutable objects *by hash* is what makes the graph walkable with
    17: //! no index: a revision names its parents, and the parent's name is its address.
    18: //! A service cannot substitute a different object at a parent's address without
    19: //! producing something whose hash is not the one that pointed there, and it
    20: //! cannot omit one without breaking a link a reader can check.
    21: //!
    22: //! # What a reader can and cannot detect
    23: //!
    24: //! Tampering, reordering, and deletion within the history are detectable, because
    25: //! each is a hash mismatch. **Withholding the tip is not** (§5.2.3): a service can
    26: //! serve an older, internally consistent Head, and no amount of hashing inside
    27: //! that Head reveals it. Detection needs a local checkpoint — which the Shelf
    28: //! keeps — or an independent witness. The API surfaces both rather than implying
    29: //! the chain alone is sufficient.
    30: //!
    31: //! # Lifetime of the parts
    32: //!
    33: //! Revisions and visibility events share the Head's opaque expiry group. Their
    34: //! ciphertext may be retained to the immutable maximum for a pre-expiry
    35: //! extension, but every fetch checks the Head's current effective expiry; a
    36: //! shortened Drop therefore makes all existing children unavailable atomically.
    37: 
    38: use std::collections::{BTreeMap, BTreeSet, VecDeque};
    39: 
    40: use fubix_proto::capability::{Capability, ContentAccess};
    41: use fubix_proto::codec::{Decode, Encode};
    42: use fubix_proto::crypto::{Digest, SymmetricKey};
    43: use fubix_proto::ids::{EventId, GrantId, Locator, ROOT_GRANT_ID, RevisionId};
```

### `load_history` — `crates/fubix-client/src/drop.rs:382`

```text
   370:             session,
   371:             capability,
   372:             persona,
   373:             head,
   374:             head_sealed,
   375:             revisions: BTreeMap::new(),
   376:             visibility: BTreeMap::new(),
   377:             events: Vec::new(),
   378:             child_evidence: BTreeMap::new(),
   379:             transition_locators: BTreeSet::new(),
   380:             options,
   381:         };
   382:         drop.load_history().await?;
   383:         Ok(drop)
   384:     }
   385: 
   386:     /// Re-reads the Head and the history.
   387:     pub async fn refresh(&mut self) -> Result<()> {
   388:         let (head, head_sealed) = fetch_head(self.session, &self.capability).await?;
   389:         if head.absolute_max_expiry != self.head.absolute_max_expiry
   390:             || head.generation < self.head.generation
   391:             || (head.generation == self.head.generation
   392:                 && head_sealed
   393:                     .header
   394:                     .head_manifest
   395:                     .map(|manifest| manifest.commitment())
   396:                     != self
   397:                         .head_sealed
   398:                         .header
   399:                         .head_manifest
   400:                         .map(|manifest| manifest.commitment()))
   401:         {
   402:             return Err(ClientError::Tampered);
   403:         }
   404:         self.head = head;
   405:         self.head_sealed = head_sealed;
   406:         self.revisions.clear();
   407:         self.visibility.clear();
   408:         self.events.clear();
   409:         self.child_evidence.clear();
   410:         self.load_history().await
   411:     }
   412: 
   413:     /// The capability this Drop was opened with.
   414:     pub const fn capability(&self) -> &Capability {
   415:         &self.capability
   416:     }
```

### `authorize_child` — `crates/fubix-store/src/shard.rs:284`

```text
   272:         self.writer
   273:             .send(make(reply))
   274:             .await
   275:             .map_err(|_| StoreError::WriterUnavailable)?;
   276:         wait.await.map_err(|_| StoreError::WriterUnavailable)?
   277:     }
   278: 
   279:     pub(crate) async fn create(&self, command: CreateCommand) -> Result<Outcome> {
   280:         self.submit(|reply| Job::Create(Box::new(command), reply))
   281:             .await
   282:     }
   283: 
   284:     pub(crate) async fn authorize_child(
   285:         &self,
   286:         command: CreateCommand,
   287:     ) -> Result<Option<ChildPermit>> {
   288:         self.submit(|reply| Job::AuthorizeChild(Box::new(command), reply))
   289:             .await
   290:     }
   291: 
   292:     pub(crate) async fn create_authorized_child(
   293:         &self,
   294:         command: CreateCommand,
   295:         permit: ChildPermit,
   296:     ) -> Result<Outcome> {
   297:         self.submit(|reply| Job::CreateAuthorizedChild(Box::new(command), Box::new(permit), reply))
   298:             .await
   299:     }
   300: 
   301:     pub(crate) async fn confirm_child(
   302:         &self,
   303:         anchor: fubix_proto::ids::Locator,
   304:         child: fubix_proto::ids::Locator,
   305:         body: fubix_proto::crypto::Digest,
   306:         now: Timestamp,
   307:     ) -> Result<bool> {
   308:         self.submit(|reply| Job::ConfirmChild {
   309:             anchor,
   310:             child,
   311:             body,
   312:             now,
   313:             reply,
   314:         })
   315:         .await
   316:     }
   317: 
   318:     pub(crate) async fn claim_invitation(
```

### `authorize_child` — `crates/fubix-store/src/store.rs:267`

```text
   255:             if found.is_some() {
   256:                 counters.fetch_hits.fetch_add(1, Ordering::Relaxed);
   257:             }
   258:             Ok(found.map(|(record, payload)| FetchedObject { record, payload }))
   259:         })
   260:         .await
   261:         .map_err(|_| StoreError::WriterUnavailable)?
   262:     }
   263: 
   264:     /// Creates a new object.
   265:     pub async fn create(&self, command: CreateCommand) -> Result<Outcome> {
   266:         if let Some(anchor) = command.control_anchor {
   267:             let Some(permit) = self.shard(anchor).authorize_child(command.clone()).await? else {
   268:                 return Ok(Outcome::Unavailable);
   269:             };
   270:             if let Some(grant) = permit.grant_envelope.as_ref() {
   271:                 let invitation = grant.offer.invitation.invitation_id;
   272:                 let claim_locator = Locator::from_bytes(
   273:                     hash::tagged(
   274:                         fubix_proto::labels::INVITATION_CLAIM,
   275:                         &[invitation.as_bytes()],
   276:                     )
   277:                     .to_bytes(),
   278:                 );
   279:                 let claimed = self
   280:                     .shard(claim_locator)
   281:                     .claim_invitation(
   282:                         invitation,
   283:                         InvitationClaim {
   284:                             anchor,
   285:                             grant: grant.hash(),
   286:                             expires_at: permit
   287:                                 .absolute_max_expiry
   288:                                 .max(grant.offer.invitation.expiry),
   289:                         },
   290:                     )
   291:                     .await?;
   292:                 if !claimed {
   293:                     if !self
   294:                         .shard(anchor)
   295:                         .cancel_child_authorization(permit)
   296:                         .await?
   297:                     {
   298:                         return Err(StoreError::Corrupt {
   299:                             context: "failed Invitation claim reservation cleanup",
   300:                         });
   301:                     }
```

### `HeadRepair` — `crates/fubix-store/src/engine.rs:1381`

```text
  1369:     let (Some(old_manifest), Some(new_manifest)) =
  1370:         (old.header.head_manifest, new.header.head_manifest)
  1371:     else {
  1372:         return false;
  1373:     };
  1374:     let expected_change = match operation {
  1375:         Operation::HeadEdit | Operation::HeadMerge => fubix_proto::objects::HeadChange::Selection,
  1376:         Operation::HeadVisibility => fubix_proto::objects::HeadChange::Visibility,
  1377:         Operation::HeadExpiry => fubix_proto::objects::HeadChange::Expiry,
  1378:         Operation::HeadRotate => fubix_proto::objects::HeadChange::EpochCutover,
  1379:         Operation::HeadDelegate | Operation::HeadRevoke => fubix_proto::objects::HeadChange::Grants,
  1380:         Operation::HeadWitness => fubix_proto::objects::HeadChange::Witness,
  1381:         Operation::HeadRepair => fubix_proto::objects::HeadChange::Repair,
  1382:         _ => return false,
  1383:     };
  1384:     let witness_anchor_valid = if expected_change == fubix_proto::objects::HeadChange::Witness {
  1385:         new_manifest.witness_anchor == Some(old_manifest.commitment())
  1386:     } else {
  1387:         new_manifest.witness_anchor == old_manifest.witness_anchor
  1388:     };
  1389:     let semantic_operation = matches!(
  1390:         operation,
  1391:         Operation::HeadEdit
  1392:             | Operation::HeadMerge
  1393:             | Operation::HeadVisibility
  1394:             | Operation::HeadRotate
  1395:             | Operation::HeadRepair
  1396:     );
  1397:     let certificate_valid = if semantic_operation {
  1398:         certificate.is_some_and(|certificate| {
  1399:             let kind_matches = match operation {
  1400:                 Operation::HeadEdit => matches!(
  1401:                     certificate.kind,
  1402:                     TransitionKind::GenesisRevision
  1403:                         | TransitionKind::Edit
  1404:                         | TransitionKind::BranchAdd
  1405:                 ),
  1406:                 Operation::HeadMerge => certificate.kind == TransitionKind::Merge,
  1407:                 Operation::HeadVisibility => certificate.kind == TransitionKind::Visibility,
  1408:                 Operation::HeadRotate => certificate.kind == TransitionKind::Rotate,
  1409:                 Operation::HeadRepair => certificate.kind == TransitionKind::Repair,
  1410:                 _ => false,
  1411:             };
  1412:             kind_matches
  1413:                 && certificate.validate().is_ok()
  1414:                 && certificate.version == new_manifest.version
  1415:                 && certificate.scope == new_manifest.scope
```

### `HeadTransition` — `crates/fubix-store/src/engine.rs:41`

```text
    29: //!
    30: //! Steps 2 through 6 all produce the single [`Outcome::Unavailable`]. An
    31: //! unauthenticated prober therefore cannot distinguish a locator that never
    32: //! existed from one that expired, was deleted, or that it simply may not touch.
    33: 
    34: use fubix_proto::codec::{self, Decode, Encode, Reader, Writer};
    35: use fubix_proto::crypto::Digest;
    36: use fubix_proto::ids::{GrantId, InvitationId, Locator, ROOT_GRANT_ID, RequestNonce};
    37: use fubix_proto::objects::catalog::EPOCH_SECS;
    38: use fubix_proto::objects::grant::MAX_DELEGATION_DEPTH;
    39: use fubix_proto::objects::{
    40:     AttributionMode, ChildSemantic, Discriminator, Grant, GrantAuthorityPolicy, GrantRecord,
    41:     HeadCiphertexts, HeadTransition, MAX_HISTORY_OBJECTS, ObjectKind, SealedObject, TargetScope,
    42:     TransitionKind,
    43: };
    44: use fubix_proto::rights::Rights;
    45: use fubix_proto::time::{Duration, Lifetime, MAX_LIFETIME, Timestamp};
    46: use fubix_proto::wire::{
    47:     Operation, PurgeManifest, RejectionCode, ServerAuthority, SignedRequest, authority_set_hash,
    48:     body_hash, purge_target_set_hash,
    49: };
    50: use redb::{ReadableTable, ReadableTableMetadata, TableDefinition, WriteTransaction};
    51: 
    52: use crate::command::{
    53:     CasCommand, CreateCommand, IdempotencyBinding, IdempotencyNamespace, PurgeCommand,
    54: };
    55: use crate::error::{Result, StoreError};
    56: use crate::record::{Burial, NonceClaim, NonceRecord, ObjectRecord, Outcome, Tombstone};
    57: 
    58: /// Trusted result of linearizing a child create against its live Head anchor.
    59: #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    60: enum ChildPersistence {
    61:     Pending = 1,
    62:     Persisted = 2,
    63:     Retired = 3,
    64: }
    65: 
    66: impl ChildPersistence {
    67:     const fn from_code(code: u64) -> Option<Self> {
    68:         match code {
    69:             1 => Some(Self::Pending),
    70:             2 => Some(Self::Persisted),
    71:             3 => Some(Self::Retired),
    72:             _ => None,
    73:         }
    74:     }
    75: }
```

### `authorize_child` — `crates/fubix-store/src/engine.rs:1697`

```text
  1685: )]
  1686: pub(crate) fn create(txn: &WriteTransaction, command: &CreateCommand) -> Result<Outcome> {
  1687:     let now = command.now;
  1688:     let context = &command.request.context;
  1689:     let idempotency = command.idempotency(IdempotencyNamespace::Create);
  1690:     match replay(txn, &idempotency, now)? {
  1691:         Replay::Exact(outcome) => return Ok(outcome),
  1692:         Replay::Mismatch => return Ok(Outcome::Unavailable),
  1693:         Replay::Miss => {}
  1694:     }
  1695: 
  1696:     // Immutable Drop children are never self-registering authorities. They use
  1697:     // `authorize_child` on the current Head shard followed by
  1698:     // `create_authorized_child` on their locator shard.
  1699:     if command.control_anchor.is_some()
  1700:         || !matches!(command.kind, ObjectKind::Head | ObjectKind::CatalogSlot)
  1701:     {
  1702:         return remember(txn, &idempotency, now, Outcome::Unavailable);
  1703:     }
  1704: 
  1705:     // A locator that is occupied, or that a tombstone still guards, is refused
  1706:     // with the same answer as one that is simply unavailable.
  1707:     if is_tombstoned(txn, command.locator, now)? || load(txn, command.locator)?.is_some() {
  1708:         return remember(txn, &idempotency, now, Outcome::Unavailable);
  1709:     }
  1710: 
  1711:     // The creator proves possession of the key it is registering by signing the
  1712:     // request with it. There is no prior state to authorize against, so this
  1713:     // self-registration is what binds the object to a keyholder.
  1714:     let sealed = SealedObject::from_canonical(&command.payload).ok();
  1715:     let header_matches = sealed.as_ref().is_some_and(|sealed| {
  1716:         sealed.header.kind == command.kind
  1717:             && sealed.header.key_epoch == context.key_epoch
  1718:             && (!command.kind.is_mutable()
  1719:                 || sealed.header.discriminator == Discriminator::from_generation(1))
  1720:             && (command.kind != ObjectKind::Head
  1721:                 || sealed.header.head_manifest.is_some_and(|manifest| {
  1722:                     HeadCiphertexts::from_canonical(&sealed.ciphertext)
  1723:                         .is_ok_and(|cells| cells.matches_manifest(&manifest))
  1724:                 }))
  1725:     });
  1726:     let signer = authorize(&command.authorities, &command.request, Rights::NONE, now);
  1727:     let well_formed = context.operation == Operation::Create
  1728:         && context.locator == command.locator
  1729:         && context.object_kind == command.kind
  1730:         && context.expected_generation == 0
  1731:         && context.body_hash == body_hash(&command.payload)
```

### `key_epoch` — `crates/fubix-store/src/engine.rs:1424`

```text
  1412:             kind_matches
  1413:                 && certificate.validate().is_ok()
  1414:                 && certificate.version == new_manifest.version
  1415:                 && certificate.scope == new_manifest.scope
  1416:                 && certificate.predecessor_manifest == old_manifest.commitment()
  1417:                 && certificate.predecessor_generation == old_manifest.generation
  1418:                 && certificate.prior_heads == before.selected_heads
  1419:                 && certificate.next_heads == after.selected_heads
  1420:                 && certificate.prior_visibility == before.visibility_tip
  1421:                 && certificate.next_visibility == after.visibility_tip
  1422:                 && certificate.previous == old_manifest.transition
  1423:                 && certificate.grant_id == signer.grant_id
  1424:                 && certificate.key_epoch == new_manifest.key_epoch
  1425:                 && new_manifest
  1426:                     .transition
  1427:                     .is_some_and(|reference| reference.commitment == certificate.commitment())
  1428:         })
  1429:     } else {
  1430:         certificate.is_none() && new_manifest.transition == old_manifest.transition
  1431:     };
  1432:     let next_authorities = authorities.unwrap_or(&record.authorities);
  1433:     if !old_manifest.verify()
  1434:         || !new_manifest.verify()
  1435:         || !before.matches_manifest(&old_manifest)
  1436:         || !after.matches_manifest(&new_manifest)
  1437:         || old.header.version != new.header.version
  1438:         || old.header.kind != new.header.kind
  1439:         || old_manifest.version != old.header.version
  1440:         || new_manifest.version != new.header.version
  1441:         || old_manifest.scope != new_manifest.scope
  1442:         || old_manifest.attribution != new_manifest.attribution
  1443:         || old_manifest.authority_commitment
  1444:             != fubix_proto::wire::canonical_authority_set_hash(&record.authorities)
  1445:         || new_manifest.authority_commitment
  1446:             != fubix_proto::wire::canonical_authority_set_hash(next_authorities)
  1447:         || old_manifest.generation != record.generation
  1448:         || new_manifest.generation != record.generation.saturating_add(1)
  1449:         || new_manifest.previous != Some(old_manifest.commitment())
  1450:         || new_manifest.change != expected_change
  1451:         || !witness_anchor_valid
  1452:         || !certificate_valid
  1453:         || new_manifest.authorizer != signer.grant_id
  1454:         || new_manifest.authorizer_key != signer.public_key
  1455:         || old_manifest.effective_expiry != record.expiry
  1456:         || new_manifest.effective_expiry != requested_expiry.min(record.absolute_max_expiry)
  1457:         || old_manifest.absolute_max_expiry != record.absolute_max_expiry
  1458:         || new_manifest.absolute_max_expiry != record.absolute_max_expiry
```

### `key_epoch` — `crates/fubix-client/src/grants.rs:287`

```text
   275:     reason = "a Grant offer binds eight independent terms"
   276: )]
   277: pub fn make_offer(
   278:     version: Version,
   279:     grant_id: GrantId,
   280:     scope: fubix_proto::ids::DropScope,
   281:     locator_key: &fubix_proto::keys::LocatorKey,
   282:     epoch_keys: &BTreeMap<u32, SymmetricKey>,
   283:     attribution: AttributionMode,
   284:     invitation: &Invitation,
   285:     terms: &OfferTerms,
   286:     available: Rights,
   287:     content_key_epoch: u32,
   288:     grantor_authority: &AuthoritySeed,
   289:     now: Timestamp,
   290: ) -> Result<(GrantOffer, Signature)> {
   291:     make_offer_inner(
   292:         version,
   293:         grant_id,
   294:         scope,
   295:         locator_key,
   296:         epoch_keys,
   297:         attribution,
   298:         invitation,
   299:         terms,
   300:         available,
   301:         content_key_epoch,
   302:         grantor_authority,
   303:         now,
   304:         None,
   305:     )
   306: }
   307: 
   308: /// Assembles a nested Grant offer bound to its fully verified parent Grant.
   309: #[expect(
   310:     clippy::too_many_arguments,
   311:     reason = "a nested Grant binds its complete parent and terms"
   312: )]
   313: pub fn make_suboffer(
   314:     version: Version,
   315:     grant_id: GrantId,
   316:     scope: fubix_proto::ids::DropScope,
   317:     locator_key: &fubix_proto::keys::LocatorKey,
   318:     epoch_keys: &BTreeMap<u32, SymmetricKey>,
   319:     attribution: AttributionMode,
   320:     invitation: &Invitation,
   321:     terms: &OfferTerms,
```

### `key_epoch` — `crates/fubix-store/src/command.rs:244`

```text
   232:     }
   233: 
   234:     fn request(locator: Locator) -> SignedRequest {
   235:         RequestContext {
   236:             protocol_version: PROTOCOL_VERSION,
   237:             operation: Operation::HeadEdit,
   238:             locator,
   239:             expected_generation: 7,
   240:             request_nonce: RequestNonce::from_bytes([9; 16]),
   241:             body_hash: Digest::from_bytes([10; 32]),
   242:             requested_expiry: Timestamp::from_secs(1_800_000_000),
   243:             grant_id: ROOT_GRANT_ID,
   244:             key_epoch: 4,
   245:             authority_set_hash: authority_set_hash(None),
   246:             control_anchor: None,
   247:             expected_manifest: Some(Digest::from_bytes([11; 32])),
   248:             object_kind: ObjectKind::Head,
   249:         }
   250:         .sign(&key(1))
   251:     }
   252: 
   253:     fn authority(byte: u8) -> ServerAuthority {
   254:         ServerAuthority {
   255:             grant_id: GrantId::from_bytes([byte; 16]),
   256:             grant_hash: Digest::from_bytes([byte; 32]),
   257:             envelope: Some(Locator::from_bytes([byte; 32])),
   258:             parent_grant_hash: None,
   259:             depth: 0,
   260:             public_key: key(byte).verifying_key(),
   261:             delegate_persona: Some(key(byte).verifying_key()),
   262:             rights: Rights::EDITOR,
   263:             valid_from: Timestamp::EPOCH,
   264:             valid_until: Timestamp::EPOCH.saturating_add(Duration::from_days(1)),
   265:             revoked: false,
   266:         }
   267:     }
   268: 
   269:     fn assert_request_field_matrix(mut command: CasCommand) {
   270:         let baseline = command.idempotency().request_commitment;
   271:         let original = command.clone();
   272:         macro_rules! changed {
   273:             ($mutation:expr) => {{
   274:                 command = original.clone();
   275:                 $mutation;
   276:                 assert_ne!(command.idempotency().request_commitment, baseline);
   277:             }};
   278:         }
```

### `key_epoch` — `crates/fubix-client/src/session.rs:172`

```text
   160:         let body = fubix_proto::codec::Encode::to_canonical(&payload);
   161:         let control_anchor = control.map(|(anchor, _, _)| anchor);
   162:         let context = RequestContext {
   163:             protocol_version: PROTOCOL_VERSION,
   164:             operation: Operation::Create,
   165:             locator,
   166:             expected_generation: control.map_or(0, |(_, generation, _)| generation),
   167:             request_nonce: RequestNonce::random()?,
   168:             body_hash: body_hash(&body),
   169:             authority_set_hash: authority_set_hash(Some(&authorities)),
   170:             requested_expiry,
   171:             grant_id: grant,
   172:             key_epoch: payload.header.key_epoch,
   173:             control_anchor,
   174:             expected_manifest: control.map(|(_, _, manifest)| manifest),
   175:             object_kind: kind,
   176:         };
   177:         let request = CreateRequest {
   178:             request: context.sign(signer),
   179:             kind,
   180:             payload,
   181:             authorities,
   182:             admission: Admission::None,
   183:             control_anchor,
   184:         };
   185: 
   186:         let response = call(self.transport.as_ref(), endpoint::CREATE, &request).await?;
   187:         let response = match response {
   188:             ResponseKind::Challenge(challenge) => {
   189:                 #[cfg(not(target_family = "wasm"))]
   190:                 let (challenge, solution) =
   191:                     solve_admission(challenge, self.admission_budget).await?;
   192:                 #[cfg(target_family = "wasm")]
   193:                 let (challenge, solution) = solve_admission(challenge, self.admission_budget)?;
   194:                 let retried = CreateRequest {
   195:                     admission: Admission::ProofOfWork {
   196:                         challenge,
   197:                         solution,
   198:                     },
   199:                     ..request
   200:                 };
   201:                 call(self.transport.as_ref(), endpoint::CREATE, &retried).await?
   202:             }
   203:             other => other,
   204:         };
   205:         accepted(response)
   206:     }
```

### `key_epoch` — `crates/fubix-server/tests/service.rs:239`

```text
   227:         .as_ref()
   228:         .map_or(ObjectKind::Head, |sealed| sealed.header.kind);
   229:     RequestContext {
   230:         protocol_version: fubix_proto::suite::PROTOCOL_VERSION,
   231:         operation,
   232:         locator,
   233:         expected_generation: generation,
   234:         request_nonce: RequestNonce::from_bytes([nonce; 16]),
   235:         body_hash: body_hash(body),
   236:         authority_set_hash: fubix_proto::wire::authority_set_hash(authorities),
   237:         requested_expiry: expiry,
   238:         grant_id: grant,
   239:         key_epoch: 0,
   240:         control_anchor: None,
   241:         expected_manifest,
   242:         object_kind,
   243:     }
   244:     .sign(key)
   245: }
   246: 
   247: fn manifest(targets: &[Locator]) -> PurgeManifest {
   248:     PurgeManifest {
   249:         operation_id: RequestNonce::from_bytes([0xF0; 16]),
   250:         target_set_hash: purge_target_set_hash(targets),
   251:         total_targets: u32::try_from(targets.len()).unwrap(),
   252:         batch_count: u32::from(!targets.is_empty()),
   253:     }
   254: }
   255: 
   256: /// The complete object lifecycle over the real endpoints, including the
   257: /// two-round-trip admission handshake.
   258: #[tokio::test]
   259: async fn a_drop_can_be_created_read_updated_and_deleted() {
   260:     let directory = tempfile::tempdir().unwrap();
   261:     let state = state(&directory);
   262:     let key = owner();
   263:     let locator = Locator::from_bytes([5; 32]);
   264:     let expiry = T0.saturating_add(Duration::from_days(30));
   265: 
   266:     // The quota endpoint states the cost before any work is done.
   267:     let (status, quote) = call_raw(
   268:         &state,
   269:         endpoint::QUOTA,
   270:         &fubix_server::api::frame_request(&QuotaRequest::Quote).unwrap(),
   271:     )
   272:     .await;
   273:     assert_eq!(status, StatusCode::OK);
```

### `key_epoch` — `crates/fubix-client/tests/protocol.rs:768`

```text
   756:     .await
   757:     .unwrap();
   758:     let original = owner.head().heads[0];
   759:     owner.edit(&document("two")).await.unwrap();
   760:     owner.hide(original, Audience::Everyone).await.unwrap();
   761:     owner.rotate().await.unwrap();
   762:     owner.edit(&document("three")).await.unwrap();
   763: 
   764:     let mut reader = Drop::open(
   765:         &harness.session,
   766:         owner
   767:             .capability()
   768:             .to_read_only(owner.head().key_epoch)
   769:             .unwrap(),
   770:         PersonaKeys::generate().unwrap(),
   771:     )
   772:     .await
   773:     .unwrap();
   774:     assert!(matches!(
   775:         reader.repair(&document("forged repair")).await,
   776:         Err(ClientError::Unauthorized)
   777:     ));
   778: 
   779:     let repaired = owner.repair(&document("repaired")).await.unwrap();
   780:     assert_eq!(owner.head().heads, [repaired]);
   781:     assert!(owner.head().visibility_tip.is_none());
   782:     assert_eq!(
   783:         owner.head().cutover.as_ref().unwrap().prior_history,
   784:         PriorHistoryPolicy::Quarantined
   785:     );
   786:     assert_eq!(owner.history().len(), 1);
   787:     assert_eq!(owner.document().unwrap(), document("repaired"));
   788: 
   789:     let reopened = Drop::open(
   790:         &harness.session,
   791:         owner.capability().clone(),
   792:         PersonaKeys::generate().unwrap(),
   793:     )
   794:     .await
   795:     .unwrap();
   796:     assert_eq!(reopened.head().heads, [repaired]);
   797:     assert!(reopened.head().visibility_tip.is_none());
   798:     assert_eq!(
   799:         reopened.head().cutover.as_ref().unwrap().prior_history,
   800:         PriorHistoryPolicy::Quarantined
   801:     );
   802:     assert_eq!(reopened.history().len(), 1);
```

### `HeadTransition` — `crates/fubix-proto/src/objects/mod.rs:58`

```text
    46: pub use document::{Document, DocumentError, DocumentFile, DocumentPatch, MediaKind};
    47: pub use grant::{
    48:     Grant, GrantAcceptance, GrantAuthorityPolicy, GrantError, GrantOffer, GrantRecord, Invitation,
    49:     TargetScope, WrappedCapabilities,
    50: };
    51: pub use head::{
    52:     EpochCutover, HeadManifest, HeadState, PriorHistoryPolicy, VisibilityMark, WitnessCheckpoint,
    53: };
    54: pub use revision::{
    55:     AttachmentRef, Attestation, AttributionMode, PayloadKind, Revision, RevisionBody, RevisionError,
    56: };
    57: pub use transition::{
    58:     HeadTransition, MAX_HISTORY_OBJECTS, TransitionError, TransitionKind, TransitionRef,
    59: };
    60: pub use visibility::{
    61:     Audience, VisibilityBody, VisibilityEvent, VisibilityTimeSource, replay as replay_visibility,
    62: };
    63: 
    64: /// The type of an encrypted object.
    65: ///
    66: /// This value is authenticated, so an object cannot be reinterpreted as one of
    67: /// another type even by a party that holds the right key.
    68: #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    69: #[non_exhaustive]
    70: pub enum ObjectKind {
    71:     /// The generation-controlled Head of a Drop.
    72:     Head = 1,
    73:     /// An immutable revision.
    74:     Revision = 2,
    75:     /// An immutable visibility event.
    76:     Visibility = 3,
    77:     /// One slot of the epoch-sharded Shelf catalog.
    78:     CatalogSlot = 4,
    79:     /// An immutable attachment body.
    80:     Attachment = 5,
    81:     /// A Grant offer sealed to an invitation key.
    82:     GrantEnvelope = 6,
    83:     /// An immutable, server-verifiable Head semantic-transition certificate.
    84:     HeadTransition = 7,
    85: }
    86: 
    87: /// The only authoritative logical relation of an encrypted history child.
    88: ///
    89: /// Content ciphertext contains payload and mode-specific attestation only. The
    90: /// server can therefore validate this relation before publication, while AEAD
    91: /// binds the private content to the same public envelope.
    92: #[derive(Debug, Clone, PartialEq, Eq)]
```

### `key_epoch` — `crates/fubix-proto/src/objects/mod.rs:256`

```text
   244:     pub grant_commitment: Digest,
   245:     /// Public authoritative history relation, present exactly for revisions and
   246:     /// visibility events.
   247:     pub semantic: Option<ChildSemantic>,
   248: }
   249: 
   250: impl ChildContext {
   251:     /// Computes the logical node identity selected by a Head transition.
   252:     pub fn semantic_digest(
   253:         &self,
   254:         version: Version,
   255:         kind: ObjectKind,
   256:         key_epoch: u32,
   257:     ) -> Option<Digest> {
   258:         let semantic = self.semantic.as_ref()?;
   259:         if !matches!(
   260:             (kind, semantic),
   261:             (ObjectKind::Revision, ChildSemantic::Revision { .. })
   262:                 | (ObjectKind::Visibility, ChildSemantic::Visibility { .. })
   263:         ) {
   264:             return None;
   265:         }
   266:         let mut writer = Writer::with_capacity(512);
   267:         let mut map = writer.map(8);
   268:         version.encode(map.key(1));
   269:         kind.encode(map.key(2));
   270:         map.key(3).uint(u64::from(key_epoch));
   271:         self.scope.encode(map.key(4));
   272:         self.head_manifest.encode(map.key(5));
   273:         map.key(6).uint(self.head_generation);
   274:         {
   275:             let mut authority = map.key(7).map(2);
   276:             self.grant_id.encode(authority.key(1));
   277:             self.grant_commitment.encode(authority.key(2));
   278:             authority.finish();
   279:         }
   280:         semantic.encode(map.key(8));
   281:         map.finish();
   282:         Some(hash::tagged(
   283:             crate::labels::CHILD_SEMANTIC,
   284:             &[&writer.into_vec()],
   285:         ))
   286:     }
   287: }
   288: 
   289: impl Encode for ChildContext {
   290:     fn encode(&self, writer: &mut Writer) {
```

### `verify_head` — `crates/fubix-proto/src/objects/mod.rs:1024`

```text
  1012:     let commitment = manifest.commitment();
  1013:     cells.bindings.clear();
  1014:     for cell in HEAD_CELL_IDS {
  1015:         cells.bindings.push(aead::seal(
  1016:             &head_binding_key(locator_key, locator, cell),
  1017:             &head_binding_aad(locator, cell, commitment),
  1018:             &[],
  1019:         )?);
  1020:     }
  1021:     Ok(())
  1022: }
  1023: 
  1024: fn verify_head_bindings(
  1025:     cells: &HeadCiphertexts,
  1026:     locator_key: &LocatorKey,
  1027:     locator: Locator,
  1028:     manifest: &HeadManifest,
  1029: ) -> Result<(), ObjectError> {
  1030:     if cells.bindings.len() != HEAD_CELL_IDS.len() {
  1031:         return Err(codec::CodecError::Invalid("Head manifest binding count mismatch").into());
  1032:     }
  1033:     let commitment = manifest.commitment();
  1034:     for (binding, cell) in cells.bindings.iter().zip(HEAD_CELL_IDS) {
  1035:         let plaintext = aead::open(
  1036:             &head_binding_key(locator_key, locator, cell),
  1037:             &head_binding_aad(locator, cell, commitment),
  1038:             binding,
  1039:         )?;
  1040:         if !plaintext.is_empty() {
  1041:             return Err(codec::CodecError::Invalid("Head manifest binding carries data").into());
  1042:         }
  1043:     }
  1044:     Ok(())
  1045: }
  1046: 
  1047: fn seal_head_cell(
  1048:     locator_key: &LocatorKey,
  1049:     locator: Locator,
  1050:     cell: u8,
  1051:     plaintext: &[u8],
  1052:     profile: Profile,
  1053:     floor: usize,
  1054: ) -> Result<Vec<u8>, ObjectError> {
  1055:     let framed = compress::compress(plaintext);
  1056:     let padded = padding::pad_with_floor(profile, &framed, floor.saturating_sub(aead::OVERHEAD))?;
  1057:     Ok(aead::seal(
  1058:         &head_cell_key(locator_key, locator, cell),
```

### `key_epoch` — `crates/fubix-proto/src/objects/head.rs:278`

```text
   266:     /// Tip of the immutable semantic-transition certificate chain.
   267:     pub transition: Option<TransitionRef>,
   268:     /// Canonical commitment shared by the signed manifest and server ACL.
   269:     pub authority_commitment: Digest,
   270:     /// Manifest most recently submitted to every receipt in the witness cell.
   271:     ///
   272:     /// This is carried forward unchanged by ordinary transitions. A witness
   273:     /// transition sets it to that transition's exact predecessor manifest,
   274:     /// avoiding a self-referential receipt while preserving an authenticated
   275:     /// ancestry anchor in every later manifest.
   276:     pub witness_anchor: Option<Digest>,
   277:     /// Clear epoch, cross-checked with both the header and decrypted state.
   278:     pub key_epoch: u32,
   279:     /// Server-enforced effective expiry.
   280:     pub effective_expiry: Timestamp,
   281:     /// Immutable lifetime boundary inherited by all child objects.
   282:     pub absolute_max_expiry: Timestamp,
   283:     /// Grant whose live authority authorized this exact transition.
   284:     pub authorizer: GrantId,
   285:     /// Authorization key, required to match the server's live Grant record.
   286:     pub authorizer_key: VerifyingKey,
   287:     /// Signature over every preceding field.
   288:     pub signature: Signature,
   289: }
   290: 
   291: impl HeadManifest {
   292:     fn encode_unsigned(&self, writer: &mut Writer) {
   293:         let mut map = writer.map(22);
   294:         self.version.encode(map.key(1));
   295:         self.scope.encode(map.key(2));
   296:         map.key(3).uint(self.generation);
   297:         match self.previous {
   298:             None => map.key(4).null(),
   299:             Some(previous) => previous.encode(map.key(4)),
   300:         }
   301:         self.transition_nonce.encode(map.key(5));
   302:         map.key(6).uint(self.change.code());
   303:         self.generation_cell.encode(map.key(7));
   304:         self.immutable.encode(map.key(8));
   305:         self.revision_selection.encode(map.key(9));
   306:         self.visibility.encode(map.key(10));
   307:         self.epoch.encode(map.key(11));
   308:         self.expiry.encode(map.key(12));
   309:         self.grants.encode(map.key(13));
   310:         self.witness.encode(map.key(14));
   311:         match self.witness_anchor {
   312:             None => map.key(15).null(),
```

### `key_epoch` — `crates/fubix-store/tests/invariants.rs:248`

```text
   236:                 .authority_commitment
   237:         },
   238:     );
   239:     sealed.header.head_manifest = Some(cells.sign_manifest(
   240:         fubix_proto::ids::DropScope::from_bytes([0x44; 16]),
   241:         Version::CURRENT,
   242:         fubix_proto::objects::AttributionMode::Audit,
   243:         generation,
   244:         predecessor,
   245:         change,
   246:         RequestNonce::from_bytes([generation.to_be_bytes()[7]; 16]),
   247:         None,
   248:         sealed.header.key_epoch,
   249:         effective_expiry,
   250:         T0.saturating_add(MAX_LIFETIME),
   251:         sealed.header.head_manifest.unwrap().transition,
   252:         authority_commitment,
   253:         authorizer,
   254:         signer,
   255:     ));
   256:     sealed.to_canonical()
   257: }
   258: 
   259: #[expect(
   260:     clippy::needless_pass_by_value,
   261:     reason = "the fixture accepts generated payload temporaries and returns a replacement encoding"
   262: )]
   263: fn contextualize_child(
   264:     body: Vec<u8>,
   265:     anchor: Locator,
   266:     head: &[u8],
   267:     grant_id: GrantId,
   268:     grant_commitment: Digest,
   269: ) -> Vec<u8> {
   270:     let mut child = SealedObject::from_canonical(&body).unwrap();
   271:     let head = SealedObject::from_canonical(head).unwrap();
   272:     let manifest = head.header.head_manifest.unwrap();
   273:     let semantic = (child.header.kind == ObjectKind::Revision).then(|| {
   274:         fubix_proto::objects::ChildSemantic::revision(
   275:             fubix_proto::ids::RevisionId::from_bytes(*child.header.discriminator.as_bytes()),
   276:             &[],
   277:         )
   278:         .unwrap()
   279:     });
   280:     child.header = child
   281:         .header
   282:         .with_child_context(fubix_proto::objects::ChildContext {
```

### `key_epoch` — `crates/fubix-proto/src/objects/grant.rs:370`

```text
   358:     /// How many further levels of delegation this Grant permits.
   359:     pub max_delegation_depth: u8,
   360:     /// Complete signed one-time Invitation this offer answers.
   361:     pub invitation: Invitation,
   362:     /// API authority that signed this offer. It is independent of content
   363:     /// attribution and must equal the currently installed parent authority.
   364:     pub grantor_api_public_key: VerifyingKey,
   365:     /// Grantor-asserted issuance time, checked against the Invitation lifetime.
   366:     pub issued_at: Timestamp,
   367:     /// The parent Grant in the delegation chain, if any.
   368:     pub parent_grant_hash: Option<Digest>,
   369:     /// The content epoch current when the offer was made.
   370:     pub content_key_epoch: u32,
   371:     /// Attribution mode of the target Drop, cross-checked after HPKE opening.
   372:     pub attribution: AttributionMode,
   373:     /// Content material, sealed to the invitation's HPKE key.
   374:     pub wrapped_capabilities: hpke::Sealed,
   375: }
   376: 
   377: impl GrantOffer {
   378:     /// Seals `capabilities` to `invitation` and builds the offer.
   379:     #[allow(clippy::too_many_arguments)]
   380:     pub fn create(
   381:         version: Version,
   382:         grant_id: GrantId,
   383:         target: TargetScope,
   384:         rights: Rights,
   385:         valid_from: Timestamp,
   386:         valid_until: Timestamp,
   387:         max_delegation_depth: u8,
   388:         invitation: &Invitation,
   389:         grantor_api_public_key: VerifyingKey,
   390:         issued_at: Timestamp,
   391:         parent_grant_hash: Option<Digest>,
   392:         content_key_epoch: u32,
   393:         capabilities: &WrappedCapabilities,
   394:     ) -> Result<Self, GrantError> {
   395:         let rights = rights.normalize();
   396:         invitation.verify(issued_at)?;
   397:         if version != invitation.version
   398:             || invitation.expiry > issued_at.saturating_add(MAX_LIFETIME)
   399:             || target != TargetScope::Drop(capabilities.scope)
   400:             || issued_at.is_at_or_after(valid_until)
   401:             || (rights.contains(Rights::READ)
   402:                 && !capabilities.epochs.contains_key(&content_key_epoch))
   403:             || capabilities
   404:                 .epochs
```

### `verify_authorized` — `crates/fubix-proto/src/objects/revision.rs:532`

```text
   520:                 // is a forgery oracle.
   521:                 if bool::from(tag.ct_eq(&expected_tag)) {
   522:                     Ok(())
   523:                 } else {
   524:                     Err(RevisionError::BadSignature)
   525:                 }
   526:             }
   527:             Attestation::None => Ok(()),
   528:         }
   529:     }
   530: 
   531:     /// Verifies attribution against the authenticated Grant state of the Drop.
   532:     pub fn verify_authorized(
   533:         &self,
   534:         expected: AttributionMode,
   535:         epoch_key: Option<&SymmetricKey>,
   536:         scope: DropScope,
   537:         grants: &[super::GrantRecord],
   538:     ) -> Result<(), RevisionError> {
   539:         self.verify(expected, epoch_key)?;
   540:         if self.body.scope != scope || self.body.parent_generation == 0 {
   541:             return Err(RevisionError::WrongHeadContext);
   542:         }
   543:         let grant = grants
   544:             .iter()
   545:             .find(|grant| grant.grant_id == self.body.grant_id)
   546:             .ok_or(RevisionError::UnknownGrant)?;
   547:         let persona_matches =
   548:             expected != AttributionMode::Audit || grant.delegate_persona == Some(self.body.persona);
   549:         if grant.attribution_commitment() != self.body.grant_commitment
   550:             || !persona_matches
   551:             || !grant.rights.contains(crate::rights::Rights::APPEND)
   552:         {
   553:             return Err(RevisionError::GrantAttributionMismatch);
   554:         }
   555:         Ok(())
   556:     }
   557: }
   558: 
   559: fn group_tag(body: &RevisionBody, epoch_key: &SymmetricKey) -> [u8; 32] {
   560:     let key = kdf::derive::<32>(epoch_key, &[labels::REVISION_GROUP_ATTESTATION_KEY]);
   561:     hash::tagged(
   562:         labels::REVISION_GROUP_ATTESTATION_HASH,
   563:         &[key.expose_slice(), &body.to_canonical()],
   564:     )
   565:     .to_bytes()
   566: }
```

### `key_epoch` — `crates/fubix-proto/src/objects/revision.rs:122`

```text
   110: 
   111: /// The signed body of a revision, exactly as §13.1 specifies it.
   112: #[derive(Debug, Clone, PartialEq, Eq)]
   113: pub struct RevisionBody {
   114:     /// Protocol version and algorithm suite.
   115:     pub version: Version,
   116:     /// This revision's identifier, which also derives its address.
   117:     pub revision_id: RevisionId,
   118:     /// Hashes of the parent revisions: none for the first, one for an ordinary
   119:     /// edit, two or more for a merge.
   120:     pub parents: Vec<Digest>,
   121:     /// The content epoch whose key seals this revision.
   122:     pub key_epoch: u32,
   123:     /// The Grant under whose authority this revision was written.
   124:     pub grant_id: GrantId,
   125:     /// Opaque Drop scope, preventing cross-Drop replay of an attributed body.
   126:     pub scope: DropScope,
   127:     /// Stable commitment to the exact Grant/Persona/rights tuple used to write.
   128:     pub grant_commitment: Digest,
   129:     /// Signed Head manifest that was current when this child was authorized.
   130:     pub parent_manifest: Digest,
   131:     /// Generation of that parent Head state.
   132:     pub parent_generation: u64,
   133:     /// The author's per-Drop Persona public key.
   134:     ///
   135:     /// §6.2.8 records why this field must exist: the reviewed prototype stored a
   136:     /// Sigil string and a signature but no key and no authenticated mapping from
   137:     /// Sigil to key, so the signature was structurally unverifiable by the very
   138:     /// audience it was for. Carrying the key makes verification possible from the
   139:     /// read capability alone.
   140:     pub persona: VerifyingKey,
   141:     /// Version of the alias rendering, so a Sigil change is explicit.
   142:     pub alias_version: u16,
   143:     /// The author's own clock.
   144:     ///
   145:     /// Untrusted by construction (`A-08`). It is forgeable by the author, which
   146:     /// is a feature for deniability and a defect for audit; the interface must
   147:     /// label it as client-asserted rather than presenting it as a fact.
   148:     pub client_time: Timestamp,
   149:     /// Whether the payload is a snapshot or a patch.
   150:     pub payload_kind: PayloadKind,
   151:     /// The canonical encoding of a [`super::Document`], or a patch against the parent.
   152:     pub payload: Vec<u8>,
   153:     /// Attachments this revision references.
   154:     pub attachments: Vec<AttachmentRef>,
   155: }
   156: 
```

### `HeadTransition` — `crates/fubix-proto/src/objects/transition.rs:103`

```text
    91:             3 => Some(Self::BranchAdd),
    92:             4 => Some(Self::Merge),
    93:             5 => Some(Self::Rotate),
    94:             6 => Some(Self::Visibility),
    95:             7 => Some(Self::Repair),
    96:             _ => None,
    97:         }
    98:     }
    99: }
   100: 
   101: /// One exact, immutable child-to-Head semantic transition.
   102: #[derive(Debug, Clone, PartialEq, Eq)]
   103: pub struct HeadTransition {
   104:     /// Protocol version and suite.
   105:     pub version: Version,
   106:     /// Opaque Drop scope.
   107:     pub scope: DropScope,
   108:     /// Semantic transition type.
   109:     pub kind: TransitionKind,
   110:     /// Exact predecessor Head manifest.
   111:     pub predecessor_manifest: Digest,
   112:     /// Exact predecessor Head generation.
   113:     pub predecessor_generation: u64,
   114:     /// Selected tips immediately before this transition.
   115:     pub prior_heads: Vec<Digest>,
   116:     /// Selected tips immediately after this transition.
   117:     pub next_heads: Vec<Digest>,
   118:     /// Visibility tip immediately before this transition.
   119:     pub prior_visibility: Option<Digest>,
   120:     /// Visibility tip immediately after this transition.
   121:     pub next_visibility: Option<Digest>,
   122:     /// Exact immutable child type.
   123:     pub child_kind: ObjectKind,
   124:     /// Exact persisted child locator.
   125:     pub child_locator: Locator,
   126:     /// Logical revision/event digest selected by the Head.
   127:     pub child_digest: Digest,
   128:     /// Commitment to the complete canonical sealed child object.
   129:     pub child_ciphertext: Digest,
   130:     /// Exact revision parent set; empty for visibility events.
   131:     pub child_parents: Vec<Digest>,
   132:     /// Exact visibility-event parent; absent for revisions.
   133:     pub visibility_parent: Option<Digest>,
   134:     /// Exact visibility target from the authoritative public child envelope;
   135:     /// absent for revisions.
   136:     pub visibility_target: Option<Digest>,
   137:     /// Head manifest against which the child create permit was issued.
```

### `key_epoch` — `crates/fubix-proto/src/objects/transition.rs:148`

```text
   136:     pub visibility_target: Option<Digest>,
   137:     /// Head manifest against which the child create permit was issued.
   138:     pub child_parent_manifest: Digest,
   139:     /// Head generation against which the child create permit was issued.
   140:     pub child_parent_generation: u64,
   141:     /// Prior semantic certificate, if any.
   142:     pub previous: Option<TransitionRef>,
   143:     /// Grant authorizing both child creation and publication.
   144:     pub grant_id: GrantId,
   145:     /// Stable commitment to that Grant.
   146:     pub grant_commitment: Digest,
   147:     /// Content epoch of the exact child.
   148:     pub key_epoch: u32,
   149:     /// Unique certificate nonce.
   150:     pub nonce: RequestNonce,
   151: }
   152: 
   153: impl HeadTransition {
   154:     /// Content address of this exact certificate.
   155:     pub fn commitment(&self) -> Digest {
   156:         hash::tagged(crate::labels::HEAD_TRANSITION, &[&self.to_canonical()])
   157:     }
   158: 
   159:     /// Validates shape and the complete before/after relation.
   160:     pub fn validate(&self) -> Result<(), TransitionError> {
   161:         let ordered = |values: &[Digest]| values.windows(2).all(|pair| pair[0] < pair[1]);
   162:         if self.predecessor_manifest == Digest::default()
   163:             || self.predecessor_generation == 0
   164:             || self.child_digest == Digest::default()
   165:             || self.child_ciphertext == Digest::default()
   166:             || self.child_parent_manifest == Digest::default()
   167:             || self.child_parent_generation == 0
   168:             || self.grant_commitment == Digest::default()
   169:             || self.prior_heads.len() > MAX_HEADS
   170:             || self.next_heads.len() > MAX_HEADS
   171:             || self.child_parents.len() > MAX_HEADS
   172:             || self.child_parents.contains(&self.child_digest)
   173:             || !ordered(&self.prior_heads)
   174:             || !ordered(&self.next_heads)
   175:             || !ordered(&self.child_parents)
   176:             || (self.kind != TransitionKind::GenesisRevision && self.previous.is_none())
   177:         {
   178:             return Err(TransitionError::Malformed);
   179:         }
   180:         let revision = self.child_kind == ObjectKind::Revision
   181:             && self.visibility_parent.is_none()
   182:             && self.visibility_target.is_none()
```

### `verify_authorized` — `crates/fubix-proto/src/objects/visibility.rs:321`

```text
   309:                 let expected_tag = group_tag(&self.body, key);
   310:                 if bool::from(tag.ct_eq(&expected_tag)) {
   311:                     Ok(())
   312:                 } else {
   313:                     Err(RevisionError::BadSignature)
   314:                 }
   315:             }
   316:             Attestation::None => Ok(()),
   317:         }
   318:     }
   319: 
   320:     /// Verifies attribution against the authenticated Grant state of the Drop.
   321:     pub fn verify_authorized(
   322:         &self,
   323:         expected: AttributionMode,
   324:         epoch_key: Option<&SymmetricKey>,
   325:         scope: DropScope,
   326:         grants: &[super::GrantRecord],
   327:     ) -> Result<(), RevisionError> {
   328:         self.verify(expected, epoch_key)?;
   329:         if self.body.scope != scope || self.body.parent_generation == 0 {
   330:             return Err(RevisionError::WrongHeadContext);
   331:         }
   332:         let grant = grants
   333:             .iter()
   334:             .find(|grant| grant.grant_id == self.body.grant_id)
   335:             .ok_or(RevisionError::UnknownGrant)?;
   336:         let persona_matches =
   337:             expected != AttributionMode::Audit || grant.delegate_persona == Some(self.body.actor);
   338:         if grant.attribution_commitment() != self.body.grant_commitment
   339:             || !persona_matches
   340:             || !grant.rights.contains(crate::rights::Rights::HIDE)
   341:         {
   342:             return Err(RevisionError::GrantAttributionMismatch);
   343:         }
   344:         Ok(())
   345:     }
   346: }
   347: 
   348: fn group_tag(body: &VisibilityBody, epoch_key: &SymmetricKey) -> [u8; 32] {
   349:     let key = kdf::derive::<32>(epoch_key, &[labels::VISIBILITY_GROUP_ATTESTATION_KEY]);
   350:     hash::tagged(
   351:         labels::VISIBILITY_GROUP_ATTESTATION_HASH,
   352:         &[key.expose_slice(), &body.to_canonical()],
   353:     )
   354:     .to_bytes()
   355: }
```

### `key_epoch` — `crates/fubix-proto/src/objects/visibility.rs:138`

```text
   126:     pub target: Digest,
   127:     /// `true` hides, `false` restores.
   128:     pub hidden: bool,
   129:     /// Who the change applies to.
   130:     pub audience: Audience,
   131:     /// The acting Persona.
   132:     pub actor: crate::crypto::VerifyingKey,
   133:     /// The Grant under whose authority the change was made.
   134:     pub grant_id: GrantId,
   135:     /// Opaque Drop scope, preventing cross-Drop event replay.
   136:     pub scope: DropScope,
   137:     /// Epoch whose key seals and, in group mode, authenticates this event.
   138:     pub key_epoch: u32,
   139:     /// Stable commitment to the exact Grant/Persona/rights tuple used.
   140:     pub grant_commitment: Digest,
   141:     /// Signed Head manifest current when this event child was authorized.
   142:     pub parent_manifest: Digest,
   143:     /// Generation of that parent Head.
   144:     pub parent_generation: u64,
   145:     /// The actor's own clock. Client-asserted, like every other client time.
   146:     pub client_time: Timestamp,
   147:     /// Explicit provenance for `client_time`.
   148:     pub time_source: VisibilityTimeSource,
   149:     /// The previous event in the chain, or `None` for the first.
   150:     pub parent: Option<Digest>,
   151: }
   152: 
   153: impl Encode for VisibilityBody {
   154:     fn encode(&self, writer: &mut Writer) {
   155:         let mut map = writer.map(15);
   156:         self.version.encode(map.key(1));
   157:         self.event_id.encode(map.key(2));
   158:         self.target.encode(map.key(3));
   159:         map.key(4).bool(self.hidden);
   160:         map.key(5).uint(self.audience.code());
   161:         self.actor.encode(map.key(6));
   162:         self.grant_id.encode(map.key(7));
   163:         self.scope.encode(map.key(8));
   164:         map.key(9).uint(u64::from(self.key_epoch));
   165:         self.grant_commitment.encode(map.key(10));
   166:         self.parent_manifest.encode(map.key(11));
   167:         map.key(12).uint(self.parent_generation);
   168:         self.client_time.encode(map.key(13));
   169:         self.time_source.encode(map.key(14));
   170:         match &self.parent {
   171:             None => map.key(15).null(),
   172:             Some(parent) => parent.encode(map.key(15)),
```

### `key_epoch` — `crates/fubix-web/src/engine.rs:375`

```text
   363:         }
   364:         json.end_object();
   365:         json.finish()
   366:     }
   367: 
   368:     fn render_drop(&self, json: &mut Json, snapshot: &DropSnapshot) {
   369:         json.object()
   370:             .field("link", &snapshot.capability.to_link(&self.origin))
   371:             .field(
   372:                 "readLink",
   373:                 &snapshot
   374:                     .capability
   375:                     .to_read_only(snapshot.head.key_epoch)
   376:                     .map_or_else(
   377:                         |_| String::new(),
   378:                         |capability| capability.to_link(&self.origin),
   379:                     ),
   380:             )
   381:             .field("scope", &snapshot.capability.scope.to_base32())
   382:             .field("tier", snapshot.capability.tier().name())
   383:             .field("rights", &snapshot.capability.rights.to_string())
   384:             .field_number("generation", snapshot.head.generation)
   385:             .field_number("expiry", snapshot.head.expiry.as_secs())
   386:             .field_number("maximumExpiry", snapshot.head.absolute_max_expiry.as_secs())
   387:             .field_bool("forked", snapshot.head.heads.len() > 1)
   388:             .field("attribution", &snapshot.head.attribution.to_string());
   389: 
   390:         json.key("files").array();
   391:         if let Some(document) = &snapshot.document {
   392:             for file in &document.files {
   393:                 json.object()
   394:                     .field("name", &file.name)
   395:                     .field("kind", &file.kind.to_string())
   396:                     .field_bool("renderable", file.kind.is_renderable())
   397:                     .field_number("bytes", file.len() as u64)
   398:                     .field_number("lines", file.line_count() as u64)
   399:                     .field_option("text", file.as_text())
   400:                     .end_object();
   401:             }
   402:         }
   403:         json.end_array();
   404:         json.field_option(
   405:             "title",
   406:             snapshot.document.as_ref().and_then(|d| d.title.as_deref()),
   407:         );
   408: 
   409:         json.key("revisions").array();
```

