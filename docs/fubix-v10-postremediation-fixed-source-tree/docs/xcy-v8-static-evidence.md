# Fubix v8 Static Source and Verification Evidence Annex

**Archive:** `xcy.zip`  
**Archive SHA-256:** `8bfddd7bcf52a743bc9137b976465c74c972160a722be0fd3b090b5e9a4405db`  
**Archive bytes:** `3753310`  
**Archive entries:** `755`  
**Duplicate names:** `0`  
**Unsafe paths:** `0`  
**Symlinks:** `0`  
**CRC failure:** `None`

## Environment and independently completed checks

- Rust/Cargo: unavailable.
- TLC: unavailable.
- ProVerif: unavailable.
- Tamarin: unavailable.
- `wasm-tools`: unavailable.
- Node.js: available; all JavaScript syntax checks passed.
- Python: available; 24 Python files byte-compiled without failure.
- Bash: available; all shell syntax checks passed.
- Supplied release-verification regression suite: 6 tests passed.
- Supplied finite v8 model: reproduced its committed output exactly.
- Static Rust test attributes: `483`.

## Repository state

```text
HEAD: bbf81a10e1c752717d5395e0b9c546e23adffbd2
latest commit: bbf81a1 feat: implement protocol v6
dirty/untracked paths: 114
```

The archive therefore contains protocol-v8 code as a dirty working tree over a protocol-v6 commit rather than as one immutable v8 revision.

## Checked WebAssembly

```text
path: web/fubix_web.wasm
bytes: 1208956
SHA-256: 99a5a14b5db09b1c309016233e11cc6500049f40681263e5b3df5732e77c5f63
magic: 00 61 73 6d
version: 1
sole import observed: fubix::host_random
exports observed: 33
```

## HeadAuthorization stores only predecessor authorities

**Source:** `crates/fubix-proto/src/objects/authorization.rs:343–455`

```text
343 | /// Complete signed proof for one Head transition.
344 | #[derive(Debug, Clone, PartialEq, Eq)]
345 | pub struct HeadAuthorization {
346 |     /// Stable intent referenced by the successor Head.
347 |     pub intent: AuthorizationIntent,
348 |     /// Exact signed predecessor manifest.
349 |     pub predecessor: HeadManifest,
350 |     /// Exact signed successor manifest.
351 |     pub successor: HeadManifest,
352 |     /// Complete policy in force at the predecessor.
353 |     pub predecessor_authorities: Vec<ServerAuthority>,
354 |     /// Operation-authorized signature over the complete proof.
355 |     pub signature: Signature,
356 | }
357 | 
358 | impl HeadAuthorization {
359 |     fn unsigned_bytes(&self) -> Vec<u8> {
360 |         let mut writer = Writer::with_capacity(4096);
361 |         let mut map = writer.map(4);
362 |         self.intent.encode(map.key(1));
363 |         self.predecessor.encode(map.key(2));
364 |         self.successor.encode(map.key(3));
365 |         let mut authorities = map.key(4).array(self.predecessor_authorities.len());
366 |         for authority in &self.predecessor_authorities {
367 |             authority.encode(authorities.item());
368 |         }
369 |         authorities.finish();
370 |         map.finish();
371 |         writer.into_vec()
372 |     }
373 | 
374 |     /// Completes and signs an authorization intent after sealing the successor.
375 |     pub fn sign(
376 |         intent: AuthorizationIntent,
377 |         predecessor: HeadManifest,
378 |         successor: HeadManifest,
379 |         predecessor_authorities: Vec<ServerAuthority>,
380 |         signer: &SigningKey,
381 |     ) -> Self {
382 |         let mut proof = Self {
383 |             intent,
384 |             predecessor,
385 |             successor,
386 |             predecessor_authorities,
387 |             signature: Signature::from_bytes([0; 64]),
388 |         };
389 |         proof.signature = signer.sign(
390 |             labels::HEAD_AUTHORIZATION_SIGNATURE,
391 |             &proof.unsigned_bytes(),
392 |         );
393 |         proof
394 |     }
395 | 
396 |     /// Verifies signatures, exact manifests, operation, policy, validity,
397 |     /// revocation, scope, ancestry, epoch, and selection-lineage monotonicity.
398 |     pub fn verify(&self, expected: AuthorizationRef) -> bool {
399 |         if self.intent.commitment() != expected.commitment
400 |             || !self.predecessor.verify()
401 |             || !self.successor.verify()
402 |             || self.predecessor.scope != self.intent.scope
403 |             || self.successor.scope != self.intent.scope
404 |             || self.predecessor.version != self.intent.version
405 |             || self.successor.version != self.intent.version
406 |             || self.predecessor.commitment() != self.intent.predecessor_manifest
407 |             || self.predecessor.generation != self.intent.predecessor_generation
408 |             || self.successor.generation != self.intent.successor_generation
409 |             || self.successor.previous != Some(self.predecessor.commitment())
410 |             || self.successor.change != self.intent.operation.head_change()
411 |             || self.successor.authorizer != self.intent.authorizer
412 |             || self.successor.authorizer_key != self.intent.authorizer_key
413 |             || self.predecessor.authority_commitment != self.intent.predecessor_policy
414 |             || self.successor.authority_commitment != self.intent.successor_policy
415 |             || canonical_authority_set_hash(&self.predecessor_authorities)
416 |                 != self.intent.predecessor_policy
417 |             || self.predecessor.authorization != self.intent.previous
418 |             || self.successor.authorization != Some(expected)
419 |             || self.predecessor.key_epoch != self.intent.predecessor_key_epoch
420 |             || self.successor.key_epoch != self.intent.successor_key_epoch
421 |             || self.predecessor.selection_lineage != self.intent.predecessor_lineage
422 |             || self.successor.selection_lineage != self.intent.successor_lineage
423 |             || self.predecessor.policy_epoch != self.intent.predecessor_policy_epoch
424 |             || self.successor.policy_epoch != self.intent.successor_policy_epoch
425 |             || self.predecessor.revocation_epoch != self.intent.predecessor_revocation_epoch
426 |             || self.successor.revocation_epoch != self.intent.successor_revocation_epoch
427 |             || self.intent.required_right != self.intent.operation.required_right().normalize()
428 |             || self.intent.operation.is_semantic() != self.intent.semantic_transition.is_some()
429 |             || (self.intent.operation.is_semantic()
430 |                 && self.successor.transition != self.intent.semantic_transition)
431 |             || (!self.intent.operation.is_semantic()
432 |                 && self.successor.transition != self.predecessor.transition)
433 |             || !manifest_delta_valid(&self.predecessor, &self.successor, self.intent.operation)
434 |             || !monotonic_epochs_valid(&self.intent)
435 |             || !authority_valid(
436 |                 &self.predecessor_authorities,
437 |                 self.intent.authorizer,
438 |                 self.intent.authorizer_key,
439 |                 self.intent.required_right,
440 |                 self.intent.authorized_at,
441 |             )
442 |             || self
443 |                 .intent
444 |                 .authorizer_key
445 |                 .verify(
446 |                     labels::HEAD_AUTHORIZATION_SIGNATURE,
447 |                     &self.unsigned_bytes(),
448 |                     &self.signature,
449 |                 )
450 |                 .is_err()
451 |         {
452 |             return false;
453 |         }
454 |         true
455 |     }
```

## Delegate/Revoke manifest delta checks

**Source:** `crates/fubix-proto/src/objects/authorization.rs:462–589`

```text
462 | fn manifest_delta_valid(
463 |     before: &HeadManifest,
464 |     after: &HeadManifest,
465 |     operation: AuthorizedOperation,
466 | ) -> bool {
467 |     let common = before.version == after.version
468 |         && before.scope == after.scope
469 |         && before.attribution == after.attribution
470 |         && before.immutable == after.immutable
471 |         && before.absolute_max_expiry == after.absolute_max_expiry;
472 |     if !common || before.generation_cell == after.generation_cell {
473 |         return false;
474 |     }
475 |     let selection_same = before.revision_selection == after.revision_selection;
476 |     let visibility_same = before.visibility == after.visibility;
477 |     let epoch_same = before.epoch == after.epoch && before.key_epoch == after.key_epoch;
478 |     let expiry_same =
479 |         before.expiry == after.expiry && before.effective_expiry == after.effective_expiry;
480 |     let grants_same =
481 |         before.grants == after.grants && before.authority_commitment == after.authority_commitment;
482 |     let witness_same =
483 |         before.witness == after.witness && before.witness_anchor == after.witness_anchor;
484 |     let lineage_same = before.selection_lineage == after.selection_lineage;
485 |     let policy_same = before.policy_epoch == after.policy_epoch;
486 |     let revocation_same = before.revocation_epoch == after.revocation_epoch;
487 |     match operation {
488 |         AuthorizedOperation::Edit | AuthorizedOperation::Merge => {
489 |             !selection_same
490 |                 && visibility_same
491 |                 && epoch_same
492 |                 && expiry_same
493 |                 && grants_same
494 |                 && witness_same
495 |                 && lineage_same
496 |                 && policy_same
497 |                 && revocation_same
498 |         }
499 |         AuthorizedOperation::Visibility => {
500 |             selection_same
501 |                 && !visibility_same
502 |                 && epoch_same
503 |                 && expiry_same
504 |                 && grants_same
505 |                 && witness_same
506 |                 && lineage_same
507 |                 && policy_same
508 |                 && revocation_same
509 |         }
510 |         AuthorizedOperation::Expiry => {
511 |             selection_same
512 |                 && visibility_same
513 |                 && epoch_same
514 |                 && !expiry_same
515 |                 && grants_same
516 |                 && witness_same
517 |                 && policy_same
518 |                 && revocation_same
519 |                 && lineage_same
520 |         }
521 |         AuthorizedOperation::Rotate => {
522 |             !selection_same
523 |                 && visibility_same
524 |                 && !epoch_same
525 |                 && expiry_same
526 |                 && grants_same
527 |                 && witness_same
528 |                 && !lineage_same
529 |                 && policy_same
530 |                 && revocation_same
531 |         }
532 |         AuthorizedOperation::Delegate => {
533 |             selection_same
534 |                 && visibility_same
535 |                 && epoch_same
536 |                 && expiry_same
537 |                 && !grants_same
538 |                 && witness_same
539 |                 && lineage_same
540 |                 && after.policy_epoch == before.policy_epoch.saturating_add(1)
541 |                 && revocation_same
542 |         }
543 |         AuthorizedOperation::Revoke => {
544 |             selection_same
545 |                 && visibility_same
546 |                 && epoch_same
547 |                 && expiry_same
548 |                 && !grants_same
549 |                 && witness_same
550 |                 && lineage_same
551 |                 && after.policy_epoch == before.policy_epoch.saturating_add(1)
552 |                 && after.revocation_epoch == before.revocation_epoch.saturating_add(1)
553 |         }
554 |         AuthorizedOperation::Witness => {
555 |             selection_same
556 |                 && visibility_same
557 |                 && epoch_same
558 |                 && expiry_same
559 |                 && grants_same
560 |                 && !witness_same
561 |                 && lineage_same
562 |                 && policy_same
563 |                 && revocation_same
564 |         }
565 |         AuthorizedOperation::Repair => {
566 |             !selection_same
567 |                 && !visibility_same
568 |                 && !epoch_same
569 |                 && expiry_same
570 |                 && grants_same
571 |                 && witness_same
572 |                 && !lineage_same
573 |                 && policy_same
574 |                 && revocation_same
575 |         }
576 |         AuthorizedOperation::HistoricalImport => {
577 |             !selection_same
578 |                 && !visibility_same
579 |                 && !epoch_same
580 |                 && expiry_same
581 |                 && grants_same
582 |                 && witness_same
583 |                 && lineage_same
584 |                 && before.key_epoch == after.key_epoch
585 |                 && policy_same
586 |                 && revocation_same
587 |         }
588 |     }
589 | }
```

## Historical root and ancestry check

**Source:** `crates/fubix-proto/src/objects/authorization.rs:627–726`

```text
627 | fn monotonic_epochs_valid(intent: &AuthorizationIntent) -> bool {
628 |     let policy_same = intent.successor_policy_epoch == intent.predecessor_policy_epoch;
629 |     let revocation_same = intent.successor_revocation_epoch == intent.predecessor_revocation_epoch;
630 |     match intent.operation {
631 |         AuthorizedOperation::Rotate => {
632 |             intent.successor_key_epoch == intent.predecessor_key_epoch.saturating_add(1)
633 |                 && intent.successor_lineage == intent.predecessor_lineage.saturating_add(1)
634 |                 && policy_same
635 |                 && revocation_same
636 |         }
637 |         AuthorizedOperation::Repair => {
638 |             intent.successor_key_epoch == intent.predecessor_key_epoch
639 |                 && intent.successor_lineage == intent.predecessor_lineage.saturating_add(1)
640 |                 && policy_same
641 |                 && revocation_same
642 |         }
643 |         AuthorizedOperation::Delegate => {
644 |             intent.successor_key_epoch == intent.predecessor_key_epoch
645 |                 && intent.successor_lineage == intent.predecessor_lineage
646 |                 && intent.successor_policy_epoch
647 |                     == intent.predecessor_policy_epoch.saturating_add(1)
648 |                 && revocation_same
649 |         }
650 |         AuthorizedOperation::Revoke => {
651 |             intent.successor_key_epoch == intent.predecessor_key_epoch
652 |                 && intent.successor_lineage == intent.predecessor_lineage
653 |                 && intent.successor_policy_epoch
654 |                     == intent.predecessor_policy_epoch.saturating_add(1)
655 |                 && intent.successor_revocation_epoch
656 |                     == intent.predecessor_revocation_epoch.saturating_add(1)
657 |         }
658 |         _ => {
659 |             intent.successor_key_epoch == intent.predecessor_key_epoch
660 |                 && intent.successor_lineage == intent.predecessor_lineage
661 |                 && policy_same
662 |                 && revocation_same
663 |         }
664 |     }
665 | }
666 | 
667 | fn authority_valid(
668 |     authorities: &[ServerAuthority],
669 |     grant: GrantId,
670 |     key: VerifyingKey,
671 |     required: Rights,
672 |     at: Timestamp,
673 | ) -> bool {
674 |     if authorities.is_empty()
675 |         || authorities
676 |             .windows(2)
677 |             .any(|pair| pair[0].grant_id >= pair[1].grant_id)
678 |     {
679 |         return false;
680 |     }
681 |     let Some(authority) = authorities
682 |         .iter()
683 |         .find(|candidate| candidate.grant_id == grant && candidate.public_key == key)
684 |     else {
685 |         return false;
686 |     };
687 |     if !authority.permits(required, at) {
688 |         return false;
689 |     }
690 |     if grant == ROOT_GRANT_ID {
691 |         return authority.parent_grant_hash.is_none();
692 |     }
693 |     let Some(root) = authorities
694 |         .iter()
695 |         .find(|candidate| candidate.grant_id == ROOT_GRANT_ID)
696 |     else {
697 |         return false;
698 |     };
699 |     let mut child = authority;
700 |     for _ in 0..authorities.len() {
701 |         let parent = match child.parent_grant_hash {
702 |             None => root,
703 |             Some(commitment) => {
704 |                 let Some(parent) = authorities
705 |                     .iter()
706 |                     .find(|candidate| candidate.grant_hash == commitment)
707 |                 else {
708 |                     return false;
709 |                 };
710 |                 parent
711 |             }
712 |         };
713 |         if !parent.permits(Rights::DELEGATE, at)
714 |             || !parent.rights.attenuates_to(child.rights)
715 |             || child.valid_from < parent.valid_from
716 |             || child.valid_until > parent.valid_until
717 |         {
718 |             return false;
719 |         }
720 |         if parent.grant_id == ROOT_GRANT_ID {
721 |             return true;
722 |         }
723 |         child = parent;
724 |     }
725 |     false
726 | }
```

## Honest-store full policy well-formedness

**Source:** `crates/fubix-store/src/engine.rs:1254–1329`

```text
1254 | fn authorities_well_formed(
1255 |     authorities: &[ServerAuthority],
1256 |     attribution: Option<AttributionMode>,
1257 | ) -> bool {
1258 |     let Some(root) = authorities
1259 |         .iter()
1260 |         .find(|authority| authority.grant_id == ROOT_GRANT_ID)
1261 |     else {
1262 |         return false;
1263 |     };
1264 |     if root.grant_hash != fubix_proto::crypto::Digest::default()
1265 |         || root.envelope.is_some()
1266 |         || root.parent_grant_hash.is_some()
1267 |         || root.depth != MAX_DELEGATION_DEPTH
1268 |         || authorities.len() > fubix_proto::objects::grant::MAX_GRANTS
1269 |         || attribution.is_some()
1270 |             && (root.rights != Rights::CONTROLLER
1271 |                 || root.valid_from != Timestamp::EPOCH
1272 |                 || root.revoked)
1273 |         || authorities
1274 |             .windows(2)
1275 |             .any(|pair| pair[0].grant_id >= pair[1].grant_id)
1276 |         || authorities.iter().any(|authority| {
1277 |             authority.valid_from >= authority.valid_until
1278 |                 || authority.depth > MAX_DELEGATION_DEPTH
1279 |                 || match attribution {
1280 |                     Some(AttributionMode::Audit) | None => authority.delegate_persona.is_none(),
1281 |                     Some(_) => authority.delegate_persona.is_some(),
1282 |                 }
1283 |                 || (authority.grant_id != ROOT_GRANT_ID
1284 |                     && (authority.grant_hash == fubix_proto::crypto::Digest::default()
1285 |                         || authority.envelope.is_none()
1286 |                         || authority.parent_grant_hash
1287 |                             == Some(fubix_proto::crypto::Digest::default())))
1288 |         })
1289 |     {
1290 |         return false;
1291 |     }
1292 |     for (index, authority) in authorities.iter().enumerate() {
1293 |         if authority.grant_id == ROOT_GRANT_ID {
1294 |             continue;
1295 |         }
1296 |         if authorities[..index]
1297 |             .iter()
1298 |             .any(|candidate| candidate.grant_hash == authority.grant_hash)
1299 |         {
1300 |             return false;
1301 |         }
1302 |         let parent = match authority.parent_grant_hash {
1303 |             None => root,
1304 |             Some(parent_hash) => {
1305 |                 let Some(parent) = authorities
1306 |                     .iter()
1307 |                     .find(|candidate| candidate.grant_hash == parent_hash)
1308 |                 else {
1309 |                     return false;
1310 |                 };
1311 |                 parent
1312 |             }
1313 |         };
1314 |         let depth_ok = if parent.grant_id == ROOT_GRANT_ID {
1315 |             authority.depth <= parent.depth
1316 |         } else {
1317 |             authority.depth < parent.depth
1318 |         };
1319 |         if !parent.rights.contains(Rights::DELEGATE)
1320 |             || !parent.rights.attenuates_to(authority.rights)
1321 |             || authority.valid_from < parent.valid_from
1322 |             || authority.valid_until > parent.valid_until
1323 |             || !depth_ok
1324 |         {
1325 |             return false;
1326 |         }
1327 |     }
1328 |     true
1329 | }
```

## Honest-store exact Delegate transition

**Source:** `crates/fubix-store/src/engine.rs:1331–1361`

```text
1331 | fn delegated_authorities(
1332 |     old: &[ServerAuthority],
1333 |     new: &[ServerAuthority],
1334 |     delegator: &ServerAuthority,
1335 |     attribution: AttributionMode,
1336 | ) -> bool {
1337 |     if new.len() != old.len().saturating_add(1)
1338 |         || !authorities_well_formed(new, Some(attribution))
1339 |         || !old.iter().all(|authority| new.contains(authority))
1340 |     {
1341 |         return false;
1342 |     }
1343 |     let Some(child) = new.iter().find(|candidate| {
1344 |         !old.iter()
1345 |             .any(|authority| authority.grant_id == candidate.grant_id)
1346 |     }) else {
1347 |         return false;
1348 |     };
1349 |     let expected_parent = (delegator.grant_id != ROOT_GRANT_ID).then_some(delegator.grant_hash);
1350 |     let depth_ok = if delegator.grant_id == ROOT_GRANT_ID {
1351 |         child.depth <= delegator.depth
1352 |     } else {
1353 |         child.depth < delegator.depth
1354 |     };
1355 |     !child.revoked
1356 |         && child.parent_grant_hash == expected_parent
1357 |         && delegator.rights.attenuates_to(child.rights)
1358 |         && child.valid_from >= delegator.valid_from
1359 |         && child.valid_until <= delegator.valid_until
1360 |         && depth_ok
1361 | }
```

## Honest-store exact Revoke transition

**Source:** `crates/fubix-store/src/engine.rs:1390–1428`

```text
1390 | fn revoked_authorities(
1391 |     old: &[ServerAuthority],
1392 |     new: &[ServerAuthority],
1393 |     revoker: &ServerAuthority,
1394 |     attribution: AttributionMode,
1395 | ) -> bool {
1396 |     if old.len() != new.len() {
1397 |         return false;
1398 |     }
1399 |     let mut changed: Option<&ServerAuthority> = None;
1400 |     for before in old {
1401 |         let Some(after) = new
1402 |             .iter()
1403 |             .find(|candidate| candidate.grant_id == before.grant_id)
1404 |         else {
1405 |             return false;
1406 |         };
1407 |         if before.grant_hash != after.grant_hash
1408 |             || before.envelope != after.envelope
1409 |             || before.parent_grant_hash != after.parent_grant_hash
1410 |             || before.depth != after.depth
1411 |             || before.public_key != after.public_key
1412 |             || before.delegate_persona != after.delegate_persona
1413 |             || before.rights != after.rights
1414 |             || before.valid_from != after.valid_from
1415 |             || before.valid_until != after.valid_until
1416 |             || (before.revoked && !after.revoked)
1417 |         {
1418 |             return false;
1419 |         }
1420 |         if !before.revoked && after.revoked && changed.replace(before).is_some() {
1421 |             return false;
1422 |         }
1423 |     }
1424 |     changed.is_some_and(|target| {
1425 |         authorities_well_formed(new, Some(attribution))
1426 |             && target.grant_id != revoker.grant_id
1427 |             && is_descendant_of(old, target, revoker)
1428 |     })
```

## Honest-store operation-specific policy use

**Source:** `crates/fubix-store/src/engine.rs:1680–1712`

```text
1680 |         Operation::HeadDelegate => {
1681 |             selection_same
1682 |                 && visibility_same
1683 |                 && witness_same
1684 |                 && epoch_same
1685 |                 && lineage_same
1686 |                 && policy_advanced
1687 |                 && revocation_same
1688 |                 && expiry_same
1689 |                 && !grants_same
1690 |                 && authorities.is_some_and(|next| {
1691 |                     delegated_authorities(
1692 |                         &record.authorities,
1693 |                         next,
1694 |                         signer,
1695 |                         new_manifest.attribution,
1696 |                     )
1697 |                 })
1698 |         }
1699 |         Operation::HeadRevoke => {
1700 |             selection_same
1701 |                 && visibility_same
1702 |                 && witness_same
1703 |                 && epoch_same
1704 |                 && lineage_same
1705 |                 && policy_advanced
1706 |                 && revocation_advanced
1707 |                 && expiry_same
1708 |                 && !grants_same
1709 |                 && authorities.is_some_and(|next| {
1710 |                     revoked_authorities(&record.authorities, next, signer, new_manifest.attribution)
1711 |                 })
1712 |         }
```

## Clean authorization-chain replay

**Source:** `crates/fubix-client/src/drop.rs:2358–2423`

```text
2358 |     /// Replays every operation-authorization proof back to the capability-pinned
2359 |     /// genesis authority.
2360 |     /// This is independent of the semantic child walk so a fabricated repair,
2361 |     /// revocation, expiry change, or policy transition cannot hide below a later
2362 |     /// legitimately signed edit.
2363 |     async fn verify_authorization_chain(&mut self) -> Result<()> {
2364 |         let mut successor = self
2365 |             .head_sealed
2366 |             .header
2367 |             .head_manifest
2368 |             .ok_or(ClientError::Tampered)?;
2369 |         if successor.generation == 1 {
2370 |             return if self.pinned_genesis(&successor) {
2371 |                 Ok(())
2372 |             } else {
2373 |                 Err(ClientError::Tampered)
2374 |             };
2375 |         }
2376 |         let locator_key = self.locator_key()?;
2377 |         let mut seen = BTreeSet::new();
2378 |         let mut latest_authorization_time = self.session.now();
2379 |         loop {
2380 |             let reference = successor.authorization.ok_or(ClientError::Tampered)?;
2381 |             if !seen.insert(reference.commitment) || seen.len() > MAX_TRAVERSAL {
2382 |                 return Err(ClientError::Tampered);
2383 |             }
2384 |             let stored = self
2385 |                 .session
2386 |                 .fetch(reference.locator)
2387 |                 .await?
2388 |                 .ok_or(ClientError::IncompleteHistory)?;
2389 |             let authorization = fubix_proto::objects::open_authorization(
2390 |                 &stored.payload,
2391 |                 reference.locator,
2392 |                 &locator_key,
2393 |                 reference,
2394 |                 self.capability.scope,
2395 |             )?;
2396 |             if authorization.successor != successor {
2397 |                 return Err(ClientError::Tampered);
2398 |             }
2399 |             if authorization.intent.authorized_at > latest_authorization_time {
2400 |                 return Err(ClientError::Tampered);
2401 |             }
2402 |             latest_authorization_time = authorization.intent.authorized_at;
2403 |             self.authorization_locators.insert(reference.locator);
2404 |             successor = authorization.predecessor;
2405 |             if successor.generation == 1 {
2406 |                 return if self.pinned_genesis(&successor) {
2407 |                     Ok(())
2408 |                 } else {
2409 |                     Err(ClientError::Tampered)
2410 |                 };
2411 |             }
2412 |         }
2413 |     }
2414 | 
2415 |     /// The capability, rather than the server-selected proof graph, supplies
2416 |     /// the authorization trust root for a clean client.
2417 |     fn pinned_genesis(&self, manifest: &fubix_proto::objects::HeadManifest) -> bool {
2418 |         manifest.change == HeadChange::Genesis
2419 |             && manifest.previous.is_none()
2420 |             && manifest.authorization.is_none()
2421 |             && manifest.authorizer == ROOT_GRANT_ID
2422 |             && manifest.authorizer_key == self.capability.genesis_authority
2423 |     }
```

## Current-only full authority and Grant-envelope validation

**Source:** `crates/fubix-client/src/drop.rs:2605–2712`

```text
2605 | async fn fetch_head(
2606 |     session: &Session,
2607 |     capability: &Capability,
2608 | ) -> Result<(HeadState, SealedObject)> {
2609 |     let locator = capability.head_locator()?;
2610 |     let stored: StoredObject = session
2611 |         .fetch(locator)
2612 |         .await?
2613 |         .ok_or(ClientError::Unavailable)?;
2614 |     let locator_key = capability.content.locator_key()?;
2615 |     let mut head =
2616 |         fubix_proto::objects::open_head(&stored.payload, locator, &locator_key, capability.scope)?;
2617 | 
2618 |     // The service reports the generation it holds; the Head reports the
2619 |     // generation it was sealed at. A mismatch means one of them is lying, and
2620 |     // the client refuses rather than picking a winner.
2621 |     if head.generation != stored.generation
2622 |         || head.absolute_max_expiry != stored.absolute_max_expiry
2623 |         || stored.kind != ObjectKind::Head
2624 |         || stored.payload.header.kind != ObjectKind::Head
2625 |         || stored.payload.header.discriminator != Discriminator::from_generation(stored.generation)
2626 |         || stored.payload.header.key_epoch != head.key_epoch
2627 |     {
2628 |         return Err(ClientError::Tampered);
2629 |     }
2630 |     let manifest = stored
2631 |         .payload
2632 |         .header
2633 |         .head_manifest
2634 |         .ok_or(ClientError::Tampered)?;
2635 |     if manifest.authority_commitment
2636 |         != fubix_proto::wire::canonical_authority_set_hash(&stored.authorities)
2637 |         || stored
2638 |             .authorities
2639 |             .iter()
2640 |             .all(|authority| authority.grant_id != ROOT_GRANT_ID)
2641 |         || stored
2642 |             .authorities
2643 |             .windows(2)
2644 |             .any(|pair| pair[0].grant_id >= pair[1].grant_id)
2645 |         || stored
2646 |             .authorities
2647 |             .iter()
2648 |             .find(|authority| authority.grant_id == manifest.authorizer)
2649 |             .is_none_or(|authority| authority.public_key != manifest.authorizer_key)
2650 |     {
2651 |         return Err(ClientError::Tampered);
2652 |     }
2653 |     let root = stored
2654 |         .authorities
2655 |         .iter()
2656 |         .find(|authority| authority.grant_id == ROOT_GRANT_ID)
2657 |         .ok_or(ClientError::Tampered)?;
2658 |     let mut grants = Vec::with_capacity(stored.authorities.len());
2659 |     for authority in &stored.authorities {
2660 |         if authority.grant_id == ROOT_GRANT_ID {
2661 |             if authority.envelope.is_some()
2662 |                 || authority.grant_hash != Digest::default()
2663 |                 || authority.parent_grant_hash.is_some()
2664 |             {
2665 |                 return Err(ClientError::Tampered);
2666 |             }
2667 |         } else {
2668 |             let envelope = authority.envelope.ok_or(ClientError::Tampered)?;
2669 |             let stored_grant = session
2670 |                 .fetch(envelope)
2671 |                 .await?
2672 |                 .ok_or(ClientError::IncompleteHistory)?;
2673 |             let grant = fubix_proto::objects::open_grant_envelope(
2674 |                 &stored_grant.payload,
2675 |                 envelope,
2676 |                 &locator_key,
2677 |                 capability.scope,
2678 |             )?;
2679 |             let parent = authority
2680 |                 .parent_grant_hash
2681 |                 .map_or(Some(root), |hash| {
2682 |                     stored
2683 |                         .authorities
2684 |                         .iter()
2685 |                         .find(|candidate| candidate.grant_hash == hash)
2686 |                 })
2687 |                 .ok_or(ClientError::Tampered)?;
2688 |             grant.verify_for_authority(
2689 |                 (parent.grant_id != ROOT_GRANT_ID).then_some(parent),
2690 |                 GrantAuthorityPolicy {
2691 |                     root_rights: root.rights,
2692 |                     version: head.version,
2693 |                     scope: capability.scope,
2694 |                     attribution: head.attribution,
2695 |                     current_epoch: head.key_epoch,
2696 |                     now: grant.acceptance.accepted_at,
2697 |                 },
2698 |             )?;
2699 |             if grant.offer.grantor_api_public_key != parent.public_key {
2700 |                 return Err(ClientError::Tampered);
2701 |             }
2702 |             let mut expected = grant.record().with_envelope(envelope);
2703 |             expected.revoked = authority.revoked;
2704 |             if expected.server_authority() != *authority {
2705 |                 return Err(ClientError::Tampered);
2706 |             }
2707 |         }
2708 |         grants.push(GrantRecord::from_server_authority(authority));
2709 |     }
2710 |     head.grants = grants;
2711 |     head.validate().map_err(|_| ClientError::Tampered)?;
2712 |     Ok((head, stored.payload))
```

## Checkpoint comparison

**Source:** `crates/fubix-client/src/shelf.rs:295–347`

```text
295 |     /// Checks a freshly authenticated Head against a checkpoint before any
296 |     /// history reachable from that Head is accepted or rendered.
297 |     pub fn verify_checkpoint(
298 |         head: &HeadState,
299 |         manifest: Digest,
300 |         previous: &Checkpoint,
301 |     ) -> Result<()> {
302 |         if head.absolute_max_expiry != previous.absolute_max_expiry {
303 |             return Err(ClientError::Tampered);
304 |         }
305 |         if head.generation < previous.generation {
306 |             return Err(ClientError::Verification(format!(
307 |                 "the service returned generation {} for a Drop this device last saw at {}",
308 |                 head.generation, previous.generation
309 |             )));
310 |         }
311 |         if head.generation == previous.generation
312 |             && (manifest != previous.manifest_digest
313 |                 || head.grant_state_hash() != previous.grant_state_hash)
314 |         {
315 |             return Err(ClientError::Verification(
316 |                 "the service returned a different Head at an already observed generation".into(),
317 |             ));
318 |         }
319 |         for prior_tree_head in &previous.witness_tree_heads {
320 |             let Some(anchor) = head.witness_anchor else {
321 |                 return Err(ClientError::Verification(
322 |                     "the service removed a previously pinned witness receipt".into(),
323 |                 ));
324 |             };
325 |             let Some(receipt) = head
326 |                 .witnesses
327 |                 .iter()
328 |                 .find(|receipt| receipt.tree_head.witness == prior_tree_head.witness)
329 |             else {
330 |                 return Err(ClientError::Verification(
331 |                     "the service removed a previously pinned witness operator".into(),
332 |                 ));
333 |             };
334 |             if !receipt.verify_for(
335 |                 receipt.manifest_generation,
336 |                 anchor,
337 |                 prior_tree_head.witness,
338 |                 Some(prior_tree_head),
339 |             ) {
340 |                 return Err(ClientError::Verification(
341 |                     "the witness receipt is not consistent with the previously pinned tree head"
342 |                         .into(),
343 |                 ));
344 |             }
345 |         }
346 |         Ok(())
347 |     }
```

## Open and refresh checkpoint paths

**Source:** `crates/fubix-client/src/drop.rs:411–480`

```text
411 |     /// Opens a Drop only after comparing its Head with a locally pinned
412 |     /// checkpoint. The check happens before following any history links.
413 |     pub async fn open_checked(
414 |         session: &'a Session,
415 |         capability: Capability,
416 |         persona: PersonaKeys,
417 |         checkpoint: Option<Checkpoint>,
418 |     ) -> Result<Self> {
419 |         let (head, head_sealed) = fetch_head(session, &capability).await?;
420 |         if let Some(previous) = checkpoint {
421 |             let manifest = head_sealed
422 |                 .header
423 |                 .head_manifest
424 |                 .ok_or(ClientError::Tampered)?
425 |                 .commitment();
426 |             crate::shelf::Shelf::verify_checkpoint(&head, manifest, &previous)?;
427 |         }
428 |         let options = DropOptions {
429 |             version: head.version,
430 |             attribution: head.attribution,
431 |             padding: head.padding,
432 |             lifetime: head.expiry.saturating_since(session.now()),
433 |             checkpoint_interval: DEFAULT_CHECKPOINT_INTERVAL,
434 |         };
435 |         let mut drop = Self {
436 |             session,
437 |             capability,
438 |             persona,
439 |             head,
440 |             head_sealed,
441 |             revisions: BTreeMap::new(),
442 |             visibility: BTreeMap::new(),
443 |             events: Vec::new(),
444 |             child_evidence: BTreeMap::new(),
445 |             transition_locators: BTreeSet::new(),
446 |             authorization_locators: BTreeSet::new(),
447 |             pending_repair_evidence: None,
448 |             options,
449 |         };
450 |         drop.load_history().await?;
451 |         Ok(drop)
452 |     }
453 | 
454 |     /// Re-reads the Head and the history.
455 |     pub async fn refresh(&mut self) -> Result<()> {
456 |         let (head, head_sealed) = fetch_head(self.session, &self.capability).await?;
457 |         if head.absolute_max_expiry != self.head.absolute_max_expiry
458 |             || head.generation < self.head.generation
459 |             || (head.generation == self.head.generation
460 |                 && head_sealed
461 |                     .header
462 |                     .head_manifest
463 |                     .map(|manifest| manifest.commitment())
464 |                     != self
465 |                         .head_sealed
466 |                         .header
467 |                         .head_manifest
468 |                         .map(|manifest| manifest.commitment()))
469 |         {
470 |             return Err(ClientError::Tampered);
471 |         }
472 |         self.head = head;
473 |         self.head_sealed = head_sealed;
474 |         self.revisions.clear();
475 |         self.visibility.clear();
476 |         self.events.clear();
477 |         self.child_evidence.clear();
478 |         self.transition_locators.clear();
479 |         self.authorization_locators.clear();
480 |         self.load_history().await
```

## Repair anchor processing

**Source:** `crates/fubix-client/src/drop.rs:901–944`

```text
901 |     fn repair_evidence(&self, anchors: &RepairAnchors) -> Result<RepairEvidence> {
902 |         if anchors.witnessed.witness_tree_heads.is_empty() {
903 |             return Err(ClientError::Verification(
904 |                 "rollback-safe repair requires an independently witnessed checkpoint".into(),
905 |             ));
906 |         }
907 |         let predecessor = self.head_manifest()?;
908 |         let mut trusted_devices = anchors.trusted_devices.clone();
909 |         trusted_devices
910 |             .sort_by_key(|checkpoint| (checkpoint.generation, checkpoint.manifest_digest));
911 |         if trusted_devices.windows(2).any(|pair| {
912 |             (pair[0].generation, pair[0].manifest_digest)
913 |                 == (pair[1].generation, pair[1].manifest_digest)
914 |         }) {
915 |             return Err(ClientError::Verification(
916 |                 "repair checkpoints contain duplicates".into(),
917 |             ));
918 |         }
919 |         for checkpoint in core::iter::once(&anchors.local)
920 |             .chain(trusted_devices.iter())
921 |             .chain(core::iter::once(&anchors.witnessed))
922 |         {
923 |             crate::shelf::Shelf::verify_checkpoint(&self.head, predecessor, checkpoint)?;
924 |         }
925 |         let evidence = RepairEvidence {
926 |             local_checkpoint: Some(anchors.local.clone()),
927 |             trusted_device_checkpoints: trusted_devices,
928 |             witnessed_checkpoint: Some(anchors.witnessed.clone()),
929 |             served_predecessor: predecessor,
930 |             served_generation: self.head.generation,
931 |             quarantine_start: self
932 |                 .head
933 |                 .cutover
934 |                 .as_ref()
935 |                 .map_or(1, |cutover| cutover.parent_generation.saturating_add(1)),
936 |             quarantine_end: self.head.generation,
937 |             quarantined_transition: self.head.transition.ok_or(ClientError::IncompleteHistory)?,
938 |         };
939 |         if !evidence.validate(predecessor, self.head.generation) {
940 |             return Err(ClientError::Verification(
941 |                 "repair checkpoint evidence is not canonical".into(),
942 |             ));
943 |         }
944 |         Ok(evidence)
```

## RepairEvidence generation-only validation

**Source:** `crates/fubix-proto/src/objects/transition.rs:29–85`

```text
29 | /// Checkpoint floor and exact quarantine interval committed by a repair.
30 | #[derive(Debug, Clone, PartialEq, Eq)]
31 | pub struct RepairEvidence {
32 |     /// Highest checkpoint retained by the repairing device.
33 |     pub local_checkpoint: Option<Checkpoint>,
34 |     /// Highest checkpoint supplied by each additional trusted device.
35 |     pub trusted_device_checkpoints: Vec<Checkpoint>,
36 |     /// Highest independently witnessed checkpoint.
37 |     pub witnessed_checkpoint: Option<Checkpoint>,
38 |     /// Exact predecessor served by storage after reconciliation.
39 |     pub served_predecessor: Digest,
40 |     /// Generation of that predecessor.
41 |     pub served_generation: u64,
42 |     /// First quarantined generation.
43 |     pub quarantine_start: u64,
44 |     /// Last quarantined generation.
45 |     pub quarantine_end: u64,
46 |     /// Semantic transition tip whose ancestry is quarantined.
47 |     pub quarantined_transition: TransitionRef,
48 | }
49 | 
50 | impl RepairEvidence {
51 |     /// Whether this is a rollback-checked repair rather than explicitly
52 |     /// unanchored destructive recovery.
53 |     pub fn independently_anchored(&self) -> bool {
54 |         self.local_checkpoint.is_some() && self.witnessed_checkpoint.is_some()
55 |     }
56 | 
57 |     /// Validates canonical ordering, the predecessor, and the advertised safety level.
58 |     pub fn validate(&self, predecessor: Digest, generation: u64) -> bool {
59 |         let checkpoint_count = usize::from(self.local_checkpoint.is_some())
60 |             .saturating_add(self.trusted_device_checkpoints.len())
61 |             .saturating_add(usize::from(self.witnessed_checkpoint.is_some()));
62 |         let all_below_served = self
63 |             .local_checkpoint
64 |             .iter()
65 |             .chain(self.trusted_device_checkpoints.iter())
66 |             .chain(self.witnessed_checkpoint.iter())
67 |             .all(|checkpoint| checkpoint.generation <= generation);
68 |         let anchored_shape = match (&self.local_checkpoint, &self.witnessed_checkpoint) {
69 |             (Some(_), Some(witnessed)) => !witnessed.witness_tree_heads.is_empty(),
70 |             (None, None) => self.trusted_device_checkpoints.is_empty(),
71 |             _ => false,
72 |         };
73 |         self.served_predecessor == predecessor
74 |             && self.served_generation == generation
75 |             && self.quarantine_start > 0
76 |             && self.quarantine_start <= self.quarantine_end
77 |             && self.quarantine_end == generation
78 |             && checkpoint_count <= MAX_REPAIR_CHECKPOINTS
79 |             && self.trusted_device_checkpoints.windows(2).all(|pair| {
80 |                 (pair[0].generation, pair[0].manifest_digest)
81 |                     < (pair[1].generation, pair[1].manifest_digest)
82 |             })
83 |             && all_below_served
84 |             && anchored_shape
85 |     }
```

## Witness leaf and append-only verification

**Source:** `crates/fubix-proto/src/objects/head.rs:500–576`

```text
500 | /// not want. It is therefore optional and per-Drop.
501 | #[derive(Debug, Clone, PartialEq, Eq)]
502 | pub struct WitnessCheckpoint {
503 |     /// Generation of the exact signed manifest represented by this receipt.
504 |     pub manifest_generation: u64,
505 |     /// Commitment to the exact signed aggregate Head manifest.
506 |     pub manifest_digest: Digest,
507 |     /// Leaf position in the append-only witness log.
508 |     pub leaf_index: u64,
509 |     /// Witness-signed tree head against which inclusion is proven.
510 |     pub tree_head: SignedTreeHead,
511 |     /// Merkle inclusion path for this Head commitment.
512 |     pub inclusion_proof: Vec<Digest>,
513 |     /// Consistency path from the caller's previously pinned tree head.
514 |     pub consistency_proof: Vec<Digest>,
515 | }
516 | 
517 | impl WitnessCheckpoint {
518 |     fn verifies_target(
519 |         &self,
520 |         manifest_generation: u64,
521 |         manifest_digest: Digest,
522 |         pinned_witness: VerifyingKey,
523 |     ) -> bool {
524 |         self.tree_head.witness == pinned_witness
525 |             && self.tree_head.verify()
526 |             && self.manifest_generation == manifest_generation
527 |             && self.manifest_digest == manifest_digest
528 |             && verify_inclusion(
529 |                 leaf_hash(&Self::leaf_bytes(
530 |                     self.manifest_generation,
531 |                     self.manifest_digest,
532 |                 )),
533 |                 self.leaf_index,
534 |                 self.tree_head.tree_size,
535 |                 &self.inclusion_proof,
536 |                 self.tree_head.root,
537 |             )
538 |     }
539 | 
540 |     /// Canonical witness-log leaf for one Head observation.
541 |     pub fn leaf_bytes(manifest_generation: u64, manifest_digest: Digest) -> Vec<u8> {
542 |         let mut writer = Writer::with_capacity(48);
543 |         let mut map = writer.map(2);
544 |         map.key(1).uint(manifest_generation);
545 |         manifest_digest.encode(map.key(2));
546 |         map.finish();
547 |         writer.into_vec()
548 |     }
549 | 
550 |     /// Verifies key pinning, the signed tree head, this Head's inclusion, and
551 |     /// append-only consistency with a prior trusted tree head when supplied.
552 |     pub fn verify_for(
553 |         &self,
554 |         manifest_generation: u64,
555 |         manifest_digest: Digest,
556 |         pinned_witness: VerifyingKey,
557 |         prior: Option<&SignedTreeHead>,
558 |     ) -> bool {
559 |         if !self.verifies_target(manifest_generation, manifest_digest, pinned_witness) {
560 |             return false;
561 |         }
562 |         match prior {
563 |             None => self.consistency_proof.is_empty(),
564 |             Some(previous) => {
565 |                 previous.witness == pinned_witness
566 |                     && previous.verify()
567 |                     && verify_consistency(
568 |                         previous.tree_size,
569 |                         previous.root,
570 |                         self.tree_head.tree_size,
571 |                         self.tree_head.root,
572 |                         &self.consistency_proof,
573 |                     )
574 |             }
575 |         }
576 |     }
```

## Store resource constants

**Source:** `crates/fubix-store/src/engine.rs:429–448`

```text
429 | /// How long a recorded request outcome is retained for idempotent replay.
430 | pub const NONCE_RETENTION: Duration = Duration::from_secs(24 * 3600);
431 | /// Maximum time between a linearized child authorization and its persistence.
432 | pub(crate) const CHILD_PERMIT_TTL: Duration = Duration::from_secs(10 * 60);
433 | /// Maximum immutable children (including pending reservations) per Drop.
434 | pub(crate) const MAX_DROP_CHILD_OBJECTS: u32 = 4_096;
435 | /// Maximum immutable ciphertext bytes per Drop.
436 | pub(crate) const MAX_DROP_CHILD_BYTES: u64 = 256 * 1024 * 1024;
437 | /// Maximum immutable children attributable to one Grant.
438 | pub(crate) const MAX_GRANT_CHILD_OBJECTS: u32 = 512;
439 | /// Maximum immutable ciphertext bytes attributable to one Grant.
440 | pub(crate) const MAX_GRANT_CHILD_BYTES: u64 = 64 * 1024 * 1024;
441 | /// Maximum outstanding create reservations held by one Grant.
442 | pub(crate) const MAX_GRANT_PENDING_OBJECTS: u32 = 8;
443 | /// Capacity unavailable to delegated writers so a controller can repair/delete.
444 | pub(crate) const CONTROLLER_OBJECT_RESERVE: u32 = 64;
445 | /// Byte capacity unavailable to delegated writers.
446 | pub(crate) const CONTROLLER_BYTE_RESERVE: u64 = 8 * 1024 * 1024;
447 | /// History capacity unavailable to delegated writers.
448 | pub(crate) const CONTROLLER_HISTORY_RESERVE: u32 = 64;
```

## Store quota predicate

**Source:** `crates/fubix-store/src/engine.rs:977–1020`

```text
 977 | fn quota_allows(
 978 |     record: &ObjectRecord,
 979 |     usage: GrantUsage,
 980 |     payload_len: u64,
 981 |     history: bool,
 982 |     controller: bool,
 983 | ) -> bool {
 984 |     let drop_object_limit = if controller {
 985 |         MAX_DROP_CHILD_OBJECTS
 986 |     } else {
 987 |         MAX_DROP_CHILD_OBJECTS.saturating_sub(CONTROLLER_OBJECT_RESERVE)
 988 |     };
 989 |     let drop_byte_limit = if controller {
 990 |         MAX_DROP_CHILD_BYTES
 991 |     } else {
 992 |         MAX_DROP_CHILD_BYTES.saturating_sub(CONTROLLER_BYTE_RESERVE)
 993 |     };
 994 |     let history_limit = if controller {
 995 |         MAX_HISTORY_OBJECTS
 996 |     } else {
 997 |         MAX_HISTORY_OBJECTS.saturating_sub(CONTROLLER_HISTORY_RESERVE)
 998 |     };
 999 |     record
1000 |         .child_objects
1001 |         .saturating_add(record.pending_child_objects)
1002 |         < drop_object_limit
1003 |         && record
1004 |             .child_bytes
1005 |             .saturating_add(record.pending_child_bytes)
1006 |             .saturating_add(payload_len)
1007 |             <= drop_byte_limit
1008 |         && usage.live_objects.saturating_add(usage.pending_objects) < MAX_GRANT_CHILD_OBJECTS
1009 |         && usage
1010 |             .live_bytes
1011 |             .saturating_add(usage.pending_bytes)
1012 |             .saturating_add(payload_len)
1013 |             <= MAX_GRANT_CHILD_BYTES
1014 |         && usage.pending_objects < MAX_GRANT_PENDING_OBJECTS
1015 |         && (!history
1016 |             || record
1017 |                 .history_objects
1018 |                 .saturating_add(record.pending_history_objects)
1019 |                 < history_limit)
1020 | }
```

## Client traversal bound

**Source:** `crates/fubix-client/src/drop.rs:66–79`

```text
66 | /// Largest number of revisions a single traversal will visit.
67 | ///
68 | /// A bound, not a limit on history: it stops a hostile or corrupt graph from
69 | /// making a client walk forever, and it is far above any history a 180-day Drop
70 | /// can accumulate at a sane edit rate.
71 | pub const MAX_TRAVERSAL: usize = MAX_HISTORY_OBJECTS as usize;
72 | 
73 | /// Revisions between full snapshots.
74 | ///
75 | /// §13.6: a patch chain must be capped, or reconstructing the current document
76 | /// costs a fetch per revision. Sixteen keeps the worst-case read at seventeen
77 | /// fetches while still saving most of the storage a snapshot-per-revision design
78 | /// would spend.
79 | pub const DEFAULT_CHECKPOINT_INTERVAL: usize = 16;
```

## Protocol history bound

**Source:** `crates/fubix-proto/src/objects/transition.rs:19–27`

```text
19 | /// Maximum number of revision and visibility objects authorized for one Drop.
20 | ///
21 | /// Transition certificates are one-for-one with selected history objects, so a
22 | /// clean client can verify both walks below its resource bound. Pending
23 | /// reservations expire, and only a successful semantic Head CAS commits one to
24 | /// this counter.
25 | pub const MAX_HISTORY_OBJECTS: u32 = 2_048;
26 | /// Maximum reconciled local/device checkpoints committed by one repair.
27 | pub const MAX_REPAIR_CHECKPOINTS: usize = 16;
```

## History accounting excludes authorization proofs

**Source:** `crates/fubix-store/src/engine.rs:2367–2405`

```text
2367 |                 let authorizer_commitment = signing_authority.map(|authority| {
2368 |                     GrantRecord::from_server_authority(authority).attribution_commitment()
2369 |                 });
2370 |                 let history_reserved =
2371 |                     matches!(command.kind, ObjectKind::Revision | ObjectKind::Visibility);
2372 |                 let resource_budget = signing_authority.is_some_and(|authority| {
2373 |                     quota_allows(
2374 |                         &record,
2375 |                         usage,
2376 |                         payload_len,
2377 |                         history_reserved,
2378 |                         authority.rights.contains(Rights::CONTROLLER),
2379 |                     )
2380 |                 });
2381 |                 let semantic_epoch_lineage_valid = child.semantic.as_ref().is_none_or(|semantic| {
2382 |                     let current = semantic.key_epoch() == manifest.key_epoch
2383 |                         && semantic.selection_lineage() == manifest.selection_lineage;
2384 |                     let future_controller = signing_authority.is_some_and(|authority| {
2385 |                         authority.rights.contains(Rights::CONTROLLER)
2386 |                             && semantic.selection_lineage()
2387 |                                 == manifest.selection_lineage.saturating_add(1)
2388 |                             && (semantic.key_epoch() == manifest.key_epoch
2389 |                                 || semantic.key_epoch() == manifest.key_epoch.saturating_add(1))
2390 |                     });
2391 |                     sealed_child
2392 |                         .as_ref()
2393 |                         .is_some_and(|sealed| sealed.header.key_epoch == semantic.key_epoch())
2394 |                         && (current || future_controller)
2395 |                 });
2396 |                 let authorization_valid = head_authorization.as_ref().is_none_or(|authorization| {
2397 |                     let Some(reference) = authorization.successor.authorization else {
2398 |                         return false;
2399 |                     };
2400 |                     reference.locator == command.locator
2401 |                         && authorization.verify(reference)
2402 |                         && authorization.predecessor == manifest
2403 |                         && authorization.predecessor_authorities == record.authorities
2404 |                         && authorization.intent.authorizer == context.grant_id
2405 |                         && authorization.intent.authorized_at <= command.now
```

## Finite model assumes historical/current policy equality

**Source:** `formal/fubix-v8-executable-model.py:10–117`

```text
 10 | RIGHTS = {
 11 |     "controller": frozenset({"EDIT", "REPAIR", "ROTATE"}),
 12 |     "editor": frozenset({"EDIT"}),
 13 |     "revoked": frozenset(),
 14 | }
 15 | REQUIRED = {"EDIT": "EDIT", "REPAIR": "REPAIR", "ROTATE": "ROTATE"}
 16 | 
 17 | 
 18 | @dataclass(frozen=True)
 19 | class Candidate:
 20 |     child_epoch: int
 21 |     transition_epoch: int
 22 |     permit_lineage: int
 23 |     transition_lineage: int
 24 |     current_epoch: int
 25 |     current_lineage: int
 26 |     operation: str
 27 |     signer: str
 28 |     predecessor_exact: bool
 29 |     predecessor_signed: bool
 30 |     historical_policy: int
 31 |     current_policy: int
 32 |     policy_epoch_exact: bool
 33 |     revocation_epoch_exact: bool
 34 |     witness_current: bool
 35 |     genesis_matches_pin: bool
 36 |     persisted: bool = True
 37 |     consumed: bool = False
 38 | 
 39 | 
 40 | def server_accepts(c: Candidate) -> bool:
 41 |     return (
 42 |         c.persisted
 43 |         and not c.consumed
 44 |         and c.child_epoch == c.current_epoch
 45 |         and c.transition_epoch == c.child_epoch
 46 |         and c.permit_lineage == c.current_lineage
 47 |         and c.transition_lineage == c.current_lineage
 48 |         and c.predecessor_exact
 49 |         and c.predecessor_signed
 50 |         and c.historical_policy == c.current_policy
 51 |         and c.policy_epoch_exact
 52 |         and c.revocation_epoch_exact
 53 |         and REQUIRED[c.operation] in RIGHTS[c.signer]
 54 |         and c.witness_current
 55 |     )
 56 | 
 57 | 
 58 | def clean_client_accepts(c: Candidate) -> bool:
 59 |     return (
 60 |         c.genesis_matches_pin
 61 |         and c.predecessor_signed
 62 |         and c.predecessor_exact
 63 |         and c.historical_policy == c.current_policy
 64 |         and c.policy_epoch_exact
 65 |         and c.revocation_epoch_exact
 66 |         and c.child_epoch == c.transition_epoch == c.current_epoch
 67 |         and c.permit_lineage == c.transition_lineage == c.current_lineage
 68 |         and REQUIRED[c.operation] in RIGHTS[c.signer]
 69 |         and c.signer != "revoked"
 70 |         and c.witness_current
 71 |     )
 72 | 
 73 | 
 74 | def candidates():
 75 |     dimensions = product(
 76 |         range(2),  # child epoch
 77 |         range(2),  # independently adversarial transition-declared epoch
 78 |         range(2),  # permit lineage
 79 |         range(2),  # transition lineage
 80 |         range(2),  # current epoch
 81 |         range(2),  # current lineage
 82 |         REQUIRED,
 83 |         RIGHTS,
 84 |         (False, True),  # exact predecessor
 85 |         (False, True),  # predecessor manifest exists and verifies
 86 |         range(2),  # historical Grant policy
 87 |         range(2),  # current Grant policy
 88 |         (False, True),  # policy epoch exact
 89 |         (False, True),  # revocation epoch exact
 90 |         (False, True),  # witness view at/above pinned state
 91 |         (False, True),  # replay terminates at capability-pinned genesis authority
 92 |     )
 93 |     return (Candidate(*values) for values in dimensions)
 94 | 
 95 | 
 96 | checked = 0
 97 | accepted = 0
 98 | for candidate in candidates():
 99 |     checked += 1
100 |     if server_accepts(candidate):
101 |         accepted += 1
102 |         if candidate.genesis_matches_pin:
103 |             assert clean_client_accepts(candidate)
104 | 
105 | # Exact reproductions of the four v7 review failures are rejected.
106 | epoch_substitution = Candidate(0, 1, 0, 1, 1, 1, "EDIT", "editor", True, True, 1, 1, True, True, True, True)
107 | authority_laundering = Candidate(0, 0, 0, 0, 0, 0, "REPAIR", "editor", True, True, 1, 1, True, True, True, True)
108 | stale_repair_permit = Candidate(0, 0, 0, 1, 0, 1, "EDIT", "editor", True, True, 1, 1, True, True, True, True)
109 | stale_repair_view = Candidate(0, 0, 0, 0, 0, 0, "REPAIR", "controller", False, True, 1, 1, True, True, False, True)
110 | genesis_substitution = Candidate(0, 0, 0, 0, 0, 0, "EDIT", "editor", True, True, 1, 1, True, True, True, False)
111 | 
112 | assert not server_accepts(epoch_substitution)
113 | assert not server_accepts(authority_laundering)
114 | assert not server_accepts(stale_repair_permit)
115 | assert not server_accepts(stale_repair_view)
116 | assert server_accepts(genesis_substitution)
117 | assert not clean_client_accepts(genesis_substitution)
```

## TLA+ server/client predicates and numeric checkpoint

**Source:** `formal/FubixV8.tla:10–70`

```text
10 | CONSTANTS Objects, Signers, Operations, Epochs, Lineages, Policies,
11 |           MaxGeneration
12 | 
13 | VARIABLES head, permits, evaluations, repairs, highestCheckpoint
14 | 
15 | vars == <<head, permits, evaluations, repairs, highestCheckpoint>>
16 | 
17 | RequiredRight(op) ==
18 |   CASE op = "edit" -> "edit"
19 |     [] op = "repair" -> "controller"
20 |     [] op = "rotate" -> "rotate"
21 |     [] OTHER -> "none"
22 | 
23 | SignerRight(signer) ==
24 |   CASE signer = "controller" -> {"edit", "controller", "rotate"}
25 |     [] signer = "editor" -> {"edit"}
26 |     [] OTHER -> {}
27 | 
28 | SignerLive(signer) == signer # "revoked"
29 | 
30 | ServerPredicate(candidate) ==
31 |   /\ candidate.persisted
32 |   /\ ~candidate.consumed
33 |   /\ candidate.childEpoch = head.epoch
34 |   /\ candidate.transitionEpoch = candidate.childEpoch
35 |   /\ candidate.permitLineage = head.lineage
36 |   /\ candidate.transitionLineage = head.lineage
37 |   /\ candidate.predecessorExact
38 |   /\ candidate.predecessorExists
39 |   /\ candidate.historicalPolicy = head.policy
40 |   /\ candidate.currentPolicy = head.policy
41 |   /\ candidate.policyEpochExact
42 |   /\ candidate.revocationEpochExact
43 |   /\ RequiredRight(candidate.operation) \in SignerRight(candidate.signer)
44 |   /\ SignerLive(candidate.signer)
45 |   /\ candidate.witnessCurrent
46 | 
47 | CleanClientPredicate(candidate) ==
48 |   /\ candidate.genesisPinned
49 |   /\ candidate.predecessorExists
50 |   /\ candidate.predecessorExact
51 |   /\ candidate.historicalPolicy = candidate.currentPolicy
52 |   /\ candidate.currentPolicy = head.policy
53 |   /\ candidate.policyEpochExact
54 |   /\ candidate.revocationEpochExact
55 |   /\ candidate.childEpoch = candidate.transitionEpoch
56 |   /\ candidate.transitionEpoch = head.epoch
57 |   /\ candidate.permitLineage = candidate.transitionLineage
58 |   /\ candidate.transitionLineage = head.lineage
59 |   /\ RequiredRight(candidate.operation) \in SignerRight(candidate.signer)
60 |   /\ SignerLive(candidate.signer)
61 |   /\ candidate.witnessCurrent
62 | 
63 | Init ==
64 |   /\ head = [generation |-> 1, epoch |-> 0, lineage |-> 0,
65 |              policy |-> 0, policyEpoch |-> 0, revocationEpoch |-> 0]
66 |   /\ permits = {}
67 |   /\ evaluations = {}
68 |   /\ repairs = {}
69 |   /\ highestCheckpoint = 1
70 | 
```

## ProVerif direct genesis-signed predecessor/Grant evidence

**Source:** `formal/fubix-v8-auth.pv:27–61`

```text
27 | free net: channel.
28 | free scope: bitstring.
29 | (* Distributed in the capability before any server-selected state is trusted. *)
30 | free pinnedGenesisKey: key [private].
31 | 
32 | let Verifier =
33 |   in(net, (operation: bitstring, predecessor: bitstring, successor: bitstring,
34 |            predecessorPolicy: bitstring, successorPolicy: bitstring,
35 |            grant: bitstring, requiredRight: bitstring, ancestry: bitstring,
36 |            validity: bitstring, revocationEpoch: bitstring,
37 |            predecessorPolicyEpoch: bitstring, successorPolicyEpoch: bitstring,
38 |            contentEpoch: bitstring, lineage: bitstring, nonce: bitstring,
39 |            api: pubkey, predecessorSignature: bitstring,
40 |            successorSignature: bitstring, grantEvidence: bitstring,
41 |            authorizationSignature: bitstring));
42 |   let (=manifest(scope, predecessor, predecessorPolicy, contentEpoch,
43 |                  lineage, predecessorPolicyEpoch, revocationEpoch)) =
44 |       checksign(predecessorSignature, pk(pinnedGenesisKey)) in
45 |   event PredecessorVerified(scope, predecessor);
46 |   event GenesisAuthorityPinned(scope, predecessor);
47 |   let (=manifest(scope, successor, successorPolicy, contentEpoch,
48 |                  lineage, successorPolicyEpoch, revocationEpoch)) =
49 |       checksign(successorSignature, api) in
50 |   let (=grantproof(grant, api, requiredRight, ancestry, validity,
51 |                    predecessorPolicyEpoch, revocationEpoch)) =
52 |       checksign(grantEvidence, pk(pinnedGenesisKey)) in
53 |   event GrantAuthorizedAtPredecessor(predecessor, requiredRight, api);
54 |   let statement = authorization(operation, predecessor, successor,
55 |       predecessorPolicy, successorPolicy, grant, requiredRight, contentEpoch,
56 |       lineage, predecessorPolicyEpoch, successorPolicyEpoch, revocationEpoch,
57 |       nonce, api) in
58 |   let (=statement) = checksign(authorizationSignature, api) in
59 |   event OperationAuthorized(operation, predecessor, successor, requiredRight, api);
60 |   event ServerAccepted(operation, predecessor, successor, requiredRight, api);
61 |   event CleanClientAccepted(operation, predecessor, successor, requiredRight, api).
```

## README security claims

**Source:** `README.md:18–42`

```text
18 | ## Security boundaries
19 | 
20 | | Property | Current status |
21 | |---|---|
22 | | Content encryption | XChaCha20-Poly1305 with a fresh random nonce per seal; pre-v8 envelopes are rejected. |
23 | | Authorization | Every post-genesis Head mutation carries a persisted operation-authorized proof binding exact signed predecessor/successor manifests, complete predecessor policy, Grant ancestry/validity/revocation, required right, semantic transition, and monotonic epochs. Every capability pins the creator's genesis authority; clean clients replay the chain to that exact key. |
24 | | Read sharing | A copied current-state Read Link carries one epoch key. An authenticated full-snapshot cutover opens live state without prior keys and receives no future epoch automatically. |
25 | | History | Public authenticated child semantics are the single topology authority; encrypted bodies cannot contradict them, and non-repair child relations must match the Head state observed at permit issue. Each semantic CAS consumes exact child/certificate permits, with one active transition reservation per child. |
26 | | Concurrent edits | A stale sequential writer rebases on the current tips; a genuine race preserves the losing revision as a reachable branch. All 32 reachable tips can be merged or rotated. |
27 | | Rollback | Exact signed-manifest checkpoints are checked before history opens. Rollback-safe repair additionally requires local and independently witnessed checkpoints before signing; the no-anchor API is explicitly destructive recovery. Multi-witness verification exists, but no independent operators ship here. |
28 | | Deletion | Whole-Drop Delete freezes creates and uses the service's authoritative inventory—not a client traversal—to remove persisted and pending children before burying the Head. Cross-shard pending children receive anchor-specific target fences before inventory retirement. No signed status receipt or proof about backups/copies is provided. |
29 | | Recovery | Recoverable Shelf scans are complete-or-error and are groupable by the service. |
30 | | Native client | Deterministic all-asset manifests, multi-operator offline Ed25519 policy verification, monotonic state, and two isolated CI-runner rebuild comparisons ship; same-administration CI is not independent, and a local binary remains unverified until checked through an independently distributed trust policy. |
31 | | Browser client | Trusts the origin on every load. No browser setting in fubix removes that trust. |
32 | | Source address | Visible on direct connections. The repository does not deploy Tor, onion, OHTTP, relay, or operator separation. |
33 | | Attribution | Audit signs content with a Persona; Group Content Ambiguous is forgeable by any read-key holder; Content Unattributed makes no content-authorship claim. The service still sees the scoped Grant/API publisher in every mode. |
34 | | Admission | Size-weighted, object-bound BLAKE3 proof of work with one fixed-cost verification. Public listeners are disabled until global storage/egress budgets and one-use admission exist; PoW alone is not claimed as equitable abuse resistance. |
35 | 
36 | The service also sees the clear control-anchor that groups a Drop's immutable
37 | children with its Head. This is an intentional v8 tradeoff: it removes stale
38 | per-child ACL copies and lets the service enforce current create, expiry, and
39 | purge authority, but it does not provide within-Drop unlinkability. It also sees
40 | public semantic topology, current selected revision digests and their count,
41 | plus the parent/depth shape of the authority graph; it does not receive the keys
42 | that map revision digests to storage locators.
```

## Protocol authorization and repair claims

**Source:** `docs/PROTOCOL-v8.md:33–119`

```text
 33 | ## 2. Proof-carrying Head authorization
 34 | 
 35 | Every post-genesis Head mutation stores an immutable `HeadAuthorization` before
 36 | the successor Head can be committed. Its signed intent and completed proof bind:
 37 | 
 38 | - exact signed predecessor and successor manifests and generations;
 39 | - operation, required right, Drop scope, request nonce, and declared time;
 40 | - complete canonical authority policy at the predecessor, plus predecessor and
 41 |   successor policy commitments;
 42 | - authorizing Grant, API public key, validity, revocation state, ancestry, and
 43 |   attenuation;
 44 | - content epoch, selection lineage, policy epoch, and revocation epoch before
 45 |   and after the mutation;
 46 | - the exact semantic transition when the operation changes history; and
 47 | - the previous authorization proof.
 48 | 
 49 | The operation-authorized API key signs the complete proof. The successor
 50 | manifest references a stable commitment to its authorization intent, avoiding
 51 | a manifest/proof hash cycle while still signing the exact completed successor.
 52 | The store loads and verifies that proof and atomically consumes its permit
 53 | during Head CAS. It also enforces an operation-specific manifest-cell delta, so
 54 | a valid operation cannot carry an unrelated sibling-cell substitution.
 55 | 
 56 | Every capability carries an immutable `genesis_authority` public-key pin. Read
 57 | attenuation preserves it, and Grant delivery transports it inside the
 58 | HPKE-sealed material covered by the signed and countersigned offer. Clean
 59 | clients replay the authorization chain independently from the latest signed
 60 | Head to a generation-one manifest signed by that exact key and naming the root
 61 | Grant. Merely reaching an internally valid genesis is insufficient: a writer
 62 | who knows the locator and current content keys could otherwise cooperate with a
 63 | malicious service to replace the entire Drop with a self-consistent authority
 64 | root of its own.
 65 | 
 66 | This walk does not stop at Repair or Historical Import, even though
 67 | semantic-history traversal does. Declared authorization times must be
 68 | nondecreasing and no later than the client's session clock. A malicious service
 69 | therefore cannot place an editor-signed state over an unsigned or
 70 | underprivileged controller operation, or substitute the chain's trust root.
 71 | 
 72 | `policy_epoch` advances on Delegate and Revoke. `revocation_epoch` advances on
 73 | Revoke. Other operations must preserve both. These counters are committed in
 74 | the clear signed manifest and encrypted Head state and are checked at every
 75 | authorization proof.
 76 | 
 77 | This proves authorization at the signed declared transition time. It does not
 78 | turn a client wall clock into a trusted timestamp: distinguishing two otherwise
 79 | valid signed forks, including a deliberately backdated fork, still requires a
 80 | retained or independently witnessed checkpoint.
 81 | 
 82 | ## 3. Rotation and repair are permit barriers
 83 | 
 84 | Child permits, child inventory entries, transition reservations, child
 85 | semantics, transitions, Head state, and signed Head manifests all carry the
 86 | selection lineage. The same transaction that commits Rotation or Repair walks
 87 | the authoritative inventory and quarantines every unconsumed prior-lineage
 88 | permit. It releases reservation and pending-accounting state while retaining
 89 | already persisted ciphertext for explicit purge or offline recovery.
 90 | 
 91 | A quarantined pending or persisted child cannot fund an ordinary Head
 92 | transition. Old ciphertext is never relabelled into the current lineage.
 93 | 
 94 | ## 4. Anchored repair and destructive recovery
 95 | 
 96 | Rollback-safe repair requires `RepairAnchors` containing the repairing device's
 97 | highest local checkpoint and a checkpoint with independently signed witness
 98 | tree heads. Additional trusted-device checkpoints are bounded, sorted, and
 99 | deduplicated; the caller is responsible for authenticating their exchange.
100 | Every checkpoint is verified against the served signed Head before any repair
101 | signature is produced, including witness inclusion and append-only consistency
102 | where witness state is present.
103 | 
104 | `RepairEvidence`, signed through both the semantic transition and Head
105 | authorization, records separately:
106 | 
107 | - the local checkpoint;
108 | - checkpoints from other trusted devices;
109 | - the independently witnessed checkpoint;
110 | - the exact served predecessor and generation;
111 | - the exact quarantined generation interval; and
112 | - the quarantined semantic-transition tip.
113 | 
114 | `Drop::open_for_repair` refuses missing, higher, inconsistent, or forked anchor
115 | state and returns a restricted handle that cannot expose unverified history.
116 | When independent anchors do not exist, the separate
117 | `open_for_unanchored_destructive_recovery` and
118 | `repair_unanchored_destructive` APIs make the absence of rollback assurance
119 | explicit. One controller signature is not represented as threshold approval.
```

## Implementation-map claims

**Source:** `docs/IMPLEMENTATION.md:9–29`

```text
 9 | ## Load-bearing invariants
10 | 
11 | | Invariant | Enforcement | Regression evidence |
12 | |---|---|---|
13 | | Child epoch has one authority | `ChildSemantic.key_epoch` is authenticated and the enclosing header must match. Store CAS compares persisted semantics, permit, transition, current manifest, and control state. | pre-v8 substitution decode test; honest-store stale-child-after-rotation test |
14 | | Selection lineage is exact | Head state/manifest, child semantics/body, permits, inventory, reservations, transition, and authorization intent all carry the lineage. Ordinary operations require equality; Rotation and Repair advance exactly once. | store lineage tests; executable and TLA+ models |
15 | | Repair/rotation is a linearization barrier | The Head transaction calls `quarantine_prior_lineage_permits`, releases prior reservations/accounting, and marks persisted prior-lineage children quarantined. | `repair_atomically_quarantines_every_prior_lineage_permit` |
16 | | Every Head mutation proves historical authority | A persisted `HeadAuthorization` binds exact signed predecessor/successor manifests, full predecessor ACL, both policy commitments, operation/right, authorizer, validity/revocation/ancestry, transition, and monotonic epochs. Store verification and consumption are atomic with CAS. | authority-laundering, expired/revoked/ancestor/stale-policy tests |
17 | | Clean clients do not trust server history authorization | `Capability.genesis_authority` is preserved by read attenuation and countersigned Grant delivery. `verify_authorization_chain` follows every proof below semantic Repair/Historical Import boundaries to that exact root signer and checks nondecreasing declared times. | client open/reopen suite; laundering and substituted-genesis regressions |
18 | | Manifest deltas are operation-exact | `manifest_delta_valid` permits only the cells and policy/epoch counters assigned to each closed `AuthorizedOperation`. | authorization unit suite and store transition tests |
19 | | Anchored repair cannot sign below known state | `open_for_repair` validates local, trusted-device, and independently witnessed checkpoints against the served predecessor before yielding the safe repair handle. `RepairEvidence` commits classified anchors and the exact quarantine interval. | withheld-newer-checkpoint integration test |
20 | | Unanchored repair makes no rollback claim | Separate `open_for_unanchored_destructive_recovery` and `repair_unanchored_destructive` APIs; the safe `repair` method is unavailable without anchors. | damaged-history recovery integration tests |
21 | | Quarantined material needs fresh import | `HeadHistoricalImport` is controller-only and creates a new parentless snapshot in the current epoch/lineage; it never revives an old permit or ciphertext. | `quarantined_history_requires_a_fresh_controller_import` |
22 | | Public/private topology cannot disagree | Revision and Visibility topology exists in authenticated `ChildSemantic`; dedicated open paths reconstruct and cross-check the encrypted object. | semantic mismatch and transition relation tests |
23 | | One semantic child cannot fund certificate spam | One transactional transition reservation exists per child and is released on success, cancellation, expiry, purge, quarantine, or deletion. | transition reservation and quarantine tests |
24 | | Every reachable tip set remains escapable | `MAX_PARENTS == MAX_HEADS == 32`; Merge and Rotation require every current tip as parent. | exact 32-tip merge and rotation tests |
25 | | Grant evidence proves scoped recipient consent | Complete signed Invitation, grantor offer, Invitation-key proof, fresh scoped-key proof, bounded times, one-use claim, and optional Audit Persona evidence are verified. | Grant signature-role, expiry, reuse, and chain tests |
26 | | There is one authoritative policy view | Every Head commits the canonical service ACL; every non-root entry names verified persisted Grant evidence. Policy and revocation epochs are signed and operation-monotonic. | authority commitment, ghost-authority, revocation, and proof tests |
27 | | Storage is resource-bounded | Pending permits expire; committed and pending history are separate; Drop/Grant byte/object/permit ceilings and controller reserves are transactional. | quota, expiry, collector, large-history, and model tests |
28 | | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
29 | | Populated legacy state is never reinterpreted | Protocol, endpoint, envelope, link, local-state, release-manifest, store-schema, and cryptographic-domain namespaces are v8. | schema, label uniqueness/suffix, envelope/link, and release tests |
```

## V8 disposition claims

**Source:** `docs/FUBIX-v8-SECURITY-DISPOSITION.md:20–79`

```text
20 | ## Finding matrix
21 | 
22 | | Finding | v8 disposition | Primary evidence |
23 | |---|---|---|
24 | | F7-01 — stale-child epoch substitution | **Resolved in code.** `ChildSemantic` is the epoch authority; header decoding cross-checks it. Permits, persisted semantics, transition, current manifest, and control state must have the exact current epoch and lineage before CAS. Rotation advances both and atomically quarantines prior-lineage permits. | `v8_rejects_the_pre_v8_child_epoch_substitution_shape`; `honest_store_rejects_a_stale_child_after_epoch_rotation`; executable model |
25 | | F7-02 — transition-authority laundering | **Resolved in code.** Every Head mutation has a persisted, consumed, operation-authorized `HeadAuthorization` binding exact signed predecessor/successor manifests, both policy commitments, the full predecessor ACL, required right, Grant/key/ancestry/validity/revocation, semantic transition, and monotonic epochs. Every capability and delegated delivery preserves the creator's genesis-authority pin; clients replay to that exact root independently of semantic history. | `an_editor_signature_cannot_launder_a_controller_only_repair`; `a_clean_reader_rejects_a_writer_substituted_genesis`; invalid expiry/revocation/ancestor/stale-policy tests; ProVerif source |
26 | | F7-03 — repair is not a permit invalidation barrier | **Resolved in code.** Selection lineage exists in every required object and store record. Repair and rotation advance the lineage and quarantine every unconsumed prior-lineage permit and reservation in the same transaction as Head CAS. Persisted old children cannot be ordinarily selected. | `repair_atomically_quarantines_every_prior_lineage_permit`; historical-import integration test; TLA+ model |
27 | | F7-04 — repair can legitimize rollback | **Resolved for the anchored API; explicitly classified otherwise.** Safe repair verifies local, authenticated trusted-device, and independently witnessed checkpoints against the served predecessor before signing and commits the exact evidence/range. A separate API is named unanchored destructive recovery. | `anchored_repair_rejects_a_withheld_newer_checkpoint_before_signing`; `RepairEvidence`; witness consistency verification |
28 | | F7-05 — witness and release assurances depend on trust roots | **The code/claim boundary is explicit; independent roots remain open.** Release manifests cover every staged asset, encode protocol 8, reject downgrade/same-version substitution, support offline distinct-key threshold policy, and are compared across isolated CI rebuilds. Witness receipts require pinned keys and consistency. Same-administration CI and repository pins are not called independent. | release-policy regressions; canonical manifest verification; SHA-pinned CI; README and protocol boundary |
29 | | F7-06 — formal models omit the attacks | **Model scope corrected; independent validation remains open.** The executable model independently varies every adversarial dimension listed by the review. TLA+ covers repair/permit races and checkpoint floors. ProVerif covers proof-carrying authorization correspondence. Python, bounded TLC, and checksum-pinned ProVerif 2.05 completed locally. | v8 Python/TLA+/ProVerif sources and checked outputs |
30 | | F7-07 — clear metadata reveals membership/authority | **Requirement conflict accepted and product claims corrected.** Documentation distinguishes plaintext confidentiality, cross-Drop unlinkability, within-Drop graph visibility, source anonymity, access-pattern privacy, content attribution, and server-visible API authority. | README security table; `PROTOCOL-v8.md` metadata boundary |
31 | 
32 | ## Required-v8 action trace
33 | 
34 | | Review action | Implementation |
35 | |---|---|
36 | | One authoritative key epoch | `ChildSemantic.key_epoch`; canonical header cross-check; no independent transition epoch |
37 | | Monotonic selection/repair lineage | `HeadState`, `HeadManifest`, child semantics/bodies, permits, inventory, reservations, transitions, and authorization intent |
38 | | Atomic pre-repair invalidation | `quarantine_prior_lineage_permits` executes inside Repair/Rotation Head transaction |
39 | | Operation-authorized transition signature | `HeadAuthorization` signed under the operation's authorizing API key |
40 | | Verifiable predecessor-manifest chain | Exact signed predecessor and successor in every linked authorization proof; clean-client replay to the capability-pinned genesis authority |
41 | | Historical rights/policy verification | Full canonical predecessor `ServerAuthority` set plus commitments, validity, revocation, ancestry, attenuation, required right, policy/revocation epochs |
42 | | Highest-known repair floor | `RepairAnchors` verification before safe repair signing; exact classified checkpoints in `RepairEvidence` |
43 | | Explicit quarantine range/import | Signed interval and quarantined transition; controller-only fresh `HeadHistoricalImport` snapshot |
44 | | Expanded formal adversary | v8 executable model, TLA+ state model, and ProVerif authorization model |
45 | | Compiled regressions for four supplied exploits | Epoch substitution, authority laundering, repair permit invalidation, and withheld-checkpoint repair tests |
46 | | Hard v7 incompatibility | Protocol/wire/object/label/link/endpoint/local-state/store/release namespaces are v8; pre-v8 stores and objects fail closed |
47 | 
48 | ## Clean-client requirement trace
49 | 
50 | | Required property | v8 proof/check |
51 | |---|---|
52 | | Genesis trust root | `Capability.genesis_authority` survives read attenuation and HPKE-protected countersigned Grant delivery; generation-one replay requires that exact signer and the root Grant |
53 | | Signer identity and scope | Exact authorization signature/key and Drop scope |
54 | | Required right | Closed operation-to-right mapping in `AuthorizedOperation` |
55 | | Validity, revocation, and ancestry | Full predecessor authority vector, time-window/revocation checks, parent commitment walk, and rights/time attenuation |
56 | | Epoch and repair lineage | Exact predecessor/successor values in manifest and intent; semantic child checks at server and client |
57 | | Exact predecessor and successor | Both signed manifests embedded; commitments, generations, previous link, and every allowed cell delta checked |
58 | | Historical policy state | Predecessor authority commitment and full canonical vector; monotonic policy/revocation epochs |
59 | | Witness floor | Retained checkpoint validation on ordinary open; local/device/witness reconciliation is mandatory on rollback-safe repair |
60 | 
61 | Authorization validity is evaluated at the exact signed declared time, whose
62 | ordering is checked by clean clients. A witness or independently retained
63 | checkpoint remains necessary to distinguish alternate valid signed forks or
64 | provide an external time/append-only anchor.
65 | 
66 | ## Formal evidence and limits
67 | 
68 | - The executable v8 model evaluates 147,456 independently generated candidate
69 |   states, accepts 64 at the service predicate, and asserts
70 |   `ServerAccepted && GenesisPinned => CleanClientAccepted`, explicit rejection
71 |   of substituted genesis, authorization at the exact predecessor,
72 |   epoch/lineage equality, repair invalidation, and checkpoint reconciliation.
73 | - Checksum-pinned TLC 1.8.0 completed: 61,524,957 generated states, 27,766
74 |   distinct states, depth 10, zero queued, no error.
75 | - Checksum-pinned ProVerif 2.05 proves both supplied proof-carrying
76 |   authorization correspondence queries; its private `pinnedGenesisKey` models
77 |   the capability trust anchor, and exact result lines are checked in.
78 | - The compiled Rust regression suite exercises all four supplied v7 exploit
79 |   shapes plus a complete writer/server genesis-substitution Drop.
```

## Release source-revision input

**Source:** `scripts/stage-release.sh:1–42`

```text
 1 | #!/usr/bin/env bash
 2 | # Build and stage one deterministic native/browser release tree.
 3 | set -euo pipefail
 4 | 
 5 | root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
 6 | if [[ $# -ne 1 ]]; then
 7 |   printf 'usage: %s OUTPUT_DIRECTORY\n' "$0" >&2
 8 |   exit 2
 9 | fi
10 | output="$(realpath -m "$1")"
11 | if [[ -e "$output" ]] && [[ -n "$(find "$output" -mindepth 1 -print -quit 2>/dev/null)" ]]; then
12 |   printf 'refusing to overwrite non-empty release directory: %s\n' "$output" >&2
13 |   exit 2
14 | fi
15 | : "${SOURCE_DATE_EPOCH:?SOURCE_DATE_EPOCH is required}"
16 | : "${FUBIX_SOURCE_REVISION:?FUBIX_SOURCE_REVISION is required}"
17 | 
18 | mkdir -p "$output/web"
19 | target_root="${CARGO_TARGET_DIR:-$root/target}"
20 | export CARGO_INCREMENTAL=0
21 | remap_flag="--remap-path-prefix=$root=/usr/src/fubix"
22 | export FUBIX_REPRO_FLAGS="$remap_flag -C link-arg=-Wl,--build-id=none"
23 | export RUSTFLAGS="$FUBIX_REPRO_FLAGS"
24 | 
25 | cd "$root"
26 | cargo build --locked --release -p fubix-cli -p fubix-server
27 | FUBIX_REPRO_FLAGS="$remap_flag" \
28 |   FUBIX_WEB_OUTPUT="$output/web/fubix_web.wasm" \
29 |   ./scripts/build-web.sh --locked
30 | 
31 | cp "$target_root/release/fubix" "$output/fubix"
32 | cp "$target_root/release/fubixd" "$output/fubixd"
33 | cp web/app.css web/app.js web/favicon.svg web/index.html "$output/web/"
34 | cp release/security-headers.txt "$output/web/security-headers.txt"
35 | 
36 | export FUBIX_PACKAGE_VERSION
37 | FUBIX_PACKAGE_VERSION="$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -n 1)"
38 | export FUBIX_RUSTC_ID
39 | FUBIX_RUSTC_ID="$(rustc -Vv | tr '\n' ';' | sed 's/;$//')"
40 | export FUBIX_LINKER_ID
41 | FUBIX_LINKER_ID="$(cc --version | head -n 1)"
42 | ./scripts/write-release-manifest.py "$output"
```

## Release manifest source-revision recording

**Source:** `scripts/write-release-manifest.py:17–75`

```text
17 | if len(sys.argv) != 2:
18 |     fail("usage: write-release-manifest.py DIST_DIRECTORY")
19 | 
20 | dist = Path(sys.argv[1]).resolve()
21 | required = {
22 |     "fubix",
23 |     "fubixd",
24 |     "web/app.css",
25 |     "web/app.js",
26 |     "web/favicon.svg",
27 |     "web/fubix_web.wasm",
28 |     "web/index.html",
29 |     "web/security-headers.txt",
30 | }
31 | files = {
32 |     path.relative_to(dist).as_posix()
33 |     for path in dist.rglob("*")
34 |     if path.is_file()
35 |     and path.name != "release-manifest.json"
36 |     and not (path.name.startswith("release-manifest.") and path.name.endswith(".sig"))
37 | }
38 | missing = required - files
39 | if missing:
40 |     fail(f"release staging tree is incomplete: {', '.join(sorted(missing))}")
41 | 
42 | revision = os.environ.get("FUBIX_SOURCE_REVISION", "")
43 | epoch = os.environ.get("SOURCE_DATE_EPOCH", "")
44 | rustc = os.environ.get("FUBIX_RUSTC_ID", "")
45 | linker = os.environ.get("FUBIX_LINKER_ID", "")
46 | version = os.environ.get("FUBIX_PACKAGE_VERSION", "")
47 | if not all((revision, epoch, rustc, linker, version)):
48 |     fail("release identity environment is incomplete")
49 | if not epoch.isascii() or not epoch.isdecimal():
50 |     fail("SOURCE_DATE_EPOCH must be an unsigned decimal integer")
51 | 
52 | assets = []
53 | for relative in sorted(files):
54 |     path = dist / relative
55 |     payload = path.read_bytes()
56 |     assets.append(
57 |         {
58 |             "path": relative,
59 |             "sha256": hashlib.sha256(payload).hexdigest(),
60 |             "size": len(payload),
61 |         }
62 |     )
63 | 
64 | manifest = {
65 |     "assets": assets,
66 |     "linker": linker,
67 |     "manifest_version": 1,
68 |     "package_version": version,
69 |     "protocol_version": 8,
70 |     "rustc": rustc,
71 |     "source_date_epoch": int(epoch),
72 |     "source_revision": revision,
73 | }
74 | encoded = json.dumps(manifest, ensure_ascii=True, separators=(",", ":"), sort_keys=True)
75 | (dist / "release-manifest.json").write_text(encoded + "\n", encoding="ascii", newline="\n")
```

## Git status inventory

```text
 M .github/workflows/security.yml
 M Cargo.lock
 M Cargo.toml
 M README.md
 M crates/fubix-cli/Cargo.toml
 M crates/fubix-cli/src/app.rs
 M crates/fubix-cli/src/envelope.rs
 M crates/fubix-cli/src/keyfile.rs
 M crates/fubix-cli/src/main.rs
 M crates/fubix-cli/src/render.rs
 M crates/fubix-client/src/drop.rs
 M crates/fubix-client/src/grants.rs
 M crates/fubix-client/src/lib.rs
 M crates/fubix-client/src/local.rs
 M crates/fubix-client/src/session.rs
 M crates/fubix-client/src/shelf.rs
 M crates/fubix-client/tests/protocol.rs
 M crates/fubix-proto/Cargo.toml
 M crates/fubix-proto/examples/admission-benchmark.rs
 M crates/fubix-proto/src/capability.rs
 M crates/fubix-proto/src/codec.rs
 M crates/fubix-proto/src/crypto/aead.rs
 M crates/fubix-proto/src/crypto/hash.rs
 M crates/fubix-proto/src/crypto/hpke.rs
 M crates/fubix-proto/src/crypto/kdf.rs
 M crates/fubix-proto/src/crypto/pow.rs
 M crates/fubix-proto/src/crypto/secret.rs
 M crates/fubix-proto/src/crypto/sign.rs
 M crates/fubix-proto/src/keys.rs
 M crates/fubix-proto/src/labels.rs
 M crates/fubix-proto/src/objects/catalog.rs
 M crates/fubix-proto/src/objects/grant.rs
 M crates/fubix-proto/src/objects/head.rs
 M crates/fubix-proto/src/objects/mod.rs
 M crates/fubix-proto/src/objects/revision.rs
 M crates/fubix-proto/src/objects/transition.rs
 M crates/fubix-proto/src/objects/visibility.rs
 M crates/fubix-proto/src/recovery.rs
 M crates/fubix-proto/src/sigil.rs
 M crates/fubix-proto/src/suite.rs
 M crates/fubix-proto/src/wire.rs
 M crates/fubix-server/src/admission.rs
 M crates/fubix-server/src/api.rs
 M crates/fubix-server/src/lib.rs
 M crates/fubix-server/tests/service.rs
 M crates/fubix-store/src/engine.rs
 M crates/fubix-store/src/lib.rs
 M crates/fubix-store/src/record.rs
 M crates/fubix-store/src/shard.rs
 M crates/fubix-store/src/store.rs
 M crates/fubix-store/tests/invariants.rs
 M crates/fubix-web/src/abi.rs
 M crates/fubix-web/src/driver.rs
 M crates/fubix-web/src/engine.rs
 M docs/IMPLEMENTATION.md
 M docs/fubix-v4-state-model.py
 M docs/fubix-v5-authority-divergence-model.py
 M docs/fubix-v5-history-pruning-model.py
 M docs/fubix-v5-liveness-model.py
 M docs/fubix-v5-release-quorum-toctou-model.py
 M formal/fubix-v5-executable-model.py
 M formal/fubix-v6-executable-model.py
 M scripts/browser-test.mjs
 M scripts/test-release-verification.py
 M scripts/verify-release.py
 M scripts/verify-tla-model.sh
 M scripts/write-release-manifest.py
 M web/app.js
 M web/fubix_web.wasm
?? crates/fubix-proto/src/objects/authorization.rs
?? docs/FUBIX-v7-SECURITY-DISPOSITION.md
?? docs/FUBIX-v8-SECURITY-DISPOSITION.md
?? docs/PROTOCOL-v7.md
?? docs/PROTOCOL-v8.md
?? docs/__pycache__/
?? docs/asd2-v7-static-evidence.md
?? docs/fubix-v6-grant-evidence-model-output.txt
?? docs/fubix-v6-grant-evidence-model.py
?? docs/fubix-v6-resource-deletion-model-output.txt
?? docs/fubix-v6-resource-deletion-model.py
?? docs/fubix-v6-review-manifest.sha256
?? docs/fubix-v6-security-review.md
?? docs/fubix-v6-transition-semantic-mismatch-model-output.txt
?? docs/fubix-v6-transition-semantic-mismatch-model.py
?? docs/fubix-v6-verification-command-output.txt
?? docs/fubix-v7-epoch-substitution-model-output.txt
?? docs/fubix-v7-epoch-substitution-model.py
?? docs/fubix-v7-executable-model-output.txt
?? docs/fubix-v7-repair-lineage-model-output.txt
?? docs/fubix-v7-repair-lineage-model.py
?? docs/fubix-v7-repair-rollback-model-output.txt
?? docs/fubix-v7-repair-rollback-model.py
?? docs/fubix-v7-review-manifest.sha256
?? docs/fubix-v7-security-review.md
?? docs/fubix-v7-tla-model-output.txt
?? docs/fubix-v7-transition-authority-laundering-model-output.txt
?? docs/fubix-v7-transition-authority-laundering-model.py
?? docs/fubix-v7-verification-command-output.txt
?? docs/fubix-v8-executable-model-output.txt
?? docs/fubix-v8-proverif-output.txt
?? docs/fubix-v8-tla-model-output.txt
?? docs/xyy-v6-static-evidence.md
?? formal/FubixV7.cfg
?? formal/FubixV7.tla
?? formal/FubixV8.cfg
?? formal/FubixV8.tla
?? formal/__pycache__/
?? formal/fubix-v7-auth.pv
?? formal/fubix-v7-executable-model.py
?? formal/fubix-v8-auth.pv
?? formal/fubix-v8-executable-model.py
?? fubix-data/
?? scripts/__pycache__/
?? scripts/verify-proverif-model.sh
```

## Independent verification command output

```text
# Fubix v8 independent verification command output
UTC 2026-08-31T05:49:31Z

## Archive
8bfddd7bcf52a743bc9137b976465c74c972160a722be0fd3b090b5e9a4405db  /mnt/data/xcy.zip
bytes=3753310
entries=755 duplicates=0 unsafe_paths=0 symlinks=0 testzip=None

## Tool availability
rustc=unavailable
cargo=unavailable
node=/opt/nvm/versions/node/v22.16.0/bin/node
v22.16.0
python3=/opt/pyvenv/bin/python3
Python 3.13.5
java=/usr/bin/java
openjdk 21.0.11 2026-04-21
OpenJDK Runtime Environment (build 21.0.11+10-1-deb13u2-Debian)
go=/usr/local/go/bin/go
flag provided but not defined: -version
Go is a tool for managing Go source code.
tlc=unavailable
proverif=unavailable
tamarin-prover=unavailable
wasm-tools=unavailable

## Git state
bbf81a10e1c752717d5395e0b9c546e23adffbd2
bbf81a1 feat: implement protocol v6
dirty_paths=114

## Static Rust test inventory
rust_test_attributes=483

## JavaScript syntax
javascript_syntax_failures=0

## Python syntax
python_files=24 failures=0

## Shell syntax
shell_syntax_failures=0

## WebAssembly
99a5a14b5db09b1c309016233e11cc6500049f40681263e5b3df5732e77c5f63  /mnt/data/xcy_review/src/web/fubix_web.wasm
bytes=1208956
magic=0061736d version=1
imports=[('fubix', 'host_random', 0)]
export_count=33
exports=['memory', 'fubix_alloc', 'fubix_free', 'fubix_take_error', 'fubix_engine_new', 'fubix_engine_free', 'fubix_engine_set_time', 'fubix_identity_generate', 'fubix_identity_import', 'fubix_identity_forget', 'fubix_identity_json', 'fubix_identity_reveal', 'fubix_shelf_json', 'fubix_shelf_export', 'fubix_shelf_import', 'fubix_capability_json', 'fubix_honesty_statement', 'fubix_doc_new', 'fubix_doc_title', 'fubix_doc_file', 'fubix_doc_free', 'fubix_op_create', 'fubix_op_open', 'fubix_op_edit', 'fubix_op_remove', 'fubix_op_recover', 'fubix_op_publish', 'fubix_op_respond', 'fubix_op_poll', 'fubix_op_free', '__getrandom_v03_custom', '__data_end', '__heap_base']

## Supplied v8 model
protocol-v8 adversarial transition model
candidate states checked: 147456
server-accepted states: 64
server accepted with pinned genesis => clean client accepted: true
writer/server genesis substitution rejected by clean client: true
v7 epoch substitution rejected: true
v7 authority laundering rejected: true
v7 stale repair permit rejected: true
v7 stale repair view rejected: true
repair invalidates every prior-lineage permit: true
checked_output_diff:

## Release-verification regression tests
......
----------------------------------------------------------------------
Ran 6 tests in 7.354s

OK

## Independent adversarial models
### fubix-v8-policy-laundering-model.py
protocol-v8 historical policy-laundering model
proof 1 accepted by v8 clean verifier: True
proof 2 accepted by v8 clean verifier: True
proof 3 accepted by v8 clean verifier: True
proof 4 accepted by v8 clean verifier: True
final current policy fully valid: True
forged controller envelope present in final policy: False
controller-only historical operation accepted: True
corrected verifier accepts forged first policy transition: False
historical pinned-root replacement chain accepted: True
fake root remains in final current policy: False
### fubix-v8-checkpoint-fork-model.py
protocol-v8 higher-generation checkpoint bypass model
local checkpoint: generation 10, manifest A10
served alternate fork: generation 11, manifest B11
v8 checkpoint comparison accepts: True
alternate chain valid to pinned genesis: True
alternate chain contains checkpointed manifest: False
history after the fork point silently excluded: ['A6', 'A7', 'A8', 'A9', 'A10']
revocation on observed branch bypassed by alternate fork: True
corrected ancestry-aware verifier accepts: False
### fubix-v8-authorization-chain-liveness-model.py
protocol-v8 authorization-chain liveness model
final valid policy authorities: 5
immutable Drop children consumed: 2053/4096
history objects consumed: 0/2048
authorization proofs reachable from current Head: 2049
per-Grant immutable-object use: {'root': 417, 'delegate-1': 409, 'delegate-2': 409, 'delegate-3': 409, 'delegate-4': 409}
honest store remains within every modeled quota: True
clean client accepts complete authorization chain: False
single-Grant upper bound for three-child semantic edits: 170
average over 180 days: 0.944 edits/day

## Diff whitespace check

```

## Historical policy-laundering model

### Source

```python
#!/usr/bin/env python3
"""Abstract executable model of Fubix v8 historical policy laundering.

The model mirrors the relevant clean-client properties in
HeadAuthorization::verify()/authority_valid():
  * each proof binds exact predecessor/successor policy commitments;
  * each proof carries only the predecessor authority vector;
  * the authorizer is validated through that predecessor vector;
  * no proof carries or validates the exact successor vector or a Delegate/Revoke delta;
  * the next proof may provide any vector hashing to the prior successor commitment;
  * only the final current policy is fully envelope-validated by fetch_head().

Cryptographic signatures are abstracted as unforgeable signer labels. The attack
uses only keys actually controlled by the malicious delegator.
"""

from __future__ import annotations
from dataclasses import dataclass
from hashlib import sha256
import json

RIGHTS = {
    "READ", "APPEND", "EDIT", "MERGE", "HIDE", "EXPIRY",
    "DELEGATE", "REVOKE", "ROTATE", "PURGE", "DELETE",
}
CONTROLLER = frozenset(RIGHTS)

@dataclass(frozen=True)
class Authority:
    grant: str
    key: str
    rights: frozenset[str]
    parent: str | None  # grant-hash; None means direct child of root in v8 authority_valid
    grant_hash: str
    valid_from: int = 0
    valid_until: int = 10_000
    revoked: bool = False
    envelope_valid: bool = True

    def serial(self):
        return {
            "grant": self.grant, "key": self.key, "rights": sorted(self.rights),
            "parent": self.parent, "grant_hash": self.grant_hash,
            "valid_from": self.valid_from, "valid_until": self.valid_until,
            "revoked": self.revoked, "envelope_valid": self.envelope_valid,
        }


def policy_hash(policy: tuple[Authority, ...]) -> str:
    raw = json.dumps([a.serial() for a in policy], sort_keys=True, separators=(",", ":")).encode()
    return sha256(raw).hexdigest()


def permits(a: Authority, required: frozenset[str], at: int) -> bool:
    return (
        not a.revoked
        and a.valid_from <= at < a.valid_until
        and required.issubset(a.rights)
    )


def authority_valid_v8(policy: tuple[Authority, ...], grant: str, key: str,
                       required: frozenset[str], at: int) -> bool:
    # Mirrors the shape of authorization.rs::authority_valid.
    if not policy or [a.grant for a in policy] != sorted(a.grant for a in policy):
        return False
    match = next((a for a in policy if a.grant == grant and a.key == key), None)
    if match is None or not permits(match, required, at):
        return False
    root = next((a for a in policy if a.grant == "0-root"), None)
    if root is None:
        return False
    if grant == "0-root":
        return match.parent is None
    child = match
    for _ in policy:
        parent = root if child.parent is None else next(
            (a for a in policy if a.grant_hash == child.parent), None
        )
        if parent is None:
            return False
        if not permits(parent, frozenset({"READ", "DELEGATE"}), at):
            return False
        if not child.rights.issubset(parent.rights):
            return False
        if child.valid_from < parent.valid_from or child.valid_until > parent.valid_until:
            return False
        if parent.grant == "0-root":
            return True
        child = parent
    return False


@dataclass(frozen=True)
class Manifest:
    generation: int
    policy: str
    policy_epoch: int
    operation: str
    authorizer: str
    authorizer_key: str
    signed_by: str

@dataclass(frozen=True)
class Proof:
    predecessor: Manifest
    successor: Manifest
    predecessor_authorities: tuple[Authority, ...]
    required: frozenset[str]
    authorized_at: int
    signed_by: str


def verify_proof_v8(p: Proof) -> bool:
    # Exact signatures are represented by signed_by == authorizer_key.
    return (
        p.predecessor.generation + 1 == p.successor.generation
        and p.predecessor.policy == policy_hash(p.predecessor_authorities)
        and p.successor.authorizer_key == p.signed_by
        and p.successor.signed_by == p.signed_by
        and p.successor.operation in {"DELEGATE", "WITNESS", "EXPIRY"}
        and authority_valid_v8(
            p.predecessor_authorities,
            p.successor.authorizer,
            p.successor.authorizer_key,
            p.required,
            p.authorized_at,
        )
        # Deliberately no successor-authorities vector or legal policy-delta check.
    )


def current_policy_fully_valid(policy: tuple[Authority, ...], current: Manifest) -> bool:
    # Abstracts fetch_head(): current commitment, current authorizer present,
    # and every non-root authority has valid immutable envelope evidence.
    return (
        current.policy == policy_hash(policy)
        and any(a.grant == current.authorizer and a.key == current.authorizer_key for a in policy)
        and all(a.grant == "0-root" or a.envelope_valid for a in policy)
    )

root = Authority("0-root", "K_root", CONTROLLER, None, "0" * 64)
delegator = Authority(
    "1-delegator", "K_D", frozenset({"READ", "DELEGATE", "EXPIRY"}),
    None, "D" * 64,
)
valid_policy = tuple(sorted((root, delegator), key=lambda a: a.grant))

# This authority has no countersigned Grant envelope and could never be produced
# by the honest server's delegated_authorities() transition. v8 clean proof
# verification nevertheless treats parent=None as a direct root child.
forged_controller = Authority(
    "2-forged-controller", "K_A", CONTROLLER, None, "A" * 64,
    envelope_valid=False,
)
malformed_policy = tuple(sorted((root, delegator, forged_controller), key=lambda a: a.grant))

m0 = Manifest(1, policy_hash(valid_policy), 0, "GENESIS", "0-root", "K_root", "K_root")

# Legitimate limited delegator signs a DELEGATE Head whose successor commitment
# names an arbitrary malformed policy. The proof does not carry/validate it.
m1 = Manifest(2, policy_hash(malformed_policy), 1, "DELEGATE", "1-delegator", "K_D", "K_D")
p1 = Proof(m0, m1, valid_policy, frozenset({"READ", "DELEGATE"}), 10, "K_D")

# The fabricated direct-root controller is now accepted from the malformed
# predecessor vector and performs a controller-only WITNESS transition.
m2 = Manifest(3, policy_hash(malformed_policy), 1, "WITNESS", "2-forged-controller", "K_A", "K_A")
p2 = Proof(m1, m2, malformed_policy, CONTROLLER, 20, "K_A")

# It signs another DELEGATE-shaped transition whose successor commitment silently
# restores the original valid policy. Again no exact delta is verified by clients.
m3 = Manifest(4, policy_hash(valid_policy), 2, "DELEGATE", "2-forged-controller", "K_A", "K_A")
p3 = Proof(m2, m3, malformed_policy, frozenset({"READ", "DELEGATE"}), 30, "K_A")

# A legitimate current authority adds an ordinary policy-preserving transition so
# the final Head's authorizer exists in the fully valid current policy.
m4 = Manifest(5, policy_hash(valid_policy), 2, "EXPIRY", "1-delegator", "K_D", "K_D")
p4 = Proof(m3, m4, valid_policy, frozenset({"EXPIRY"}), 40, "K_D")

proofs = (p1, p2, p3, p4)
print("protocol-v8 historical policy-laundering model")
for i, p in enumerate(proofs, 1):
    print(f"proof {i} accepted by v8 clean verifier: {verify_proof_v8(p)}")
print(f"final current policy fully valid: {current_policy_fully_valid(valid_policy, m4)}")
print(f"forged controller envelope present in final policy: {any(a.grant == forged_controller.grant for a in valid_policy)}")
print(f"controller-only historical operation accepted: {verify_proof_v8(p2)}")

assert all(verify_proof_v8(p) for p in proofs)
assert current_policy_fully_valid(valid_policy, m4)
assert not any(a.grant == forged_controller.grant for a in valid_policy)

# Corrected verifier: each proof carries exact successor policy and applies a
# typed legal delta. Here the first transition is rejected because the added
# authority exceeds the delegator and lacks valid Grant evidence.
def legal_delegate(before: tuple[Authority, ...], after: tuple[Authority, ...], signer: Authority) -> bool:
    old = {a.grant: a for a in before}
    new = {a.grant: a for a in after}
    added = [a for g, a in new.items() if g not in old]
    return (
        len(new) == len(old) + 1
        and all(g in new and new[g] == a for g, a in old.items())
        and len(added) == 1
        and added[0].parent == (None if signer.grant == "0-root" else signer.grant_hash)
        and added[0].rights.issubset(signer.rights)
        and added[0].envelope_valid
    )

print(f"corrected verifier accepts forged first policy transition: {legal_delegate(valid_policy, malformed_policy, delegator)}")
assert not legal_delegate(valid_policy, malformed_policy, delegator)


# Stronger variant: the successor policy may replace the pinned root authority
# itself, because authority_valid() checks only parent=None for ROOT_GRANT_ID and
# the authorization chain pins only the generation-one manifest, not the root
# entry of every historical policy.
fake_root = Authority("0-root", "K_FAKE_ROOT", CONTROLLER, None, "0" * 64)
root_replaced_policy = tuple(sorted((fake_root, delegator), key=lambda a: a.grant))

r1 = Manifest(2, policy_hash(root_replaced_policy), 1, "DELEGATE", "1-delegator", "K_D", "K_D")
rp1 = Proof(m0, r1, valid_policy, frozenset({"READ", "DELEGATE"}), 10, "K_D")
r2 = Manifest(3, policy_hash(root_replaced_policy), 1, "WITNESS", "0-root", "K_FAKE_ROOT", "K_FAKE_ROOT")
rp2 = Proof(r1, r2, root_replaced_policy, CONTROLLER, 20, "K_FAKE_ROOT")
r3 = Manifest(4, policy_hash(valid_policy), 2, "DELEGATE", "0-root", "K_FAKE_ROOT", "K_FAKE_ROOT")
rp3 = Proof(r2, r3, root_replaced_policy, frozenset({"READ", "DELEGATE"}), 30, "K_FAKE_ROOT")
r4 = Manifest(5, policy_hash(valid_policy), 2, "EXPIRY", "1-delegator", "K_D", "K_D")
rp4 = Proof(r3, r4, valid_policy, frozenset({"EXPIRY"}), 40, "K_D")

print(f"historical pinned-root replacement chain accepted: {all(verify_proof_v8(p) for p in (rp1, rp2, rp3, rp4))}")
print(f"fake root remains in final current policy: {any(a.key == 'K_FAKE_ROOT' for a in valid_policy)}")
assert all(verify_proof_v8(p) for p in (rp1, rp2, rp3, rp4))
assert not any(a.key == "K_FAKE_ROOT" for a in valid_policy)

```

### Output

```text
protocol-v8 historical policy-laundering model
proof 1 accepted by v8 clean verifier: True
proof 2 accepted by v8 clean verifier: True
proof 3 accepted by v8 clean verifier: True
proof 4 accepted by v8 clean verifier: True
final current policy fully valid: True
forged controller envelope present in final policy: False
controller-only historical operation accepted: True
corrected verifier accepts forged first policy transition: False
historical pinned-root replacement chain accepted: True
fake root remains in final current policy: False

```

## Higher-generation checkpoint-fork model

### Source

```python
#!/usr/bin/env python3
"""Executable model of Fubix v8's higher-generation checkpoint bypass.

Mirrors Shelf::verify_checkpoint():
  * absolute maximum must match;
  * lower generation rejected;
  * same generation requires exact manifest/policy;
  * higher generation is accepted without proving ancestry.

The authorization chain can independently be valid back to the pinned genesis
while omitting the locally checkpointed manifest.
"""
from __future__ import annotations
from dataclasses import dataclass

@dataclass(frozen=True)
class Manifest:
    generation: int
    digest: str
    previous: str | None
    signed: bool = True

@dataclass(frozen=True)
class Checkpoint:
    generation: int
    manifest_digest: str
    grant_state_hash: str
    absolute_max_expiry: int


def verify_checkpoint_v8(current: Manifest, current_grants: str,
                         absolute_max_expiry: int, previous: Checkpoint) -> bool:
    if absolute_max_expiry != previous.absolute_max_expiry:
        return False
    if current.generation < previous.generation:
        return False
    if current.generation == previous.generation:
        return current.digest == previous.manifest_digest and current_grants == previous.grant_state_hash
    return True  # No ancestry check for a higher-generation Head.


def valid_chain_to_pinned_genesis(tip: Manifest, by_digest: dict[str, Manifest]) -> bool:
    cursor = tip
    while cursor.generation > 1:
        if not cursor.signed or cursor.previous not in by_digest:
            return False
        parent = by_digest[cursor.previous]
        if parent.generation + 1 != cursor.generation:
            return False
        cursor = parent
    return cursor.digest == "M1" and cursor.signed


def contains_checkpoint(tip: Manifest, by_digest: dict[str, Manifest], checkpoint: Checkpoint) -> bool:
    cursor = tip
    while cursor.generation > checkpoint.generation:
        if cursor.previous not in by_digest:
            return False
        cursor = by_digest[cursor.previous]
    return cursor.generation == checkpoint.generation and cursor.digest == checkpoint.manifest_digest

# Branch A is what the device observed.
all_manifests: dict[str, Manifest] = {"M1": Manifest(1, "M1", None)}
prev = "M1"
for generation in range(2, 11):
    digest = f"A{generation}"
    all_manifests[digest] = Manifest(generation, digest, prev)
    prev = digest
observed = all_manifests["A10"]
checkpoint = Checkpoint(10, observed.digest, "P-A10", 9999)

# A colluding authorized writer and malicious store create a different valid fork
# from generation 5 and extend it one generation beyond the local checkpoint.
prev = "A5"
for generation in range(6, 12):
    digest = f"B{generation}"
    all_manifests[digest] = Manifest(generation, digest, prev)
    prev = digest
served = all_manifests["B11"]

print("protocol-v8 higher-generation checkpoint bypass model")
print(f"local checkpoint: generation {checkpoint.generation}, manifest {checkpoint.manifest_digest}")
print(f"served alternate fork: generation {served.generation}, manifest {served.digest}")
print(f"v8 checkpoint comparison accepts: {verify_checkpoint_v8(served, 'P-B11', 9999, checkpoint)}")
print(f"alternate chain valid to pinned genesis: {valid_chain_to_pinned_genesis(served, all_manifests)}")
print(f"alternate chain contains checkpointed manifest: {contains_checkpoint(served, all_manifests, checkpoint)}")
print("history after the fork point silently excluded:", [f"A{i}" for i in range(6, 11)])
print("revocation on observed branch bypassed by alternate fork: True")

assert verify_checkpoint_v8(served, "P-B11", 9999, checkpoint)
assert valid_chain_to_pinned_genesis(served, all_manifests)
assert not contains_checkpoint(served, all_manifests, checkpoint)

# Correct rule: when the served generation is greater, the proof chain must pass
# through the exact checkpoint digest at the exact checkpoint generation.
corrected = verify_checkpoint_v8(served, "P-B11", 9999, checkpoint) and contains_checkpoint(
    served, all_manifests, checkpoint
)
print(f"corrected ancestry-aware verifier accepts: {corrected}")
assert not corrected

```

### Output

```text
protocol-v8 higher-generation checkpoint bypass model
local checkpoint: generation 10, manifest A10
served alternate fork: generation 11, manifest B11
v8 checkpoint comparison accepts: True
alternate chain valid to pinned genesis: True
alternate chain contains checkpointed manifest: False
history after the fork point silently excluded: ['A6', 'A7', 'A8', 'A9', 'A10']
revocation on observed branch bypassed by alternate fork: True
corrected ancestry-aware verifier accepts: False

```

## Authorization-chain liveness model

### Source

```python
#!/usr/bin/env python3
"""Executable arithmetic model of Fubix v8 authorization-chain liveness.

Relevant implementation limits:
  * clean clients reject an authorization walk after MAX_TRAVERSAL=2048 proofs;
  * the store permits up to 4096 immutable children per Drop;
  * each Grant may persist up to 512 immutable children;
  * only Revision/Visibility children count against the 2048 history counter;
  * every Head transition persists one HeadAuthorization child;
  * each installed subordinate Grant consumes one GrantEnvelope and one
    HeadAuthorization child under the installing Grant.

The model constructs an honest-server-accepted sequence with a fully valid final
policy whose authorization chain has 2049 proofs, so every clean client rejects.
No malformed cryptographic object or malicious server is required.
"""
from dataclasses import dataclass

MAX_TRAVERSAL = 2048
MAX_DROP_CHILD_OBJECTS = 4096
MAX_GRANT_CHILD_OBJECTS = 512
MAX_GRANTS = 256

@dataclass
class GrantUsage:
    name: str
    live_objects: int = 0

    def consume(self, count: int = 1) -> None:
        assert self.live_objects + count <= MAX_GRANT_CHILD_OBJECTS
        self.live_objects += count

root = GrantUsage("root")
delegates = [GrantUsage(f"delegate-{i}") for i in range(1, 5)]

# Four valid direct subordinate grants. Each installation stores one immutable
# GrantEnvelope plus one immutable HeadAuthorization, both attributable to root.
authorization_chain = 0
drop_children = 0
for _ in delegates:
    root.consume(2)
    drop_children += 2
    authorization_chain += 1  # HeadDelegate authorization proof

# Alternate effective expiry between two legal future values. Every mutation
# persists one HeadAuthorization; it is not a Revision/Visibility history object.
target_expiry_mutations = MAX_TRAVERSAL + 1 - authorization_chain
actors = [root, *delegates]
for i in range(target_expiry_mutations):
    actor = actors[i % len(actors)]
    # Move to the next actor with quota when the round-robin choice is full.
    if actor.live_objects >= MAX_GRANT_CHILD_OBJECTS:
        actor = next(a for a in actors if a.live_objects < MAX_GRANT_CHILD_OBJECTS)
    actor.consume()
    drop_children += 1
    authorization_chain += 1

final_policy_grants = 1 + len(delegates)
history_objects = 0
clean_client_accepts = authorization_chain <= MAX_TRAVERSAL
store_accepts = (
    drop_children <= MAX_DROP_CHILD_OBJECTS
    and final_policy_grants <= MAX_GRANTS
    and all(a.live_objects <= MAX_GRANT_CHILD_OBJECTS for a in actors)
)

print("protocol-v8 authorization-chain liveness model")
print(f"final valid policy authorities: {final_policy_grants}")
print(f"immutable Drop children consumed: {drop_children}/{MAX_DROP_CHILD_OBJECTS}")
print(f"history objects consumed: {history_objects}/2048")
print(f"authorization proofs reachable from current Head: {authorization_chain}")
print("per-Grant immutable-object use:", {a.name: a.live_objects for a in actors})
print(f"honest store remains within every modeled quota: {store_accepts}")
print(f"clean client accepts complete authorization chain: {clean_client_accepts}")

assert authorization_chain == MAX_TRAVERSAL + 1
assert store_accepts
assert not clean_client_accepts

# A single root Grant hits its own immutable-child cap after four Grant installs
# and 504 further non-semantic Head mutations. For a semantic edit, three child
# objects are normally required: Revision, HeadTransition, HeadAuthorization.
root_semantic_edits_without_delegation = MAX_GRANT_CHILD_OBJECTS // 3
print(f"single-Grant upper bound for three-child semantic edits: {root_semantic_edits_without_delegation}")
print(f"average over 180 days: {root_semantic_edits_without_delegation / 180:.3f} edits/day")

```

### Output

```text
protocol-v8 authorization-chain liveness model
final valid policy authorities: 5
immutable Drop children consumed: 2053/4096
history objects consumed: 0/2048
authorization proofs reachable from current Head: 2049
per-Grant immutable-object use: {'root': 417, 'delegate-1': 409, 'delegate-2': 409, 'delegate-3': 409, 'delegate-4': 409}
honest store remains within every modeled quota: True
clean client accepts complete authorization chain: False
single-Grant upper bound for three-child semantic edits: 170
average over 180 days: 0.944 edits/day

```

## Evidence boundary

The line extracts are from the safely extracted `xcy.zip` tree identified at the top of this annex. The executable models are abstractions of the cited verification predicates and do not claim a memory-corruption exploit or cryptographic primitive break. Full binary integration remains required once the Rust toolchain and complete test environment are available.
