# Fubix protocol v5 static-review evidence annex

Generated: 2026-08-30T20:48:46.258233+00:00

## Artifact identity

```text
f9ab6a835b895ad76a2ef420a7331c438da5ffc5193aefad72b4f7c2668ccc30  web/fubix_web.wasm
f261a9c98efeb52dc5288048f5ac704cea00adc9d1c955771714d974d24de12d  /mnt/data/asd13.zip
git commit: b6e9cb1bbe4b87c25ea4024787c21638126765e4
workspace version: 0.5.0
protocol version: 5
license: AGPL-3.0-or-later
```

## Verification boundary

- Rust/Cargo were absent. An isolated Rust 1.90 installation could not be downloaded because DNS/network access was unavailable. Rust tests, Clippy, Miri, fuzzers, RustSec, cargo-deny, and a source rebuild of the shipped WebAssembly therefore remain unverified in this review environment.
- JavaScript syntax, Python byte-compilation, shell syntax, WebAssembly magic/version, release-verifier regressions, and the executable protocol model were checked independently.
- Source contains 439 `#[test]`/`#[tokio::test]` attributes and zero `proptest!` sites. The repository claims 442 locked tests; that claim could not be independently executed.

### Release-verifier regression execution

```text
test_distinct_threshold_signatures_are_accepted (__main__.ReleaseVerificationTests.test_distinct_threshold_signatures_are_accepted) ... ok
test_incomplete_release_tree_is_rejected (__main__.ReleaseVerificationTests.test_incomplete_release_tree_is_rejected) ... ok
test_one_key_cannot_be_counted_as_two_operators (__main__.ReleaseVerificationTests.test_one_key_cannot_be_counted_as_two_operators) ... ok
test_same_version_cannot_be_replaced_by_another_manifest (__main__.ReleaseVerificationTests.test_same_version_cannot_be_replaced_by_another_manifest) ... ok

----------------------------------------------------------------------
Ran 4 tests in 8.550s

OK
```

### Executable model execution

```text
commitment fields covered: 20/20; same-nonce mutations rejected: 19/19
foreign delete after accepted nonce: rejected; victim present
epoch cutover: scoped loaded 2 current objects; root loaded all 3
visibility: floor snapshot preserved; Grant/Persona/context mutations rejected
revocation: revoked Grant cannot authorize a later child or event
malicious server: pinned rollback detected; clean-client rollback remains external (clean_client_detects=False)
RESULT: all modeled v5 safety invariants hold
```

The executable-model output byte-matched `docs/fubix-v5-executable-model-output.txt`.

## Load-bearing source extracts

### `crates/fubix-store/src/engine.rs:736-839` — Head transition accepts selection shape without binding the selected digest to a stored revision or its parents

```rust
   736 |     let selection_same =
   737 |         before.selected_heads == after.selected_heads && before.selection == after.selection;
   738 |     let visibility_same = before.visibility == after.visibility;
   739 |     let grants_same = before.grants == after.grants;
   740 |     let witness_same = before.witness == after.witness;
   741 |     let epoch_header_same = old.header.key_epoch == new.header.key_epoch;
   742 |     let epoch_cell_same = before.epoch == after.epoch;
   743 |     let epoch_same = epoch_header_same && epoch_cell_same;
   744 |     let requested_expiry_same = requested_expiry == record.expiry;
   745 |     let expiry_cell_same = before.expiry == after.expiry;
   746 |     let expiry_same = requested_expiry_same && expiry_cell_same;
   747 |     let edit_shape = (before.selected_heads.len() == 1
   748 |         && after.selected_heads.len() == 1
   749 |         && before.selected_heads != after.selected_heads)
   750 |         || (after.selected_heads.len() == before.selected_heads.len().saturating_add(1)
   751 |             && before
   752 |                 .selected_heads
   753 |                 .iter()
   754 |                 .all(|head| after.selected_heads.binary_search(head).is_ok()));
   755 | 
   756 |     match operation {
   757 |         Operation::HeadEdit => {
   758 |             !selection_same
   759 |                 && edit_shape
   760 |                 && visibility_same
   761 |                 && grants_same
   762 |                 && witness_same
   763 |                 && epoch_same
   764 |                 && expiry_same
   765 |                 && authorities.is_none()
   766 |         }
   767 |         Operation::HeadMerge => {
   768 |             !selection_same
   769 |                 && before.selected_heads.len() > 1
   770 |                 && after.selected_heads.len() == 1
   771 |                 && visibility_same
   772 |                 && grants_same
   773 |                 && witness_same
   774 |                 && epoch_same
   775 |                 && expiry_same
   776 |                 && authorities.is_none()
   777 |         }
   778 |         Operation::HeadVisibility => {
   779 |             selection_same
   780 |                 && !visibility_same
   781 |                 && grants_same
   782 |                 && witness_same
   783 |                 && epoch_same
   784 |                 && expiry_same
   785 |                 && authorities.is_none()
   786 |         }
   787 |         Operation::HeadExpiry => {
   788 |             selection_same
   789 |                 && visibility_same
   790 |                 && grants_same
   791 |                 && witness_same
   792 |                 && epoch_same
   793 |                 && !requested_expiry_same
   794 |                 && !expiry_cell_same
   795 |                 && authorities.is_none()
   796 |         }
   797 |         Operation::HeadRotate => {
   798 |             !selection_same
   799 |                 && after.selected_heads.len() == 1
   800 |                 && visibility_same
   801 |                 && grants_same
   802 |                 && witness_same
   803 |                 && !epoch_header_same
   804 |                 && !epoch_cell_same
   805 |                 && new.header.key_epoch == old.header.key_epoch.saturating_add(1)
   806 |                 && expiry_same
   807 |                 && authorities.is_none()
   808 |         }
   809 |         Operation::HeadDelegate => {
   810 |             selection_same
   811 |                 && visibility_same
   812 |                 && witness_same
   813 |                 && epoch_same
   814 |                 && expiry_same
   815 |                 && !grants_same
   816 |                 && authorities
   817 |                     .is_some_and(|next| delegated_authorities(&record.authorities, next, signer))
   818 |         }
   819 |         Operation::HeadRevoke => {
   820 |             selection_same
   821 |                 && visibility_same
   822 |                 && witness_same
   823 |                 && epoch_same
   824 |                 && expiry_same
   825 |                 && !grants_same
   826 |                 && authorities
   827 |                     .is_some_and(|next| revoked_authorities(&record.authorities, next, signer))
   828 |         }
   829 |         Operation::HeadWitness => {
   830 |             selection_same
   831 |                 && visibility_same
   832 |                 && grants_same
   833 |                 && !witness_same
   834 |                 && epoch_same
   835 |                 && expiry_same
   836 |                 && authorities.is_none()
   837 |         }
   838 |         _ => false,
   839 |     }
```

### `crates/fubix-proto/src/objects/revision.rs:48-200` — Revision structure permits an empty parent set at any nonzero parent generation and caps parents at 16

```rust
    48 | /// Largest number of parents one revision may name.
    49 | pub const MAX_PARENTS: usize = 16;
    50 | /// Largest number of attachments one revision may name.
    51 | pub const MAX_ATTACHMENTS: usize = 64;
    52 | /// Largest revision payload, before compression and padding.
    53 | pub const MAX_PAYLOAD_LEN: usize = 4 << 20;
    54 | 
    55 | /// Whether a revision carries a full snapshot or a patch against its parent.
    56 | ///
    57 | /// §13.6: storing `r` snapshots of size `m` costs `O(rm)`; patches with periodic
    58 | /// checkpoints cost `O(m0 + sum of patches + checkpoints)`. Checkpoints are
    59 | /// created after a bounded patch count or once cumulative patch size exceeds a
    60 | /// configured fraction of the snapshot.
    61 | #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    62 | pub enum PayloadKind {
    63 |     /// The complete content at this revision.
    64 |     Snapshot = 1,
    65 |     /// A difference against the single parent.
    66 |     Patch = 2,
    67 | }
    68 | 
    69 | impl PayloadKind {
    70 |     const fn code(self) -> u64 {
    71 |         self as u64
    72 |     }
    73 | 
    74 |     const fn from_code(code: u64) -> Option<Self> {
    75 |         match code {
    76 |             1 => Some(Self::Snapshot),
    77 |             2 => Some(Self::Patch),
    78 |             _ => None,
    79 |         }
    80 |     }
    81 | }
    82 | 
    83 | /// A reference to an attachment object stored separately.
    84 | #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    85 | pub struct AttachmentRef {
    86 |     /// BLAKE3 digest of the attachment plaintext; also its address input.
    87 |     pub digest: Digest,
    88 |     /// Plaintext length, so a client can refuse before downloading.
    89 |     pub len: u64,
    90 | }
    91 | 
    92 | impl Encode for AttachmentRef {
    93 |     fn encode(&self, writer: &mut Writer) {
    94 |         let mut map = writer.map(2);
    95 |         self.digest.encode(map.key(1));
    96 |         map.key(2).uint(self.len);
    97 |         map.finish();
    98 |     }
    99 | }
   100 | 
   101 | impl Decode for AttachmentRef {
   102 |     fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
   103 |         let mut map = reader.map()?;
   104 |         let digest = Digest::decode(map.key(1)?)?;
   105 |         let len = map.key(2)?.uint()?;
   106 |         map.end()?;
   107 |         Ok(Self { digest, len })
   108 |     }
   109 | }
   110 | 
   111 | /// The signed body of a revision, exactly as §13.1 specifies it.
   112 | #[derive(Debug, Clone, PartialEq, Eq)]
   113 | pub struct RevisionBody {
   114 |     /// Protocol version and algorithm suite.
   115 |     pub version: Version,
   116 |     /// This revision's identifier, which also derives its address.
   117 |     pub revision_id: RevisionId,
   118 |     /// Hashes of the parent revisions: none for the first, one for an ordinary
   119 |     /// edit, two or more for a merge.
   120 |     pub parents: Vec<Digest>,
   121 |     /// The content epoch whose key seals this revision.
   122 |     pub key_epoch: u32,
   123 |     /// The Grant under whose authority this revision was written.
   124 |     pub grant_id: GrantId,
   125 |     /// Opaque Drop scope, preventing cross-Drop replay of an attributed body.
   126 |     pub scope: DropScope,
   127 |     /// Stable commitment to the exact Grant/Persona/rights tuple used to write.
   128 |     pub grant_commitment: Digest,
   129 |     /// Signed Head manifest that was current when this child was authorized.
   130 |     pub parent_manifest: Digest,
   131 |     /// Generation of that parent Head state.
   132 |     pub parent_generation: u64,
   133 |     /// The author's per-Drop Persona public key.
   134 |     ///
   135 |     /// §6.2.8 records why this field must exist: the reviewed prototype stored a
   136 |     /// Sigil string and a signature but no key and no authenticated mapping from
   137 |     /// Sigil to key, so the signature was structurally unverifiable by the very
   138 |     /// audience it was for. Carrying the key makes verification possible from the
   139 |     /// read capability alone.
   140 |     pub persona: VerifyingKey,
   141 |     /// Version of the alias rendering, so a Sigil change is explicit.
   142 |     pub alias_version: u16,
   143 |     /// The author's own clock.
   144 |     ///
   145 |     /// Untrusted by construction (`A-08`). It is forgeable by the author, which
   146 |     /// is a feature for deniability and a defect for audit; the interface must
   147 |     /// label it as client-asserted rather than presenting it as a fact.
   148 |     pub client_time: Timestamp,
   149 |     /// Whether the payload is a snapshot or a patch.
   150 |     pub payload_kind: PayloadKind,
   151 |     /// The canonical encoding of a [`super::Document`], or a patch against the parent.
   152 |     pub payload: Vec<u8>,
   153 |     /// Attachments this revision references.
   154 |     pub attachments: Vec<AttachmentRef>,
   155 | }
   156 | 
   157 | impl RevisionBody {
   158 |     /// Whether this revision is the root of the DAG.
   159 |     pub fn is_initial(&self) -> bool {
   160 |         self.parents.is_empty()
   161 |     }
   162 | 
   163 |     /// Whether this revision merges concurrent heads.
   164 |     pub fn is_merge(&self) -> bool {
   165 |         self.parents.len() > 1
   166 |     }
   167 | 
   168 |     /// Checks the structural invariants that the DAG relies on.
   169 |     pub fn validate(&self) -> Result<(), RevisionError> {
   170 |         if self.parent_generation == 0 || self.parent_manifest == Digest::default() {
   171 |             return Err(RevisionError::WrongHeadContext);
   172 |         }
   173 |         if self.parents.len() > MAX_PARENTS {
   174 |             return Err(RevisionError::TooManyParents);
   175 |         }
   176 |         if self.attachments.len() > MAX_ATTACHMENTS {
   177 |             return Err(RevisionError::TooManyAttachments);
   178 |         }
   179 |         if self.payload.len() > MAX_PAYLOAD_LEN {
   180 |             return Err(RevisionError::PayloadTooLarge);
   181 |         }
   182 |         // Parents are a set, in canonical order: a repeated or unordered parent
   183 |         // list would give one logical revision several distinct encodings and
   184 |         // therefore several distinct hashes.
   185 |         if self.parents.windows(2).any(|pair| pair[0] >= pair[1]) {
   186 |             return Err(RevisionError::UnorderedParents);
   187 |         }
   188 |         if self
   189 |             .attachments
   190 |             .windows(2)
   191 |             .any(|pair| pair[0].digest >= pair[1].digest)
   192 |         {
   193 |             return Err(RevisionError::UnorderedAttachments);
   194 |         }
   195 |         // A patch needs exactly one parent to be a patch *against*.
   196 |         if self.payload_kind == PayloadKind::Patch && self.parents.len() != 1 {
   197 |             return Err(RevisionError::PatchWithoutSingleParent);
   198 |         }
   199 |         Ok(())
   200 |     }
```

### `crates/fubix-proto/src/objects/head.rs:46-59` — Head permits 32 simultaneous tips

```rust
    46 | /// Largest number of concurrent heads the DAG may present before a merge is
    47 | /// required.
    48 | pub const MAX_HEADS: usize = 32;
    49 | 
    50 | /// Maximum number of independent witness receipts carried by one Head.
    51 | pub const MAX_WITNESSES: usize = 8;
    52 | 
    53 | /// Last content epoch accepted by the v5 format. Rotation cutovers compact a
    54 | /// current-state share to one key, so this is a malformed-state bound rather
    55 | /// than a capability-size limit.
    56 | pub const MAX_CONTENT_EPOCH: u32 = 65_535;
    57 | 
    58 | /// Maximum resolved visibility entries carried by one rotation cutover.
    59 | pub const MAX_VISIBILITY_SNAPSHOT: usize = 4096;
```

### `crates/fubix-client/src/drop.rs:443-545` — Honest edit publishes a revision by changing the Head selection; conflict handling can accumulate sibling tips

```rust
   443 |     /// Appends a revision carrying `document` and selects it as the new Head.
   444 |     pub async fn edit(&mut self, document: &Document) -> Result<Digest> {
   445 |         self.capability.require(Rights::EDIT)?;
   446 |         document.validate()?;
   447 | 
   448 |         let parents = self.head.heads.clone();
   449 |         let base = parents
   450 |             .last()
   451 |             .copied()
   452 |             .and_then(|tip| self.document_at(tip).ok());
   453 | 
   454 |         // A patch when there is a single parent and a recent snapshot; a snapshot
   455 |         // otherwise, so that reconstruction never walks an unbounded chain.
   456 |         let (kind, payload) = match (&base, parents.len()) {
   457 |             (Some(base_document), 1)
   458 |                 if self.patch_chain_length(parents[0]) < self.options.checkpoint_interval =>
   459 |             {
   460 |                 let patch = DocumentPatch::between(base_document, document);
   461 |                 (PayloadKind::Patch, patch.to_canonical())
   462 |             }
   463 |             _ => (PayloadKind::Snapshot, document.to_canonical()),
   464 |         };
   465 | 
   466 |         self.append(parents, kind, payload).await
   467 |     }
   468 | 
   469 |     /// Appends a revision without selecting it, for an `APPEND`-only holder.
   470 |     pub async fn append_only(&mut self, document: &Document) -> Result<Digest> {
   471 |         self.capability.require(Rights::APPEND)?;
   472 |         document.validate()?;
   473 |         let parents = self.head.heads.clone();
   474 |         let hash = self
   475 |             .write_new_revision(parents, PayloadKind::Snapshot, document.to_canonical())
   476 |             .await?;
   477 |         Ok(hash)
   478 |     }
   479 | 
   480 |     fn patch_chain_length(&self, tip: Digest) -> usize {
   481 |         let mut length = 0;
   482 |         let mut current = tip;
   483 |         while let Some(revision) = self.revisions.get(&current) {
   484 |             if revision.body.payload_kind == PayloadKind::Snapshot {
   485 |                 break;
   486 |             }
   487 |             length += 1;
   488 |             let Some(parent) = revision.body.parents.first() else {
   489 |                 break;
   490 |             };
   491 |             current = *parent;
   492 |             if length > MAX_TRAVERSAL {
   493 |                 break;
   494 |             }
   495 |         }
   496 |         length
   497 |     }
   498 | 
   499 |     async fn append(
   500 |         &mut self,
   501 |         parents: Vec<Digest>,
   502 |         kind: PayloadKind,
   503 |         payload: Vec<u8>,
   504 |     ) -> Result<Digest> {
   505 |         let expected_parents = parents.clone();
   506 |         let hash = self.write_new_revision(parents, kind, payload).await?;
   507 |         let next = self.head.advance(|state| {
   508 |             if state.heads == expected_parents {
   509 |                 state.heads = vec![hash];
   510 |             } else {
   511 |                 // Authorization may have observed a newer Head than the caller
   512 |                 // originally edited. Preserve those concurrent tips and publish
   513 |                 // this revision as a sibling branch.
   514 |                 state.heads.push(hash);
   515 |             }
   516 |         });
   517 |         match self.commit(Operation::HeadEdit, next).await {
   518 |             Ok(_) => {}
   519 |             Err(ClientError::Conflict) => {
   520 |                 // The immutable revision already exists. Preserve that exact
   521 |                 // hash while repeatedly reconciling with the current Head; a
   522 |                 // fresh edit would orphan the losing ciphertext.
   523 |                 let orphan = self
   524 |                     .revisions
   525 |                     .get(&hash)
   526 |                     .cloned()
   527 |                     .ok_or(ClientError::IncompleteHistory)?;
   528 |                 loop {
   529 |                     self.refresh().await?;
   530 |                     self.revisions.insert(hash, orphan.clone());
   531 |                     let next = self.head.advance(|state| {
   532 |                         state.heads.push(hash);
   533 |                         state.heads.sort_unstable();
   534 |                         state.heads.dedup();
   535 |                     });
   536 |                     match self.commit(Operation::HeadEdit, next).await {
   537 |                         Ok(_) => break,
   538 |                         Err(ClientError::Conflict) => {}
   539 |                         Err(error) => return Err(error),
   540 |                     }
   541 |                 }
   542 |             }
   543 |             Err(error) => return Err(error),
   544 |         }
   545 |         Ok(hash)
```

### `crates/fubix-client/src/drop.rs:626-653` — Merge creates one revision with every current tip as parent

```rust
   626 |     /// Merges every current branch into one revision.
   627 |     ///
   628 |     /// The merged document takes, for each file name, the version from the
   629 |     /// greatest branch hash, and preserves every differing version alongside it
   630 |     /// as `<name>.conflict-<branch>`. Deterministic, lossless, and it never
   631 |     /// silently discards an edit — which is the property §6.2.5 says a
   632 |     /// last-writer-wins design fails to provide.
   633 |     pub async fn merge(&mut self) -> Result<Digest> {
   634 |         self.capability.require(Rights::MERGE)?;
   635 |         if self.head.heads.len() < 2 {
   636 |             return Err(ClientError::Verification(
   637 |                 "there is nothing to merge".into(),
   638 |             ));
   639 |         }
   640 |         let branches: Vec<(Digest, Document)> = self
   641 |             .head
   642 |             .heads
   643 |             .iter()
   644 |             .map(|hash| self.document_at(*hash).map(|document| (*hash, document)))
   645 |             .collect::<Result<_>>()?;
   646 |         let merged = merge_documents(&branches);
   647 |         let parents = self.head.heads.clone();
   648 |         let hash = self
   649 |             .write_new_revision(parents, PayloadKind::Snapshot, merged.to_canonical())
   650 |             .await?;
   651 |         let next = self.head.advance(|state| state.heads = vec![hash]);
   652 |         self.commit(Operation::HeadMerge, next).await?;
   653 |         Ok(hash)
```

### `crates/fubix-client/src/drop.rs:675-782` — Visibility event is stored, then the Head visibility pointer is changed independently

```rust
   675 |     async fn append_visibility(
   676 |         &mut self,
   677 |         target: Digest,
   678 |         hidden: bool,
   679 |         audience: Audience,
   680 |     ) -> Result<Digest> {
   681 |         self.capability.require(Rights::HIDE)?;
   682 |         if !self.revisions.contains_key(&target) {
   683 |             return Err(ClientError::Verification(
   684 |                 "no such revision in this Drop".into(),
   685 |             ));
   686 |         }
   687 |         let epoch_key = self.epoch_key(self.head.key_epoch)?;
   688 |         let body = VisibilityBody {
   689 |             version: self.head.version,
   690 |             event_id: EventId::random()?,
   691 |             target,
   692 |             hidden,
   693 |             audience,
   694 |             actor: self.persona.public(),
   695 |             grant_id: self.grant_id(),
   696 |             scope: self.capability.scope,
   697 |             key_epoch: self.head.key_epoch,
   698 |             grant_commitment: self
   699 |                 .head
   700 |                 .grant(self.grant_id())
   701 |                 .ok_or(ClientError::Unauthorized)?
   702 |                 .attribution_commitment(),
   703 |             parent_manifest: self
   704 |                 .head_sealed
   705 |                 .header
   706 |                 .head_manifest
   707 |                 .ok_or(ClientError::Tampered)?
   708 |                 .commitment(),
   709 |             parent_generation: self.head.generation,
   710 |             client_time: self.session.now(),
   711 |             time_source: VisibilityTimeSource::ClientAsserted,
   712 |             parent: self.head.visibility_tip,
   713 |         };
   714 |         let event = match self.head.attribution {
   715 |             AttributionMode::Audit => VisibilityEvent::sign(body, self.persona.signing_key()),
   716 |             AttributionMode::GroupAmbiguous => VisibilityEvent::tag_group(body, &epoch_key),
   717 |             _ => VisibilityEvent::unattributed(body),
   718 |         };
   719 |         let hash = event.hash();
   720 | 
   721 |         let locator_key = self.locator_key()?;
   722 |         let locator = locator_key.visibility(hash);
   723 |         let sealed = fubix_proto::objects::seal(
   724 |             ObjectHeader::new(
   725 |                 self.head.version,
   726 |                 ObjectKind::Visibility,
   727 |                 self.head.key_epoch,
   728 |                 Discriminator::from_id(event.body.event_id.to_bytes()),
   729 |             )
   730 |             .with_child_context(ChildContext {
   731 |                 anchor: self.locator()?,
   732 |                 scope: self.capability.scope,
   733 |                 head_manifest: self
   734 |                     .head_sealed
   735 |                     .header
   736 |                     .head_manifest
   737 |                     .ok_or(ClientError::Tampered)?
   738 |                     .commitment(),
   739 |                 head_generation: self.head.generation,
   740 |                 grant_id: self.grant_id(),
   741 |                 grant_commitment: self
   742 |                     .head
   743 |                     .grant(self.grant_id())
   744 |                     .ok_or(ClientError::Unauthorized)?
   745 |                     .attribution_commitment(),
   746 |             }),
   747 |             locator,
   748 |             &epoch_key,
   749 |             self.head.padding,
   750 |             0,
   751 |             &event,
   752 |         )?;
   753 |         self.session
   754 |             .create(
   755 |                 ObjectKind::Visibility,
   756 |                 locator,
   757 |                 sealed,
   758 |                 Vec::new(),
   759 |                 Some((
   760 |                     self.locator()?,
   761 |                     self.head.generation,
   762 |                     self.head_sealed
   763 |                         .header
   764 |                         .head_manifest
   765 |                         .ok_or(ClientError::Tampered)?
   766 |                         .commitment(),
   767 |                 )),
   768 |                 &self.authority_seed()?.signing_key(),
   769 |                 self.grant_id(),
   770 |                 self.head.expiry,
   771 |             )
   772 |             .await?;
   773 | 
   774 |         let next = self.head.advance(|state| state.visibility_tip = Some(hash));
   775 |         self.commit(Operation::HeadVisibility, next).await?;
   776 |         self.events.push(event);
   777 |         if hidden {
   778 |             self.visibility.insert(target, audience);
   779 |         } else {
   780 |             self.visibility.remove(&target);
   781 |         }
   782 |         Ok(hash)
```

### `crates/fubix-client/src/drop.rs:791-855` — Rotation creates a snapshot with every current tip as parent

```rust
   791 |     pub async fn rotate(&mut self) -> Result<u32> {
   792 |         self.capability.require(Rights::ROTATE)?;
   793 |         for _ in 0..4 {
   794 |             let epoch = self
   795 |                 .head
   796 |                 .key_epoch
   797 |                 .checked_add(1)
   798 |                 .filter(|epoch| *epoch <= fubix_proto::objects::head::MAX_CONTENT_EPOCH)
   799 |                 .ok_or_else(|| {
   800 |                     ClientError::Verification("this Drop has exhausted its key epochs".into())
   801 |                 })?;
   802 |             let parents = self.head.heads.clone();
   803 |             if parents.is_empty() {
   804 |                 return Err(ClientError::IncompleteHistory);
   805 |             }
   806 |             let branches = parents
   807 |                 .iter()
   808 |                 .map(|hash| self.document_at(*hash).map(|document| (*hash, document)))
   809 |                 .collect::<Result<Vec<_>>>()?;
   810 |             let document = if branches.len() == 1 {
   811 |                 branches[0].1.clone()
   812 |             } else {
   813 |                 merge_documents(&branches)
   814 |             };
   815 |             let parent_manifest = self.head_manifest()?;
   816 |             let parent_generation = self.head.generation;
   817 |             let snapshot = self
   818 |                 .write_new_revision_once(
   819 |                     parents.clone(),
   820 |                     PayloadKind::Snapshot,
   821 |                     document.to_canonical(),
   822 |                     epoch,
   823 |                 )
   824 |                 .await?;
   825 |             let visibility_snapshot = self
   826 |                 .visibility
   827 |                 .iter()
   828 |                 .map(|(target, audience)| VisibilityMark {
   829 |                     target: *target,
   830 |                     audience: *audience,
   831 |                 })
   832 |                 .collect();
   833 |             let cutover = EpochCutover {
   834 |                 snapshot,
   835 |                 history_floor: snapshot,
   836 |                 previous_heads: parents,
   837 |                 visibility_floor: self.head.visibility_tip,
   838 |                 visibility_snapshot,
   839 |                 parent_manifest,
   840 |                 parent_generation,
   841 |                 new_epoch: epoch,
   842 |                 prior_history: PriorHistoryPolicy::RootOnly,
   843 |             };
   844 |             let next = self.head.advance(|state| {
   845 |                 state.heads = vec![snapshot];
   846 |                 state.key_epoch = epoch;
   847 |                 state.cutover = Some(cutover);
   848 |             });
   849 |             match self.commit(Operation::HeadRotate, next).await {
   850 |                 Ok(_) => return Ok(epoch),
   851 |                 Err(ClientError::Conflict) => self.refresh().await?,
   852 |                 Err(error) => return Err(error),
   853 |             }
   854 |         }
   855 |         Err(ClientError::Conflict)
```

### `crates/fubix-client/src/drop.rs:1191-1275` — History is discovered only by traversing from currently selected tips and is bounded at 4096

```rust
  1191 |     async fn load_history(&mut self) -> Result<()> {
  1192 |         let locator_key = self.locator_key()?;
  1193 |         let head_locator = self.locator()?;
  1194 |         let full_history = matches!(self.capability.content, ContentAccess::Root(_));
  1195 |         let cutover = self.head.cutover.clone();
  1196 |         let traverse_visibility_to_root = full_history || cutover.is_none();
  1197 |         let history_floor = cutover.as_ref().map(|value| value.history_floor);
  1198 |         let mut reached_history_floor = history_floor.is_none();
  1199 | 
  1200 |         // Revisions, breadth-first from the tips, following parent hashes.
  1201 |         let mut queue: VecDeque<Digest> = self.head.heads.iter().copied().collect();
  1202 |         let mut seen: BTreeSet<Digest> = BTreeSet::new();
  1203 |         while let Some(hash) = queue.pop_front() {
  1204 |             if !seen.insert(hash) {
  1205 |                 continue;
  1206 |             }
  1207 |             if seen.len() > MAX_TRAVERSAL {
  1208 |                 return Err(ClientError::IncompleteHistory);
  1209 |             }
  1210 |             let locator = locator_key.revision(hash);
  1211 |             let Some(stored) = self.session.fetch(locator).await? else {
  1212 |                 return Err(ClientError::IncompleteHistory);
  1213 |             };
  1214 |             let epoch_key = self.epoch_key(stored.payload.header.key_epoch)?;
  1215 |             let revision: Revision = fubix_proto::objects::open(
  1216 |                 &stored.payload,
  1217 |                 ObjectKind::Revision,
  1218 |                 locator,
  1219 |                 &epoch_key,
  1220 |             )?;
  1221 |             // The address was derived from the hash, so a mismatch means the
  1222 |             // service served something other than what was asked for.
  1223 |             if revision.hash() != hash {
  1224 |                 return Err(ClientError::Tampered);
  1225 |             }
  1226 |             if revision.body.version != self.head.version
  1227 |                 || revision.body.key_epoch != stored.payload.header.key_epoch
  1228 |                 || stored.payload.header.child_context.is_none_or(|context| {
  1229 |                     context.anchor != head_locator
  1230 |                         || context.scope != revision.body.scope
  1231 |                         || context.head_manifest != revision.body.parent_manifest
  1232 |                         || context.head_generation != revision.body.parent_generation
  1233 |                         || context.grant_id != revision.body.grant_id
  1234 |                         || context.grant_commitment != revision.body.grant_commitment
  1235 |                 })
  1236 |             {
  1237 |                 return Err(ClientError::Tampered);
  1238 |             }
  1239 |             revision
  1240 |                 .verify_authorized(
  1241 |                     self.head.attribution,
  1242 |                     Some(&epoch_key),
  1243 |                     self.capability.scope,
  1244 |                     &self.head.grants,
  1245 |                 )
  1246 |                 .map_err(|error| ClientError::Verification(error.to_string()))?;
  1247 |             if !full_history && revision.body.key_epoch != self.head.key_epoch {
  1248 |                 return Err(ClientError::Tampered);
  1249 |             }
  1250 |             let at_floor = Some(hash) == history_floor;
  1251 |             if at_floor {
  1252 |                 let floor = cutover.as_ref().ok_or(ClientError::Tampered)?;
  1253 |                 if revision.body.payload_kind != PayloadKind::Snapshot
  1254 |                     || revision.body.key_epoch != floor.new_epoch
  1255 |                     || revision.body.parents != floor.previous_heads
  1256 |                     || revision.body.parent_manifest != floor.parent_manifest
  1257 |                     || revision.body.parent_generation != floor.parent_generation
  1258 |                 {
  1259 |                     return Err(ClientError::Tampered);
  1260 |                 }
  1261 |                 reached_history_floor = true;
  1262 |             } else if !full_history && history_floor.is_some() && revision.body.parents.is_empty() {
  1263 |                 return Err(ClientError::Tampered);
  1264 |             }
  1265 |             self.revisions.insert(hash, revision.clone());
  1266 |             if at_floor && !full_history {
  1267 |                 continue;
  1268 |             }
  1269 |             for parent in &revision.body.parents {
  1270 |                 queue.push_back(*parent);
  1271 |             }
  1272 |         }
  1273 |         if !reached_history_floor {
  1274 |             return Err(ClientError::Tampered);
  1275 |         }
```

### `crates/fubix-client/src/drop.rs:1277-1331` — Scoped visibility loader requires every post-cutover event target to be present in the scoped revision map

```rust
  1277 |         // The visibility chain, newest first, then replayed forwards.
  1278 |         let mut events = Vec::new();
  1279 |         let mut cursor = self.head.visibility_tip;
  1280 |         let visibility_floor = cutover.as_ref().and_then(|value| value.visibility_floor);
  1281 |         let scoped_stop = (!full_history).then_some(visibility_floor).flatten();
  1282 |         while cursor.is_some() && (traverse_visibility_to_root || cursor != scoped_stop) {
  1283 |             let hash = cursor.ok_or(ClientError::Tampered)?;
  1284 |             if events.len() > MAX_TRAVERSAL {
  1285 |                 return Err(ClientError::Tampered);
  1286 |             }
  1287 |             let locator = locator_key.visibility(hash);
  1288 |             let Some(stored) = self.session.fetch(locator).await? else {
  1289 |                 return Err(ClientError::IncompleteHistory);
  1290 |             };
  1291 |             let epoch_key = self.epoch_key(stored.payload.header.key_epoch)?;
  1292 |             let event: VisibilityEvent = fubix_proto::objects::open(
  1293 |                 &stored.payload,
  1294 |                 ObjectKind::Visibility,
  1295 |                 locator,
  1296 |                 &epoch_key,
  1297 |             )?;
  1298 |             if event.hash() != hash {
  1299 |                 return Err(ClientError::Tampered);
  1300 |             }
  1301 |             if event.body.version != self.head.version
  1302 |                 || event.body.key_epoch != stored.payload.header.key_epoch
  1303 |                 || (!full_history && event.body.key_epoch != self.head.key_epoch)
  1304 |                 || stored.payload.header.child_context.is_none_or(|context| {
  1305 |                     context.anchor != head_locator
  1306 |                         || context.scope != event.body.scope
  1307 |                         || context.head_manifest != event.body.parent_manifest
  1308 |                         || context.head_generation != event.body.parent_generation
  1309 |                         || context.grant_id != event.body.grant_id
  1310 |                         || context.grant_commitment != event.body.grant_commitment
  1311 |                 })
  1312 |             {
  1313 |                 return Err(ClientError::Tampered);
  1314 |             }
  1315 |             event
  1316 |                 .verify_authorized(
  1317 |                     self.head.attribution,
  1318 |                     Some(&epoch_key),
  1319 |                     self.capability.scope,
  1320 |                     &self.head.grants,
  1321 |                 )
  1322 |                 .map_err(|error| ClientError::Verification(error.to_string()))?;
  1323 |             if !self.revisions.contains_key(&event.body.target) {
  1324 |                 return Err(ClientError::Tampered);
  1325 |             }
  1326 |             cursor = event.body.parent;
  1327 |             events.push(event);
  1328 |         }
  1329 |         if !traverse_visibility_to_root && cursor != visibility_floor {
  1330 |             return Err(ClientError::Tampered);
  1331 |         }
```

### `crates/fubix-client/src/drop.rs:960-992` — Grant-record insertion is publicly callable and accepts a bare summary after only a DELEGATE check

```rust
   960 |     /// Records a countersigned Grant against the Drop and registers its key.
   961 |     pub async fn install_grant(&mut self, grant: &fubix_proto::objects::Grant) -> Result<()> {
   962 |         if self.grant_id() != ROOT_GRANT_ID {
   963 |             return Err(ClientError::Unauthorized);
   964 |         }
   965 |         grant.verify(None, self.capability.rights, self.session.now())?;
   966 |         self.record_grant(grant.record()).await
   967 |     }
   968 | 
   969 |     /// Installs a nested Grant after verifying it against its authenticated,
   970 |     /// non-revoked immediate parent.
   971 |     pub async fn install_subgrant(
   972 |         &mut self,
   973 |         grant: &fubix_proto::objects::Grant,
   974 |         parent: &fubix_proto::objects::Grant,
   975 |     ) -> Result<()> {
   976 |         self.capability.require(Rights::DELEGATE)?;
   977 |         self.head
   978 |             .grant(parent.record().grant_id)
   979 |             .filter(|record| !record.revoked && record.grant_hash == parent.hash())
   980 |             .ok_or_else(|| {
   981 |                 ClientError::Verification("parent Grant is not current on this Drop".into())
   982 |             })?;
   983 |         grant.verify(Some(parent), self.capability.rights, self.session.now())?;
   984 |         self.record_grant(grant.record()).await
   985 |     }
   986 | 
   987 |     /// Records a Grant against the Drop and registers its key with the service.
   988 |     pub async fn record_grant(&mut self, record: GrantRecord) -> Result<()> {
   989 |         self.capability.require(Rights::DELEGATE)?;
   990 |         let next = self.head.advance(|state| state.grants.push(record));
   991 |         self.commit(Operation::HeadDelegate, next).await.map(|_| ())
   992 |     }
```

### `crates/fubix-proto/src/objects/grant.rs:597-713` — Grantor signature is optional, while full Grant objects are reduced to summaries

```rust
   597 | /// A complete, countersigned Grant.
   598 | #[derive(Debug, Clone, PartialEq, Eq)]
   599 | pub struct Grant {
   600 |     /// The offer.
   601 |     pub offer: GrantOffer,
   602 |     /// The grantor's Persona signature over the offer, in audit mode.
   603 |     pub grantor_signature: Option<Signature>,
   604 |     /// The grantor's Persona, so the signature is verifiable from the Grant alone.
   605 |     pub grantor_persona: Option<VerifyingKey>,
   606 |     /// The delegate's acceptance.
   607 |     pub acceptance: GrantAcceptance,
   608 | }
   609 | 
   610 | impl Grant {
   611 |     /// The Grant hash, by which a subordinate Grant names this one as parent.
   612 |     pub fn hash(&self) -> Digest {
   613 |         hash::tagged(labels::GRANT_HASH, &[&self.to_canonical()])
   614 |     }
   615 | 
   616 |     /// Verifies both signatures, the binding between them, and attenuation.
   617 |     ///
   618 |     /// `parent` is the Grant this one descends from, or `None` for a Grant issued
   619 |     /// directly by a Drop's controller, in which case `root_rights` bounds it.
   620 |     pub fn verify(
   621 |         &self,
   622 |         parent: Option<&Grant>,
   623 |         root_rights: Rights,
   624 |         now: Timestamp,
   625 |     ) -> Result<(), GrantError> {
   626 |         // 1. The delegate actually accepted this exact offer.
   627 |         if self.acceptance.offer_hash != self.offer.hash() {
   628 |             return Err(GrantError::AcceptanceMismatch);
   629 |         }
   630 |         self.acceptance
   631 |             .delegate_persona
   632 |             .verify(
   633 |                 labels::GRANT_ACCEPTANCE_SIGNATURE,
   634 |                 &acceptance_bytes(
   635 |                     self.acceptance.offer_hash,
   636 |                     self.acceptance.delegate_persona,
   637 |                     self.acceptance.accepted_at,
   638 |                 ),
   639 |                 &self.acceptance.signature,
   640 |             )
   641 |             .map_err(|_| GrantError::BadSignature)?;
   642 | 
   643 |         // 2. The grantor authorised it, when the Drop is in audit mode.
   644 |         match (self.grantor_persona, self.grantor_signature) {
   645 |             (Some(persona), Some(signature)) => persona
   646 |                 .verify(
   647 |                     labels::GRANT_OFFER_SIGNATURE,
   648 |                     &self.offer.to_canonical(),
   649 |                     &signature,
   650 |                 )
   651 |                 .map_err(|_| GrantError::BadSignature)?,
   652 |             (None, None) => {}
   653 |             _ => return Err(GrantError::BadSignature),
   654 |         }
   655 | 
   656 |         // 3. Validity window.
   657 |         if now < self.offer.valid_from || now.is_at_or_after(self.offer.valid_until) {
   658 |             return Err(GrantError::Expired);
   659 |         }
   660 | 
   661 |         // 4. Attenuation and depth against the parent.
   662 |         let (available, remaining_depth) = if let Some(parent) = parent {
   663 |             {
   664 |                 if self.offer.parent_grant_hash != Some(parent.hash()) {
   665 |                     return Err(GrantError::BrokenChain);
   666 |                 }
   667 |                 if self.grantor_persona != Some(parent.acceptance.delegate_persona) {
   668 |                     return Err(GrantError::BadSignature);
   669 |                 }
   670 |                 if !parent.offer.rights.contains(Rights::DELEGATE) {
   671 |                     return Err(GrantError::NotDelegable);
   672 |                 }
   673 |                 if parent.offer.max_delegation_depth == 0 {
   674 |                     return Err(GrantError::DepthExhausted);
   675 |                 }
   676 |                 if self.offer.valid_until > parent.offer.valid_until {
   677 |                     return Err(GrantError::OutlivesParent);
   678 |                 }
   679 |                 (
   680 |                     parent.offer.rights,
   681 |                     parent.offer.max_delegation_depth.saturating_sub(1),
   682 |                 )
   683 |             }
   684 |         } else {
   685 |             if self.offer.parent_grant_hash.is_some() {
   686 |                 return Err(GrantError::BrokenChain);
   687 |             }
   688 |             (root_rights, MAX_DELEGATION_DEPTH)
   689 |         };
   690 |         if !available.attenuates_to(self.offer.rights) {
   691 |             return Err(GrantError::Amplification);
   692 |         }
   693 |         if self.offer.max_delegation_depth > remaining_depth {
   694 |             return Err(GrantError::DepthExhausted);
   695 |         }
   696 |         Ok(())
   697 |     }
   698 | 
   699 |     /// The server-enforceable summary of this Grant.
   700 |     pub fn record(&self) -> GrantRecord {
   701 |         GrantRecord {
   702 |             grant_id: self.offer.grant_id,
   703 |             rights: self.offer.rights,
   704 |             api_public_key: self.offer.delegate_api_public_key,
   705 |             valid_from: self.offer.valid_from,
   706 |             valid_until: self.offer.valid_until,
   707 |             parent: self.offer.parent_grant_hash,
   708 |             depth: self.offer.max_delegation_depth,
   709 |             delegate_persona: Some(self.acceptance.delegate_persona),
   710 |             grant_hash: self.hash(),
   711 |             revoked: false,
   712 |         }
   713 |     }
```

### `crates/fubix-proto/src/objects/grant.rs:260-422` — Wrapped capability semantics are decrypted but not cross-checked against signed offer target

```rust
   260 | /// The content material a Grant conveys, sealed to the invitation key.
   261 | #[derive(Clone, PartialEq, Eq)]
   262 | pub struct WrappedCapabilities {
   263 |     /// The Drop scope, so the delegate can reproduce Sigils and addresses.
   264 |     pub scope: DropScope,
   265 |     /// Address derivation for the Drop's objects.
   266 |     pub locator_key: LocatorKey,
   267 |     /// The content epochs this delegate may decrypt.
   268 |     ///
   269 |     /// An explicit set rather than a root, so a delegate added after a rotation
   270 |     /// receives no prior epoch (§13.5). There is no derivation from these keys to
   271 |     /// any other epoch.
   272 |     pub epochs: BTreeMap<u32, SymmetricKey>,
   273 |     /// The attribution mode the Drop operates in, so the delegate does not sign
   274 |     /// where the Drop expects a tag, or vice versa.
   275 |     pub attribution: AttributionMode,
   276 | }
   277 | 
   278 | impl fmt::Debug for WrappedCapabilities {
   279 |     fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
   280 |         f.debug_struct("WrappedCapabilities")
   281 |             .field("scope", &self.scope)
   282 |             .field("epochs", &self.epochs.keys().collect::<Vec<_>>())
   283 |             .field("attribution", &self.attribution)
   284 |             .finish_non_exhaustive()
   285 |     }
   286 | }
   287 | 
   288 | impl Encode for WrappedCapabilities {
   289 |     fn encode(&self, writer: &mut Writer) {
   290 |         let mut map = writer.map(4);
   291 |         self.scope.encode(map.key(1));
   292 |         map.key(2).bytes(self.locator_key.expose());
   293 |         {
   294 |             let mut list = map.key(3).array(self.epochs.len());
   295 |             for (epoch, key) in &self.epochs {
   296 |                 let mut entry = list.item().map(2);
   297 |                 entry.key(1).uint(u64::from(*epoch));
   298 |                 entry.key(2).bytes(key.expose());
   299 |                 entry.finish();
   300 |             }
   301 |             list.finish();
   302 |         }
   303 |         map.key(4).uint(u64::from(self.attribution.code()));
   304 |         map.finish();
   305 |     }
   306 | }
   307 | 
   308 | impl Decode for WrappedCapabilities {
   309 |     fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
   310 |         let mut map = reader.map()?;
   311 |         let scope = DropScope::decode(map.key(1)?)?;
   312 |         let locator_key = LocatorKey::from_secret(Secret::new(map.key(2)?.byte_array::<32>()?));
   313 |         let entries = map.key(3)?.array(MAX_GRANT_EPOCHS)?.collect(|item| {
   314 |             let mut entry = item.map()?;
   315 |             let epoch = entry.key(1)?.u32()?;
   316 |             let key = Secret::new(entry.key(2)?.byte_array::<32>()?);
   317 |             entry.end()?;
   318 |             Ok((epoch, key))
   319 |         })?;
   320 |         if entries.windows(2).any(|pair| pair[0].0 >= pair[1].0) {
   321 |             return Err(codec::CodecError::Invalid(
   322 |                 "epoch keys must be strictly ascending",
   323 |             ));
   324 |         }
   325 |         let attribution = AttributionMode::from_code(map.key(4)?.u16()?)
   326 |             .ok_or(codec::CodecError::Invalid("unknown attribution mode"))?;
   327 |         map.end()?;
   328 |         Ok(Self {
   329 |             scope,
   330 |             locator_key,
   331 |             epochs: entries.into_iter().collect(),
   332 |             attribution,
   333 |         })
   334 |     }
   335 | }
   336 | 
   337 | /// A Grant offer, before the delegate has accepted it (§15.2).
   338 | #[derive(Debug, Clone, PartialEq, Eq)]
   339 | pub struct GrantOffer {
   340 |     /// Protocol version and algorithm suite.
   341 |     pub version: Version,
   342 |     /// Identifier, and the handle through which this Grant is revoked.
   343 |     pub grant_id: GrantId,
   344 |     /// What the Grant covers.
   345 |     pub target: TargetScope,
   346 |     /// Exactly what the delegate may do.
   347 |     pub rights: Rights,
   348 |     /// Not valid before this instant.
   349 |     pub valid_from: Timestamp,
   350 |     /// Not valid at or after this instant. Never beyond the Drop's own expiry.
   351 |     pub valid_until: Timestamp,
   352 |     /// How many further levels of delegation this Grant permits.
   353 |     pub max_delegation_depth: u8,
   354 |     /// The delegate's server authorization public key, taken from the invitation.
   355 |     pub delegate_api_public_key: VerifyingKey,
   356 |     /// The invitation this offer answers.
   357 |     pub invitation_id: InvitationId,
   358 |     /// The parent Grant in the delegation chain, if any.
   359 |     pub parent_grant_hash: Option<Digest>,
   360 |     /// The content epoch current when the offer was made.
   361 |     pub content_key_epoch: u32,
   362 |     /// Content material, sealed to the invitation's HPKE key.
   363 |     pub wrapped_capabilities: hpke::Sealed,
   364 | }
   365 | 
   366 | impl GrantOffer {
   367 |     /// Seals `capabilities` to `invitation` and builds the offer.
   368 |     #[allow(clippy::too_many_arguments)]
   369 |     pub fn create(
   370 |         version: Version,
   371 |         grant_id: GrantId,
   372 |         target: TargetScope,
   373 |         rights: Rights,
   374 |         valid_from: Timestamp,
   375 |         valid_until: Timestamp,
   376 |         max_delegation_depth: u8,
   377 |         invitation: &Invitation,
   378 |         parent_grant_hash: Option<Digest>,
   379 |         content_key_epoch: u32,
   380 |         capabilities: &WrappedCapabilities,
   381 |     ) -> Result<Self, GrantError> {
   382 |         let rights = rights.normalize();
   383 |         let aad = offer_associated_data(grant_id, target, rights, invitation.invitation_id);
   384 |         let wrapped = hpke::seal(
   385 |             &invitation.hpke_public_key,
   386 |             labels::GRANT_HPKE_INFO,
   387 |             &aad,
   388 |             &capabilities.to_canonical(),
   389 |         )
   390 |         .map_err(|_| GrantError::Sealing)?;
   391 |         Ok(Self {
   392 |             version,
   393 |             grant_id,
   394 |             target,
   395 |             rights,
   396 |             valid_from,
   397 |             valid_until,
   398 |             max_delegation_depth: max_delegation_depth.min(MAX_DELEGATION_DEPTH),
   399 |             delegate_api_public_key: invitation.api_public_key,
   400 |             invitation_id: invitation.invitation_id,
   401 |             parent_grant_hash,
   402 |             content_key_epoch,
   403 |             wrapped_capabilities: wrapped,
   404 |         })
   405 |     }
   406 | 
   407 |     /// Opens the wrapped capabilities with the invitation's private key.
   408 |     pub fn unwrap_capabilities(
   409 |         &self,
   410 |         invitation_key: &hpke::PrivateKey,
   411 |     ) -> Result<WrappedCapabilities, GrantError> {
   412 |         let aad =
   413 |             offer_associated_data(self.grant_id, self.target, self.rights, self.invitation_id);
   414 |         let plaintext = hpke::open(
   415 |             invitation_key,
   416 |             &self.wrapped_capabilities,
   417 |             labels::GRANT_HPKE_INFO,
   418 |             &aad,
   419 |         )
   420 |         .map_err(|_| GrantError::Sealing)?;
   421 |         WrappedCapabilities::from_canonical(&plaintext).map_err(|_| GrantError::Malformed)
   422 |     }
```

### `crates/fubix-client/src/grants.rs:153-215` — Delegate countersign path builds capability from decrypted scope without target/scope equality checks

```rust
   153 |     fn countersign_inner(
   154 |         &self,
   155 |         offer: GrantOffer,
   156 |         grantor_persona: Option<fubix_proto::crypto::VerifyingKey>,
   157 |         grantor_signature: Option<Signature>,
   158 |         parent: Option<&Grant>,
   159 |         root_rights: Rights,
   160 |         now: Timestamp,
   161 |         persona: &PersonaKeys,
   162 |     ) -> Result<(Grant, Capability)> {
   163 |         if offer.delegate_api_public_key != self.invitation.api_public_key
   164 |             || offer.invitation_id != self.invitation.invitation_id
   165 |         {
   166 |             return Err(ClientError::Verification(
   167 |                 "this offer was not made to this invitation".into(),
   168 |             ));
   169 |         }
   170 | 
   171 |         let capabilities = offer.unwrap_capabilities(&self.hpke_private)?;
   172 |         let acceptance = GrantAcceptance::sign(&offer, persona.signing_key(), now);
   173 |         let grant = Grant {
   174 |             offer,
   175 |             grantor_signature,
   176 |             grantor_persona,
   177 |             acceptance,
   178 |         };
   179 |         grant.verify(parent, root_rights, now)?;
   180 | 
   181 |         let capability = capability_from(&grant, &capabilities, &self.authority)?;
   182 |         Ok((grant, capability))
   183 |     }
   184 | 
   185 |     /// The delegate's authorization identity.
   186 |     pub const fn authority(&self) -> &AuthoritySeed {
   187 |         &self.authority
   188 |     }
   189 | }
   190 | 
   191 | /// Builds the capability a delegate holds after countersigning.
   192 | fn capability_from(
   193 |     grant: &Grant,
   194 |     capabilities: &WrappedCapabilities,
   195 |     authority: &AuthoritySeed,
   196 | ) -> Result<Capability> {
   197 |     let epochs: BTreeMap<u32, SymmetricKey> = capabilities.epochs.clone();
   198 |     if epochs.is_empty() && grant.offer.rights.contains(Rights::READ) {
   199 |         return Err(ClientError::Verification(
   200 |             "the grant claims read authority but carries no content key".into(),
   201 |         ));
   202 |     }
   203 |     Ok(Capability {
   204 |         version: grant.offer.version,
   205 |         scope: capabilities.scope,
   206 |         rights: grant.offer.rights,
   207 |         content: ContentAccess::Scoped {
   208 |             locator_key: capabilities.locator_key.clone(),
   209 |             epochs,
   210 |         },
   211 |         authority: Some(AuthorityGrant {
   212 |             grant: grant.offer.grant_id,
   213 |             seed: AuthoritySeed::from_secret(SymmetricKey::new(*authority.expose())),
   214 |         }),
   215 |     })
```

### `crates/fubix-proto/src/objects/head.rs:216-307` — Head manifest commits encrypted Grant cell but has no clear authority-set commitment

```rust
   216 | /// Signed, canonical commitment to one complete Head generation.
   217 | ///
   218 | /// A generation is one aggregate state, never a bag of independently valid
   219 | /// cells. The manifest binds its Drop scope, predecessor, transition kind,
   220 | /// complete set of exact inner-ciphertext commitments, epoch and lifetime, and
   221 | /// the live Grant that authorized it. The server recomputes all commitments and
   222 | /// verifies the signature before accepting the transition; readers additionally
   223 | /// verify per-cell AEAD bindings to [`Self::commitment`].
   224 | #[derive(Debug, Clone, Copy, PartialEq, Eq)]
   225 | pub struct HeadManifest {
   226 |     /// Protocol version and suite covered by the signature.
   227 |     pub version: Version,
   228 |     /// Opaque Drop scope; prevents cross-Drop transplant even under key reuse.
   229 |     pub scope: DropScope,
   230 |     /// Aggregate generation.
   231 |     pub generation: u64,
   232 |     /// Digest of the complete predecessor manifest, absent only at genesis.
   233 |     pub previous: Option<Digest>,
   234 |     /// Unique transition nonce, independent of the API request nonce.
   235 |     pub transition_nonce: RequestNonce,
   236 |     /// The only semantic cell this transition is permitted to replace.
   237 |     pub change: HeadChange,
   238 |     /// Commitment to the authenticated generation cell.
   239 |     pub generation_cell: Digest,
   240 |     /// Commitment to immutable Head policy and maximum lifetime.
   241 |     pub immutable: Digest,
   242 |     /// Commitment to the selected revision-tip set.
   243 |     pub revision_selection: Digest,
   244 |     /// Commitment to the visibility-log tip.
   245 |     pub visibility: Digest,
   246 |     /// Commitment to the content-epoch cell.
   247 |     pub epoch: Digest,
   248 |     /// Commitment to the effective-expiry cell.
   249 |     pub expiry: Digest,
   250 |     /// Commitment to the complete Grant state.
   251 |     pub grants: Digest,
   252 |     /// Commitment to the optional witness receipt.
   253 |     pub witness: Digest,
   254 |     /// Manifest most recently submitted to every receipt in the witness cell.
   255 |     ///
   256 |     /// This is carried forward unchanged by ordinary transitions. A witness
   257 |     /// transition sets it to that transition's exact predecessor manifest,
   258 |     /// avoiding a self-referential receipt while preserving an authenticated
   259 |     /// ancestry anchor in every later manifest.
   260 |     pub witness_anchor: Option<Digest>,
   261 |     /// Clear epoch, cross-checked with both the header and decrypted state.
   262 |     pub key_epoch: u32,
   263 |     /// Server-enforced effective expiry.
   264 |     pub effective_expiry: Timestamp,
   265 |     /// Immutable lifetime boundary inherited by all child objects.
   266 |     pub absolute_max_expiry: Timestamp,
   267 |     /// Grant whose live authority authorized this exact transition.
   268 |     pub authorizer: GrantId,
   269 |     /// Authorization key, required to match the server's live Grant record.
   270 |     pub authorizer_key: VerifyingKey,
   271 |     /// Signature over every preceding field.
   272 |     pub signature: Signature,
   273 | }
   274 | 
   275 | impl HeadManifest {
   276 |     fn encode_unsigned(&self, writer: &mut Writer) {
   277 |         let mut map = writer.map(19);
   278 |         self.version.encode(map.key(1));
   279 |         self.scope.encode(map.key(2));
   280 |         map.key(3).uint(self.generation);
   281 |         match self.previous {
   282 |             None => map.key(4).null(),
   283 |             Some(previous) => previous.encode(map.key(4)),
   284 |         }
   285 |         self.transition_nonce.encode(map.key(5));
   286 |         map.key(6).uint(self.change.code());
   287 |         self.generation_cell.encode(map.key(7));
   288 |         self.immutable.encode(map.key(8));
   289 |         self.revision_selection.encode(map.key(9));
   290 |         self.visibility.encode(map.key(10));
   291 |         self.epoch.encode(map.key(11));
   292 |         self.expiry.encode(map.key(12));
   293 |         self.grants.encode(map.key(13));
   294 |         self.witness.encode(map.key(14));
   295 |         match self.witness_anchor {
   296 |             None => map.key(15).null(),
   297 |             Some(anchor) => anchor.encode(map.key(15)),
   298 |         }
   299 |         map.key(16).uint(u64::from(self.key_epoch));
   300 |         self.effective_expiry.encode(map.key(17));
   301 |         self.absolute_max_expiry.encode(map.key(18));
   302 |         {
   303 |             let mut authorizer = map.key(19).map(2);
   304 |             self.authorizer.encode(authorizer.key(1));
   305 |             self.authorizer_key.encode(authorizer.key(2));
   306 |             authorizer.finish();
   307 |         }
```

### `crates/fubix-proto/src/wire.rs:206-311` — Signed request independently commits a clear authority replacement

```rust
   206 | /// The signed context of a mutation request (§16.2).
   207 | #[derive(Debug, Clone, Copy, PartialEq, Eq)]
   208 | pub struct RequestContext {
   209 |     /// Protocol version.
   210 |     pub protocol_version: u16,
   211 |     /// The operation being authorised.
   212 |     pub operation: Operation,
   213 |     /// The object being mutated.
   214 |     pub locator: Locator,
   215 |     /// The generation the client believes is current. Zero for a create.
   216 |     pub expected_generation: u64,
   217 |     /// Single-use nonce, providing replay detection and idempotency.
   218 |     pub request_nonce: RequestNonce,
   219 |     /// Hash of the request body, binding the signature to the payload.
   220 |     pub body_hash: Digest,
   221 |     /// Canonical hash of the complete replacement authority set, including the
   222 |     /// distinction between no replacement and an explicitly empty set.
   223 |     pub authority_set_hash: Digest,
   224 |     /// The expiry the client is asking for, always clamped by the server.
   225 |     pub requested_expiry: Timestamp,
   226 |     /// The Grant whose key signs this request.
   227 |     pub grant_id: GrantId,
   228 |     /// The content epoch this transition applies to.
   229 |     pub key_epoch: u32,
   230 |     /// Stable management anchor for a newly created immutable child, if any.
   231 |     pub control_anchor: Option<Locator>,
   232 |     /// Exact current Head manifest expected by a Head mutation or child create.
   233 |     pub expected_manifest: Option<Digest>,
   234 |     /// Authenticated target object type; never inferred from an unsigned wrapper.
   235 |     pub object_kind: ObjectKind,
   236 | }
   237 | 
   238 | impl RequestContext {
   239 |     /// Signs this context with a Grant's authorization key.
   240 |     pub fn sign(&self, key: &SigningKey) -> SignedRequest {
   241 |         let signature = key.sign(labels::API_REQUEST_SIGNATURE, &self.to_canonical());
   242 |         SignedRequest {
   243 |             context: *self,
   244 |             signature,
   245 |         }
   246 |     }
   247 | }
   248 | 
   249 | impl Encode for RequestContext {
   250 |     fn encode(&self, writer: &mut Writer) {
   251 |         let mut map = writer.map(13);
   252 |         map.key(1).uint(u64::from(self.protocol_version));
   253 |         map.key(2).uint(self.operation.code());
   254 |         self.locator.encode(map.key(3));
   255 |         map.key(4).uint(self.expected_generation);
   256 |         self.request_nonce.encode(map.key(5));
   257 |         self.body_hash.encode(map.key(6));
   258 |         self.requested_expiry.encode(map.key(7));
   259 |         self.grant_id.encode(map.key(8));
   260 |         map.key(9).uint(u64::from(self.key_epoch));
   261 |         self.authority_set_hash.encode(map.key(10));
   262 |         match self.control_anchor {
   263 |             None => map.key(11).null(),
   264 |             Some(locator) => locator.encode(map.key(11)),
   265 |         }
   266 |         match self.expected_manifest {
   267 |             None => map.key(12).null(),
   268 |             Some(manifest) => manifest.encode(map.key(12)),
   269 |         }
   270 |         self.object_kind.encode(map.key(13));
   271 |         map.finish();
   272 |     }
   273 | }
   274 | 
   275 | impl Decode for RequestContext {
   276 |     fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
   277 |         let mut map = reader.map()?;
   278 |         let protocol_version = map.key(1)?.u16()?;
   279 |         let operation = Operation::from_code(map.key(2)?.uint()?)
   280 |             .ok_or(codec::CodecError::Invalid("unknown operation"))?;
   281 |         let locator = Locator::decode(map.key(3)?)?;
   282 |         let expected_generation = map.key(4)?.uint()?;
   283 |         let request_nonce = RequestNonce::decode(map.key(5)?)?;
   284 |         let body_hash = Digest::decode(map.key(6)?)?;
   285 |         let requested_expiry = Timestamp::decode(map.key(7)?)?;
   286 |         let grant_id = GrantId::decode(map.key(8)?)?;
   287 |         let key_epoch = map.key(9)?.u32()?;
   288 |         let authority_set_hash = Digest::decode(map.key(10)?)?;
   289 |         let control_anchor = map.key(11)?.option(Locator::decode)?;
   290 |         let expected_manifest = map.key(12)?.option(Digest::decode)?;
   291 |         let object_kind = ObjectKind::decode(map.key(13)?)?;
   292 |         map.end()?;
   293 |         if protocol_version != PROTOCOL_VERSION {
   294 |             return Err(codec::CodecError::Invalid("unsupported protocol version"));
   295 |         }
   296 |         Ok(Self {
   297 |             protocol_version,
   298 |             operation,
   299 |             locator,
   300 |             expected_generation,
   301 |             request_nonce,
   302 |             body_hash,
   303 |             authority_set_hash,
   304 |             requested_expiry,
   305 |             grant_id,
   306 |             key_epoch,
   307 |             control_anchor,
   308 |             expected_manifest,
   309 |             object_kind,
   310 |         })
   311 |     }
```

### `crates/fubix-client/src/drop.rs:1125-1184` — Client transmits clear authorities derived from the next decrypted Grant state, but the protocol does not authenticate equality inside the Head manifest

```rust
  1125 |     /// Writes a new Head, refreshing on conflict so the caller sees a live error.
  1126 |     async fn commit(&mut self, operation: Operation, next: HeadState) -> Result<Timestamp> {
  1127 |         next.validate()
  1128 |             .map_err(|error| ClientError::Verification(error.to_string()))?;
  1129 |         let locator = self.locator()?;
  1130 |         let change = match operation {
  1131 |             Operation::HeadEdit | Operation::HeadMerge => HeadChange::Selection,
  1132 |             Operation::HeadVisibility => HeadChange::Visibility,
  1133 |             Operation::HeadExpiry => HeadChange::Expiry,
  1134 |             Operation::HeadRotate => HeadChange::EpochCutover,
  1135 |             Operation::HeadDelegate | Operation::HeadRevoke => HeadChange::Grants,
  1136 |             Operation::HeadWitness => HeadChange::Witness,
  1137 |             _ => {
  1138 |                 return Err(ClientError::Verification(
  1139 |                     "operation is not a Head transition".into(),
  1140 |                 ));
  1141 |             }
  1142 |         };
  1143 |         let sealed = fubix_proto::objects::reseal_head(
  1144 |             locator,
  1145 |             &self.locator_key()?,
  1146 |             &self.head_sealed,
  1147 |             &self.head,
  1148 |             &next,
  1149 |             change,
  1150 |             &self.authority_seed()?.signing_key(),
  1151 |             self.grant_id(),
  1152 |         )?;
  1153 |         let accepted_sealed = sealed.clone();
  1154 | 
  1155 |         // The authority set is sent only when it actually changed. Sending it on
  1156 |         // every write would make every ordinary edit require management
  1157 |         // authority, since replacing the set is what `DELEGATE` gates — an
  1158 |         // editor would be unable to edit.
  1159 |         let authorities: Option<Vec<ServerAuthority>> = (next.grant_state_hash()
  1160 |             != self.head.grant_state_hash())
  1161 |         .then(|| next.grants.iter().map(authority_from).collect());
  1162 |         let accepted = self
  1163 |             .session
  1164 |             .compare_and_swap(
  1165 |                 operation,
  1166 |                 locator,
  1167 |                 self.head.generation,
  1168 |                 self.head_sealed
  1169 |                     .header
  1170 |                     .head_manifest
  1171 |                     .map(|manifest| manifest.commitment()),
  1172 |                 sealed,
  1173 |                 authorities,
  1174 |                 &self.authority_seed()?.signing_key(),
  1175 |                 self.grant_id(),
  1176 |                 next.expiry,
  1177 |             )
  1178 |             .await?;
  1179 | 
  1180 |         self.head = next;
  1181 |         self.head.generation = accepted.generation;
  1182 |         self.head.expiry = accepted.expiry;
  1183 |         self.head_sealed = accepted_sealed;
  1184 |         Ok(accepted.expiry)
```

### `crates/fubix-client/src/drop.rs:1537-1574` — Readers detect clear/encrypted authority divergence only after the server has accepted and stored it

```rust
  1537 | async fn fetch_head(
  1538 |     session: &Session,
  1539 |     capability: &Capability,
  1540 | ) -> Result<(HeadState, SealedObject)> {
  1541 |     let locator = capability.head_locator()?;
  1542 |     let stored: StoredObject = session
  1543 |         .fetch(locator)
  1544 |         .await?
  1545 |         .ok_or(ClientError::Unavailable)?;
  1546 |     let locator_key = capability.content.locator_key()?;
  1547 |     let head =
  1548 |         fubix_proto::objects::open_head(&stored.payload, locator, &locator_key, capability.scope)?;
  1549 | 
  1550 |     // The service reports the generation it holds; the Head reports the
  1551 |     // generation it was sealed at. A mismatch means one of them is lying, and
  1552 |     // the client refuses rather than picking a winner.
  1553 |     if head.generation != stored.generation
  1554 |         || head.absolute_max_expiry != stored.absolute_max_expiry
  1555 |         || stored.kind != ObjectKind::Head
  1556 |         || stored.payload.header.kind != ObjectKind::Head
  1557 |         || stored.payload.header.discriminator != Discriminator::from_generation(stored.generation)
  1558 |         || stored.payload.header.key_epoch != head.key_epoch
  1559 |     {
  1560 |         return Err(ClientError::Tampered);
  1561 |     }
  1562 |     let expected_authorities: Vec<ServerAuthority> = head
  1563 |         .grants
  1564 |         .iter()
  1565 |         .map(|record| {
  1566 |             let mut authority = authority_from(record);
  1567 |             authority.valid_until = authority.valid_until.min(head.expiry);
  1568 |             authority
  1569 |         })
  1570 |         .collect();
  1571 |     if stored.authorities != expected_authorities {
  1572 |         return Err(ClientError::Tampered);
  1573 |     }
  1574 |     Ok((head, stored.payload))
```

### `formal/FubixV5.tla:76-149` — Formal model creates only honest children whose parents equal the current Head set

```tla
    76 | CreateChild ==
    77 |   \E object \in Objects, grant \in Grants:
    78 |     /\ object \notin {child.object : child \in children}
    79 |     /\ Can(grant, "append")
    80 |     /\ children' = children \cup {
    81 |          [object |-> object, epoch |-> head.epoch, parents |-> head.heads,
    82 |           snapshot |-> FALSE, grant |-> grant, persona |-> grant,
    83 |           grantCommitment |-> grant, parentManifest |-> head.manifest,
    84 |           parentGeneration |-> head.generation,
    85 |           authorizedWhileLive |-> grant \notin revokedGrants]}
    86 |     /\ UNCHANGED <<head, liveGrants, revokedGrants, visibilityEvents,
    87 |                     nonceClaims, changedRejected, purgeAuthorizations,
    88 |                     deletions, localCheckpoint, servedGeneration,
    89 |                     rollbackDetected>>
    90 | 
    91 | Revoke ==
    92 |   \E grant \in liveGrants \ {"root"}:
    93 |     /\ revokedGrants' = revokedGrants \cup {grant}
    94 |     /\ UNCHANGED <<head, liveGrants, children, visibilityEvents, nonceClaims,
    95 |                     changedRejected, purgeAuthorizations, deletions,
    96 |                     localCheckpoint, servedGeneration, rollbackDetected>>
    97 | 
    98 | AppendVisibility ==
    99 |   \E event \in Events, target \in Objects, grant \in Grants,
   100 |       nextManifest \in Manifests:
   101 |     /\ event \notin {entry.event : entry \in visibilityEvents}
   102 |     /\ target \in {child.object : child \in children}
   103 |     /\ Can(grant, "hide")
   104 |     /\ visibilityEvents' = visibilityEvents \cup {
   105 |          [event |-> event, target |-> target, parent |-> head.visibilityTip,
   106 |           epoch |-> head.epoch, grant |-> grant, persona |-> grant,
   107 |           grantCommitment |-> grant, parentManifest |-> head.manifest,
   108 |           parentGeneration |-> head.generation,
   109 |           authorizedWhileLive |-> grant \notin revokedGrants]}
   110 |     /\ head' = [head EXCEPT
   111 |          !.generation = @ + 1,
   112 |          !.manifest = nextManifest,
   113 |          !.visibilityTip = event,
   114 |          !.visibilityState = @ \cup {target}]
   115 |     /\ head'.generation <= MaxGeneration
   116 |     /\ UNCHANGED <<liveGrants, revokedGrants, children, nonceClaims,
   117 |                     changedRejected, purgeAuthorizations, deletions,
   118 |                     localCheckpoint, servedGeneration, rollbackDetected>>
   119 | 
   120 | Rotate ==
   121 |   \E snapshot \in Objects, nextManifest \in Manifests:
   122 |     /\ Can("root", "rotate")
   123 |     /\ head.epoch < MaxEpoch
   124 |     /\ head.generation < MaxGeneration
   125 |     /\ snapshot \notin {child.object : child \in children}
   126 |     /\ children' = children \cup {
   127 |          [object |-> snapshot, epoch |-> head.epoch + 1,
   128 |           parents |-> head.heads, snapshot |-> TRUE, grant |-> "root",
   129 |           persona |-> "root", grantCommitment |-> "root",
   130 |           parentManifest |-> head.manifest,
   131 |           parentGeneration |-> head.generation,
   132 |           authorizedWhileLive |-> TRUE]}
   133 |     /\ head' = [head EXCEPT
   134 |          !.generation = @ + 1,
   135 |          !.manifest = nextManifest,
   136 |          !.epoch = @ + 1,
   137 |          !.heads = {snapshot},
   138 |          !.cutover = [active |-> TRUE,
   139 |                        snapshot |-> snapshot,
   140 |                        historyFloor |-> snapshot,
   141 |                        previousHeads |-> head.heads,
   142 |                        visibilityFloor |-> head.visibilityTip,
   143 |                        visibilitySnapshot |-> head.visibilityState,
   144 |                        parentManifest |-> head.manifest,
   145 |                        parentGeneration |-> head.generation,
   146 |                        newEpoch |-> head.epoch + 1]]
   147 |     /\ UNCHANGED <<liveGrants, revokedGrants, visibilityEvents, nonceClaims,
   148 |                     changedRejected, purgeAuthorizations, deletions,
   149 |                     localCheckpoint, servedGeneration, rollbackDetected>>
```

### `crates/fubix-cli/src/keyfile.rs:83-168` — Local keyfile reads unauthenticated Argon2 parameters before AEAD authentication and writes non-atomically before chmod

```rust
    83 | impl Decode for KeyFile {
    84 |     fn decode(reader: &mut Reader<'_>) -> fubix_proto::codec::Result<Self> {
    85 |         let mut map = reader.map()?;
    86 |         let tag = map.key(1)?.uint()?;
    87 |         let value = map.key(2)?;
    88 |         let file = match tag {
    89 |             1 => Self::Plain {
    90 |                 encoded: value.text_max(256)?.to_owned(),
    91 |             },
    92 |             2 => {
    93 |                 let mut inner = value.map()?;
    94 |                 let salt = inner.key(1)?.byte_array::<16>()?;
    95 |                 let memory_kib = inner.key(2)?.u32()?;
    96 |                 let passes = inner.key(3)?.u32()?;
    97 |                 let sealed = inner.key(4)?.bytes_max(256)?.to_vec();
    98 |                 inner.end()?;
    99 |                 Self::Wrapped {
   100 |                     salt,
   101 |                     memory_kib,
   102 |                     passes,
   103 |                     sealed,
   104 |                 }
   105 |             }
   106 |             _ => {
   107 |                 return Err(fubix_proto::codec::CodecError::Invalid(
   108 |                     "unknown key file kind",
   109 |                 ));
   110 |             }
   111 |         };
   112 |         map.end()?;
   113 |         Ok(file)
   114 |     }
   115 | }
   116 | 
   117 | /// Writes a Recovery Key to `path`, optionally wrapped under `passphrase`.
   118 | pub(crate) fn write(path: &Path, key: &RecoveryKey, passphrase: Option<&str>) -> Result<()> {
   119 |     let file = match passphrase {
   120 |         None => KeyFile::Plain {
   121 |             encoded: recovery::encode(key),
   122 |         },
   123 |         Some(phrase) => {
   124 |             let salt = random::random_array::<16>()?;
   125 |             let wrapping = passphrase_wrapping_key(phrase, &salt, WRAP_MEMORY_KIB, WRAP_PASSES)
   126 |                 .ok_or(CliError::Passphrase)?;
   127 |             KeyFile::Wrapped {
   128 |                 salt,
   129 |                 memory_kib: WRAP_MEMORY_KIB,
   130 |                 passes: WRAP_PASSES,
   131 |                 sealed: aead::seal(&wrapping, WRAP_AAD, key.expose())?,
   132 |             }
   133 |         }
   134 |     };
   135 | 
   136 |     if let Some(parent) = path.parent() {
   137 |         std::fs::create_dir_all(parent)?;
   138 |     }
   139 |     std::fs::write(path, file.to_canonical())?;
   140 |     restrict_permissions(path)?;
   141 |     Ok(())
   142 | }
   143 | 
   144 | /// Reads a Recovery Key from `path`, prompting for a passphrase if it is wrapped.
   145 | pub(crate) fn read(path: &Path, passphrase: Option<&str>) -> Result<RecoveryKey> {
   146 |     let bytes = std::fs::read(path)?;
   147 |     let file = KeyFile::from_canonical(&bytes).map_err(|_| CliError::KeyFileMalformed)?;
   148 |     match file {
   149 |         KeyFile::Plain { encoded } => recovery::decode(&encoded).map_err(CliError::from),
   150 |         KeyFile::Wrapped {
   151 |             salt,
   152 |             memory_kib,
   153 |             passes,
   154 |             sealed,
   155 |         } => {
   156 |             let phrase = match passphrase {
   157 |                 Some(phrase) => phrase.to_owned(),
   158 |                 None => rpassword::prompt_password("Passphrase for the key file: ")?,
   159 |             };
   160 |             let wrapping = passphrase_wrapping_key(&phrase, &salt, memory_kib, passes)
   161 |                 .ok_or(CliError::Passphrase)?;
   162 |             let opened =
   163 |                 aead::open(&wrapping, WRAP_AAD, &sealed).map_err(|_| CliError::Passphrase)?;
   164 |             let secret = SymmetricKey::from_slice(&opened).ok_or(CliError::KeyFileMalformed)?;
   165 |             Ok(RecoveryKey::from_secret(secret))
   166 |         }
   167 |     }
   168 | }
```

### `scripts/verify-trusted-release.py:37-154` — Threshold verifier reopens mutable manifest path once per signer, then reopens it again for asset/state processing

```python
    37 | identities: set[str] = set()
    38 | operators: set[str] = set()
    39 | public_keys: set[str] = set()
    40 | valid = 0
    41 | manifest_path = dist / "release-manifest.json"
    42 | for entry in keys:
    43 |     if not isinstance(entry, dict):
    44 |         fail("invalid release key entry")
    45 |     identity = entry.get("id")
    46 |     operator = entry.get("operator")
    47 |     public_key = entry.get("public_key")
    48 |     if (
    49 |         not isinstance(identity, str)
    50 |         or not identity
    51 |         or not identity.isascii()
    52 |         or not identity[0].isalnum()
    53 |         or not identity.replace("-", "").isalnum()
    54 |         or not isinstance(operator, str)
    55 |         or not operator.isascii()
    56 |         or not operator.strip()
    57 |         or not isinstance(public_key, str)
    58 |         or identity in identities
    59 |         or operator.strip().casefold() in operators
    60 |     ):
    61 |         fail("release keys require unique safe ids and distinct operators")
    62 |     identities.add(identity)
    63 |     operators.add(operator.strip().casefold())
    64 |     key_path = (policy_path.parent / public_key).resolve()
    65 |     if policy_path.parent not in key_path.parents or not key_path.is_file():
    66 |         fail(f"release public key is missing or outside the policy directory: {identity}")
    67 |     canonical_key = subprocess.run(
    68 |         [
    69 |             "openssl",
    70 |             "pkey",
    71 |             "-pubin",
    72 |             "-in",
    73 |             str(key_path),
    74 |             "-outform",
    75 |             "DER",
    76 |         ],
    77 |         check=False,
    78 |         stdout=subprocess.PIPE,
    79 |         stderr=subprocess.DEVNULL,
    80 |     )
    81 |     if canonical_key.returncode != 0:
    82 |         fail(f"invalid release public key: {identity}")
    83 |     fingerprint = hashlib.sha256(canonical_key.stdout).hexdigest()
    84 |     if fingerprint in public_keys:
    85 |         fail("release policy assigns the same public key to multiple operators")
    86 |     public_keys.add(fingerprint)
    87 |     signature = dist / f"release-manifest.{identity}.sig"
    88 |     if not signature.is_file():
    89 |         continue
    90 |     result = subprocess.run(
    91 |         [
    92 |             "openssl",
    93 |             "pkeyutl",
    94 |             "-verify",
    95 |             "-rawin",
    96 |             "-pubin",
    97 |             "-inkey",
    98 |             str(key_path),
    99 |             "-in",
   100 |             str(manifest_path),
   101 |             "-sigfile",
   102 |             str(signature),
   103 |         ],
   104 |         check=False,
   105 |         stdout=subprocess.DEVNULL,
   106 |         stderr=subprocess.DEVNULL,
   107 |     )
   108 |     valid += result.returncode == 0
   109 | 
   110 | if valid < threshold:
   111 |     fail(f"release signature quorum failed: {valid} valid, {threshold} required")
   112 | 
   113 | minimum = None
   114 | prior_digest = None
   115 | if state_path.exists():
   116 |     prior = json.loads(state_path.read_bytes())
   117 |     minimum = prior.get("package_version")
   118 |     prior_digest = prior.get("manifest_sha256")
   119 |     if not isinstance(minimum, str) or not isinstance(prior_digest, str):
   120 |         fail("monotonic release state is malformed")
   121 | 
   122 | verify = [str(script_dir / "verify-release.py"), str(dist)]
   123 | if minimum is not None:
   124 |     verify.append(minimum)
   125 | subprocess.run(verify, check=True)
   126 | 
   127 | raw_manifest = manifest_path.read_bytes()
   128 | manifest = json.loads(raw_manifest)
   129 | manifest_digest = hashlib.sha256(raw_manifest).hexdigest()
   130 | if minimum == manifest["package_version"] and prior_digest != manifest_digest:
   131 |     fail("same-version release manifest replacement rejected")
   132 | next_state = {
   133 |     "manifest_sha256": manifest_digest,
   134 |     "package_version": manifest["package_version"],
   135 |     "protocol_version": manifest["protocol_version"],
   136 |     "source_revision": manifest["source_revision"],
   137 |     "valid_signatures": valid,
   138 | }
   139 | state_path.parent.mkdir(parents=True, exist_ok=True)
   140 | with tempfile.NamedTemporaryFile(
   141 |     mode="w", encoding="ascii", dir=state_path.parent, delete=False
   142 | ) as handle:
   143 |     json.dump(next_state, handle, ensure_ascii=True, separators=(",", ":"), sort_keys=True)
   144 |     handle.write("\n")
   145 |     handle.flush()
   146 |     os.fsync(handle.fileno())
   147 |     temporary = Path(handle.name)
   148 | os.replace(temporary, state_path)
   149 | directory_fd = os.open(state_path.parent, os.O_RDONLY)
   150 | try:
   151 |     os.fsync(directory_fd)
   152 | finally:
   153 |     os.close(directory_fd)
   154 | print(f"trusted release accepted with {valid}-of-{len(keys)} valid signatures")
```

### `scripts/verify-release.py:12-77` — Asset verifier repeatedly opens assets from the caller-controlled tree by pathname

```python
    12 | if len(sys.argv) not in (2, 3):
    13 |     raise SystemExit("usage: verify-release.py DIST [MINIMUM_VERSION]")
    14 | dist = Path(sys.argv[1]).resolve()
    15 | raw = (dist / "release-manifest.json").read_bytes()
    16 | manifest = json.loads(raw)
    17 | canonical = json.dumps(manifest, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode("ascii") + b"\n"
    18 | if raw != canonical:
    19 |     raise SystemExit("release manifest is not canonical")
    20 | if manifest.get("manifest_version") != 1 or manifest.get("protocol_version") != 5:
    21 |     raise SystemExit("unsupported release manifest")
    22 | 
    23 | required = {
    24 |     "fubix",
    25 |     "fubixd",
    26 |     "web/app.css",
    27 |     "web/app.js",
    28 |     "web/favicon.svg",
    29 |     "web/fubix_web.wasm",
    30 |     "web/index.html",
    31 |     "web/security-headers.txt",
    32 | }
    33 | for field in ("rustc", "linker", "source_revision"):
    34 |     if not isinstance(manifest.get(field), str) or not manifest[field]:
    35 |         raise SystemExit(f"release manifest has no {field}")
    36 | if not isinstance(manifest.get("source_date_epoch"), int) or manifest["source_date_epoch"] < 0:
    37 |     raise SystemExit("release manifest has an invalid source epoch")
    38 | 
    39 | def version(value: str) -> tuple[int, int, int]:
    40 |     pieces = value.split(".")
    41 |     if len(pieces) != 3 or any(not piece.isdecimal() for piece in pieces):
    42 |         raise SystemExit(f"invalid release version: {value}")
    43 |     return tuple(map(int, pieces))
    44 | 
    45 | current = version(manifest["package_version"])
    46 | if len(sys.argv) == 3 and current < version(sys.argv[2]):
    47 |     raise SystemExit("release downgrade rejected")
    48 | 
    49 | declared = set()
    50 | assets = manifest.get("assets")
    51 | if not isinstance(assets, list):
    52 |     raise SystemExit("release manifest has no asset list")
    53 | for asset in assets:
    54 |     if not isinstance(asset, dict):
    55 |         raise SystemExit("invalid release asset entry")
    56 |     relative = asset["path"]
    57 |     path = (dist / relative).resolve()
    58 |     if dist not in path.parents or not path.is_file() or relative in declared:
    59 |         raise SystemExit(f"invalid release asset path: {relative}")
    60 |     payload = path.read_bytes()
    61 |     if len(payload) != asset["size"] or hashlib.sha256(payload).hexdigest() != asset["sha256"]:
    62 |         raise SystemExit(f"release asset mismatch: {relative}")
    63 |     declared.add(relative)
    64 | 
    65 | missing = required - declared
    66 | if missing:
    67 |     raise SystemExit(f"release manifest is missing required assets: {', '.join(sorted(missing))}")
    68 | 
    69 | actual = {
    70 |     path.relative_to(dist).as_posix()
    71 |     for path in dist.rglob("*")
    72 |     if path.is_file()
    73 |     and path.name != "release-manifest.json"
    74 |     and not (path.name.startswith("release-manifest.") and path.name.endswith(".sig"))
    75 | }
    76 | if actual != declared:
    77 |     raise SystemExit("release tree contains an unsigned or missing asset")
```

### `crates/fubix-proto/src/rights.rs:45-103` — TRANSFER is represented as a right

```rust
    45 |     /// Decrypt permitted content epochs.
    46 |     READ = 0, "read";
    47 |     /// Add a revision without selecting it as the current Head.
    48 |     APPEND = 1, "append";
    49 |     /// Add a revision and select it as the current Head.
    50 |     EDIT = 2, "edit";
    51 |     /// Merge concurrent Heads.
    52 |     MERGE = 3, "merge";
    53 |     /// Append visibility events.
    54 |     HIDE = 4, "hide";
    55 |     /// Modify expiry within the immutable maximum.
    56 |     EXPIRY = 5, "expiry";
    57 |     /// Issue subordinate Grants.
    58 |     DELEGATE = 6, "delegate";
    59 |     /// Revoke subordinate Grants.
    60 |     REVOKE = 7, "revoke";
    61 |     /// Rotate content or authorization epochs.
    62 |     ROTATE = 8, "rotate";
    63 |     /// Request removal of selected ciphertext.
    64 |     PURGE = 9, "purge";
    65 |     /// Delete the entire Drop from the active service.
    66 |     DELETE = 10, "delete";
    67 |     /// Change the management set.
    68 |     TRANSFER = 11, "transfer";
    69 | }
    70 | 
    71 | impl Rights {
    72 |     /// The empty set.
    73 |     pub const NONE: Self = Self(0);
    74 | 
    75 |     /// Read-only authority: the Read capability tier of §10.1.
    76 |     pub const READER: Self = Self(Self::READ.0);
    77 | 
    78 |     /// Editor authority: the Edit capability tier of §10.1.
    79 |     ///
    80 |     /// Deliberately excludes `DELEGATE`, `REVOKE`, `ROTATE`, `DELETE` and
    81 |     /// `TRANSFER`. An editor can change what a Drop says; only a controller can
    82 |     /// change who may say it.
    83 |     pub const EDITOR: Self =
    84 |         Self(Self::READ.0 | Self::APPEND.0 | Self::EDIT.0 | Self::MERGE.0 | Self::HIDE.0);
    85 | 
    86 |     /// Control authority: the Control capability tier of §10.1.
    87 |     pub const CONTROLLER: Self = Self::ALL;
    88 | 
    89 |     /// Rights that mutate server-visible state, and therefore require a signed
    90 |     /// request rather than a bare fetch.
    91 |     pub const MUTATING: Self = Self(
    92 |         Self::APPEND.0
    93 |             | Self::EDIT.0
    94 |             | Self::MERGE.0
    95 |             | Self::HIDE.0
    96 |             | Self::EXPIRY.0
    97 |             | Self::DELEGATE.0
    98 |             | Self::REVOKE.0
    99 |             | Self::ROTATE.0
   100 |             | Self::PURGE.0
   101 |             | Self::DELETE.0
   102 |             | Self::TRANSFER.0,
   103 |     );
```

### `crates/fubix-proto/src/wire.rs:95-198` — No TRANSFER operation exists in the signed operation enum

```rust
    95 | /// The operation a signed request authorises.
    96 | #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    97 | pub enum Operation {
    98 |     /// Create a new object.
    99 |     Create = 1,
   100 |     /// Change only a Head's selected revision set.
   101 |     HeadEdit = 2,
   102 |     /// Remove selected ciphertext from active storage.
   103 |     Purge = 3,
   104 |     /// Remove the entire object from active service.
   105 |     Delete = 4,
   106 |     /// Resolve concurrent revision branches.
   107 |     HeadMerge = 5,
   108 |     /// Change only the visibility-log pointer.
   109 |     HeadVisibility = 6,
   110 |     /// Change only the current expiry.
   111 |     HeadExpiry = 7,
   112 |     /// Advance only the content-key epoch.
   113 |     HeadRotate = 8,
   114 |     /// Add an authority without changing existing authorities.
   115 |     HeadDelegate = 9,
   116 |     /// Revoke existing authorities without adding or broadening any.
   117 |     HeadRevoke = 10,
   118 |     /// Update only the consistency-witness cell.
   119 |     HeadWitness = 11,
   120 |     /// Replace a catalog slot at an expected generation.
   121 |     CatalogCas = 12,
   122 | }
   123 | 
   124 | impl Operation {
   125 |     /// Whether this operation is a generation-bound mutable-cell transition.
   126 |     pub const fn is_compare_and_swap(self) -> bool {
   127 |         matches!(
   128 |             self,
   129 |             Self::HeadEdit
   130 |                 | Self::HeadMerge
   131 |                 | Self::HeadVisibility
   132 |                 | Self::HeadExpiry
   133 |                 | Self::HeadRotate
   134 |                 | Self::HeadDelegate
   135 |                 | Self::HeadRevoke
   136 |                 | Self::HeadWitness
   137 |                 | Self::CatalogCas
   138 |         )
   139 |     }
   140 | 
   141 |     /// The rights this operation requires.
   142 |     pub const fn required_rights(self) -> Rights {
   143 |         match self {
   144 |             Self::Create => Rights::NONE,
   145 |             Self::HeadEdit => Rights::EDIT,
   146 |             Self::Purge => Rights::PURGE,
   147 |             Self::Delete => Rights::DELETE,
   148 |             Self::HeadMerge => Rights::MERGE,
   149 |             Self::HeadVisibility => Rights::HIDE,
   150 |             Self::HeadExpiry => Rights::EXPIRY,
   151 |             Self::HeadRotate => Rights::ROTATE,
   152 |             Self::HeadDelegate => Rights::DELEGATE,
   153 |             Self::HeadRevoke => Rights::REVOKE,
   154 |             Self::HeadWitness => Rights::CONTROLLER,
   155 |             Self::CatalogCas => Rights::APPEND,
   156 |         }
   157 |     }
   158 | 
   159 |     const fn code(self) -> u64 {
   160 |         self as u64
   161 |     }
   162 | 
   163 |     const fn from_code(code: u64) -> Option<Self> {
   164 |         match code {
   165 |             1 => Some(Self::Create),
   166 |             2 => Some(Self::HeadEdit),
   167 |             3 => Some(Self::Purge),
   168 |             4 => Some(Self::Delete),
   169 |             5 => Some(Self::HeadMerge),
   170 |             6 => Some(Self::HeadVisibility),
   171 |             7 => Some(Self::HeadExpiry),
   172 |             8 => Some(Self::HeadRotate),
   173 |             9 => Some(Self::HeadDelegate),
   174 |             10 => Some(Self::HeadRevoke),
   175 |             11 => Some(Self::HeadWitness),
   176 |             12 => Some(Self::CatalogCas),
   177 |             _ => None,
   178 |         }
   179 |     }
   180 | 
   181 |     /// A short name for diagnostics. Never combined with a locator in a log line.
   182 |     pub const fn name(self) -> &'static str {
   183 |         match self {
   184 |             Self::Create => "create",
   185 |             Self::HeadEdit => "head-edit",
   186 |             Self::Purge => "purge",
   187 |             Self::Delete => "delete",
   188 |             Self::HeadMerge => "head-merge",
   189 |             Self::HeadVisibility => "head-visibility",
   190 |             Self::HeadExpiry => "head-expiry",
   191 |             Self::HeadRotate => "head-rotate",
   192 |             Self::HeadDelegate => "head-delegate",
   193 |             Self::HeadRevoke => "head-revoke",
   194 |             Self::HeadWitness => "head-witness",
   195 |             Self::CatalogCas => "catalog-cas",
   196 |         }
   197 |     }
   198 | }
```

### `crates/fubix-server/src/config.rs:128-154` — Public default proof-of-work difficulty is 10 bits

```rust
   128 | /// Anonymous admission control (§21).
   129 | #[derive(Debug, Clone, Serialize, Deserialize)]
   130 | #[serde(default, deny_unknown_fields)]
   131 | pub struct AdmissionConfig {
   132 |     /// Whether creation requires admission material at all.
   133 |     ///
   134 |     /// `false` is appropriate only for a private deployment. A public
   135 |     /// content-blind write service without admission control is an inexpensive
   136 |     /// storage and bandwidth primitive for anyone who finds it (§5.1.5).
   137 |     pub require_admission: bool,
   138 |     /// Baseline puzzle difficulty, in leading zero bits.
   139 |     pub proof_of_work_difficulty: u8,
   140 |     /// How long a puzzle remains valid, in seconds.
   141 |     ///
   142 |     /// Puzzles are bound to a time bucket rather than stored, so the server holds
   143 |     /// no per-client state and a puzzle cannot be minted by a client.
   144 |     pub challenge_window_secs: u64,
   145 | }
   146 | 
   147 | impl Default for AdmissionConfig {
   148 |     fn default() -> Self {
   149 |         Self {
   150 |             require_admission: true,
   151 |             proof_of_work_difficulty: 10,
   152 |             challenge_window_secs: 600,
   153 |         }
   154 |     }
```

### `crates/fubix-proto/src/crypto/pow.rs:1-123` — PoW expected work is 2^difficulty BLAKE3 evaluations and verification is one hash

```rust
     1 | //! Cheap-to-verify proof of work for anonymous admission control.
     2 | //!
     3 | //! §21 requires structural anti-abuse controls for a service that cannot inspect
     4 | //! what it stores. Proof of work is the fallback that needs no issuer, no
     5 | //! attester, and therefore no issuance metadata at all: a client that wants to
     6 | //! create an object burns CPU time instead. It taxes honest phones more than it
     7 | //! taxes a botnet and is only an anti-abuse speed bump. It is the only anonymous
     8 | //! admission mechanism implemented by protocol v5.
     9 | //!
    10 | //! The client searches for a nonce whose domain-separated BLAKE3 digest has the
    11 | //! requested zero-bit prefix. Verification is deliberately one fixed hash. A
    12 | //! hostile request can therefore never turn client-controlled cost fields into
    13 | //! server-side memory or CPU allocation. This is an anti-abuse speed bump, not
    14 | //! an equality claim between phones and dedicated hardware.
    15 | //!
    16 | //! The challenge is stateless: the server derives its seed by MAC-ing the coarse
    17 | //! time bucket under a server secret, so a challenge can be verified without
    18 | //! storing it, and cannot be minted by a client.
    19 | 
    20 | use crate::codec::{self, Decode, Encode, Reader, Writer};
    21 | use crate::{crypto::hash, labels};
    22 | 
    23 | /// Largest difficulty a challenge may demand, in leading zero bits.
    24 | pub const MAX_DIFFICULTY: u8 = 32;
    25 | 
    26 | /// A proof-of-work challenge.
    27 | #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    28 | pub struct Challenge {
    29 |     /// Server-derived seed binding the challenge to a time bucket.
    30 |     pub seed: [u8; 32],
    31 |     /// Required number of leading zero bits in the output.
    32 |     pub difficulty: u8,
    33 | }
    34 | 
    35 | impl Challenge {
    36 |     /// Builds a challenge with the default cost parameters.
    37 |     pub fn new(seed: [u8; 32], difficulty: u8) -> Self {
    38 |         Self {
    39 |             seed,
    40 |             difficulty: difficulty.min(MAX_DIFFICULTY),
    41 |         }
    42 |     }
    43 | 
    44 |     /// Expected number of hash evaluations to find a solution.
    45 |     pub fn expected_evaluations(&self) -> u64 {
    46 |         1u64.checked_shl(u32::from(self.difficulty))
    47 |             .unwrap_or(u64::MAX)
    48 |     }
    49 | 
    50 |     fn evaluate(&self, nonce: u64) -> [u8; 32] {
    51 |         hash::tagged(labels::POW_WORK, &[&self.seed, &nonce.to_be_bytes()]).to_bytes()
    52 |     }
    53 | 
    54 |     fn satisfied_by(&self, output: &[u8; 32]) -> bool {
    55 |         leading_zero_bits(output) >= u32::from(self.difficulty)
    56 |     }
    57 | }
    58 | 
    59 | impl Encode for Challenge {
    60 |     fn encode(&self, writer: &mut Writer) {
    61 |         let mut map = writer.map(2);
    62 |         map.key(1).bytes(&self.seed);
    63 |         map.key(2).uint(u64::from(self.difficulty));
    64 |         map.finish();
    65 |     }
    66 | }
    67 | 
    68 | impl Decode for Challenge {
    69 |     fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
    70 |         let mut map = reader.map()?;
    71 |         let seed = map.key(1)?.byte_array::<32>()?;
    72 |         let difficulty = map.key(2)?.u8()?;
    73 |         map.end()?;
    74 |         if difficulty > MAX_DIFFICULTY {
    75 |             return Err(codec::CodecError::Invalid(
    76 |                 "proof-of-work difficulty out of range",
    77 |             ));
    78 |         }
    79 |         Ok(Self { seed, difficulty })
    80 |     }
    81 | }
    82 | 
    83 | /// A candidate solution to a [`Challenge`].
    84 | #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    85 | pub struct Solution {
    86 |     /// The nonce whose hash output satisfies the difficulty target.
    87 |     pub nonce: u64,
    88 | }
    89 | 
    90 | impl Encode for Solution {
    91 |     fn encode(&self, writer: &mut Writer) {
    92 |         let mut map = writer.map(1);
    93 |         map.key(1).uint(self.nonce);
    94 |         map.finish();
    95 |     }
    96 | }
    97 | 
    98 | impl Decode for Solution {
    99 |     fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
   100 |         let mut map = reader.map()?;
   101 |         let nonce = map.key(1)?.uint()?;
   102 |         map.end()?;
   103 |         Ok(Self { nonce })
   104 |     }
   105 | }
   106 | 
   107 | /// Searches for a solution, giving up after `max_attempts` evaluations.
   108 | ///
   109 | /// The caller supplies the bound so that an interactive client can surface
   110 | /// progress and cancel, rather than blocking indefinitely on a difficulty the
   111 | /// server raised under load.
   112 | pub fn solve(challenge: &Challenge, max_attempts: u64) -> Option<Solution> {
   113 |     (0..max_attempts).find_map(|nonce| {
   114 |         challenge
   115 |             .satisfied_by(&challenge.evaluate(nonce))
   116 |             .then_some(Solution { nonce })
   117 |     })
   118 | }
   119 | 
   120 | /// Verifies a solution. Costs exactly one fixed-size BLAKE3 evaluation.
   121 | pub fn verify(challenge: &Challenge, solution: &Solution) -> bool {
   122 |     challenge.satisfied_by(&challenge.evaluate(solution.nonce))
   123 | }
```

## Executable review models

### `history-pruning`

```text
v5 vulnerable model
missing selected digest accepted by HeadEdit shape: True
clean reader can traverse missing selection: False
parentless reset accepted after genesis: True
reachable after reset: ['reset']
silently unreachable prior history: ['r0', 'r1', 'r2']
merge selecting revision that omits a live branch accepted by shape: True

request-bound transition-permit model
missing selection accepted: False
parentless reset accepted: False
exact one-tip successor accepted: True
exact all-tip merge accepted: True
branch-omitting merge accepted: False
```

### `liveness`

```text
v5 branch-limit model
HeadState accepts 17 heads: True
honest edit can parent all 17: False
honest merge can parent all 17: False
epoch cutover can parent all 17: False

v5 post-cutover visibility model
full-root owner may target old-r1: True
current-epoch scoped client has old-r1: False
current scoped loader accepts valid event: False
loader with authenticated prior-history membership accepts: True

v5 traversal-bound model
clean client opens 4096 revisions: True
clean client opens 4097 revisions: False
```

### `authority-divergence`

```text
v5 independently committed authority views
mismatched encrypted Grant cell and clear ACL accepted: True
server authorizes Bob: True
reader sees Mallory: True
honest reader accepts fetched Head/ACL pair: False

shared canonical authority commitment
mismatched views accepted: False
matching views accepted: True
```

### `release-quorum-toctou`

```text
v5 pathname-reopen verifier
operator one signed A: True
operator two signed B: True
mixed-manifest threshold reported satisfied: True
manifest A actually has 2 signatures: False
manifest B actually has 2 signatures: False

immutable-snapshot verifier
snapshot A accepted: False
snapshot B accepted: False
```

