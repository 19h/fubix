# Fubix protocol-v6 static evidence annex

## 1. Reviewed artifact

- Input archive: `/mnt/data/xyy.zip`
- Archive SHA-256: `836cbf722235f7c412168b7bc314fbaa9a41119893d8c78f1e268244c0040e30`
- ZIP entries: `705`
- Unsafe paths: `0`
- ZIP symlink entries: `0`
- Duplicate entry names: `0`
- CRC failure: `None`
- Git commit: `bbf81a10e1c752717d5395e0b9c546e23adffbd2`
- Commit subject: `feat: implement protocol v6`
- Workspace version: `0.6.0`
- Declared workspace license: `AGPL-3.0-or-later`
- Checked-in WASM SHA-256: `7bcaebb23443aa5ec74c6d8ce31b2b40807712f8e96111369c35d9a9b80dcd36`
- Checked-in WASM size: `1088432 bytes`
- WASM magic/version: `00 61 73 6d 01 00 00 00`

## 2. Independently executed checks

```text
# Environment and artifact verification

## Archive
836cbf722235f7c412168b7bc314fbaa9a41119893d8c78f1e268244c0040e30  /mnt/data/xyy.zip

## Git
bbf81a10e1c752717d5395e0b9c546e23adffbd2
bbf81a10e1c752717d5395e0b9c546e23adffbd2
1788130963
feat: implement protocol v6

## Inventory
172
74
  41212 total
450

## Tool availability
cargo              rustc              rustup             node               /opt/nvm/versions/node/v22.16.0/bin/node
python3            /opt/pyvenv/bin/python3
bash               /usr/bin/bash
java               /usr/bin/java
tlc                proverif           tamarin-prover     wasm-tools         
## Syntax and supplied regressions
transition relation: valid edit and 32-tip merge accepted; 5 malicious messages rejected
cutover visibility: authenticated prior target ignored by scoped current-state view
authority: manifest ACL equality and complete envelope evidence required; divergent cache ignored
history budget: object 2049 rejected below traversal bound
v6 model output: exact match
......
----------------------------------------------------------------------
Ran 6 tests in 8.505s

OK

## WebAssembly
7bcaebb23443aa5ec74c6d8ce31b2b40807712f8e96111369c35d9a9b80dcd36  web/fubix_web.wasm
1088432 web/fubix_web.wasm
 00 61 73 6d 01 00 00 00
```

The review environment had Node.js, Python, Bash, and Java. It did not have `cargo`, `rustc`, `rustup`, TLC, ProVerif, Tamarin, or `wasm-tools`. Consequently, repository claims concerning 453 Rust tests, Clippy, Miri, fuzzing, RustSec, cargo-deny, source-reproduced WASM, hosted CI, TLC, and ProVerif/Tamarin were not independently executed here.

## 3. Executable adversarial probes

### Semantic certificate/body mismatch

```text
v6 vulnerable semantic-binding model
server accepted certificate: True
clean reader accepted decrypted child: False
Head advanced: True
ordinary clients can reopen Drop: False

corrected authoritative-semantic-envelope model
mismatched certificate accepted: False
```

### Grant evidence and non-audit modes

```text
v6 Grant-evidence model
fabricated Persona acceptance verifies: True
recipient API private-key control proven: False
same Invitation links Drop A and Drop B: True
expired original Invitation rejected from persisted evidence: False
Group-Ambiguous Grant installable: False
Unattributed Grant installable: False
```

### Resource exhaustion and deletion accounting

```text
v6 resource/deletion model
abandoned history permits: 2048
persisted history objects: 0
owner can authorize next revision: False
events/day to exhaust in 180 days: 11.38
mean interval to exhaust: 2.11 h
anchor children omitted by client delete: ['attachment-a1', 'grant-envelope-g1', 'transition-t1']
omitted active-store child count: 3
illustrative unmetered attachment bytes: 41943000000
illustrative certificates from one semantic permit: 10000
```

## 4. Source evidence: F6-01 semantic child/certificate mismatch

The child authorization context binds the current Head and Grant but contains no authoritative logical child digest or parent relation.

### `crates/fubix-proto/src/objects/mod.rs:87-145`

```text
    87  /// Clear, authenticated authorization context of an immutable Drop child.
    88  ///
    89  /// Values are opaque commitments. They let the server enforce a live Head
    90  /// relationship and let readers compare the decrypted object's claims with the
    91  /// exact creation context that was AEAD-bound to its ciphertext.
    92  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    93  pub struct ChildContext {
    94      /// Stable management and expiry-group anchor.
    95      pub anchor: Locator,
    96      /// Opaque Drop scope copied from the current signed Head manifest.
    97      pub scope: DropScope,
    98      /// Exact Head manifest current at authorization.
    99      pub head_manifest: Digest,
   100      /// Generation of that manifest.
   101      pub head_generation: u64,
   102      /// Grant that signed the creation request.
   103      pub grant_id: GrantId,
   104      /// Stable attribution commitment of that Grant.
   105      pub grant_commitment: Digest,
   106  }
   107  
   108  impl Encode for ChildContext {
   109      fn encode(&self, writer: &mut Writer) {
   110          let mut map = writer.map(6);
   111          self.anchor.encode(map.key(1));
   112          self.scope.encode(map.key(2));
   113          self.head_manifest.encode(map.key(3));
   114          map.key(4).uint(self.head_generation);
   115          self.grant_id.encode(map.key(5));
   116          self.grant_commitment.encode(map.key(6));
   117          map.finish();
   118      }
   119  }
   120  
   121  impl Decode for ChildContext {
   122      fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
   123          let mut map = reader.map()?;
   124          let anchor = Locator::decode(map.key(1)?)?;
   125          let scope = DropScope::decode(map.key(2)?)?;
   126          let head_manifest = Digest::decode(map.key(3)?)?;
   127          let head_generation = map.key(4)?.uint()?;
   128          let grant_id = GrantId::decode(map.key(5)?)?;
   129          let grant_commitment = Digest::decode(map.key(6)?)?;
   130          map.end()?;
   131          if head_generation == 0 || head_manifest == Digest::default() {
   132              return Err(codec::CodecError::Invalid(
   133                  "child has no concrete Head context",
   134              ));
   135          }
   136          Ok(Self {
   137              anchor,
   138              scope,
   139              head_manifest,
   140              head_generation,
   141              grant_id,
   142              grant_commitment,
   143          })
   144      }
   145  }
```


The public transition certificate carries independently supplied logical digest and parent claims.

### `crates/fubix-proto/src/objects/transition.rs:96-225`

```text
    96  /// One exact, immutable child-to-Head semantic transition.
    97  #[derive(Debug, Clone, PartialEq, Eq)]
    98  pub struct HeadTransition {
    99      /// Protocol version and suite.
   100      pub version: Version,
   101      /// Opaque Drop scope.
   102      pub scope: DropScope,
   103      /// Semantic transition type.
   104      pub kind: TransitionKind,
   105      /// Exact predecessor Head manifest.
   106      pub predecessor_manifest: Digest,
   107      /// Exact predecessor Head generation.
   108      pub predecessor_generation: u64,
   109      /// Selected tips immediately before this transition.
   110      pub prior_heads: Vec<Digest>,
   111      /// Selected tips immediately after this transition.
   112      pub next_heads: Vec<Digest>,
   113      /// Visibility tip immediately before this transition.
   114      pub prior_visibility: Option<Digest>,
   115      /// Visibility tip immediately after this transition.
   116      pub next_visibility: Option<Digest>,
   117      /// Exact immutable child type.
   118      pub child_kind: ObjectKind,
   119      /// Exact persisted child locator.
   120      pub child_locator: Locator,
   121      /// Logical revision/event digest selected by the Head.
   122      pub child_digest: Digest,
   123      /// Commitment to the complete canonical sealed child object.
   124      pub child_ciphertext: Digest,
   125      /// Exact revision parent set; empty for visibility events.
   126      pub child_parents: Vec<Digest>,
   127      /// Exact visibility-event parent; absent for revisions.
   128      pub visibility_parent: Option<Digest>,
   129      /// Head manifest against which the child create permit was issued.
   130      pub child_parent_manifest: Digest,
   131      /// Head generation against which the child create permit was issued.
   132      pub child_parent_generation: u64,
   133      /// Prior semantic certificate, if any.
   134      pub previous: Option<TransitionRef>,
   135      /// Grant authorizing both child creation and publication.
   136      pub grant_id: GrantId,
   137      /// Stable commitment to that Grant.
   138      pub grant_commitment: Digest,
   139      /// Content epoch of the exact child.
   140      pub key_epoch: u32,
   141      /// Unique certificate nonce.
   142      pub nonce: RequestNonce,
   143  }
   144  
   145  impl HeadTransition {
   146      /// Content address of this exact certificate.
   147      pub fn commitment(&self) -> Digest {
   148          hash::tagged(crate::labels::HEAD_TRANSITION, &[&self.to_canonical()])
   149      }
   150  
   151      /// Validates shape and the complete before/after relation.
   152      pub fn validate(&self) -> Result<(), TransitionError> {
   153          let ordered = |values: &[Digest]| values.windows(2).all(|pair| pair[0] < pair[1]);
   154          if self.predecessor_manifest == Digest::default()
   155              || self.predecessor_generation == 0
   156              || self.child_digest == Digest::default()
   157              || self.child_ciphertext == Digest::default()
   158              || self.child_parent_manifest == Digest::default()
   159              || self.child_parent_generation == 0
   160              || self.grant_commitment == Digest::default()
   161              || self.prior_heads.len() > MAX_HEADS
   162              || self.next_heads.len() > MAX_HEADS
   163              || self.child_parents.len() > MAX_HEADS
   164              || self.child_parents.contains(&self.child_digest)
   165              || !ordered(&self.prior_heads)
   166              || !ordered(&self.next_heads)
   167              || !ordered(&self.child_parents)
   168              || (self.kind != TransitionKind::GenesisRevision && self.previous.is_none())
   169          {
   170              return Err(TransitionError::Malformed);
   171          }
   172          let revision = self.child_kind == ObjectKind::Revision
   173              && self.visibility_parent.is_none()
   174              && self.next_visibility == self.prior_visibility;
   175          let visibility = self.child_kind == ObjectKind::Visibility
   176              && self.child_parents.is_empty()
   177              && self.next_heads == self.prior_heads
   178              && self.next_visibility == Some(self.child_digest)
   179              && self.visibility_parent == self.prior_visibility;
   180          let relation = match self.kind {
   181              TransitionKind::GenesisRevision => {
   182                  revision
   183                      && self.prior_heads.is_empty()
   184                      && self.child_parents.is_empty()
   185                      && self.next_heads == [self.child_digest]
   186                      && self.previous.is_none()
   187                      && self.child_parent_manifest == self.predecessor_manifest
   188                      && self.child_parent_generation == self.predecessor_generation
   189              }
   190              TransitionKind::Edit => {
   191                  revision
   192                      && self.prior_heads.len() == 1
   193                      && self.child_parents == self.prior_heads
   194                      && self.next_heads == [self.child_digest]
   195                      && self.child_parent_manifest == self.predecessor_manifest
   196                      && self.child_parent_generation == self.predecessor_generation
   197              }
   198              TransitionKind::BranchAdd => {
   199                  let mut expected = self.prior_heads.clone();
   200                  expected.push(self.child_digest);
   201                  expected.sort_unstable();
   202                  expected.dedup();
   203                  revision
   204                      && !self.child_parents.is_empty()
   205                      && self.next_heads == expected
   206                      && self.next_heads.len() == self.prior_heads.len().saturating_add(1)
   207              }
   208              TransitionKind::Merge | TransitionKind::Rotate => {
   209                  revision
   210                      && !self.prior_heads.is_empty()
   211                      && self.child_parents == self.prior_heads
   212                      && self.next_heads == [self.child_digest]
   213                      && self.child_parent_manifest == self.predecessor_manifest
   214                      && self.child_parent_generation == self.predecessor_generation
   215              }
   216              TransitionKind::Visibility => {
   217                  visibility
   218                      && self.child_parent_manifest == self.predecessor_manifest
   219                      && self.child_parent_generation == self.predecessor_generation
   220              }
   221          };
   222          if !relation {
   223              return Err(TransitionError::InvalidRelation);
   224          }
   225          Ok(())
```


The service records the sealed-child body hash and the *observed* Head relation. It subsequently checks the certificate against those permit fields, not against decrypted child semantics.

### `crates/fubix-store/src/engine.rs:1453-1531`

```text
  1453                  live.then_some(ChildPermit {
  1454                      anchor,
  1455                      head_manifest: manifest.commitment(),
  1456                      head_generation: record.generation,
  1457                      grant_id: context.grant_id,
  1458                      required_right: required.unwrap_or(Rights::NONE),
  1459                      child_kind: command.kind,
  1460                      child_locator: command.locator,
  1461                      child_body_hash: body_hash(&command.payload),
  1462                      grant_commitment: child.grant_commitment,
  1463                      observed_heads: cells.selected_heads,
  1464                      observed_visibility: cells.visibility_tip,
  1465                      observed_transition: manifest.transition,
  1466                      requested_expiry: context.requested_expiry,
  1467                      request_commitment: idempotency.request_commitment,
  1468                      created_at: record.created_at,
  1469                      effective_expiry: record.expiry,
  1470                      absolute_max_expiry: record.absolute_max_expiry,
  1471                      permit_expiry: record.expiry,
  1472                      persisted: false,
  1473                      consumed: false,
  1474                      transition: transition.clone(),
  1475                      grant_envelope: grant_envelope.clone(),
  1476                  })
  1477              })
  1478      } else {
  1479          None
  1480      };
  1481      let mut permit = permit;
  1482      if let (Some(certificate), Some(candidate)) = (&transition, permit.as_ref()) {
  1483          let referenced = load_child_permit_by_locator(txn, anchor, certificate.child_locator)?;
  1484          let valid = referenced.as_ref().is_some_and(|(_, child)| {
  1485              child.persisted
  1486                  && !child.consumed
  1487                  && child.child_kind == certificate.child_kind
  1488                  && child.child_body_hash == certificate.child_ciphertext
  1489                  && child.head_manifest == certificate.child_parent_manifest
  1490                  && child.head_generation == certificate.child_parent_generation
  1491                  && child.grant_id == certificate.grant_id
  1492                  && child.grant_commitment == certificate.grant_commitment
  1493                  && ((child.child_kind == ObjectKind::Revision
  1494                      && child.observed_heads == certificate.child_parents)
  1495                      || (child.child_kind == ObjectKind::Visibility
  1496                          && child.observed_visibility == certificate.visibility_parent))
  1497                  && candidate.head_manifest == certificate.predecessor_manifest
  1498                  && candidate.head_generation == certificate.predecessor_generation
  1499                  && candidate.observed_heads == certificate.prior_heads
  1500                  && candidate.observed_visibility == certificate.prior_visibility
  1501                  && candidate.observed_transition == certificate.previous
  1502                  && candidate.grant_id == certificate.grant_id
  1503                  && candidate.grant_commitment == certificate.grant_commitment
  1504          });
  1505          if !valid {
  1506              permit = None;
  1507          }
  1508      }
  1509      let outcome = permit
  1510          .as_ref()
  1511          .map_or(Outcome::Unavailable, |permit| Outcome::Accepted {
  1512              generation: context.expected_generation,
  1513              expiry: permit.effective_expiry,
  1514              absolute_max_expiry: permit.absolute_max_expiry,
  1515          });
  1516      if let Some(permit) = &permit {
  1517          if matches!(
  1518              permit.child_kind,
  1519              ObjectKind::Revision | ObjectKind::Visibility
  1520          ) {
  1521              let Some(mut anchor_record) = load(txn, anchor)? else {
  1522                  return Ok(None);
  1523              };
  1524              anchor_record.history_objects = anchor_record.history_objects.saturating_add(1);
  1525              txn.open_table(META)?
  1526                  .insert(anchor.as_bytes(), anchor_record.to_canonical().as_slice())?;
  1527          }
  1528          store_child_permit(txn, context.request_nonce, permit)?;
  1529      }
  1530      remember(txn, &idempotency, command.now, outcome)?;
  1531      Ok(permit)
```


### `crates/fubix-store/src/engine.rs:1768-1807`

```text
  1768      let transition_certificate = transition_permit
  1769          .as_ref()
  1770          .and_then(|(_, permit)| permit.transition.clone());
  1771      let mut semantic_child_permit = if let Some(certificate) = &transition_certificate {
  1772          let Some((nonce, permit)) =
  1773              load_child_permit_by_locator(txn, command.locator, certificate.child_locator)?
  1774          else {
  1775              return reject(txn, RejectionCode::NotApplicable);
  1776          };
  1777          let valid = permit.persisted
  1778              && !permit.consumed
  1779              && permit.child_kind == certificate.child_kind
  1780              && permit.child_body_hash == certificate.child_ciphertext
  1781              && permit.head_manifest == certificate.child_parent_manifest
  1782              && permit.head_generation == certificate.child_parent_generation
  1783              && permit.grant_id == certificate.grant_id
  1784              && permit.grant_commitment == certificate.grant_commitment
  1785              && ((permit.child_kind == ObjectKind::Revision
  1786                  && permit.observed_heads == certificate.child_parents)
  1787                  || (permit.child_kind == ObjectKind::Visibility
  1788                      && permit.observed_visibility == certificate.visibility_parent));
  1789          if !valid {
  1790              return reject(txn, RejectionCode::NotApplicable);
  1791          }
  1792          Some((nonce, permit))
  1793      } else {
  1794          None
  1795      };
  1796      if !transition_allowed(
  1797          context.operation,
  1798          &record,
  1799          &current_sealed,
  1800          &next_sealed,
  1801          command.authorities.as_deref(),
  1802          signer,
  1803          context.requested_expiry,
  1804          transition_certificate.as_ref(),
  1805      ) {
  1806          return reject(txn, RejectionCode::NotApplicable);
  1807      }
```


The Head is then committed after the permits are consumed.

### `crates/fubix-store/src/engine.rs:1811-1859`

```text
  1811      if let Some((nonce, permit)) = &mut transition_permit {
  1812          permit.consumed = true;
  1813          txn.open_table(CHILD_PERMIT)?.insert(
  1814              &child_permit_key(command.locator, *nonce),
  1815              permit.to_canonical().as_slice(),
  1816          )?;
  1817      }
  1818      if let Some((nonce, permit)) = &mut semantic_child_permit {
  1819          permit.consumed = true;
  1820          txn.open_table(CHILD_PERMIT)?.insert(
  1821              &child_permit_key(command.locator, *nonce),
  1822              permit.to_canonical().as_slice(),
  1823          )?;
  1824      }
  1825      if let Some((nonce, permit)) = &mut grant_permit {
  1826          permit.consumed = true;
  1827          txn.open_table(CHILD_PERMIT)?.insert(
  1828              &child_permit_key(command.locator, *nonce),
  1829              permit.to_canonical().as_slice(),
  1830          )?;
  1831      }
  1832      let previous_expiry = record.expiry;
  1833      record.generation = record.generation.saturating_add(1);
  1834      record.updated_at = now.coarse();
  1835      record.expiry = expiry;
  1836      record.payload_len = u32::try_from(command.payload.len())
  1837          .map_err(|_| StoreError::Config("payload length exceeds u32"))?;
  1838      if let Some(authorities) = command.authorities.clone() {
  1839          record.authorities = authorities;
  1840      }
  1841  
  1842      write_object(
  1843          txn,
  1844          command.locator,
  1845          &record,
  1846          Some(&command.payload),
  1847          Some(previous_expiry),
  1848      )?;
  1849  
  1850      remember(
  1851          txn,
  1852          &idempotency,
  1853          now,
  1854          Outcome::Accepted {
  1855              generation: record.generation,
  1856              expiry: record.expiry,
  1857              absolute_max_expiry: record.absolute_max_expiry,
  1858          },
  1859      )
```


A clean reader performs the missing semantic comparison only after the Head has already advanced.

### `crates/fubix-client/src/drop.rs:1664-1757`

```text
  1664      async fn verify_transition_chain(&self, full_history: bool) -> Result<()> {
  1665          let Some(mut cursor) = self.head.transition else {
  1666              return if self.head.heads.is_empty() && self.head.visibility_tip.is_none() {
  1667                  Ok(())
  1668              } else {
  1669                  Err(ClientError::Tampered)
  1670              };
  1671          };
  1672          let locator_key = self.locator_key()?;
  1673          let mut seen = BTreeSet::new();
  1674          let mut first = true;
  1675          let mut chain = Vec::new();
  1676          let current_manifest = self
  1677              .head_sealed
  1678              .header
  1679              .head_manifest
  1680              .ok_or(ClientError::Tampered)?;
  1681          loop {
  1682              if !seen.insert(cursor.commitment) || seen.len() > MAX_TRAVERSAL {
  1683                  return Err(ClientError::Tampered);
  1684              }
  1685              let stored = self
  1686                  .session
  1687                  .fetch(cursor.locator)
  1688                  .await?
  1689                  .ok_or(ClientError::IncompleteHistory)?;
  1690              let transition = fubix_proto::objects::open_transition(
  1691                  &stored.payload,
  1692                  cursor.locator,
  1693                  &locator_key,
  1694                  cursor,
  1695                  self.capability.scope,
  1696              )?;
  1697              if first
  1698                  && (transition.next_heads != self.head.heads
  1699                      || transition.next_visibility != self.head.visibility_tip
  1700                      || transition.predecessor_generation >= self.head.generation)
  1701              {
  1702                  return Err(ClientError::Tampered);
  1703              }
  1704              if first
  1705                  && matches!(
  1706                      current_manifest.change,
  1707                      HeadChange::Selection | HeadChange::Visibility | HeadChange::EpochCutover
  1708                  )
  1709                  && (current_manifest.previous != Some(transition.predecessor_manifest)
  1710                      || current_manifest.generation
  1711                          != transition.predecessor_generation.saturating_add(1))
  1712              {
  1713                  return Err(ClientError::Tampered);
  1714              }
  1715              first = false;
  1716              if chain.last().is_some_and(|newer: &HeadTransition| {
  1717                  newer.prior_heads != transition.next_heads
  1718                      || newer.prior_visibility != transition.next_visibility
  1719                      || newer.predecessor_generation <= transition.predecessor_generation
  1720              }) {
  1721                  return Err(ClientError::Tampered);
  1722              }
  1723              let evidence = self
  1724                  .child_evidence
  1725                  .get(&transition.child_digest)
  1726                  .ok_or(ClientError::IncompleteHistory)?;
  1727              if evidence.kind != transition.child_kind
  1728                  || evidence.locator != transition.child_locator
  1729                  || evidence.ciphertext != transition.child_ciphertext
  1730                  || evidence.parents != transition.child_parents
  1731                  || evidence.visibility_parent != transition.visibility_parent
  1732                  || evidence.parent_manifest != transition.child_parent_manifest
  1733                  || evidence.parent_generation != transition.child_parent_generation
  1734                  || evidence.grant_id != transition.grant_id
  1735                  || evidence.grant_commitment != transition.grant_commitment
  1736                  || evidence.key_epoch != transition.key_epoch
  1737              {
  1738                  return Err(ClientError::Tampered);
  1739              }
  1740              chain.push(transition.clone());
  1741              let scoped_floor = !full_history
  1742                  && transition.kind == TransitionKind::Rotate
  1743                  && self
  1744                      .head
  1745                      .cutover
  1746                      .as_ref()
  1747                      .is_some_and(|cutover| cutover.history_floor == transition.child_digest);
  1748              if scoped_floor {
  1749                  break;
  1750              }
  1751              match transition.previous {
  1752                  Some(previous) => cursor = previous,
  1753                  None if transition.kind == TransitionKind::GenesisRevision => break,
  1754                  None => return Err(ClientError::Tampered),
  1755              }
  1756          }
  1757          Self::verify_branch_origins(&chain)
```


## 5. Source evidence: F6-02 Grant acceptance is not tied to Invitation/API identity

The Invitation is signed by the delegate API key and contains the HPKE and API public keys.

### `crates/fubix-proto/src/objects/grant.rs:109-217`

```text
   109  /// A one-time invitation created by the prospective delegate (§15.1).
   110  ///
   111  /// The delegate generates both keys, publishes the public halves, and signs the
   112  /// whole structure with the authorization key. The signature is what stops a
   113  /// third party from minting an invitation that names someone else's
   114  /// authorization key and thereby steering a Grant at them.
   115  #[derive(Debug, Clone, PartialEq, Eq)]
   116  pub struct Invitation {
   117      /// Protocol version and algorithm suite.
   118      pub version: Version,
   119      /// Identifier, unique to this invitation.
   120      pub invitation_id: InvitationId,
   121      /// HPKE public key the offer is sealed to.
   122      pub hpke_public_key: hpke::PublicKey,
   123      /// The delegate's server authorization public key.
   124      pub api_public_key: VerifyingKey,
   125      /// The rights the delegate is asking for. Advisory: the grantor decides.
   126      pub requested_rights: Rights,
   127      /// After this instant the invitation must not be used.
   128      pub expiry: Timestamp,
   129      /// A short note shown to the grantor. Never leaves the client unencrypted.
   130      pub note: String,
   131      /// The delegate's signature over every field above.
   132      pub signature: Signature,
   133  }
   134  
   135  impl Invitation {
   136      /// Creates and signs an invitation.
   137      pub fn create(
   138          version: Version,
   139          invitation_id: InvitationId,
   140          hpke_public_key: hpke::PublicKey,
   141          api_key: &AuthoritySeed,
   142          requested_rights: Rights,
   143          expiry: Timestamp,
   144          note: impl Into<String>,
   145      ) -> Self {
   146          let mut invitation = Self {
   147              version,
   148              invitation_id,
   149              hpke_public_key,
   150              api_public_key: api_key.public(),
   151              requested_rights: requested_rights.normalize(),
   152              expiry,
   153              note: note.into(),
   154              signature: Signature::from_bytes([0u8; 64]),
   155          };
   156          invitation.signature = api_key
   157              .signing_key()
   158              .sign(labels::INVITATION_SEED, &invitation.signing_bytes());
   159          invitation
   160      }
   161  
   162      fn signing_bytes(&self) -> Vec<u8> {
   163          let mut writer = Writer::with_capacity(256);
   164          let mut map = writer.map(7);
   165          self.version.encode(map.key(1));
   166          self.invitation_id.encode(map.key(2));
   167          self.hpke_public_key.encode(map.key(3));
   168          self.api_public_key.encode(map.key(4));
   169          self.requested_rights.encode(map.key(5));
   170          self.expiry.encode(map.key(6));
   171          map.key(7).text(&self.note);
   172          map.finish();
   173          writer.into_vec()
   174      }
   175  
   176      /// Verifies that the delegate holds the authorization key it advertises.
   177      pub fn verify(&self, now: Timestamp) -> Result<(), GrantError> {
   178          self.api_public_key
   179              .verify(
   180                  labels::INVITATION_SEED,
   181                  &self.signing_bytes(),
   182                  &self.signature,
   183              )
   184              .map_err(|_| GrantError::BadSignature)?;
   185          if now.is_at_or_after(self.expiry) {
   186              return Err(GrantError::Expired);
   187          }
   188          if self.hpke_public_key.kem() != self.version.suite.kem() {
   189              return Err(GrantError::SuiteMismatch);
   190          }
   191          Ok(())
   192      }
   193  
   194      /// Derives the deterministic invitation keypair from a Shelf's device root.
   195      ///
   196      /// Deterministic derivation means an invitation issued before a device wipe
   197      /// is still openable after recovery, instead of stranding an in-flight Grant.
   198      pub fn derive_keys(
   199          device_root: &SymmetricKey,
   200          invitation_id: InvitationId,
   201          suite: Suite,
   202      ) -> (hpke::PrivateKey, hpke::PublicKey, AuthoritySeed) {
   203          let ikm = kdf::derive::<64>(
   204              device_root,
   205              &[labels::INVITATION_SEED, invitation_id.as_bytes()],
   206          );
   207          let bytes = ikm.expose();
   208          let (kem_ikm, api_seed) = bytes.split_at(32);
   209          let (private, public) = hpke::derive_keypair(suite.kem(), kem_ikm);
   210          let mut seed = [0u8; 32];
   211          seed.copy_from_slice(api_seed);
   212          (
   213              private,
   214              public,
   215              AuthoritySeed::from_secret(Secret::new(seed)),
   216          )
   217      }
```


The Grant offer retains only the Invitation ID and delegate API key; the complete signed Invitation and its HPKE key are not part of persisted Grant evidence.

### `crates/fubix-proto/src/objects/grant.rs:337-417`

```text
   337  /// A Grant offer, before the delegate has accepted it (§15.2).
   338  #[derive(Debug, Clone, PartialEq, Eq)]
   339  pub struct GrantOffer {
   340      /// Protocol version and algorithm suite.
   341      pub version: Version,
   342      /// Identifier, and the handle through which this Grant is revoked.
   343      pub grant_id: GrantId,
   344      /// What the Grant covers.
   345      pub target: TargetScope,
   346      /// Exactly what the delegate may do.
   347      pub rights: Rights,
   348      /// Not valid before this instant.
   349      pub valid_from: Timestamp,
   350      /// Not valid at or after this instant. Never beyond the Drop's own expiry.
   351      pub valid_until: Timestamp,
   352      /// How many further levels of delegation this Grant permits.
   353      pub max_delegation_depth: u8,
   354      /// The delegate's server authorization public key, taken from the invitation.
   355      pub delegate_api_public_key: VerifyingKey,
   356      /// The invitation this offer answers.
   357      pub invitation_id: InvitationId,
   358      /// The parent Grant in the delegation chain, if any.
   359      pub parent_grant_hash: Option<Digest>,
   360      /// The content epoch current when the offer was made.
   361      pub content_key_epoch: u32,
   362      /// Attribution mode of the target Drop, cross-checked after HPKE opening.
   363      pub attribution: AttributionMode,
   364      /// Content material, sealed to the invitation's HPKE key.
   365      pub wrapped_capabilities: hpke::Sealed,
   366  }
   367  
   368  impl GrantOffer {
   369      /// Seals `capabilities` to `invitation` and builds the offer.
   370      #[allow(clippy::too_many_arguments)]
   371      pub fn create(
   372          version: Version,
   373          grant_id: GrantId,
   374          target: TargetScope,
   375          rights: Rights,
   376          valid_from: Timestamp,
   377          valid_until: Timestamp,
   378          max_delegation_depth: u8,
   379          invitation: &Invitation,
   380          parent_grant_hash: Option<Digest>,
   381          content_key_epoch: u32,
   382          capabilities: &WrappedCapabilities,
   383      ) -> Result<Self, GrantError> {
   384          let rights = rights.normalize();
   385          if target != TargetScope::Drop(capabilities.scope)
   386              || (rights.contains(Rights::READ)
   387                  && !capabilities.epochs.contains_key(&content_key_epoch))
   388              || capabilities
   389                  .epochs
   390                  .keys()
   391                  .any(|epoch| *epoch > content_key_epoch)
   392          {
   393              return Err(GrantError::PolicyMismatch);
   394          }
   395          let aad = offer_associated_data(grant_id, target, rights, invitation.invitation_id);
   396          let wrapped = hpke::seal(
   397              &invitation.hpke_public_key,
   398              labels::GRANT_HPKE_INFO,
   399              &aad,
   400              &capabilities.to_canonical(),
   401          )
   402          .map_err(|_| GrantError::Sealing)?;
   403          Ok(Self {
   404              version,
   405              grant_id,
   406              target,
   407              rights,
   408              valid_from,
   409              valid_until,
   410              max_delegation_depth: max_delegation_depth.min(MAX_DELEGATION_DEPTH),
   411              delegate_api_public_key: invitation.api_public_key,
   412              invitation_id: invitation.invitation_id,
   413              parent_grant_hash,
   414              content_key_epoch,
   415              attribution: capabilities.attribution,
   416              wrapped_capabilities: wrapped,
   417          })
```


The acceptance is signed only by an arbitrary Persona key over the offer hash, Persona, and time.

### `crates/fubix-proto/src/objects/grant.rs:554-625`

```text
   554  /// The delegate's countersignature (§15.3).
   555  #[derive(Debug, Clone, PartialEq, Eq)]
   556  pub struct GrantAcceptance {
   557      /// The offer this accepts.
   558      pub offer_hash: Digest,
   559      /// The delegate's per-Drop Persona, under which their revisions will appear.
   560      pub delegate_persona: VerifyingKey,
   561      /// The delegate's own clock at acceptance. Client-asserted.
   562      pub accepted_at: Timestamp,
   563      /// The delegate's signature over the three fields above.
   564      pub signature: Signature,
   565  }
   566  
   567  impl GrantAcceptance {
   568      /// Signs an acceptance with the delegate's Persona key.
   569      pub fn sign(offer: &GrantOffer, persona: &SigningKey, accepted_at: Timestamp) -> Self {
   570          let offer_hash = offer.hash();
   571          let delegate_persona = persona.verifying_key();
   572          let signature = persona.sign(
   573              labels::GRANT_ACCEPTANCE_SIGNATURE,
   574              &acceptance_bytes(offer_hash, delegate_persona, accepted_at),
   575          );
   576          Self {
   577              offer_hash,
   578              delegate_persona,
   579              accepted_at,
   580              signature,
   581          }
   582      }
   583  }
   584  
   585  fn acceptance_bytes(
   586      offer_hash: Digest,
   587      delegate_persona: VerifyingKey,
   588      accepted_at: Timestamp,
   589  ) -> Vec<u8> {
   590      let mut writer = Writer::with_capacity(128);
   591      let mut map = writer.map(3);
   592      offer_hash.encode(map.key(1));
   593      delegate_persona.encode(map.key(2));
   594      accepted_at.encode(map.key(3));
   595      map.finish();
   596      writer.into_vec()
   597  }
   598  
   599  impl Encode for GrantAcceptance {
   600      fn encode(&self, writer: &mut Writer) {
   601          let mut map = writer.map(4);
   602          self.offer_hash.encode(map.key(1));
   603          self.delegate_persona.encode(map.key(2));
   604          self.accepted_at.encode(map.key(3));
   605          self.signature.encode(map.key(4));
   606          map.finish();
   607      }
   608  }
   609  
   610  impl Decode for GrantAcceptance {
   611      fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
   612          let mut map = reader.map()?;
   613          let offer_hash = Digest::decode(map.key(1)?)?;
   614          let delegate_persona = VerifyingKey::decode(map.key(2)?)?;
   615          let accepted_at = Timestamp::decode(map.key(3)?)?;
   616          let signature = Signature::decode(map.key(4)?)?;
   617          map.end()?;
   618          Ok(Self {
   619              offer_hash,
   620              delegate_persona,
   621              accepted_at,
   622              signature,
   623          })
   624      }
   625  }
```


Persisted evidence verifies the Persona self-signature but never requires proof under `delegate_api_public_key` and cannot re-verify the original Invitation signature or expiry.

### `crates/fubix-proto/src/objects/grant.rs:763-828`

```text
   763      fn verify_evidence(&self, now: Timestamp) -> Result<(), GrantError> {
   764          // The delegate actually accepted this exact offer.
   765          if self.acceptance.offer_hash != self.offer.hash() {
   766              return Err(GrantError::AcceptanceMismatch);
   767          }
   768          self.acceptance
   769              .delegate_persona
   770              .verify(
   771                  labels::GRANT_ACCEPTANCE_SIGNATURE,
   772                  &acceptance_bytes(
   773                      self.acceptance.offer_hash,
   774                      self.acceptance.delegate_persona,
   775                      self.acceptance.accepted_at,
   776                  ),
   777                  &self.acceptance.signature,
   778              )
   779              .map_err(|_| GrantError::BadSignature)?;
   780  
   781          // The grantor authorised it exactly as the advertised attribution mode requires.
   782          if (self.offer.attribution == AttributionMode::Audit)
   783              != (self.grantor_persona.is_some() && self.grantor_signature.is_some())
   784          {
   785              return Err(GrantError::PolicyMismatch);
   786          }
   787          match (self.grantor_persona, self.grantor_signature) {
   788              (Some(persona), Some(signature)) => persona
   789                  .verify(
   790                      labels::GRANT_OFFER_SIGNATURE,
   791                      &self.offer.to_canonical(),
   792                      &signature,
   793                  )
   794                  .map_err(|_| GrantError::BadSignature)?,
   795              (None, None) => {}
   796              _ => return Err(GrantError::BadSignature),
   797          }
   798  
   799          // Validity window.
   800          if self.acceptance.accepted_at < self.offer.valid_from
   801              || self
   802                  .acceptance
   803                  .accepted_at
   804                  .is_at_or_after(self.offer.valid_until)
   805              || now < self.offer.valid_from
   806              || now.is_at_or_after(self.offer.valid_until)
   807          {
   808              return Err(GrantError::Expired);
   809          }
   810          Ok(())
   811      }
   812  
   813      /// The server-enforceable summary of this Grant.
   814      pub fn record(&self) -> GrantRecord {
   815          GrantRecord {
   816              grant_id: self.offer.grant_id,
   817              rights: self.offer.rights,
   818              api_public_key: self.offer.delegate_api_public_key,
   819              valid_from: self.offer.valid_from,
   820              valid_until: self.offer.valid_until,
   821              parent: self.offer.parent_grant_hash,
   822              depth: self.offer.max_delegation_depth,
   823              delegate_persona: Some(self.acceptance.delegate_persona),
   824              grant_hash: self.hash(),
   825              envelope: None,
   826              revoked: false,
   827          }
   828      }
```


The honest client checks the locally reconstructed Invitation, but this check is not reconstructible from the persisted Grant alone.

### `crates/fubix-client/src/grants.rs:153-184`

```text
   153      fn countersign_inner(
   154          &self,
   155          offer: GrantOffer,
   156          grantor_persona: Option<fubix_proto::crypto::VerifyingKey>,
   157          grantor_signature: Option<Signature>,
   158          parent: Option<&Grant>,
   159          root_rights: Rights,
   160          now: Timestamp,
   161          persona: &PersonaKeys,
   162      ) -> Result<(Grant, Capability)> {
   163          if offer.delegate_api_public_key != self.invitation.api_public_key
   164              || offer.invitation_id != self.invitation.invitation_id
   165              || offer.version != self.invitation.version
   166          {
   167              return Err(ClientError::Verification(
   168                  "this offer was not made to this invitation".into(),
   169              ));
   170          }
   171          self.invitation.verify(now)?;
   172  
   173          let capabilities = offer.unwrap_capabilities(&self.hpke_private)?;
   174          let acceptance = GrantAcceptance::sign(&offer, persona.signing_key(), now);
   175          let grant = Grant {
   176              offer,
   177              grantor_signature,
   178              grantor_persona,
   179              acceptance,
   180          };
   181          grant.verify(parent, root_rights, now)?;
   182  
   183          let capability = capability_from(&grant, &capabilities, &self.authority)?;
   184          Ok((grant, capability))
```


The CLI reconstructs an Invitation using offer fields rather than retaining the original signed Invitation, including replacing the original Invitation expiry with `offer.valid_until`.

### `crates/fubix-cli/src/main.rs:1025-1049`

```text
  1025  fn countersign(context: &Context, offer: &str) -> Result<()> {
  1026      let signed: envelope::SignedOffer = envelope::decode(envelope::OFFER, offer)?;
  1027      let roots = context.roots()?;
  1028      let delegate = Delegate::invite(
  1029          &roots.device_root,
  1030          signed.offer.invitation_id,
  1031          signed.offer.version.suite,
  1032          signed.offer.rights,
  1033          signed.offer.valid_until,
  1034          "",
  1035      );
  1036  
  1037      // The Persona is per-Drop, so it can only be derived once the offer's scope
  1038      // is known (§12).
  1039      let scope = delegate.inspect(&signed.offer)?.scope;
  1040      let persona = context.persona(scope)?;
  1041  
  1042      let (grant, capability) = delegate.countersign(
  1043          signed.offer,
  1044          Some(signed.grantor_persona),
  1045          Some(signed.signature),
  1046          Rights::CONTROLLER,
  1047          context.now(),
  1048          &persona,
  1049      )?;
```


## 6. Source evidence: F6-03 non-Audit delegation contradiction

For Audit mode, the Grant requires a grantor Persona/signature. For Group-Ambiguous and Unattributed modes, it requires both to be absent.

### `crates/fubix-proto/src/objects/grant.rs:781-797`

```text
   781          // The grantor authorised it exactly as the advertised attribution mode requires.
   782          if (self.offer.attribution == AttributionMode::Audit)
   783              != (self.grantor_persona.is_some() && self.grantor_signature.is_some())
   784          {
   785              return Err(GrantError::PolicyMismatch);
   786          }
   787          match (self.grantor_persona, self.grantor_signature) {
   788              (Some(persona), Some(signature)) => persona
   789                  .verify(
   790                      labels::GRANT_OFFER_SIGNATURE,
   791                      &self.offer.to_canonical(),
   792                      &signature,
   793                  )
   794                  .map_err(|_| GrantError::BadSignature)?,
   795              (None, None) => {}
   796              _ => return Err(GrantError::BadSignature),
   797          }
```


The service nevertheless requires the Grant's optional grantor Persona to equal the current signing authority's Persona.

### `crates/fubix-store/src/engine.rs:1382-1428`

```text
  1382                  let signing_authority = authorize(
  1383                      &record.authorities,
  1384                      &command.request,
  1385                      required.unwrap_or(Rights::NONE),
  1386                      command.now,
  1387                  );
  1388                  let grant_valid = grant_envelope.as_ref().is_none_or(|grant| {
  1389                      let Some(signer) = signing_authority else {
  1390                          return false;
  1391                      };
  1392                      let Some(root) = record
  1393                          .authorities
  1394                          .iter()
  1395                          .find(|authority| authority.grant_id == ROOT_GRANT_ID)
  1396                      else {
  1397                          return false;
  1398                      };
  1399                      let expected_parent =
  1400                          (signer.grant_id != ROOT_GRANT_ID).then_some(signer.grant_hash);
  1401                      let parent = expected_parent.and_then(|hash| {
  1402                          record
  1403                              .authorities
  1404                              .iter()
  1405                              .find(|authority| authority.grant_hash == hash)
  1406                      });
  1407                      sealed_child.as_ref().is_some_and(|sealed| {
  1408                          sealed.header.version == grant.offer.version
  1409                              && sealed.header.key_epoch == grant.offer.content_key_epoch
  1410                              && sealed.header.discriminator
  1411                                  == Discriminator::from_id(grant.offer.grant_id.to_bytes())
  1412                      }) && grant.offer.parent_grant_hash == expected_parent
  1413                          && grant.offer.content_key_epoch == manifest.key_epoch
  1414                          && grant.grantor_persona == signer.delegate_persona
  1415                          && grant
  1416                              .verify_for_authority(
  1417                                  parent,
  1418                                  GrantAuthorityPolicy {
  1419                                      root_rights: root.rights,
  1420                                      version: manifest.version,
  1421                                      scope: manifest.scope,
  1422                                      attribution: manifest.attribution,
  1423                                      current_epoch: manifest.key_epoch,
  1424                                      now: command.now,
  1425                                  },
  1426                              )
  1427                              .is_ok()
  1428                          && grant.offer.target == TargetScope::Drop(manifest.scope)
```


Every installed authority is required to carry a Persona, making equality impossible for a non-Audit Grant whose evidence requires `None`.

### `crates/fubix-store/src/engine.rs:558-601`

```text
   558      decode(stored.value(), "object record").map(Some)
   559  }
   560  
   561  /// Loads and strictly decodes the current sealed payload.
   562  fn load_sealed(txn: &WriteTransaction, locator: Locator) -> Result<Option<SealedObject>> {
   563      let table = txn.open_table(DATA)?;
   564      let Some(stored) = table.get(locator.as_bytes())? else {
   565          return Ok(None);
   566      };
   567      decode(stored.value(), "sealed object").map(Some)
   568  }
   569  
   570  fn authorities_well_formed(authorities: &[ServerAuthority]) -> bool {
   571      let Some(root) = authorities
   572          .iter()
   573          .find(|authority| authority.grant_id == ROOT_GRANT_ID)
   574      else {
   575          return false;
   576      };
   577      if root.grant_hash != fubix_proto::crypto::Digest::default()
   578          || root.envelope.is_some()
   579          || root.parent_grant_hash.is_some()
   580          || root.delegate_persona.is_none()
   581          || root.depth != MAX_DELEGATION_DEPTH
   582          || authorities
   583              .windows(2)
   584              .any(|pair| pair[0].grant_id >= pair[1].grant_id)
   585          || authorities.iter().any(|authority| {
   586              authority.valid_from >= authority.valid_until
   587                  || authority.depth > MAX_DELEGATION_DEPTH
   588                  || (authority.grant_id != ROOT_GRANT_ID
   589                      && (authority.grant_hash == fubix_proto::crypto::Digest::default()
   590                          || authority.envelope.is_none()
   591                          || authority.delegate_persona.is_none()
   592                          || authority.parent_grant_hash
   593                              == Some(fubix_proto::crypto::Digest::default())))
   594          })
   595      {
   596          return false;
   597      }
   598      for (index, authority) in authorities.iter().enumerate() {
   599          if authority.grant_id == ROOT_GRANT_ID {
   600              continue;
   601          }
```


## 7. Source evidence: F6-04 public within-Drop authorship and policy graph

The transition certificate is public canonical data and includes child locator, child digest, parent relation, Grant ID/commitment, epoch, and predecessor transition.

### `crates/fubix-proto/src/objects/transition.rs:237-266`

```text
   237  impl Encode for HeadTransition {
   238      fn encode(&self, writer: &mut Writer) {
   239          let mut map = writer.map(20);
   240          self.version.encode(map.key(1));
   241          self.scope.encode(map.key(2));
   242          map.key(3).uint(self.kind.code());
   243          self.predecessor_manifest.encode(map.key(4));
   244          map.key(5).uint(self.predecessor_generation);
   245          encode_digests(map.key(6), &self.prior_heads);
   246          encode_digests(map.key(7), &self.next_heads);
   247          encode_optional_digest(map.key(8), self.prior_visibility);
   248          encode_optional_digest(map.key(9), self.next_visibility);
   249          self.child_kind.encode(map.key(10));
   250          self.child_locator.encode(map.key(11));
   251          self.child_digest.encode(map.key(12));
   252          self.child_ciphertext.encode(map.key(13));
   253          encode_digests(map.key(14), &self.child_parents);
   254          encode_optional_digest(map.key(15), self.visibility_parent);
   255          self.child_parent_manifest.encode(map.key(16));
   256          map.key(17).uint(self.child_parent_generation);
   257          {
   258              let mut auth = map.key(18).map(3);
   259              self.grant_id.encode(auth.key(1));
   260              self.grant_commitment.encode(auth.key(2));
   261              map_optional_transition(auth.key(3), self.previous);
   262              auth.finish();
   263          }
   264          map.key(19).uint(u64::from(self.key_epoch));
   265          self.nonce.encode(map.key(20));
   266          map.finish();
```


The implementation stores the transition bytes directly rather than encrypting them.

### `crates/fubix-proto/src/objects/mod.rs:1340-1373`

```text
  1340  /// Encodes a public immutable Head-transition certificate.
  1341  ///
  1342  /// The certificate contains no content key or plaintext. Keeping its opaque DAG
  1343  /// relation public lets the content-blind store enforce it. Authenticity comes
  1344  /// from the exact child-create request and the signed Head-manifest commitment.
  1345  pub fn seal_transition(
  1346      header: ObjectHeader,
  1347      locator: Locator,
  1348      locator_key: &LocatorKey,
  1349      transition: &HeadTransition,
  1350  ) -> Result<SealedObject, ObjectError> {
  1351      transition
  1352          .validate()
  1353          .map_err(|_| codec::CodecError::Invalid("invalid Head-transition certificate"))?;
  1354      if header.kind != ObjectKind::HeadTransition
  1355          || header.version != transition.version
  1356          || header.key_epoch != transition.key_epoch
  1357          || header.head_manifest.is_some()
  1358          || header.child_context.is_none_or(|context| {
  1359              context.scope != transition.scope
  1360                  || context.head_manifest != transition.predecessor_manifest
  1361                  || context.head_generation != transition.predecessor_generation
  1362                  || context.grant_id != transition.grant_id
  1363                  || context.grant_commitment != transition.grant_commitment
  1364          })
  1365          || locator_key.transition(transition.commitment()) != locator
  1366      {
  1367          return Err(codec::CodecError::Invalid("Head-transition context mismatch").into());
  1368      }
  1369      Ok(SealedObject {
  1370          header,
  1371          ciphertext: transition.to_canonical(),
  1372      })
  1373  }
```


The complete Grant envelope is likewise stored as public canonical data; only the wrapped capability payload inside the offer remains HPKE ciphertext.

### `crates/fubix-proto/src/objects/mod.rs:1409-1435`

```text
  1409  /// Encodes a complete countersigned Grant as public immutable evidence.
  1410  ///
  1411  /// The wrapped capabilities remain HPKE ciphertext; publishing the envelope
  1412  /// exposes only the policy and signatures the content-blind service must
  1413  /// validate before it changes a Drop's authority set.
  1414  pub fn seal_grant_envelope(
  1415      header: ObjectHeader,
  1416      locator: Locator,
  1417      locator_key: &LocatorKey,
  1418      grant: &Grant,
  1419  ) -> Result<SealedObject, ObjectError> {
  1420      let TargetScope::Drop(scope) = grant.offer.target;
  1421      if header.kind != ObjectKind::GrantEnvelope
  1422          || header.version != grant.offer.version
  1423          || header.key_epoch != grant.offer.content_key_epoch
  1424          || header.head_manifest.is_some()
  1425          || header
  1426              .child_context
  1427              .is_none_or(|context| context.scope != scope)
  1428          || locator_key.grant(grant.hash()) != locator
  1429      {
  1430          return Err(codec::CodecError::Invalid("Grant-envelope context mismatch").into());
  1431      }
  1432      Ok(SealedObject {
  1433          header,
  1434          ciphertext: grant.to_canonical(),
  1435      })
```


Revision and visibility bodies always carry one Persona, Grant ID, and Grant commitment, including Group-Ambiguous and Unattributed modes; authorization requires exact equality with installed Grant state.

### `crates/fubix-proto/src/objects/revision.rs:111-155`

```text
   111  /// The signed body of a revision, exactly as §13.1 specifies it.
   112  #[derive(Debug, Clone, PartialEq, Eq)]
   113  pub struct RevisionBody {
   114      /// Protocol version and algorithm suite.
   115      pub version: Version,
   116      /// This revision's identifier, which also derives its address.
   117      pub revision_id: RevisionId,
   118      /// Hashes of the parent revisions: none for the first, one for an ordinary
   119      /// edit, two or more for a merge.
   120      pub parents: Vec<Digest>,
   121      /// The content epoch whose key seals this revision.
   122      pub key_epoch: u32,
   123      /// The Grant under whose authority this revision was written.
   124      pub grant_id: GrantId,
   125      /// Opaque Drop scope, preventing cross-Drop replay of an attributed body.
   126      pub scope: DropScope,
   127      /// Stable commitment to the exact Grant/Persona/rights tuple used to write.
   128      pub grant_commitment: Digest,
   129      /// Signed Head manifest that was current when this child was authorized.
   130      pub parent_manifest: Digest,
   131      /// Generation of that parent Head state.
   132      pub parent_generation: u64,
   133      /// The author's per-Drop Persona public key.
   134      ///
   135      /// §6.2.8 records why this field must exist: the reviewed prototype stored a
   136      /// Sigil string and a signature but no key and no authenticated mapping from
   137      /// Sigil to key, so the signature was structurally unverifiable by the very
   138      /// audience it was for. Carrying the key makes verification possible from the
   139      /// read capability alone.
   140      pub persona: VerifyingKey,
   141      /// Version of the alias rendering, so a Sigil change is explicit.
   142      pub alias_version: u16,
   143      /// The author's own clock.
   144      ///
   145      /// Untrusted by construction (`A-08`). It is forgeable by the author, which
   146      /// is a feature for deniability and a defect for audit; the interface must
   147      /// label it as client-asserted rather than presenting it as a fact.
   148      pub client_time: Timestamp,
   149      /// Whether the payload is a snapshot or a patch.
   150      pub payload_kind: PayloadKind,
   151      /// The canonical encoding of a [`super::Document`], or a patch against the parent.
   152      pub payload: Vec<u8>,
   153      /// Attachments this revision references.
   154      pub attachments: Vec<AttachmentRef>,
   155  }
```


### `crates/fubix-proto/src/objects/revision.rs:511-533`

```text
   511      /// Verifies attribution against the authenticated Grant state of the Drop.
   512      pub fn verify_authorized(
   513          &self,
   514          expected: AttributionMode,
   515          epoch_key: Option<&SymmetricKey>,
   516          scope: DropScope,
   517          grants: &[super::GrantRecord],
   518      ) -> Result<(), RevisionError> {
   519          self.verify(expected, epoch_key)?;
   520          if self.body.scope != scope || self.body.parent_generation == 0 {
   521              return Err(RevisionError::WrongHeadContext);
   522          }
   523          let grant = grants
   524              .iter()
   525              .find(|grant| grant.grant_id == self.body.grant_id)
   526              .ok_or(RevisionError::UnknownGrant)?;
   527          if grant.attribution_commitment() != self.body.grant_commitment
   528              || grant.delegate_persona != Some(self.body.persona)
   529              || !grant.rights.contains(crate::rights::Rights::APPEND)
   530          {
   531              return Err(RevisionError::GrantAttributionMismatch);
   532          }
   533          Ok(())
```


### `crates/fubix-proto/src/objects/visibility.rs:118-151`

```text
   118  /// The signed body of a visibility event.
   119  #[derive(Debug, Clone, PartialEq, Eq)]
   120  pub struct VisibilityBody {
   121      /// Protocol version and algorithm suite.
   122      pub version: Version,
   123      /// This event's identifier, which also derives its address.
   124      pub event_id: EventId,
   125      /// The revision whose visibility changes.
   126      pub target: Digest,
   127      /// `true` hides, `false` restores.
   128      pub hidden: bool,
   129      /// Who the change applies to.
   130      pub audience: Audience,
   131      /// The acting Persona.
   132      pub actor: crate::crypto::VerifyingKey,
   133      /// The Grant under whose authority the change was made.
   134      pub grant_id: GrantId,
   135      /// Opaque Drop scope, preventing cross-Drop event replay.
   136      pub scope: DropScope,
   137      /// Epoch whose key seals and, in group mode, authenticates this event.
   138      pub key_epoch: u32,
   139      /// Stable commitment to the exact Grant/Persona/rights tuple used.
   140      pub grant_commitment: Digest,
   141      /// Signed Head manifest current when this event child was authorized.
   142      pub parent_manifest: Digest,
   143      /// Generation of that parent Head.
   144      pub parent_generation: u64,
   145      /// The actor's own clock. Client-asserted, like every other client time.
   146      pub client_time: Timestamp,
   147      /// Explicit provenance for `client_time`.
   148      pub time_source: VisibilityTimeSource,
   149      /// The previous event in the chain, or `None` for the first.
   150      pub parent: Option<Digest>,
   151  }
```


### `crates/fubix-proto/src/objects/visibility.rs:302-324`

```text
   302      /// Verifies attribution against the authenticated Grant state of the Drop.
   303      pub fn verify_authorized(
   304          &self,
   305          expected: AttributionMode,
   306          epoch_key: Option<&SymmetricKey>,
   307          scope: DropScope,
   308          grants: &[super::GrantRecord],
   309      ) -> Result<(), RevisionError> {
   310          self.verify(expected, epoch_key)?;
   311          if self.body.scope != scope || self.body.parent_generation == 0 {
   312              return Err(RevisionError::WrongHeadContext);
   313          }
   314          let grant = grants
   315              .iter()
   316              .find(|grant| grant.grant_id == self.body.grant_id)
   317              .ok_or(RevisionError::UnknownGrant)?;
   318          if grant.attribution_commitment() != self.body.grant_commitment
   319              || grant.delegate_persona != Some(self.body.actor)
   320              || !grant.rights.contains(crate::rights::Rights::HIDE)
   321          {
   322              return Err(RevisionError::GrantAttributionMismatch);
   323          }
   324          Ok(())
```


## 8. Source evidence: F6-05 Invitation reuse and note disclosure

Invitation keys are deterministic solely from the device root and Invitation ID. Reuse therefore repeats both the HPKE and API key pair.

### `crates/fubix-proto/src/objects/grant.rs:194-217`

```text
   194      /// Derives the deterministic invitation keypair from a Shelf's device root.
   195      ///
   196      /// Deterministic derivation means an invitation issued before a device wipe
   197      /// is still openable after recovery, instead of stranding an in-flight Grant.
   198      pub fn derive_keys(
   199          device_root: &SymmetricKey,
   200          invitation_id: InvitationId,
   201          suite: Suite,
   202      ) -> (hpke::PrivateKey, hpke::PublicKey, AuthoritySeed) {
   203          let ikm = kdf::derive::<64>(
   204              device_root,
   205              &[labels::INVITATION_SEED, invitation_id.as_bytes()],
   206          );
   207          let bytes = ikm.expose();
   208          let (kem_ikm, api_seed) = bytes.split_at(32);
   209          let (private, public) = hpke::derive_keypair(suite.kem(), kem_ikm);
   210          let mut seed = [0u8; 32];
   211          seed.copy_from_slice(api_seed);
   212          (
   213              private,
   214              public,
   215              AuthoritySeed::from_secret(Secret::new(seed)),
   216          )
   217      }
```


The offer publicly repeats `delegate_api_public_key` and `invitation_id`.

### `crates/fubix-proto/src/objects/grant.rs:337-366`

```text
   337  /// A Grant offer, before the delegate has accepted it (§15.2).
   338  #[derive(Debug, Clone, PartialEq, Eq)]
   339  pub struct GrantOffer {
   340      /// Protocol version and algorithm suite.
   341      pub version: Version,
   342      /// Identifier, and the handle through which this Grant is revoked.
   343      pub grant_id: GrantId,
   344      /// What the Grant covers.
   345      pub target: TargetScope,
   346      /// Exactly what the delegate may do.
   347      pub rights: Rights,
   348      /// Not valid before this instant.
   349      pub valid_from: Timestamp,
   350      /// Not valid at or after this instant. Never beyond the Drop's own expiry.
   351      pub valid_until: Timestamp,
   352      /// How many further levels of delegation this Grant permits.
   353      pub max_delegation_depth: u8,
   354      /// The delegate's server authorization public key, taken from the invitation.
   355      pub delegate_api_public_key: VerifyingKey,
   356      /// The invitation this offer answers.
   357      pub invitation_id: InvitationId,
   358      /// The parent Grant in the delegation chain, if any.
   359      pub parent_grant_hash: Option<Digest>,
   360      /// The content epoch current when the offer was made.
   361      pub content_key_epoch: u32,
   362      /// Attribution mode of the target Drop, cross-checked after HPKE opening.
   363      pub attribution: AttributionMode,
   364      /// Content material, sealed to the invitation's HPKE key.
   365      pub wrapped_capabilities: hpke::Sealed,
   366  }
```


No consumed-Invitation state exists in the protocol or client. The CLI emits a transferable, reusable token and later reconstructs the keys from the same ID.

### `crates/fubix-cli/src/main.rs:942-977`

```text
   942  fn invite(context: &Context, rights: Rights, ttl: &str, note: &str) -> Result<()> {
   943      let roots = context.roots()?;
   944      let invitation_id = InvitationId::random()?;
   945      let delegate = Delegate::invite(
   946          &roots.device_root,
   947          invitation_id,
   948          Context::SUITE,
   949          rights,
   950          context.now().saturating_add(parse_ttl(ttl)?),
   951          note,
   952      );
   953  
   954      println!("{}", context.style.strong("Invitation"));
   955      println!();
   956      println!(
   957          "  {}",
   958          context.style.accent(&envelope::encode(
   959              envelope::INVITATION,
   960              &delegate.invitation
   961          ))
   962      );
   963      println!();
   964      println!(
   965          "  fingerprint  {}",
   966          context.style.accent(&delegate.fingerprint().label())
   967      );
   968      println!();
   969      println!(
   970          "{}",
   971          context.style.dim(
   972              "Send this to whoever will grant you access, and read the fingerprint to them out of \
   973               band. An invitation is not secret, but a substituted one receives the Grant instead \
   974               of you."
   975          )
   976      );
   977      Ok(())
```


### `crates/fubix-cli/src/main.rs:1025-1049`

```text
  1025  fn countersign(context: &Context, offer: &str) -> Result<()> {
  1026      let signed: envelope::SignedOffer = envelope::decode(envelope::OFFER, offer)?;
  1027      let roots = context.roots()?;
  1028      let delegate = Delegate::invite(
  1029          &roots.device_root,
  1030          signed.offer.invitation_id,
  1031          signed.offer.version.suite,
  1032          signed.offer.rights,
  1033          signed.offer.valid_until,
  1034          "",
  1035      );
  1036  
  1037      // The Persona is per-Drop, so it can only be derived once the offer's scope
  1038      // is known (§12).
  1039      let scope = delegate.inspect(&signed.offer)?.scope;
  1040      let persona = context.persona(scope)?;
  1041  
  1042      let (grant, capability) = delegate.countersign(
  1043          signed.offer,
  1044          Some(signed.grantor_persona),
  1045          Some(signed.signature),
  1046          Rights::CONTROLLER,
  1047          context.now(),
  1048          &persona,
  1049      )?;
```


The Invitation note is described as never leaving the client unencrypted, but it is part of the canonical Invitation and the CLI envelope is checksum-plus-Base64URL encoding, not encryption.

### `crates/fubix-proto/src/objects/grant.rs:125-173`

```text
   125      /// The rights the delegate is asking for. Advisory: the grantor decides.
   126      pub requested_rights: Rights,
   127      /// After this instant the invitation must not be used.
   128      pub expiry: Timestamp,
   129      /// A short note shown to the grantor. Never leaves the client unencrypted.
   130      pub note: String,
   131      /// The delegate's signature over every field above.
   132      pub signature: Signature,
   133  }
   134  
   135  impl Invitation {
   136      /// Creates and signs an invitation.
   137      pub fn create(
   138          version: Version,
   139          invitation_id: InvitationId,
   140          hpke_public_key: hpke::PublicKey,
   141          api_key: &AuthoritySeed,
   142          requested_rights: Rights,
   143          expiry: Timestamp,
   144          note: impl Into<String>,
   145      ) -> Self {
   146          let mut invitation = Self {
   147              version,
   148              invitation_id,
   149              hpke_public_key,
   150              api_public_key: api_key.public(),
   151              requested_rights: requested_rights.normalize(),
   152              expiry,
   153              note: note.into(),
   154              signature: Signature::from_bytes([0u8; 64]),
   155          };
   156          invitation.signature = api_key
   157              .signing_key()
   158              .sign(labels::INVITATION_SEED, &invitation.signing_bytes());
   159          invitation
   160      }
   161  
   162      fn signing_bytes(&self) -> Vec<u8> {
   163          let mut writer = Writer::with_capacity(256);
   164          let mut map = writer.map(7);
   165          self.version.encode(map.key(1));
   166          self.invitation_id.encode(map.key(2));
   167          self.hpke_public_key.encode(map.key(3));
   168          self.api_public_key.encode(map.key(4));
   169          self.requested_rights.encode(map.key(5));
   170          self.expiry.encode(map.key(6));
   171          map.key(7).text(&self.note);
   172          map.finish();
   173          writer.into_vec()
```


### `crates/fubix-cli/src/envelope.rs:23-57`

```text
    23  const CHECKSUM_LEN: usize = 4;
    24  const DOMAIN: &[u8] = b"fubix/cli-envelope-v6";
    25  
    26  /// Renders `value` as a typed, checksummed token.
    27  pub(crate) fn encode<T: Encode>(prefix: &str, value: &T) -> String {
    28      let mut body = value.to_canonical();
    29      let checksum = hash::tagged(DOMAIN, &[prefix.as_bytes(), &body]);
    30      body.extend_from_slice(&checksum.as_bytes()[..CHECKSUM_LEN]);
    31      format!("{prefix}{}", data_encoding::BASE64URL_NOPAD.encode(&body))
    32  }
    33  
    34  /// Parses a token, requiring the expected type.
    35  pub(crate) fn decode<T: Decode>(prefix: &str, text: &str) -> Result<T> {
    36      let text = text.trim();
    37      let encoded = text.strip_prefix(prefix).ok_or_else(|| {
    38          CliError::Usage(format!(
    39              "that is not a {} token; it should start with `{prefix}`",
    40              describe(prefix)
    41          ))
    42      })?;
    43      let raw = data_encoding::BASE64URL_NOPAD
    44          .decode(encoded.as_bytes())
    45          .map_err(|_| CliError::Usage("that token is not valid base64url".into()))?;
    46      let split = raw
    47          .len()
    48          .checked_sub(CHECKSUM_LEN)
    49          .ok_or_else(|| CliError::Usage("that token is truncated".into()))?;
    50      let (body, checksum) = raw.split_at(split);
    51      let expected = hash::tagged(DOMAIN, &[prefix.as_bytes(), body]);
    52      if checksum != &expected.as_bytes()[..CHECKSUM_LEN] {
    53          return Err(CliError::Usage(
    54              "that token is truncated or mistyped".into(),
    55          ));
    56      }
    57      T::from_canonical(body).map_err(|_| CliError::Usage("that token is malformed".into()))
```


## 9. Source evidence: F6-06 monotonic history-permit exhaustion

The protocol declares a monotonic 2,048-object budget, explicitly including abandoned child creates.

### `crates/fubix-proto/src/objects/transition.rs:18-23`

```text
    18  /// Maximum number of revision and visibility objects authorized for one Drop.
    19  ///
    20  /// Transition certificates are one-for-one with selected history objects, so a
    21  /// clean client can verify both walks below its resource bound. Reservations are
    22  /// monotonic at the service, including abandoned child creates.
    23  pub const MAX_HISTORY_OBJECTS: u32 = 2_048;
```


The service checks and increments the counter during authorization, before child persistence or Head selection.

### `crates/fubix-store/src/engine.rs:1379-1382`

```text
  1379                  let history_budget =
  1380                      !matches!(command.kind, ObjectKind::Revision | ObjectKind::Visibility)
  1381                          || record.history_objects < MAX_HISTORY_OBJECTS;
  1382                  let signing_authority = authorize(
```


### `crates/fubix-store/src/engine.rs:1516-1529`

```text
  1516      if let Some(permit) = &permit {
  1517          if matches!(
  1518              permit.child_kind,
  1519              ObjectKind::Revision | ObjectKind::Visibility
  1520          ) {
  1521              let Some(mut anchor_record) = load(txn, anchor)? else {
  1522                  return Ok(None);
  1523              };
  1524              anchor_record.history_objects = anchor_record.history_objects.saturating_add(1);
  1525              txn.open_table(META)?
  1526                  .insert(anchor.as_bytes(), anchor_record.to_canonical().as_slice())?;
  1527          }
  1528          store_child_permit(txn, context.request_nonce, permit)?;
  1529      }
```


No decrement path exists for `history_objects`; the only source assignments are initialization and the increment above.

```text
crates/fubix-store/src/record.rs:50:    pub history_objects: u32,
crates/fubix-store/src/record.rs:103:        map.key(10).uint(u64::from(self.history_objects));
crates/fubix-store/src/record.rs:123:        let history_objects = map.key(10)?.u32()?;
crates/fubix-store/src/record.rs:135:            history_objects,
crates/fubix-store/src/record.rs:482:            history_objects: 0,
crates/fubix-store/src/engine.rs:1182:        history_objects: 0,
crates/fubix-store/src/engine.rs:1381:                        || record.history_objects < MAX_HISTORY_OBJECTS;
crates/fubix-store/src/engine.rs:1524:            anchor_record.history_objects = anchor_record.history_objects.saturating_add(1);
crates/fubix-store/src/engine.rs:1588:        history_objects: 0,
crates/fubix-store/src/engine.rs:2682:            history_objects: 0,
```

## 10. Source evidence: F6-07 unbounded non-history children

Only Revision and Visibility objects count toward `MAX_HISTORY_OBJECTS`. Attachment, GrantEnvelope, and HeadTransition creation remains authorization-gated but unmetered per Drop/Grant.

### `crates/fubix-store/src/engine.rs:1198-1205`

```text
  1198  fn child_right(kind: ObjectKind) -> Option<Rights> {
  1199      match kind {
  1200          ObjectKind::Revision | ObjectKind::Attachment => Some(Rights::APPEND),
  1201          ObjectKind::Visibility => Some(Rights::HIDE),
  1202          ObjectKind::GrantEnvelope => Some(Rights::DELEGATE.normalize()),
  1203          // Parsed certificates select their right from the authenticated type.
  1204          _ => None,
  1205      }
```


The generic padded payload maximum is approximately 4 MiB per object.

### `crates/fubix-proto/src/padding.rs:26-38`

```text
    26  /// Bytes prepended to record the true payload length.
    27  const LENGTH_PREFIX: usize = 4;
    28  
    29  /// Smallest class any padded object occupies.
    30  pub const MIN_CLASS: usize = 4096;
    31  
    32  /// Largest payload the protocol will pad, before overhead.
    33  ///
    34  /// §21 requires a fixed maximum object size; four mebibytes is the top
    35  /// power-of-two class and matches the class table in §20.1.
    36  pub const MAX_PAYLOAD: usize = (4 << 20) - LENGTH_PREFIX;
    37  
    38  /// The power-of-two class table from §20.1.
```


Transition certificates are not one-for-one with *committed* selected objects in the implementation: the semantic child permit is checked but not consumed until Head CAS, allowing multiple abandoned certificates to be persisted against one child.

### `crates/fubix-store/src/engine.rs:1482-1508`

```text
  1482      if let (Some(certificate), Some(candidate)) = (&transition, permit.as_ref()) {
  1483          let referenced = load_child_permit_by_locator(txn, anchor, certificate.child_locator)?;
  1484          let valid = referenced.as_ref().is_some_and(|(_, child)| {
  1485              child.persisted
  1486                  && !child.consumed
  1487                  && child.child_kind == certificate.child_kind
  1488                  && child.child_body_hash == certificate.child_ciphertext
  1489                  && child.head_manifest == certificate.child_parent_manifest
  1490                  && child.head_generation == certificate.child_parent_generation
  1491                  && child.grant_id == certificate.grant_id
  1492                  && child.grant_commitment == certificate.grant_commitment
  1493                  && ((child.child_kind == ObjectKind::Revision
  1494                      && child.observed_heads == certificate.child_parents)
  1495                      || (child.child_kind == ObjectKind::Visibility
  1496                          && child.observed_visibility == certificate.visibility_parent))
  1497                  && candidate.head_manifest == certificate.predecessor_manifest
  1498                  && candidate.head_generation == certificate.predecessor_generation
  1499                  && candidate.observed_heads == certificate.prior_heads
  1500                  && candidate.observed_visibility == certificate.prior_visibility
  1501                  && candidate.observed_transition == certificate.previous
  1502                  && candidate.grant_id == certificate.grant_id
  1503                  && candidate.grant_commitment == certificate.grant_commitment
  1504          });
  1505          if !valid {
  1506              permit = None;
  1507          }
  1508      }
```


### `crates/fubix-store/src/engine.rs:1768-1829`

```text
  1768      let transition_certificate = transition_permit
  1769          .as_ref()
  1770          .and_then(|(_, permit)| permit.transition.clone());
  1771      let mut semantic_child_permit = if let Some(certificate) = &transition_certificate {
  1772          let Some((nonce, permit)) =
  1773              load_child_permit_by_locator(txn, command.locator, certificate.child_locator)?
  1774          else {
  1775              return reject(txn, RejectionCode::NotApplicable);
  1776          };
  1777          let valid = permit.persisted
  1778              && !permit.consumed
  1779              && permit.child_kind == certificate.child_kind
  1780              && permit.child_body_hash == certificate.child_ciphertext
  1781              && permit.head_manifest == certificate.child_parent_manifest
  1782              && permit.head_generation == certificate.child_parent_generation
  1783              && permit.grant_id == certificate.grant_id
  1784              && permit.grant_commitment == certificate.grant_commitment
  1785              && ((permit.child_kind == ObjectKind::Revision
  1786                  && permit.observed_heads == certificate.child_parents)
  1787                  || (permit.child_kind == ObjectKind::Visibility
  1788                      && permit.observed_visibility == certificate.visibility_parent));
  1789          if !valid {
  1790              return reject(txn, RejectionCode::NotApplicable);
  1791          }
  1792          Some((nonce, permit))
  1793      } else {
  1794          None
  1795      };
  1796      if !transition_allowed(
  1797          context.operation,
  1798          &record,
  1799          &current_sealed,
  1800          &next_sealed,
  1801          command.authorities.as_deref(),
  1802          signer,
  1803          context.requested_expiry,
  1804          transition_certificate.as_ref(),
  1805      ) {
  1806          return reject(txn, RejectionCode::NotApplicable);
  1807      }
  1808      let Some(expiry) = lifetime.clamp(context.requested_expiry, now) else {
  1809          return reject(txn, RejectionCode::Expiry);
  1810      };
  1811      if let Some((nonce, permit)) = &mut transition_permit {
  1812          permit.consumed = true;
  1813          txn.open_table(CHILD_PERMIT)?.insert(
  1814              &child_permit_key(command.locator, *nonce),
  1815              permit.to_canonical().as_slice(),
  1816          )?;
  1817      }
  1818      if let Some((nonce, permit)) = &mut semantic_child_permit {
  1819          permit.consumed = true;
  1820          txn.open_table(CHILD_PERMIT)?.insert(
  1821              &child_permit_key(command.locator, *nonce),
  1822              permit.to_canonical().as_slice(),
  1823          )?;
  1824      }
  1825      if let Some((nonce, permit)) = &mut grant_permit {
  1826          permit.consumed = true;
  1827          txn.open_table(CHILD_PERMIT)?.insert(
  1828              &child_permit_key(command.locator, *nonce),
  1829              permit.to_canonical().as_slice(),
```


## 11. Source evidence: F6-08 incomplete purge/delete enumeration

The client enumerates only revision and visibility locators.

### `crates/fubix-client/src/drop.rs:1148-1162`

```text
  1148      /// Every object address this Drop is known to occupy.
  1149      pub fn reachable_locators(&self) -> Result<Vec<Locator>> {
  1150          let locator_key = self.locator_key()?;
  1151          let mut locators: Vec<Locator> = self
  1152              .revisions
  1153              .keys()
  1154              .map(|hash| locator_key.revision(*hash))
  1155              .collect();
  1156          locators.extend(
  1157              self.events
  1158                  .iter()
  1159                  .map(|event| locator_key.visibility(event.hash())),
  1160          );
  1161          Ok(locators)
  1162      }
```


`purge_history` and `delete` use that incomplete list.

### `crates/fubix-client/src/drop.rs:1198-1247`

```text
  1198      /// Removes the ciphertext of every revision and event, leaving the Drop.
  1199      pub async fn purge_history(&mut self) -> Result<()> {
  1200          self.capability.require(Rights::PURGE)?;
  1201          let targets = self.reachable_locators()?;
  1202          if targets.is_empty() {
  1203              return Ok(());
  1204          }
  1205          self.session
  1206              .purge(
  1207                  Operation::Purge,
  1208                  self.locator()?,
  1209                  targets,
  1210                  self.head.generation,
  1211                  self.head_sealed
  1212                      .header
  1213                      .head_manifest
  1214                      .ok_or(ClientError::Tampered)?
  1215                      .commitment(),
  1216                  &self.authority_seed()?.signing_key(),
  1217                  self.grant_id(),
  1218              )
  1219              .await
  1220              .map(|_| ())
  1221      }
  1222  
  1223      /// Deletes the Drop and every reachable object from active service.
  1224      ///
  1225      /// A tombstone keeps the locator unusable until the original 180-day boundary
  1226      /// (§17), so an old capability cannot recreate the Drop under a fresh
  1227      /// lifetime. Nothing here reaches copies a reader already holds.
  1228      pub async fn delete(&mut self) -> Result<()> {
  1229          self.capability.require(Rights::DELETE)?;
  1230          let targets = self.reachable_locators()?;
  1231          self.session
  1232              .purge(
  1233                  Operation::Delete,
  1234                  self.locator()?,
  1235                  targets,
  1236                  self.head.generation,
  1237                  self.head_sealed
  1238                      .header
  1239                      .head_manifest
  1240                      .ok_or(ClientError::Tampered)?
  1241                      .commitment(),
  1242                  &self.authority_seed()?.signing_key(),
  1243                  self.grant_id(),
  1244              )
  1245              .await
  1246              .map(|_| ())
  1247      }
```


The server removes only caller-supplied targets, checking that each supplied target belongs to the anchor. It does not enumerate the anchor's full child set.

### `crates/fubix-store/src/store.rs:297-363`

```text
   297      /// Purges or deletes objects.
   298      ///
   299      /// Authorization is first committed against the current, generation-bound
   300      /// Head on its own shard. Only an accepted request is then dispatched as an
   301      /// internal target-removal job, and every target must carry that exact stable
   302      /// control anchor. Any unaccounted target fails the request; partial success
   303      /// is never reported as complete, and tombstones make retries idempotent.
   304      pub async fn purge(&self, command: PurgeCommand) -> Result<Outcome> {
   305          let primary_index = self.shard_index(command.shard_key());
   306          let Some(primary) = self.shards.get(primary_index) else {
   307              return Err(StoreError::Config("primary shard is unavailable"));
   308          };
   309          let authorization = primary.authorize_purge(command).await?;
   310          let outcome = authorization.outcome;
   311          if !outcome.is_accepted() {
   312              return Ok(outcome);
   313          }
   314          let execution = authorization.execution.ok_or(StoreError::Corrupt {
   315              context: "accepted purge without durable execution state",
   316          })?;
   317  
   318          let mut grouped = std::collections::BTreeMap::<usize, Vec<Locator>>::new();
   319          for target in &execution.targets {
   320              grouped
   321                  .entry(self.shard_index(*target))
   322                  .or_default()
   323                  .push(*target);
   324          }
   325          let cause = if execution.operation == fubix_proto::wire::Operation::Delete {
   326              Burial::Deleted
   327          } else {
   328              Burial::Purged
   329          };
   330          for (index, targets) in grouped {
   331              let Some(shard) = self.shards.get(index) else {
   332                  return Err(StoreError::Config("target shard is unavailable"));
   333              };
   334              if !shard
   335                  .purge_targets(execution.anchor, targets, execution.authorized_at, cause)
   336                  .await?
   337              {
   338                  return Err(StoreError::Engine(
   339                      "purge manifest contains a target not bound to its control anchor".into(),
   340                  ));
   341              }
   342          }
   343  
   344          if !execution.finalize && !primary.complete_purge_batch(execution.clone()).await? {
   345              return Err(StoreError::Engine(
   346                  "purge chunk could not be recorded as complete".into(),
   347              ));
   348          }
   349  
   350          if execution.finalize
   351              && execution.operation == fubix_proto::wire::Operation::Delete
   352              && !primary.finalize_delete(execution.clone()).await?
   353          {
   354              return Err(StoreError::Engine(
   355                  "delete anchor changed before manifest finalization".into(),
   356              ));
   357          }
   358          if execution.finalize && !primary.finish_purge(execution).await? {
   359              return Err(StoreError::Engine(
   360                  "purge finalizer lost its durable authorization".into(),
   361              ));
   362          }
   363          Ok(outcome)
```


The finalizer checks the Head generation/manifest but not whether any anchor-bound child remains.

### `crates/fubix-store/src/engine.rs:2115-2189`

```text
  2115  /// Removes an already-authorized chunk, accepting only objects cryptographically
  2116  /// registered under the authorized Head anchor. Tombstones retain that binding,
  2117  /// which makes retries both idempotent and fully accounted.
  2118  pub(crate) fn purge_targets(
  2119      txn: &WriteTransaction,
  2120      anchor: Locator,
  2121      targets: &[Locator],
  2122      now: Timestamp,
  2123      cause: Burial,
  2124  ) -> Result<bool> {
  2125      let mut accounted = true;
  2126      for locator in targets {
  2127          if let Some(record) = load(txn, *locator)? {
  2128              if record.control_anchor != Some(anchor) {
  2129                  accounted = false;
  2130                  continue;
  2131              }
  2132              bury(txn, *locator, &record, now, cause)?;
  2133              continue;
  2134          }
  2135          let table = txn.open_table(TOMB)?;
  2136          let already_accounted = table.get(locator.as_bytes())?.is_some_and(|stored| {
  2137              decode::<Tombstone>(stored.value(), "tombstone")
  2138                  .is_ok_and(|tombstone| tombstone.control_anchor == Some(anchor))
  2139          });
  2140          accounted &= already_accounted;
  2141      }
  2142      Ok(accounted)
  2143  }
  2144  
  2145  /// Removes a Delete operation's Head only if it is still the generation that
  2146  /// authorized the manifest.
  2147  pub(crate) fn finalize_delete(txn: &WriteTransaction, execution: &PurgeExecution) -> Result<bool> {
  2148      let authorization = load_purge_record(
  2149          txn,
  2150          execution.anchor,
  2151          execution.manifest,
  2152          execution.batch_index,
  2153      )?;
  2154      if execution.operation != Operation::Delete
  2155          || !execution.finalize
  2156          || !authorization
  2157              .is_some_and(|record| record.completed && record.matches_execution(execution))
  2158      {
  2159          return Ok(false);
  2160      }
  2161  
  2162      let Some(record) = load(txn, execution.anchor)? else {
  2163          let table = txn.open_table(TOMB)?;
  2164          let Some(stored) = table.get(execution.anchor.as_bytes())? else {
  2165              return Ok(false);
  2166          };
  2167          let tombstone: Tombstone = decode(stored.value(), "tombstone")?;
  2168          return Ok(tombstone.cause == Burial::Deleted);
  2169      };
  2170      if record.kind != ObjectKind::Head
  2171          || record.generation != execution.expected_generation
  2172          || !load_sealed(txn, execution.anchor)?.is_some_and(|sealed| {
  2173              sealed
  2174                  .header
  2175                  .head_manifest
  2176                  .map(|manifest| manifest.commitment())
  2177                  == Some(execution.expected_manifest)
  2178          })
  2179      {
  2180          return Ok(false);
  2181      }
  2182      bury(
  2183          txn,
  2184          execution.anchor,
  2185          &record,
  2186          execution.authorized_at,
  2187          Burial::Deleted,
  2188      )?;
  2189      Ok(true)
```


## 12. Source evidence: F6-09 formal-model abstraction gap

The executable model places semantic parent fields directly inside the permit and validates them as if they were service-authenticated.

### `formal/fubix-v6-executable-model.py:13-95`

```text
    13  class Child:
    14      name: str
    15      kind: str
    16      parents: tuple[str, ...]
    17      visibility_parent: str | None
    18      target: str | None = None
    19  
    20  
    21  @dataclass(frozen=True)
    22  class Permit:
    23      child: Child
    24      observed_heads: tuple[str, ...]
    25      observed_visibility: str | None
    26      manifest: str
    27      generation: int
    28      persisted: bool
    29  
    30  
    31  @dataclass(frozen=True)
    32  class Certificate:
    33      kind: str
    34      permit: Permit
    35      prior_heads: tuple[str, ...]
    36      next_heads: tuple[str, ...]
    37      prior_visibility: str | None
    38      next_visibility: str | None
    39      predecessor_manifest: str
    40      predecessor_generation: int
    41  
    42  
    43  @dataclass
    44  class Head:
    45      heads: tuple[str, ...]
    46      visibility: str | None
    47      manifest: str
    48      generation: int
    49      history_objects: int = 0
    50  
    51  
    52  def authorize(head: Head, child: Child) -> Permit | None:
    53      if child.kind not in {"revision", "visibility"} or head.history_objects >= MAX_HISTORY:
    54          return None
    55      head.history_objects += 1
    56      return Permit(child, head.heads, head.visibility, head.manifest, head.generation, True)
    57  
    58  
    59  def valid_relation(certificate: Certificate, head: Head) -> bool:
    60      permit = certificate.permit
    61      child = permit.child
    62      common = (
    63          permit.persisted
    64          and certificate.predecessor_manifest == head.manifest
    65          and certificate.predecessor_generation == head.generation
    66          and certificate.prior_heads == head.heads
    67          and certificate.prior_visibility == head.visibility
    68          and permit.manifest == certificate.predecessor_manifest
    69          and permit.generation == certificate.predecessor_generation
    70          and len(certificate.next_heads) <= MAX_HEADS
    71      )
    72      if not common:
    73          return False
    74      if certificate.kind == "genesis":
    75          return not head.heads and not child.parents and certificate.next_heads == (child.name,)
    76      if certificate.kind == "edit":
    77          return (
    78              len(head.heads) == 1
    79              and permit.observed_heads == child.parents == head.heads
    80              and certificate.next_heads == (child.name,)
    81          )
    82      if certificate.kind == "branch":
    83          return (
    84              child.parents == permit.observed_heads
    85              and bool(child.parents)
    86              and certificate.next_heads == tuple(sorted((*head.heads, child.name)))
    87              and child.name not in head.heads
    88          )
    89      if certificate.kind in {"merge", "rotate"}:
    90          return child.parents == head.heads and certificate.next_heads == (child.name,)
    91      if certificate.kind == "visibility":
    92          return (
    93              child.kind == "visibility"
    94              and child.visibility_parent == head.visibility
    95              and certificate.next_heads == head.heads
```


The TLA+ model persists clear child parents and states the desired selection-existence invariant over those modeled fields.

### `formal/FubixV6.tla:37-90`

```text
    37  CreateArbitraryChild ==
    38    \E object \in Objects \ ChildIds,
    39        kind \in {"revision", "visibility"},
    40        parents \in SUBSET Objects,
    41        visibilityParent \in Objects \cup {"none"}:
    42      /\ children' = children \cup {
    43           [id |-> object, kind |-> kind, parents |-> parents,
    44            visibilityParent |-> visibilityParent]}
    45      /\ UNCHANGED <<head, permits, transitions, historyCount, clearACL,
    46                      authorityCommitment, encryptedGrantCache, envelopes, rejected>>
    47  
    48  PersistExactChildPermit ==
    49    \E child \in children:
    50      /\ child.id \notin PermitIds
    51      /\ historyCount < MaxHistory
    52      /\ permits' = permits \cup {
    53           [child |-> child.id, kind |-> child.kind, parents |-> child.parents,
    54            visibilityParent |-> child.visibilityParent,
    55            observedHeads |-> head.heads,
    56            observedVisibility |-> head.visibility,
    57            manifest |-> head.manifest, generation |-> head.generation,
    58            persisted |-> TRUE]}
    59      /\ historyCount' = historyCount + 1
    60      /\ UNCHANGED <<head, children, transitions, clearACL,
    61                      authorityCommitment, encryptedGrantCache, envelopes, rejected>>
    62  
    63  ValidEdit(p, nextHeads) ==
    64    /\ p.kind = "revision"
    65    /\ Cardinality(head.heads) = 1
    66    /\ p.parents = head.heads
    67    /\ nextHeads = {p.child}
    68  
    69  ValidBranch(p, nextHeads) ==
    70    /\ p.kind = "revision"
    71    /\ p.parents = p.observedHeads
    72    /\ p.parents # {}
    73    /\ p.child \notin head.heads
    74    /\ nextHeads = head.heads \cup {p.child}
    75  
    76  ValidMerge(p, nextHeads) ==
    77    /\ p.kind = "revision"
    78    /\ p.parents = head.heads
    79    /\ head.heads # {}
    80    /\ nextHeads = {p.child}
    81  
    82  ValidVisibility(p, nextHeads, nextVisibility) ==
    83    /\ p.kind = "visibility"
    84    /\ p.visibilityParent = head.visibility
    85    /\ nextHeads = head.heads
    86    /\ nextVisibility = p.child
    87  
    88  Valid(p, kind, nextHeads, nextVisibility) ==
    89    /\ p.persisted
    90    /\ p.manifest = head.manifest
```


### `formal/FubixV6.tla:136-158`

```text
   136  Next == CreateArbitraryChild \/ PersistExactChildPermit \/ PublishAuthorizedProposal \/
   137          RejectInvalidProposal \/ InstallGrantEnvelope \/ MutateIgnoredEncryptedCache
   138  
   139  TypeOK ==
   140    /\ head.generation \in 1..MaxGeneration
   141    /\ head.heads \subseteq Objects
   142    /\ historyCount \in 0..MaxHistory
   143    /\ clearACL \subseteq Grants
   144    /\ authorityCommitment \subseteq Grants
   145    /\ envelopes \subseteq Grants
   146    /\ rejected \in BOOLEAN
   147  
   148  SelectedChildrenExist == head.heads \subseteq ChildIds
   149  BoundedReachableState == Cardinality(head.heads) <= MaxHeads /\ historyCount <= MaxHistory
   150  EveryAcceptedTransitionChecked == \A transition \in transitions: transition.relationChecked
   151  CanonicalAuthority == authorityCommitment = clearACL
   152  EveryDelegatedAuthorityHasEnvelope == clearACL \ {"root"} \subseteq envelopes
   153  
   154  Safety == TypeOK /\ SelectedChildrenExist /\ BoundedReachableState /\
   155            EveryAcceptedTransitionChecked /\ CanonicalAuthority /\
   156            EveryDelegatedAuthorityHasEnvelope
   157  
   158  ModelBound == Cardinality(children) <= Cardinality(Objects)
```


The ProVerif model likewise binds clear `parents` into the signed child term, unlike the actual service, which sees only an opaque sealed-body commitment plus current Head context.

### `formal/fubix-v6-auth.pv:1-65`

```text
     1  (* Protocol-v6 correspondence model: arbitrary authorized inputs are accepted
     2     only after exact durable child, transition, ACL, and Grant-envelope checks. *)
     3  
     4  type key.
     5  type pubkey.
     6  
     7  fun pk(key): pubkey.
     8  fun sign(bitstring, key): bitstring.
     9  fun child(bitstring, bitstring, bitstring, bitstring): bitstring.
    10  fun transition(bitstring, bitstring, bitstring, bitstring, bitstring): bitstring.
    11  fun grantEnvelope(bitstring, bitstring, pubkey, pubkey): bitstring.
    12  fun authoritySet(bitstring, bitstring): bitstring.
    13  reduc forall m: bitstring, k: key; checksign(sign(m, k), pk(k)) = m.
    14  
    15  event ChildPermitted(bitstring, bitstring, bitstring, bitstring).
    16  event ChildPersisted(bitstring, bitstring, bitstring, bitstring).
    17  event TransitionAccepted(bitstring, bitstring, bitstring, bitstring, bitstring, bitstring).
    18  event GrantCountersigned(bitstring, bitstring, pubkey, pubkey).
    19  event GrantInstalled(bitstring, bitstring, pubkey, pubkey).
    20  event AuthorityCommitted(bitstring, bitstring, bitstring, pubkey, pubkey).
    21  
    22  free net: channel.
    23  free durable: channel [private].
    24  free scope: bitstring.
    25  free rootApi: key [private].
    26  free rootPersona: key [private].
    27  
    28  let Store =
    29    in(durable, (manifest: bitstring, heads: bitstring, visibility: bitstring));
    30  
    31    (* The adversary controls every proposed child field. The request signature
    32       proves authority, while the durable permit records the exact observed Head. *)
    33    in(net, (childId: bitstring, parents: bitstring, childBody: bitstring,
    34             childSignature: bitstring));
    35    let (=child(scope, manifest, parents, childBody)) =
    36        checksign(childSignature, pk(rootApi)) in
    37    event ChildPermitted(childId, parents, heads, manifest);
    38    out(durable, (childId, parents, heads, visibility, manifest, childBody));
    39  
    40    in(durable, (=childId, =parents, =heads, =visibility, =manifest, =childBody));
    41    event ChildPersisted(childId, parents, heads, manifest);
    42  
    43    (* A Head change consumes that same durable child and exact before/after
    44       relation token. Random tips, parentless edits, omitted merge parents, and
    45       stale visibility parents cannot match this pattern. *)
    46    in(net, (kind: bitstring, nextHeads: bitstring, nextVisibility: bitstring,
    47             relation: bitstring, transitionSignature: bitstring));
    48    let (=transition(childId, manifest, heads, nextHeads, relation)) =
    49        checksign(transitionSignature, pk(rootApi)) in
    50    event TransitionAccepted(childId, parents, manifest, heads, nextHeads, relation);
    51  
    52    (* Full public countersigned evidence precedes the one canonical ACL
    53       commitment. A bare authority summary has no matching durable envelope. *)
    54    in(net, (grantId: bitstring, grantHash: bitstring, delegateApi: pubkey,
    55             delegatePersona: pubkey, acceptance: bitstring));
    56    let (=grantEnvelope(grantId, grantHash, delegateApi, delegatePersona)) =
    57        checksign(acceptance, delegatePersona) in
    58    event GrantCountersigned(grantId, grantHash, delegateApi, delegatePersona);
    59    out(durable, (grantId, grantHash, delegateApi, delegatePersona));
    60  
    61    in(durable, (=grantId, =grantHash, =delegateApi, =delegatePersona));
    62    event GrantInstalled(grantId, grantHash, delegateApi, delegatePersona);
    63    in(net, (acl: bitstring, aclCommitment: bitstring));
    64    let (=authoritySet(acl, grantHash)) = aclCommitment in
    65    event AuthorityCommitted(acl, grantId, grantHash, delegateApi, delegatePersona).
```


## 13. Source evidence: F6-10 residual keyfile hardening

The keyfile reader reads an unbounded local regular file into memory before canonical decoding imposes structure limits. Prompted passphrases and opened plaintext are held in ordinary `String`/`Vec<u8>` values without explicit zeroization in this function.

### `crates/fubix-cli/src/keyfile.rs:172-235`

```text
   172  /// Reads a Recovery Key from `path`, prompting for a passphrase if it is wrapped.
   173  pub(crate) fn read(path: &Path, passphrase: Option<&str>) -> Result<RecoveryKey> {
   174      let bytes = read_regular_file(path)?;
   175      let file = KeyFile::from_canonical(&bytes).map_err(|_| CliError::KeyFileMalformed)?;
   176      match file {
   177          KeyFile::Plain { encoded } => recovery::decode(&encoded).map_err(CliError::from),
   178          KeyFile::Wrapped {
   179              salt,
   180              profile,
   181              sealed,
   182          } => {
   183              let phrase = match passphrase {
   184                  Some(phrase) => phrase.to_owned(),
   185                  None => rpassword::prompt_password("Passphrase for the key file: ")?,
   186              };
   187              let (memory_kib, passes) = profile.parameters();
   188              let wrapping = passphrase_wrapping_key(&phrase, &salt, memory_kib, passes)
   189                  .ok_or(CliError::Passphrase)?;
   190              let opened =
   191                  aead::open(&wrapping, WRAP_AAD, &sealed).map_err(|_| CliError::Passphrase)?;
   192              let secret = SymmetricKey::from_slice(&opened).ok_or(CliError::KeyFileMalformed)?;
   193              Ok(RecoveryKey::from_secret(secret))
   194          }
   195      }
   196  }
   197  
   198  /// Whether a key file at `path` is passphrase-wrapped.
   199  pub(crate) fn is_wrapped(path: &Path) -> Result<bool> {
   200      let bytes = read_regular_file(path)?;
   201      let file = KeyFile::from_canonical(&bytes).map_err(|_| CliError::KeyFileMalformed)?;
   202      Ok(matches!(file, KeyFile::Wrapped { .. }))
   203  }
   204  
   205  /// The default key-file location.
   206  pub(crate) fn default_path() -> PathBuf {
   207      dirs::config_dir()
   208          .unwrap_or_else(|| PathBuf::from("."))
   209          .join("fubix")
   210          .join("recovery.key")
   211  }
   212  
   213  /// The default local-state location.
   214  pub(crate) fn default_state_path() -> PathBuf {
   215      dirs::data_dir()
   216          .unwrap_or_else(|| PathBuf::from("."))
   217          .join("fubix")
   218          .join("state.redb")
   219  }
   220  
   221  fn read_regular_file(path: &Path) -> Result<Vec<u8>> {
   222      let mut options = std::fs::OpenOptions::new();
   223      options.read(true);
   224      #[cfg(unix)]
   225      {
   226          use std::os::unix::fs::OpenOptionsExt as _;
   227          options.custom_flags(libc::O_NOFOLLOW);
   228      }
   229      let mut file = options.open(path)?;
   230      if !file.metadata()?.file_type().is_file() {
   231          return Err(CliError::KeyFileMalformed);
   232      }
   233      let mut bytes = Vec::new();
   234      file.read_to_end(&mut bytes)?;
   235      Ok(bytes)
```


Parent directories are created with process-umask-derived permissions. The temporary keyfile itself is correctly created with mode `0600`, written, synchronized, and atomically renamed on Unix.

### `crates/fubix-cli/src/keyfile.rs:238-272`

```text
   238  fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
   239      let parent = path
   240          .parent()
   241          .filter(|parent| !parent.as_os_str().is_empty())
   242          .unwrap_or(Path::new("."));
   243      std::fs::create_dir_all(parent)?;
   244      let random = random::random_array::<16>()?;
   245      let mut suffix = String::with_capacity(32);
   246      for byte in random {
   247          use core::fmt::Write as _;
   248          write!(&mut suffix, "{byte:02x}").map_err(|_| CliError::KeyFileMalformed)?;
   249      }
   250      let name = path.file_name().ok_or(CliError::KeyFileMalformed)?;
   251      let temporary = parent.join(format!(".{}.{}.tmp", name.to_string_lossy(), suffix));
   252      let result = (|| -> Result<()> {
   253          let mut options = std::fs::OpenOptions::new();
   254          options.write(true).create_new(true);
   255          #[cfg(unix)]
   256          {
   257              use std::os::unix::fs::OpenOptionsExt as _;
   258              options.mode(0o600);
   259          }
   260          let mut file = options.open(&temporary)?;
   261          file.write_all(bytes)?;
   262          file.sync_all()?;
   263          drop(file);
   264          std::fs::rename(&temporary, path)?;
   265          #[cfg(unix)]
   266          std::fs::File::open(parent)?.sync_all()?;
   267          Ok(())
   268      })();
   269      if result.is_err() {
   270          let _ = std::fs::remove_file(&temporary);
   271      }
   272      result
```


## 14. Positive controls confirmed by source review

- Fresh random AEAD nonces and v6 domain separation remain present.
- Aggregate signed Head manifests bind the canonical authority commitment and all Head cells.
- Typed full-request idempotency closes the v4 nonce-confusion flaw.
- Child persistence and Head transition use durable two-phase permits.
- Revoked/expired ancestor Grants disable the complete descendant subtree.
- `MAX_PARENTS` and `MAX_HEADS` are both 32.
- Current-epoch cutovers and scoped visibility floors are implemented.
- Release verification snapshots one manifest and uses no-follow reads; six supplied regressions passed here.
- Public non-loopback binding is refused by configuration policy.
- The README accurately states that the browser origin remains trusted and that direct source addresses are visible.

## 15. Verification boundary

The findings in this annex are source- and protocol-grounded. They do not depend on the unexecuted Rust test suite. The abstract probes demonstrate the relevant missing invariants but are not binary exploits against a running server. Dynamic confirmation against compiled v6 binaries remains a required follow-up once the pinned Rust 1.90 toolchain is available.
