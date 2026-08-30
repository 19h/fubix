//! Drop operations: the revision DAG, visibility, merges, rotation, and purge.
//!
//! # The shape of a Drop on the wire
//!
//! ```text
//! Head        independently encrypted cells, compare-and-swapped as one bundle
//!   ├─ heads[]           hashes of the current revision tips
//!   ├─ visibility_tip    hash of the newest visibility event
//!   ├─ key_epoch         which content key seals everything at this epoch
//!   └─ grants[]          the authority set, mirrored to the service
//!
//! Revision    immutable, addressed by its own hash, parents named by hash
//! Visibility  immutable, append-only chain, addressed by its own hash
//! ```
//!
//! Addressing immutable objects *by hash* is what makes the graph walkable with
//! no index: a revision names its parents, and the parent's name is its address.
//! A service cannot substitute a different object at a parent's address without
//! producing something whose hash is not the one that pointed there, and it
//! cannot omit one without breaking a link a reader can check.
//!
//! # What a reader can and cannot detect
//!
//! Tampering, reordering, and deletion within the history are detectable, because
//! each is a hash mismatch. **Withholding the tip is not** (§5.2.3): a service can
//! serve an older, internally consistent Head, and no amount of hashing inside
//! that Head reveals it. Detection needs a local checkpoint — which the Shelf
//! keeps — or an independent witness. The API surfaces both rather than implying
//! the chain alone is sufficient.
//!
//! # Lifetime of the parts
//!
//! Revisions and visibility events share the Head's opaque expiry group. Their
//! ciphertext may be retained to the immutable maximum for a pre-expiry
//! extension, but every fetch checks the Head's current effective expiry; a
//! shortened Drop therefore makes all existing children unavailable atomically.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use fubix_proto::capability::{Capability, ContentAccess};
use fubix_proto::codec::{Decode, Encode};
use fubix_proto::crypto::{Digest, SymmetricKey};
use fubix_proto::ids::{EventId, GrantId, Locator, ROOT_GRANT_ID, RevisionId};
use fubix_proto::keys::{DropSecrets, LocatorKey, PersonaKeys};
use fubix_proto::objects::{
    AttributionMode, Audience, Checkpoint, ChildContext, Discriminator, Document, DocumentPatch,
    EpochCutover, GrantAuthorityPolicy, GrantRecord, HeadChange, HeadState, HeadTransition,
    MAX_HISTORY_OBJECTS, ObjectHeader, ObjectKind, PayloadKind, PriorHistoryPolicy, Revision,
    RevisionBody, SealedObject, TransitionKind, TransitionRef, VisibilityBody, VisibilityEvent,
    VisibilityMark, VisibilityTimeSource,
};
use fubix_proto::padding::Profile;
use fubix_proto::rights::Rights;
use fubix_proto::sigil::Sigil;
use fubix_proto::suite::Version;
use fubix_proto::time::{Duration, Lifetime, MAX_LIFETIME, Timestamp};
use fubix_proto::wire::{Operation, ServerAuthority, StoredObject, body_hash};

use crate::error::{ClientError, Result};
use crate::session::Session;

/// Largest number of revisions a single traversal will visit.
///
/// A bound, not a limit on history: it stops a hostile or corrupt graph from
/// making a client walk forever, and it is far above any history a 180-day Drop
/// can accumulate at a sane edit rate.
pub const MAX_TRAVERSAL: usize = MAX_HISTORY_OBJECTS as usize;

/// Revisions between full snapshots.
///
/// §13.6: a patch chain must be capped, or reconstructing the current document
/// costs a fetch per revision. Sixteen keeps the worst-case read at seventeen
/// fetches while still saving most of the storage a snapshot-per-revision design
/// would spend.
pub const DEFAULT_CHECKPOINT_INTERVAL: usize = 16;

/// How a new Drop is configured.
#[derive(Debug, Clone)]
pub struct DropOptions {
    /// Protocol version and algorithm suite.
    pub version: Version,
    /// The attribution mode. Audit is the default (§24.3).
    pub attribution: AttributionMode,
    /// The padding profile.
    pub padding: Profile,
    /// The requested lifetime, clamped to the protocol maximum.
    pub lifetime: Duration,
    /// Revisions between full snapshots.
    pub checkpoint_interval: usize,
}

impl Default for DropOptions {
    fn default() -> Self {
        Self {
            version: Version::CURRENT,
            attribution: AttributionMode::Audit,
            padding: Profile::PowerOfTwo,
            lifetime: Duration::from_days(30),
            checkpoint_interval: DEFAULT_CHECKPOINT_INTERVAL,
        }
    }
}

/// One revision, as a reader sees it.
#[derive(Debug, Clone)]
pub struct RevisionView {
    /// The revision's hash, which is also its address input.
    pub hash: Digest,
    /// The revision itself.
    pub revision: Revision,
    /// The author's Sigil, derived locally from the Persona in the revision.
    pub sigil: Sigil,
    /// Whether the attestation verified in the Drop's attribution mode.
    pub attested: bool,
    /// The audience this revision is hidden from, if any.
    pub hidden: Option<Audience>,
    /// Whether this revision is a current tip.
    pub is_head: bool,
}

#[derive(Debug, Clone)]
struct ChildEvidence {
    kind: ObjectKind,
    locator: Locator,
    ciphertext: Digest,
    parents: Vec<Digest>,
    visibility_parent: Option<Digest>,
    parent_manifest: Digest,
    parent_generation: u64,
    grant_id: GrantId,
    grant_commitment: Digest,
    key_epoch: u32,
}

impl RevisionView {
    /// The author's claimed time. Client-asserted and forgeable by the author.
    pub const fn client_time(&self) -> Timestamp {
        self.revision.body.client_time
    }

    /// Whether this revision merges concurrent branches.
    pub fn is_merge(&self) -> bool {
        self.revision.body.is_merge()
    }
}

/// A Drop, opened against a service.
#[derive(Debug)]
pub struct Drop<'a> {
    session: &'a Session,
    capability: Capability,
    persona: PersonaKeys,
    head: HeadState,
    head_sealed: SealedObject,
    revisions: BTreeMap<Digest, Revision>,
    visibility: BTreeMap<Digest, Audience>,
    events: Vec<VisibilityEvent>,
    child_evidence: BTreeMap<Digest, ChildEvidence>,
    options: DropOptions,
}

impl<'a> Drop<'a> {
    /// Creates a new Drop holding `document`.
    ///
    /// Two objects are written, in this order: the initial revision, then the
    /// Head that selects it. If the second write fails the first is an orphan —
    /// unreachable, and reclaimed at its expiry — which is why the operation
    /// returns the capability only once both have landed, and why a Shelf records
    /// the intent in its journal before starting (§6.2.29).
    pub async fn create(
        session: &'a Session,
        secrets: DropSecrets,
        persona: PersonaKeys,
        document: &Document,
        options: DropOptions,
    ) -> Result<Self> {
        document.validate()?;
        let now = session.now();
        let lifetime = Lifetime::new(now);
        let expiry = now
            .saturating_add(options.lifetime.min(MAX_LIFETIME))
            .min(lifetime.absolute_max_expiry());

        let capability = Capability::owner(
            options.version,
            secrets.scope,
            secrets.root.clone(),
            secrets.authority.clone(),
        );
        let locator_key = secrets.root.locator_key();

        let root_grant = GrantRecord::root(
            secrets.authority.public(),
            persona.public(),
            lifetime.absolute_max_expiry(),
        );
        let authorities = vec![authority_from(&root_grant)];

        // Publish an empty, signed genesis Head first. Every immutable child is
        // then authorized against this live aggregate state before a later Head
        // transition makes it reachable.
        let head = HeadState::initial(
            options.version,
            lifetime,
            expiry,
            options.attribution,
            options.padding,
            root_grant,
        );
        head.validate()
            .map_err(|error| ClientError::Verification(error.to_string()))?;

        let head_locator = locator_key.head();
        let sealed = fubix_proto::objects::seal_head(
            head_locator,
            &locator_key,
            secrets.scope,
            &head,
            &secrets.authority.signing_key(),
            ROOT_GRANT_ID,
        )?;
        session
            .create(
                ObjectKind::Head,
                head_locator,
                sealed.clone(),
                authorities,
                None,
                &secrets.authority.signing_key(),
                ROOT_GRANT_ID,
                expiry,
            )
            .await?;

        let mut drop = Self {
            session,
            capability,
            persona,
            head,
            head_sealed: sealed,
            revisions: BTreeMap::new(),
            visibility: BTreeMap::new(),
            events: Vec::new(),
            child_evidence: BTreeMap::new(),
            options,
        };
        let revision_hash = drop
            .write_new_revision(Vec::new(), PayloadKind::Snapshot, document.to_canonical())
            .await?;
        let next = drop.head.advance(|state| state.heads = vec![revision_hash]);
        drop.commit(Operation::HeadEdit, next).await?;
        Ok(drop)
    }

    /// Opens an existing Drop from a capability.
    pub async fn open(
        session: &'a Session,
        capability: Capability,
        persona: PersonaKeys,
    ) -> Result<Self> {
        Self::open_checked(session, capability, persona, None).await
    }

    /// Opens a Drop only after comparing its Head with a locally pinned
    /// checkpoint. The check happens before following any history links.
    pub async fn open_checked(
        session: &'a Session,
        capability: Capability,
        persona: PersonaKeys,
        checkpoint: Option<Checkpoint>,
    ) -> Result<Self> {
        let (head, head_sealed) = fetch_head(session, &capability).await?;
        if let Some(previous) = checkpoint {
            let manifest = head_sealed
                .header
                .head_manifest
                .ok_or(ClientError::Tampered)?
                .commitment();
            crate::shelf::Shelf::verify_checkpoint(&head, manifest, &previous)?;
        }
        let options = DropOptions {
            version: head.version,
            attribution: head.attribution,
            padding: head.padding,
            lifetime: head.expiry.saturating_since(session.now()),
            checkpoint_interval: DEFAULT_CHECKPOINT_INTERVAL,
        };
        let mut drop = Self {
            session,
            capability,
            persona,
            head,
            head_sealed,
            revisions: BTreeMap::new(),
            visibility: BTreeMap::new(),
            events: Vec::new(),
            child_evidence: BTreeMap::new(),
            options,
        };
        drop.load_history().await?;
        Ok(drop)
    }

    /// Re-reads the Head and the history.
    pub async fn refresh(&mut self) -> Result<()> {
        let (head, head_sealed) = fetch_head(self.session, &self.capability).await?;
        if head.absolute_max_expiry != self.head.absolute_max_expiry
            || head.generation < self.head.generation
            || (head.generation == self.head.generation
                && head_sealed
                    .header
                    .head_manifest
                    .map(|manifest| manifest.commitment())
                    != self
                        .head_sealed
                        .header
                        .head_manifest
                        .map(|manifest| manifest.commitment()))
        {
            return Err(ClientError::Tampered);
        }
        self.head = head;
        self.head_sealed = head_sealed;
        self.revisions.clear();
        self.visibility.clear();
        self.events.clear();
        self.child_evidence.clear();
        self.load_history().await
    }

    /// The capability this Drop was opened with.
    pub const fn capability(&self) -> &Capability {
        &self.capability
    }

    /// The Persona this client writes under.
    pub const fn persona(&self) -> &PersonaKeys {
        &self.persona
    }

    /// The current Head state.
    pub const fn head(&self) -> &HeadState {
        &self.head
    }

    /// Digest of the signed aggregate Head manifest currently authenticated.
    pub fn head_manifest(&self) -> Result<Digest> {
        self.head_sealed
            .header
            .head_manifest
            .map(|manifest| manifest.commitment())
            .ok_or(ClientError::Tampered)
    }

    /// Whether the Drop currently has concurrent branches awaiting a merge.
    pub fn is_forked(&self) -> bool {
        self.head.heads.len() > 1
    }

    /// The Head object's address.
    pub fn locator(&self) -> Result<Locator> {
        self.capability.head_locator().map_err(ClientError::from)
    }

    /// The current document, reconstructed from the selected tip.
    ///
    /// When the Drop is forked, this reconstructs the lexicographically greatest
    /// tip and [`Drop::is_forked`] reports the fork. Silently picking one branch
    /// and calling it "the" document is exactly the last-writer-wins behaviour
    /// §6.2.5 rejects, so the caller is told.
    pub fn document(&self) -> Result<Document> {
        let tip = self
            .head
            .heads
            .last()
            .copied()
            .ok_or(ClientError::Unavailable)?;
        self.document_at(tip)
    }

    /// The document as of a specific revision.
    pub fn document_at(&self, tip: Digest) -> Result<Document> {
        let mut patches = Vec::new();
        let mut current = tip;
        let base = loop {
            let revision = self
                .revisions
                .get(&current)
                .ok_or(ClientError::Unavailable)?;
            match revision.body.payload_kind {
                PayloadKind::Snapshot => {
                    break Document::from_canonical(&revision.body.payload)
                        .map_err(|_| ClientError::Tampered)?;
                }
                PayloadKind::Patch => {
                    patches.push(
                        DocumentPatch::from_canonical(&revision.body.payload)
                            .map_err(|_| ClientError::Tampered)?,
                    );
                    if patches.len() > MAX_TRAVERSAL {
                        return Err(ClientError::Tampered);
                    }
                    current = *revision.body.parents.first().ok_or(ClientError::Tampered)?;
                }
            }
        };
        patches.into_iter().rev().try_fold(base, |document, patch| {
            patch.apply(&document).map_err(ClientError::from)
        })
    }

    /// The revision history, parents before children.
    pub fn history(&self) -> Vec<RevisionView> {
        let mut views: Vec<RevisionView> = self
            .revisions
            .iter()
            .map(|(hash, revision)| RevisionView {
                hash: *hash,
                sigil: Sigil::from_persona(revision.body.persona),
                attested: revision
                    .verify(
                        self.head.attribution,
                        self.epoch_key(revision.body.key_epoch).ok().as_ref(),
                    )
                    .is_ok(),
                hidden: self.visibility.get(hash).copied(),
                is_head: self.head.heads.contains(hash),
                revision: revision.clone(),
            })
            .collect();
        // Topological within the DAG, then by the author's claimed time, then by
        // hash: a total order that never places a child before its parent and is
        // identical on every client.
        views.sort_by(|left, right| {
            let depth = self.depth(left.hash).cmp(&self.depth(right.hash));
            depth
                .then_with(|| left.client_time().cmp(&right.client_time()))
                .then_with(|| left.hash.cmp(&right.hash))
        });
        views
    }

    /// The number of edges from an initial revision to `hash`.
    fn depth(&self, hash: Digest) -> usize {
        let mut depth = 0;
        let mut current = hash;
        let mut guard = 0;
        while let Some(revision) = self.revisions.get(&current) {
            let Some(parent) = revision.body.parents.first() else {
                break;
            };
            depth += 1;
            current = *parent;
            guard += 1;
            if guard > MAX_TRAVERSAL {
                break;
            }
        }
        depth
    }

    /// Appends a revision carrying `document` and selects it as the new Head.
    pub async fn edit(&mut self, document: &Document) -> Result<Digest> {
        self.capability.require(Rights::EDIT)?;
        document.validate()?;

        let parents = self.head.heads.clone();
        let base = parents
            .last()
            .copied()
            .and_then(|tip| self.document_at(tip).ok());

        // A patch when there is a single parent and a recent snapshot; a snapshot
        // otherwise, so that reconstruction never walks an unbounded chain.
        let (kind, payload) = match (&base, parents.len()) {
            (Some(base_document), 1)
                if self.patch_chain_length(parents[0]) < self.options.checkpoint_interval =>
            {
                let patch = DocumentPatch::between(base_document, document);
                (PayloadKind::Patch, patch.to_canonical())
            }
            _ => (PayloadKind::Snapshot, document.to_canonical()),
        };

        self.append(parents, kind, payload).await
    }

    /// Appends a revision without selecting it, for an `APPEND`-only holder.
    pub async fn append_only(&mut self, document: &Document) -> Result<Digest> {
        self.capability.require(Rights::APPEND)?;
        document.validate()?;
        let parents = self.head.heads.clone();
        let hash = self
            .write_new_revision(parents, PayloadKind::Snapshot, document.to_canonical())
            .await?;
        Ok(hash)
    }

    fn patch_chain_length(&self, tip: Digest) -> usize {
        let mut length = 0;
        let mut current = tip;
        while let Some(revision) = self.revisions.get(&current) {
            if revision.body.payload_kind == PayloadKind::Snapshot {
                break;
            }
            length += 1;
            let Some(parent) = revision.body.parents.first() else {
                break;
            };
            current = *parent;
            if length > MAX_TRAVERSAL {
                break;
            }
        }
        length
    }

    async fn append(
        &mut self,
        parents: Vec<Digest>,
        kind: PayloadKind,
        payload: Vec<u8>,
    ) -> Result<Digest> {
        let hash = self.write_new_revision(parents, kind, payload).await?;
        let expected_parents = self
            .child_evidence
            .get(&hash)
            .map(|evidence| evidence.parents.clone())
            .ok_or(ClientError::IncompleteHistory)?;
        let next = self.head.advance(|state| {
            if state.heads == expected_parents {
                state.heads = vec![hash];
            } else {
                // Authorization may have observed a newer Head than the caller
                // originally edited. Preserve those concurrent tips and publish
                // this revision as a sibling branch.
                state.heads.push(hash);
            }
        });
        match self.commit(Operation::HeadEdit, next).await {
            Ok(_) => {}
            Err(ClientError::Conflict) => {
                // The immutable revision already exists. Preserve that exact
                // hash while repeatedly reconciling with the current Head; a
                // fresh edit would orphan the losing ciphertext.
                let orphan = self
                    .revisions
                    .get(&hash)
                    .cloned()
                    .ok_or(ClientError::IncompleteHistory)?;
                let orphan_evidence = self
                    .child_evidence
                    .get(&hash)
                    .cloned()
                    .ok_or(ClientError::IncompleteHistory)?;
                loop {
                    self.refresh().await?;
                    self.revisions.insert(hash, orphan.clone());
                    self.child_evidence.insert(hash, orphan_evidence.clone());
                    let next = self.head.advance(|state| {
                        state.heads.push(hash);
                        state.heads.sort_unstable();
                        state.heads.dedup();
                    });
                    match self.commit(Operation::HeadEdit, next).await {
                        Ok(_) => break,
                        Err(ClientError::Conflict) => {}
                        Err(error) => return Err(error),
                    }
                }
            }
            Err(error) => return Err(error),
        }
        Ok(hash)
    }

    async fn write_new_revision(
        &mut self,
        mut parents: Vec<Digest>,
        mut kind: PayloadKind,
        mut payload: Vec<u8>,
    ) -> Result<Digest> {
        parents.sort_unstable();
        parents.dedup();
        let intended = match kind {
            PayloadKind::Snapshot => Document::from_canonical(&payload).ok(),
            PayloadKind::Patch => parents
                .first()
                .and_then(|parent| self.document_at(*parent).ok())
                .and_then(|base| {
                    DocumentPatch::from_canonical(&payload)
                        .ok()?
                        .apply(&base)
                        .ok()
                }),
        };
        for attempt in 0..2 {
            match self
                .write_new_revision_once(
                    parents.clone(),
                    kind,
                    payload.clone(),
                    self.head.key_epoch,
                )
                .await
            {
                Ok(hash) => return Ok(hash),
                Err(ClientError::Unavailable) if attempt == 0 => {
                    self.refresh().await?;
                    if parents != self.head.heads {
                        let document = intended.as_ref().ok_or(ClientError::IncompleteHistory)?;
                        parents.clone_from(&self.head.heads);
                        kind = PayloadKind::Snapshot;
                        payload = document.to_canonical();
                    }
                }
                Err(error) => return Err(error),
            }
        }
        Err(ClientError::Unavailable)
    }

    async fn write_new_revision_once(
        &mut self,
        parents: Vec<Digest>,
        kind: PayloadKind,
        payload: Vec<u8>,
        key_epoch: u32,
    ) -> Result<Digest> {
        let epoch_key = self.epoch_key(key_epoch)?;
        let grant = self
            .head
            .grant(self.grant_id())
            .ok_or(ClientError::Unauthorized)?;
        if grant.delegate_persona != Some(self.persona.public())
            || !grant.rights.contains(Rights::APPEND)
        {
            return Err(ClientError::Unauthorized);
        }
        let manifest = self.head_manifest()?;
        let revision = build_revision(
            self.head.version,
            parents,
            key_epoch,
            self.grant_id(),
            self.capability.scope,
            grant.attribution_commitment(),
            manifest,
            self.head.generation,
            &self.persona,
            self.session.now(),
            kind,
            payload,
            self.head.attribution,
            &epoch_key,
        )?;
        let hash = revision.hash();
        let evidence = write_revision(
            self.session,
            &self.locator_key()?,
            &revision,
            &epoch_key,
            self.head.padding,
            self.authority_seed()?,
            self.grant_id(),
            self.head.expiry,
            self.head.generation,
            manifest,
        )
        .await?;
        self.revisions.insert(hash, revision);
        self.child_evidence.insert(hash, evidence);
        Ok(hash)
    }

    /// Merges every current branch into one revision.
    ///
    /// The merged document takes, for each file name, the version from the
    /// greatest branch hash, and preserves every differing version alongside it
    /// as `<name>.conflict-<branch>`. Deterministic, lossless, and it never
    /// silently discards an edit — which is the property §6.2.5 says a
    /// last-writer-wins design fails to provide.
    pub async fn merge(&mut self) -> Result<Digest> {
        self.capability.require(Rights::MERGE)?;
        if self.head.heads.len() < 2 {
            return Err(ClientError::Verification(
                "there is nothing to merge".into(),
            ));
        }
        let branches: Vec<(Digest, Document)> = self
            .head
            .heads
            .iter()
            .map(|hash| self.document_at(*hash).map(|document| (*hash, document)))
            .collect::<Result<_>>()?;
        let merged = merge_documents(&branches);
        let parents = self.head.heads.clone();
        let hash = self
            .write_new_revision(parents, PayloadKind::Snapshot, merged.to_canonical())
            .await?;
        let next = self.head.advance(|state| state.heads = vec![hash]);
        self.commit(Operation::HeadMerge, next).await?;
        Ok(hash)
    }

    /// Hides a revision from ordinary interfaces.
    ///
    /// Cosmetic, and the interface must say so: the ciphertext remains, and
    /// anyone holding the key and a client that ignores the flag still reads it.
    /// [`Drop::purge`] is the operation that removes ciphertext.
    pub async fn hide(&mut self, target: Digest, audience: Audience) -> Result<Digest> {
        self.append_visibility(target, true, audience).await
    }

    /// Restores a previously hidden revision.
    pub async fn restore(&mut self, target: Digest) -> Result<Digest> {
        self.append_visibility(target, false, Audience::Everyone)
            .await
    }

    #[expect(
        clippy::too_many_lines,
        reason = "the append path constructs, authorizes, stores, and selects one exact event"
    )]
    async fn append_visibility(
        &mut self,
        target: Digest,
        hidden: bool,
        audience: Audience,
    ) -> Result<Digest> {
        self.capability.require(Rights::HIDE)?;
        if !self.revisions.contains_key(&target) {
            return Err(ClientError::Verification(
                "no such revision in this Drop".into(),
            ));
        }
        let epoch_key = self.epoch_key(self.head.key_epoch)?;
        let body = VisibilityBody {
            version: self.head.version,
            event_id: EventId::random()?,
            target,
            hidden,
            audience,
            actor: self.persona.public(),
            grant_id: self.grant_id(),
            scope: self.capability.scope,
            key_epoch: self.head.key_epoch,
            grant_commitment: self
                .head
                .grant(self.grant_id())
                .ok_or(ClientError::Unauthorized)?
                .attribution_commitment(),
            parent_manifest: self
                .head_sealed
                .header
                .head_manifest
                .ok_or(ClientError::Tampered)?
                .commitment(),
            parent_generation: self.head.generation,
            client_time: self.session.now(),
            time_source: VisibilityTimeSource::ClientAsserted,
            parent: self.head.visibility_tip,
        };
        let event = match self.head.attribution {
            AttributionMode::Audit => VisibilityEvent::sign(body, self.persona.signing_key()),
            AttributionMode::GroupAmbiguous => VisibilityEvent::tag_group(body, &epoch_key),
            _ => VisibilityEvent::unattributed(body),
        };
        let hash = event.hash();

        let locator_key = self.locator_key()?;
        let locator = locator_key.visibility(hash);
        let sealed = fubix_proto::objects::seal(
            ObjectHeader::new(
                self.head.version,
                ObjectKind::Visibility,
                self.head.key_epoch,
                Discriminator::from_id(event.body.event_id.to_bytes()),
            )
            .with_child_context(ChildContext {
                anchor: self.locator()?,
                scope: self.capability.scope,
                head_manifest: self
                    .head_sealed
                    .header
                    .head_manifest
                    .ok_or(ClientError::Tampered)?
                    .commitment(),
                head_generation: self.head.generation,
                grant_id: self.grant_id(),
                grant_commitment: self
                    .head
                    .grant(self.grant_id())
                    .ok_or(ClientError::Unauthorized)?
                    .attribution_commitment(),
            }),
            locator,
            &epoch_key,
            self.head.padding,
            0,
            &event,
        )?;
        let ciphertext = body_hash(&sealed.to_canonical());
        self.session
            .create(
                ObjectKind::Visibility,
                locator,
                sealed,
                Vec::new(),
                Some((
                    self.locator()?,
                    self.head.generation,
                    self.head_sealed
                        .header
                        .head_manifest
                        .ok_or(ClientError::Tampered)?
                        .commitment(),
                )),
                &self.authority_seed()?.signing_key(),
                self.grant_id(),
                self.head.expiry,
            )
            .await?;
        self.child_evidence.insert(
            hash,
            ChildEvidence {
                kind: ObjectKind::Visibility,
                locator,
                ciphertext,
                parents: Vec::new(),
                visibility_parent: event.body.parent,
                parent_manifest: event.body.parent_manifest,
                parent_generation: event.body.parent_generation,
                grant_id: event.body.grant_id,
                grant_commitment: event.body.grant_commitment,
                key_epoch: event.body.key_epoch,
            },
        );

        let next = self.head.advance(|state| state.visibility_tip = Some(hash));
        self.commit(Operation::HeadVisibility, next).await?;
        self.events.push(event);
        if hidden {
            self.visibility.insert(target, audience);
        } else {
            self.visibility.remove(&target);
        }
        Ok(hash)
    }

    /// Rotates to a new content epoch.
    ///
    /// Everything written afterwards is sealed under a new key. A Grant issued
    /// after a rotation conveys only the epochs it names, so a recipient added
    /// later can be denied every prior epoch — the future-key redaction of §13.5.
    /// It does not retract anything a prior reader already holds.
    pub async fn rotate(&mut self) -> Result<u32> {
        self.capability.require(Rights::ROTATE)?;
        for _ in 0..4 {
            let epoch = self
                .head
                .key_epoch
                .checked_add(1)
                .filter(|epoch| *epoch <= fubix_proto::objects::head::MAX_CONTENT_EPOCH)
                .ok_or_else(|| {
                    ClientError::Verification("this Drop has exhausted its key epochs".into())
                })?;
            let parents = self.head.heads.clone();
            if parents.is_empty() {
                return Err(ClientError::IncompleteHistory);
            }
            let branches = parents
                .iter()
                .map(|hash| self.document_at(*hash).map(|document| (*hash, document)))
                .collect::<Result<Vec<_>>>()?;
            let document = if branches.len() == 1 {
                branches[0].1.clone()
            } else {
                merge_documents(&branches)
            };
            let parent_manifest = self.head_manifest()?;
            let parent_generation = self.head.generation;
            let snapshot = self
                .write_new_revision_once(
                    parents.clone(),
                    PayloadKind::Snapshot,
                    document.to_canonical(),
                    epoch,
                )
                .await?;
            let visibility_snapshot = self
                .visibility
                .iter()
                .map(|(target, audience)| VisibilityMark {
                    target: *target,
                    audience: *audience,
                })
                .collect();
            let cutover = EpochCutover {
                snapshot,
                history_floor: snapshot,
                previous_heads: parents,
                visibility_floor: self.head.visibility_tip,
                visibility_snapshot,
                parent_manifest,
                parent_generation,
                new_epoch: epoch,
                prior_history: PriorHistoryPolicy::RootOnly,
            };
            let next = self.head.advance(|state| {
                state.heads = vec![snapshot];
                state.key_epoch = epoch;
                state.cutover = Some(cutover);
            });
            match self.commit(Operation::HeadRotate, next).await {
                Ok(_) => return Ok(epoch),
                Err(ClientError::Conflict) => self.refresh().await?,
                Err(error) => return Err(error),
            }
        }
        Err(ClientError::Conflict)
    }

    /// Changes the expiry, within the immutable maximum.
    pub async fn set_expiry(&mut self, expiry: Timestamp) -> Result<Timestamp> {
        self.capability.require(Rights::EXPIRY)?;
        let clamped = expiry.min(self.head.absolute_max_expiry);
        let next = self.head.advance(|state| state.expiry = clamped);
        let accepted = self.commit(Operation::HeadExpiry, next).await?;
        Ok(accepted)
    }

    /// Builds and signs a Grant offer against this Drop.
    ///
    /// The offer is attenuated to the rights this capability actually holds, so a
    /// grantor cannot delegate authority it does not have, and it carries only
    /// the content epochs named in `terms` — never the content root — so a
    /// delegate added after a rotation is denied every prior epoch (§13.5).
    pub fn offer_grant(
        &self,
        invitation: &fubix_proto::objects::Invitation,
        terms: &crate::grants::OfferTerms,
        grant_id: GrantId,
    ) -> Result<(
        fubix_proto::objects::GrantOffer,
        fubix_proto::crypto::Signature,
    )> {
        self.capability.require(Rights::DELEGATE)?;
        let mut epoch_keys = BTreeMap::new();
        for epoch in &terms.epochs {
            epoch_keys.insert(*epoch, self.epoch_key(*epoch)?);
        }
        // §17: a Grant may never outlive the Drop it grants access to.
        let terms = crate::grants::OfferTerms {
            valid_until: terms.valid_until.min(self.head.expiry),
            ..terms.clone()
        };
        crate::grants::make_offer(
            self.head.version,
            grant_id,
            self.capability.scope,
            &self.locator_key()?,
            &epoch_keys,
            self.head.attribution,
            invitation,
            &terms,
            self.capability.rights,
            self.head.key_epoch,
            &self.persona,
            self.session.now(),
        )
    }

    /// Builds a subordinate Grant whose immediate parent is already installed
    /// in this authenticated Head. This is the operational nested-delegation
    /// path; callers must retain the parent Grant as chain evidence.
    pub fn offer_subgrant(
        &self,
        parent: &fubix_proto::objects::Grant,
        invitation: &fubix_proto::objects::Invitation,
        terms: &crate::grants::OfferTerms,
        grant_id: GrantId,
    ) -> Result<(
        fubix_proto::objects::GrantOffer,
        fubix_proto::crypto::Signature,
    )> {
        self.capability.require(Rights::DELEGATE)?;
        let parent_record = self
            .head
            .grant(parent.record().grant_id)
            .filter(|record| !record.revoked && record.grant_hash == parent.hash())
            .ok_or_else(|| {
                ClientError::Verification("parent Grant is not current on this Drop".into())
            })?;
        if self.grant_id() != parent_record.grant_id {
            return Err(ClientError::Unauthorized);
        }
        let mut epoch_keys = BTreeMap::new();
        for epoch in &terms.epochs {
            epoch_keys.insert(*epoch, self.epoch_key(*epoch)?);
        }
        let terms = crate::grants::OfferTerms {
            valid_until: terms
                .valid_until
                .min(parent_record.valid_until)
                .min(self.head.expiry),
            ..terms.clone()
        };
        crate::grants::make_suboffer(
            self.head.version,
            grant_id,
            self.capability.scope,
            &self.locator_key()?,
            &epoch_keys,
            self.head.attribution,
            invitation,
            &terms,
            self.capability.rights,
            self.head.key_epoch,
            &self.persona,
            self.session.now(),
            parent,
        )
    }

    /// Records a countersigned Grant against the Drop and registers its key.
    pub async fn install_grant(&mut self, grant: &fubix_proto::objects::Grant) -> Result<()> {
        if self.grant_id() != ROOT_GRANT_ID {
            return Err(ClientError::Unauthorized);
        }
        if grant.offer.version != self.head.version
            || grant.offer.target != fubix_proto::objects::TargetScope::Drop(self.capability.scope)
            || grant.offer.attribution != self.head.attribution
            || grant.offer.content_key_epoch != self.head.key_epoch
        {
            return Err(ClientError::Verification(
                "Grant policy does not match the current Drop".into(),
            ));
        }
        grant.verify(None, self.capability.rights, self.session.now())?;
        self.install_verified_grant(grant).await
    }

    /// Installs a nested Grant after verifying it against its authenticated,
    /// non-revoked immediate parent.
    pub async fn install_subgrant(
        &mut self,
        grant: &fubix_proto::objects::Grant,
        parent: &fubix_proto::objects::Grant,
    ) -> Result<()> {
        self.capability.require(Rights::DELEGATE)?;
        if grant.offer.version != self.head.version
            || grant.offer.target != fubix_proto::objects::TargetScope::Drop(self.capability.scope)
            || grant.offer.attribution != self.head.attribution
            || grant.offer.content_key_epoch != self.head.key_epoch
        {
            return Err(ClientError::Verification(
                "Grant policy does not match the current Drop".into(),
            ));
        }
        self.head
            .grant(parent.record().grant_id)
            .filter(|record| !record.revoked && record.grant_hash == parent.hash())
            .ok_or_else(|| {
                ClientError::Verification("parent Grant is not current on this Drop".into())
            })?;
        grant.verify(Some(parent), self.capability.rights, self.session.now())?;
        self.install_verified_grant(grant).await
    }

    /// Persists the exact countersigned evidence before registering its derived
    /// authority. No API accepts a caller-constructed summary record.
    async fn install_verified_grant(&mut self, grant: &fubix_proto::objects::Grant) -> Result<()> {
        self.capability.require(Rights::DELEGATE)?;
        let manifest = self.head_manifest()?;
        let locator_key = self.locator_key()?;
        let locator = locator_key.grant(grant.hash());
        let authorizer = self
            .head
            .grant(self.grant_id())
            .ok_or(ClientError::Unauthorized)?;
        let sealed = fubix_proto::objects::seal_grant_envelope(
            ObjectHeader::new(
                grant.offer.version,
                ObjectKind::GrantEnvelope,
                grant.offer.content_key_epoch,
                Discriminator::from_id(grant.offer.grant_id.to_bytes()),
            )
            .with_child_context(ChildContext {
                anchor: self.locator()?,
                scope: self.capability.scope,
                head_manifest: manifest,
                head_generation: self.head.generation,
                grant_id: self.grant_id(),
                grant_commitment: authorizer.attribution_commitment(),
            }),
            locator,
            &locator_key,
            grant,
        )?;
        self.session
            .create(
                ObjectKind::GrantEnvelope,
                locator,
                sealed,
                Vec::new(),
                Some((self.locator()?, self.head.generation, manifest)),
                &self.authority_seed()?.signing_key(),
                self.grant_id(),
                self.head.expiry,
            )
            .await?;
        let record = grant.record().with_envelope(locator);
        let next = self.head.advance(|state| state.grants.push(record));
        self.commit(Operation::HeadDelegate, next).await.map(|_| ())
    }

    /// Revokes a Grant.
    ///
    /// §15.6: this prevents future authorized writes, future delegation, and
    /// receipt of future content epochs. It cannot erase prior plaintext,
    /// screenshots, exports, or a key the delegate already copied. Rotating after
    /// revoking is what denies future content.
    pub async fn revoke_grant(&mut self, grant: GrantId) -> Result<()> {
        self.capability.require(Rights::REVOKE)?;
        if !self
            .head
            .grants
            .iter()
            .any(|record| record.grant_id == grant)
        {
            return Err(ClientError::Verification(
                "no such grant on this Drop".into(),
            ));
        }
        let next = self.head.advance(|state| {
            if let Some(record) = state
                .grants
                .iter_mut()
                .find(|record| record.grant_id == grant)
            {
                record.revoked = true;
            }
        });
        self.commit(Operation::HeadRevoke, next).await.map(|_| ())
    }

    /// Every object address this Drop is known to occupy.
    pub fn reachable_locators(&self) -> Result<Vec<Locator>> {
        let locator_key = self.locator_key()?;
        let mut locators: Vec<Locator> = self
            .revisions
            .keys()
            .map(|hash| locator_key.revision(*hash))
            .collect();
        locators.extend(
            self.events
                .iter()
                .map(|event| locator_key.visibility(event.hash())),
        );
        Ok(locators)
    }

    /// Removes the ciphertext of selected revisions, leaving the Drop in place.
    ///
    /// §13.5: this is the operation that actually removes bytes from the service,
    /// as distinct from hiding, which is cosmetic, and from future-key redaction,
    /// which affects only recipients added later. It does not reach copies a
    /// reader already holds.
    pub async fn purge(&mut self, revisions: &[Digest]) -> Result<()> {
        self.capability.require(Rights::PURGE)?;
        let locator_key = self.locator_key()?;
        let targets: Vec<Locator> = revisions
            .iter()
            .map(|hash| locator_key.revision(*hash))
            .collect();
        if targets.is_empty() {
            return Ok(());
        }
        self.session
            .purge(
                Operation::Purge,
                self.locator()?,
                targets,
                self.head.generation,
                self.head_sealed
                    .header
                    .head_manifest
                    .ok_or(ClientError::Tampered)?
                    .commitment(),
                &self.authority_seed()?.signing_key(),
                self.grant_id(),
            )
            .await
            .map(|_| ())
    }

    /// Removes the ciphertext of every revision and event, leaving the Drop.
    pub async fn purge_history(&mut self) -> Result<()> {
        self.capability.require(Rights::PURGE)?;
        let targets = self.reachable_locators()?;
        if targets.is_empty() {
            return Ok(());
        }
        self.session
            .purge(
                Operation::Purge,
                self.locator()?,
                targets,
                self.head.generation,
                self.head_sealed
                    .header
                    .head_manifest
                    .ok_or(ClientError::Tampered)?
                    .commitment(),
                &self.authority_seed()?.signing_key(),
                self.grant_id(),
            )
            .await
            .map(|_| ())
    }

    /// Deletes the Drop and every reachable object from active service.
    ///
    /// A tombstone keeps the locator unusable until the original 180-day boundary
    /// (§17), so an old capability cannot recreate the Drop under a fresh
    /// lifetime. Nothing here reaches copies a reader already holds.
    pub async fn delete(&mut self) -> Result<()> {
        self.capability.require(Rights::DELETE)?;
        let targets = self.reachable_locators()?;
        self.session
            .purge(
                Operation::Delete,
                self.locator()?,
                targets,
                self.head.generation,
                self.head_sealed
                    .header
                    .head_manifest
                    .ok_or(ClientError::Tampered)?
                    .commitment(),
                &self.authority_seed()?.signing_key(),
                self.grant_id(),
            )
            .await
            .map(|_| ())
    }

    /// Writes a new Head, refreshing on conflict so the caller sees a live error.
    async fn commit(&mut self, operation: Operation, mut next: HeadState) -> Result<Timestamp> {
        if matches!(
            operation,
            Operation::HeadEdit
                | Operation::HeadMerge
                | Operation::HeadVisibility
                | Operation::HeadRotate
        ) {
            next.transition = Some(self.write_transition(operation, &next).await?);
        }
        next.validate()
            .map_err(|error| ClientError::Verification(error.to_string()))?;
        let locator = self.locator()?;
        let change = match operation {
            Operation::HeadEdit | Operation::HeadMerge => HeadChange::Selection,
            Operation::HeadVisibility => HeadChange::Visibility,
            Operation::HeadExpiry => HeadChange::Expiry,
            Operation::HeadRotate => HeadChange::EpochCutover,
            Operation::HeadDelegate | Operation::HeadRevoke => HeadChange::Grants,
            Operation::HeadWitness => HeadChange::Witness,
            _ => {
                return Err(ClientError::Verification(
                    "operation is not a Head transition".into(),
                ));
            }
        };
        let sealed = fubix_proto::objects::reseal_head(
            locator,
            &self.locator_key()?,
            &self.head_sealed,
            &self.head,
            &next,
            change,
            &self.authority_seed()?.signing_key(),
            self.grant_id(),
        )?;
        let accepted_sealed = sealed.clone();

        // The authority set is sent only when it actually changed. Sending it on
        // every write would make every ordinary edit require management
        // authority, since replacing the set is what `DELEGATE` gates — an
        // editor would be unable to edit.
        let authorities: Option<Vec<ServerAuthority>> = (next.grant_state_hash()
            != self.head.grant_state_hash())
        .then(|| next.grants.iter().map(authority_from).collect());
        let accepted = self
            .session
            .compare_and_swap(
                operation,
                locator,
                self.head.generation,
                self.head_sealed
                    .header
                    .head_manifest
                    .map(|manifest| manifest.commitment()),
                sealed,
                authorities,
                &self.authority_seed()?.signing_key(),
                self.grant_id(),
                next.expiry,
            )
            .await?;

        self.head = next;
        self.head.generation = accepted.generation;
        self.head.expiry = accepted.expiry;
        self.head_sealed = accepted_sealed;
        Ok(accepted.expiry)
    }

    async fn write_transition(
        &self,
        operation: Operation,
        next: &HeadState,
    ) -> Result<TransitionRef> {
        let child_digest = match operation {
            Operation::HeadVisibility => next
                .visibility_tip
                .filter(|tip| Some(*tip) != self.head.visibility_tip),
            Operation::HeadEdit => next
                .heads
                .iter()
                .find(|digest| self.head.heads.binary_search(digest).is_err())
                .copied(),
            Operation::HeadMerge | Operation::HeadRotate => next.heads.first().copied(),
            _ => None,
        }
        .ok_or_else(|| ClientError::Verification("Head transition has no exact child".into()))?;
        let evidence = self
            .child_evidence
            .get(&child_digest)
            .ok_or(ClientError::IncompleteHistory)?;
        if evidence.grant_id != self.grant_id() {
            return Err(ClientError::Unauthorized);
        }
        let kind = match operation {
            Operation::HeadEdit if self.head.heads.is_empty() => TransitionKind::GenesisRevision,
            Operation::HeadEdit if next.heads.len() > 1 => TransitionKind::BranchAdd,
            Operation::HeadEdit => TransitionKind::Edit,
            Operation::HeadMerge => TransitionKind::Merge,
            Operation::HeadRotate => TransitionKind::Rotate,
            Operation::HeadVisibility => TransitionKind::Visibility,
            _ => {
                return Err(ClientError::Verification(
                    "operation has no semantic transition certificate".into(),
                ));
            }
        };
        let predecessor_manifest = self.head_manifest()?;
        let transition = HeadTransition {
            version: self.head.version,
            scope: self.capability.scope,
            kind,
            predecessor_manifest,
            predecessor_generation: self.head.generation,
            prior_heads: self.head.heads.clone(),
            next_heads: next.heads.clone(),
            prior_visibility: self.head.visibility_tip,
            next_visibility: next.visibility_tip,
            child_kind: evidence.kind,
            child_locator: evidence.locator,
            child_digest,
            child_ciphertext: evidence.ciphertext,
            child_parents: evidence.parents.clone(),
            visibility_parent: evidence.visibility_parent,
            child_parent_manifest: evidence.parent_manifest,
            child_parent_generation: evidence.parent_generation,
            previous: self.head.transition,
            grant_id: evidence.grant_id,
            grant_commitment: evidence.grant_commitment,
            key_epoch: evidence.key_epoch,
            nonce: fubix_proto::ids::RequestNonce::random()?,
        };
        transition
            .validate()
            .map_err(|error| ClientError::Verification(error.to_string()))?;
        let locator_key = self.locator_key()?;
        let reference = transition.reference(locator_key.transition(transition.commitment()));
        let sealed = fubix_proto::objects::seal_transition(
            ObjectHeader::new(
                self.head.version,
                ObjectKind::HeadTransition,
                transition.key_epoch,
                Discriminator::from_id(transition.nonce.to_bytes()),
            )
            .with_child_context(ChildContext {
                anchor: self.locator()?,
                scope: self.capability.scope,
                head_manifest: predecessor_manifest,
                head_generation: self.head.generation,
                grant_id: transition.grant_id,
                grant_commitment: transition.grant_commitment,
            }),
            reference.locator,
            &locator_key,
            &transition,
        )?;
        self.session
            .create(
                ObjectKind::HeadTransition,
                reference.locator,
                sealed,
                Vec::new(),
                Some((self.locator()?, self.head.generation, predecessor_manifest)),
                &self.authority_seed()?.signing_key(),
                self.grant_id(),
                self.head.expiry,
            )
            .await?;
        Ok(reference)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "history loading validates coupled revision and visibility cutover invariants"
    )]
    async fn load_history(&mut self) -> Result<()> {
        let locator_key = self.locator_key()?;
        let head_locator = self.locator()?;
        let full_history = matches!(self.capability.content, ContentAccess::Root(_));
        let cutover = self.head.cutover.clone();
        let traverse_visibility_to_root = full_history || cutover.is_none();
        let history_floor = cutover.as_ref().map(|value| value.history_floor);
        let mut reached_history_floor = history_floor.is_none();

        // Revisions, breadth-first from the tips, following parent hashes.
        let mut queue: VecDeque<Digest> = self.head.heads.iter().copied().collect();
        let mut seen: BTreeSet<Digest> = BTreeSet::new();
        while let Some(hash) = queue.pop_front() {
            if !seen.insert(hash) {
                continue;
            }
            if seen.len() > MAX_TRAVERSAL {
                return Err(ClientError::IncompleteHistory);
            }
            let locator = locator_key.revision(hash);
            let Some(stored) = self.session.fetch(locator).await? else {
                return Err(ClientError::IncompleteHistory);
            };
            let epoch_key = self.epoch_key(stored.payload.header.key_epoch)?;
            let revision: Revision = fubix_proto::objects::open(
                &stored.payload,
                ObjectKind::Revision,
                locator,
                &epoch_key,
            )?;
            // The address was derived from the hash, so a mismatch means the
            // service served something other than what was asked for.
            if revision.hash() != hash {
                return Err(ClientError::Tampered);
            }
            if revision.body.version != self.head.version
                || revision.body.key_epoch != stored.payload.header.key_epoch
                || stored.payload.header.child_context.is_none_or(|context| {
                    context.anchor != head_locator
                        || context.scope != revision.body.scope
                        || context.head_manifest != revision.body.parent_manifest
                        || context.head_generation != revision.body.parent_generation
                        || context.grant_id != revision.body.grant_id
                        || context.grant_commitment != revision.body.grant_commitment
                })
            {
                return Err(ClientError::Tampered);
            }
            revision
                .verify_authorized(
                    self.head.attribution,
                    Some(&epoch_key),
                    self.capability.scope,
                    &self.head.grants,
                )
                .map_err(|error| ClientError::Verification(error.to_string()))?;
            if !full_history && revision.body.key_epoch != self.head.key_epoch {
                return Err(ClientError::Tampered);
            }
            let at_floor = Some(hash) == history_floor;
            if at_floor {
                let floor = cutover.as_ref().ok_or(ClientError::Tampered)?;
                if revision.body.payload_kind != PayloadKind::Snapshot
                    || revision.body.key_epoch != floor.new_epoch
                    || revision.body.parents != floor.previous_heads
                    || revision.body.parent_manifest != floor.parent_manifest
                    || revision.body.parent_generation != floor.parent_generation
                {
                    return Err(ClientError::Tampered);
                }
                reached_history_floor = true;
            } else if !full_history && history_floor.is_some() && revision.body.parents.is_empty() {
                return Err(ClientError::Tampered);
            }
            self.child_evidence.insert(
                hash,
                ChildEvidence {
                    kind: ObjectKind::Revision,
                    locator,
                    ciphertext: body_hash(&stored.payload.to_canonical()),
                    parents: revision.body.parents.clone(),
                    visibility_parent: None,
                    parent_manifest: revision.body.parent_manifest,
                    parent_generation: revision.body.parent_generation,
                    grant_id: revision.body.grant_id,
                    grant_commitment: revision.body.grant_commitment,
                    key_epoch: revision.body.key_epoch,
                },
            );
            self.revisions.insert(hash, revision.clone());
            if at_floor && !full_history {
                continue;
            }
            for parent in &revision.body.parents {
                queue.push_back(*parent);
            }
        }
        if !reached_history_floor {
            return Err(ClientError::Tampered);
        }

        // The visibility chain, newest first, then replayed forwards.
        let mut events = Vec::new();
        let mut cursor = self.head.visibility_tip;
        let visibility_floor = cutover.as_ref().and_then(|value| value.visibility_floor);
        let scoped_stop = (!full_history).then_some(visibility_floor).flatten();
        while cursor.is_some() && (traverse_visibility_to_root || cursor != scoped_stop) {
            let hash = cursor.ok_or(ClientError::Tampered)?;
            if events.len() > MAX_TRAVERSAL {
                return Err(ClientError::Tampered);
            }
            let locator = locator_key.visibility(hash);
            let Some(stored) = self.session.fetch(locator).await? else {
                return Err(ClientError::IncompleteHistory);
            };
            let epoch_key = self.epoch_key(stored.payload.header.key_epoch)?;
            let event: VisibilityEvent = fubix_proto::objects::open(
                &stored.payload,
                ObjectKind::Visibility,
                locator,
                &epoch_key,
            )?;
            if event.hash() != hash {
                return Err(ClientError::Tampered);
            }
            if event.body.version != self.head.version
                || event.body.key_epoch != stored.payload.header.key_epoch
                || (!full_history && event.body.key_epoch != self.head.key_epoch)
                || stored.payload.header.child_context.is_none_or(|context| {
                    context.anchor != head_locator
                        || context.scope != event.body.scope
                        || context.head_manifest != event.body.parent_manifest
                        || context.head_generation != event.body.parent_generation
                        || context.grant_id != event.body.grant_id
                        || context.grant_commitment != event.body.grant_commitment
                })
            {
                return Err(ClientError::Tampered);
            }
            event
                .verify_authorized(
                    self.head.attribution,
                    Some(&epoch_key),
                    self.capability.scope,
                    &self.head.grants,
                )
                .map_err(|error| ClientError::Verification(error.to_string()))?;
            self.child_evidence.insert(
                hash,
                ChildEvidence {
                    kind: ObjectKind::Visibility,
                    locator,
                    ciphertext: body_hash(&stored.payload.to_canonical()),
                    parents: Vec::new(),
                    visibility_parent: event.body.parent,
                    parent_manifest: event.body.parent_manifest,
                    parent_generation: event.body.parent_generation,
                    grant_id: event.body.grant_id,
                    grant_commitment: event.body.grant_commitment,
                    key_epoch: event.body.key_epoch,
                },
            );
            if !self.revisions.contains_key(&event.body.target) {
                // A full-history holder can legitimately act on a revision
                // below the epoch floor. That target is intentionally absent
                // from a current-epoch-only view, so the event has no effect in
                // that view. All unscoped paths continue to fail closed.
                if full_history || cutover.is_none() {
                    return Err(ClientError::Tampered);
                }
            }
            cursor = event.body.parent;
            events.push(event);
        }
        if !traverse_visibility_to_root && cursor != visibility_floor {
            return Err(ClientError::Tampered);
        }
        events.reverse();
        if traverse_visibility_to_root {
            let mut state = BTreeMap::new();
            let mut previous = None;
            let mut floor_state = visibility_floor.is_none().then_some(BTreeMap::new());
            for event in &events {
                if event.body.parent != previous {
                    return Err(ClientError::Tampered);
                }
                if event.body.hidden {
                    state.insert(event.body.target, event.body.audience);
                } else {
                    state.remove(&event.body.target);
                }
                previous = Some(event.hash());
                if previous == visibility_floor {
                    floor_state = Some(state.clone());
                }
            }
            if let Some(cutover) = &cutover {
                let expected: BTreeMap<_, _> = cutover
                    .visibility_snapshot
                    .iter()
                    .map(|mark| (mark.target, mark.audience))
                    .collect();
                if floor_state.as_ref() != Some(&expected) {
                    return Err(ClientError::Tampered);
                }
            }
            self.visibility = state;
        } else {
            let cutover = cutover.as_ref().ok_or(ClientError::Tampered)?;
            let mut state: BTreeMap<_, _> = cutover
                .visibility_snapshot
                .iter()
                .map(|mark| (mark.target, mark.audience))
                .collect();
            let mut previous = visibility_floor;
            for event in &events {
                if event.body.parent != previous {
                    return Err(ClientError::Tampered);
                }
                if self.revisions.contains_key(&event.body.target) {
                    if event.body.hidden {
                        state.insert(event.body.target, event.body.audience);
                    } else {
                        state.remove(&event.body.target);
                    }
                }
                previous = Some(event.hash());
            }
            if previous != self.head.visibility_tip {
                return Err(ClientError::Tampered);
            }
            self.visibility = state;
        }
        self.events = events;
        self.verify_transition_chain(full_history).await?;
        Ok(())
    }

    async fn verify_transition_chain(&self, full_history: bool) -> Result<()> {
        let Some(mut cursor) = self.head.transition else {
            return if self.head.heads.is_empty() && self.head.visibility_tip.is_none() {
                Ok(())
            } else {
                Err(ClientError::Tampered)
            };
        };
        let locator_key = self.locator_key()?;
        let mut seen = BTreeSet::new();
        let mut first = true;
        let mut chain = Vec::new();
        let current_manifest = self
            .head_sealed
            .header
            .head_manifest
            .ok_or(ClientError::Tampered)?;
        loop {
            if !seen.insert(cursor.commitment) || seen.len() > MAX_TRAVERSAL {
                return Err(ClientError::Tampered);
            }
            let stored = self
                .session
                .fetch(cursor.locator)
                .await?
                .ok_or(ClientError::IncompleteHistory)?;
            let transition = fubix_proto::objects::open_transition(
                &stored.payload,
                cursor.locator,
                &locator_key,
                cursor,
                self.capability.scope,
            )?;
            if first
                && (transition.next_heads != self.head.heads
                    || transition.next_visibility != self.head.visibility_tip
                    || transition.predecessor_generation >= self.head.generation)
            {
                return Err(ClientError::Tampered);
            }
            if first
                && matches!(
                    current_manifest.change,
                    HeadChange::Selection | HeadChange::Visibility | HeadChange::EpochCutover
                )
                && (current_manifest.previous != Some(transition.predecessor_manifest)
                    || current_manifest.generation
                        != transition.predecessor_generation.saturating_add(1))
            {
                return Err(ClientError::Tampered);
            }
            first = false;
            if chain.last().is_some_and(|newer: &HeadTransition| {
                newer.prior_heads != transition.next_heads
                    || newer.prior_visibility != transition.next_visibility
                    || newer.predecessor_generation <= transition.predecessor_generation
            }) {
                return Err(ClientError::Tampered);
            }
            let evidence = self
                .child_evidence
                .get(&transition.child_digest)
                .ok_or(ClientError::IncompleteHistory)?;
            if evidence.kind != transition.child_kind
                || evidence.locator != transition.child_locator
                || evidence.ciphertext != transition.child_ciphertext
                || evidence.parents != transition.child_parents
                || evidence.visibility_parent != transition.visibility_parent
                || evidence.parent_manifest != transition.child_parent_manifest
                || evidence.parent_generation != transition.child_parent_generation
                || evidence.grant_id != transition.grant_id
                || evidence.grant_commitment != transition.grant_commitment
                || evidence.key_epoch != transition.key_epoch
            {
                return Err(ClientError::Tampered);
            }
            chain.push(transition.clone());
            let scoped_floor = !full_history
                && transition.kind == TransitionKind::Rotate
                && self
                    .head
                    .cutover
                    .as_ref()
                    .is_some_and(|cutover| cutover.history_floor == transition.child_digest);
            if scoped_floor {
                break;
            }
            match transition.previous {
                Some(previous) => cursor = previous,
                None if transition.kind == TransitionKind::GenesisRevision => break,
                None => return Err(ClientError::Tampered),
            }
        }
        Self::verify_branch_origins(&chain)
    }

    fn verify_branch_origins(chain: &[HeadTransition]) -> Result<()> {
        for (index, transition) in chain.iter().enumerate() {
            if transition.kind == TransitionKind::BranchAdd
                && !chain[index.saturating_add(1)..].iter().any(|older| {
                    older.next_heads == transition.child_parents
                        && older.predecessor_generation.saturating_add(1)
                            <= transition.child_parent_generation
                })
            {
                return Err(ClientError::Tampered);
            }
        }
        Ok(())
    }

    fn epoch_key(&self, epoch: u32) -> Result<SymmetricKey> {
        self.capability
            .content
            .epoch_key(epoch)
            .map_err(|_| ClientError::Unauthorized)
    }

    fn locator_key(&self) -> Result<LocatorKey> {
        self.capability
            .content
            .locator_key()
            .map_err(ClientError::from)
    }

    fn authority_seed(&self) -> Result<&fubix_proto::keys::AuthoritySeed> {
        self.capability
            .authority
            .as_ref()
            .map(|authority| &authority.seed)
            .ok_or(ClientError::Unauthorized)
    }

    fn grant_id(&self) -> GrantId {
        self.capability
            .authority
            .as_ref()
            .map_or(ROOT_GRANT_ID, |authority| authority.grant)
    }
}

/// The service-visible form of a Grant record.
fn authority_from(record: &GrantRecord) -> ServerAuthority {
    record.server_authority()
}

#[expect(
    clippy::too_many_arguments,
    reason = "a revision body has ten authenticated fields"
)]
fn build_revision(
    version: Version,
    parents: Vec<Digest>,
    key_epoch: u32,
    grant_id: GrantId,
    scope: fubix_proto::ids::DropScope,
    grant_commitment: Digest,
    parent_manifest: Digest,
    parent_generation: u64,
    persona: &PersonaKeys,
    now: Timestamp,
    payload_kind: PayloadKind,
    payload: Vec<u8>,
    attribution: AttributionMode,
    epoch_key: &SymmetricKey,
) -> Result<Revision> {
    let body = RevisionBody {
        version,
        revision_id: RevisionId::random()?,
        parents,
        key_epoch,
        grant_id,
        scope,
        grant_commitment,
        parent_manifest,
        parent_generation,
        persona: persona.public(),
        alias_version: 1,
        client_time: now,
        payload_kind,
        payload,
        attachments: Vec::new(),
    };
    body.validate()
        .map_err(|error| ClientError::Verification(error.to_string()))?;
    Ok(match attribution {
        AttributionMode::Audit => Revision::sign(body, persona.signing_key()),
        AttributionMode::GroupAmbiguous => Revision::tag_group(body, epoch_key),
        // Any mode this build does not implement produces no attribution claim
        // rather than a weaker one silently substituted for the one asked for.
        _ => Revision::unattributed(body),
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "writing an object binds its full context"
)]
async fn write_revision(
    session: &Session,
    locator_key: &LocatorKey,
    revision: &Revision,
    epoch_key: &SymmetricKey,
    padding: Profile,
    seed: &fubix_proto::keys::AuthoritySeed,
    grant: GrantId,
    expiry: Timestamp,
    head_generation: u64,
    head_manifest: Digest,
) -> Result<ChildEvidence> {
    let hash = revision.hash();
    let locator = locator_key.revision(hash);
    let sealed = fubix_proto::objects::seal(
        ObjectHeader::new(
            revision.body.version,
            ObjectKind::Revision,
            revision.body.key_epoch,
            Discriminator::from_id(revision.body.revision_id.to_bytes()),
        )
        .with_child_context(ChildContext {
            anchor: locator_key.head(),
            scope: revision.body.scope,
            head_manifest: revision.body.parent_manifest,
            head_generation: revision.body.parent_generation,
            grant_id: revision.body.grant_id,
            grant_commitment: revision.body.grant_commitment,
        }),
        locator,
        epoch_key,
        padding,
        0,
        revision,
    )?;
    let ciphertext = body_hash(&sealed.to_canonical());
    session
        .create(
            ObjectKind::Revision,
            locator,
            sealed,
            Vec::new(),
            Some((locator_key.head(), head_generation, head_manifest)),
            &seed.signing_key(),
            grant,
            expiry,
        )
        .await?;
    Ok(ChildEvidence {
        kind: ObjectKind::Revision,
        locator,
        ciphertext,
        parents: revision.body.parents.clone(),
        visibility_parent: None,
        parent_manifest: revision.body.parent_manifest,
        parent_generation: revision.body.parent_generation,
        grant_id: revision.body.grant_id,
        grant_commitment: revision.body.grant_commitment,
        key_epoch: revision.body.key_epoch,
    })
}

#[expect(
    clippy::too_many_lines,
    reason = "clean fetch verifies the Head, exact ACL, and every public Grant envelope as one boundary"
)]
async fn fetch_head(
    session: &Session,
    capability: &Capability,
) -> Result<(HeadState, SealedObject)> {
    let locator = capability.head_locator()?;
    let stored: StoredObject = session
        .fetch(locator)
        .await?
        .ok_or(ClientError::Unavailable)?;
    let locator_key = capability.content.locator_key()?;
    let mut head =
        fubix_proto::objects::open_head(&stored.payload, locator, &locator_key, capability.scope)?;

    // The service reports the generation it holds; the Head reports the
    // generation it was sealed at. A mismatch means one of them is lying, and
    // the client refuses rather than picking a winner.
    if head.generation != stored.generation
        || head.absolute_max_expiry != stored.absolute_max_expiry
        || stored.kind != ObjectKind::Head
        || stored.payload.header.kind != ObjectKind::Head
        || stored.payload.header.discriminator != Discriminator::from_generation(stored.generation)
        || stored.payload.header.key_epoch != head.key_epoch
    {
        return Err(ClientError::Tampered);
    }
    let manifest = stored
        .payload
        .header
        .head_manifest
        .ok_or(ClientError::Tampered)?;
    if manifest.authority_commitment
        != fubix_proto::wire::canonical_authority_set_hash(&stored.authorities)
        || stored
            .authorities
            .iter()
            .all(|authority| authority.grant_id != ROOT_GRANT_ID)
        || stored
            .authorities
            .windows(2)
            .any(|pair| pair[0].grant_id >= pair[1].grant_id)
        || stored
            .authorities
            .iter()
            .find(|authority| authority.grant_id == manifest.authorizer)
            .is_none_or(|authority| authority.public_key != manifest.authorizer_key)
    {
        return Err(ClientError::Tampered);
    }
    let root = stored
        .authorities
        .iter()
        .find(|authority| authority.grant_id == ROOT_GRANT_ID)
        .ok_or(ClientError::Tampered)?;
    let mut grants = Vec::with_capacity(stored.authorities.len());
    for authority in &stored.authorities {
        if authority.grant_id == ROOT_GRANT_ID {
            if authority.envelope.is_some()
                || authority.grant_hash != Digest::default()
                || authority.parent_grant_hash.is_some()
            {
                return Err(ClientError::Tampered);
            }
        } else {
            let envelope = authority.envelope.ok_or(ClientError::Tampered)?;
            let stored_grant = session
                .fetch(envelope)
                .await?
                .ok_or(ClientError::IncompleteHistory)?;
            let grant = fubix_proto::objects::open_grant_envelope(
                &stored_grant.payload,
                envelope,
                &locator_key,
                capability.scope,
            )?;
            let parent = authority
                .parent_grant_hash
                .map_or(Some(root), |hash| {
                    stored
                        .authorities
                        .iter()
                        .find(|candidate| candidate.grant_hash == hash)
                })
                .ok_or(ClientError::Tampered)?;
            grant.verify_for_authority(
                (parent.grant_id != ROOT_GRANT_ID).then_some(parent),
                GrantAuthorityPolicy {
                    root_rights: root.rights,
                    version: head.version,
                    scope: capability.scope,
                    attribution: head.attribution,
                    current_epoch: head.key_epoch,
                    now: grant.acceptance.accepted_at,
                },
            )?;
            if grant.grantor_persona != parent.delegate_persona {
                return Err(ClientError::Tampered);
            }
            let mut expected = grant.record().with_envelope(envelope);
            expected.revoked = authority.revoked;
            if expected.server_authority() != *authority {
                return Err(ClientError::Tampered);
            }
        }
        grants.push(GrantRecord::from_server_authority(authority));
    }
    head.grants = grants;
    head.validate().map_err(|_| ClientError::Tampered)?;
    Ok((head, stored.payload))
}

/// Merges branch documents deterministically, preserving every version.
pub fn merge_documents(branches: &[(Digest, Document)]) -> Document {
    let mut ordered: Vec<&(Digest, Document)> = branches.iter().collect();
    ordered.sort_by_key(|(hash, _)| *hash);
    let Some((_, winner)) = ordered.last() else {
        return Document::default();
    };

    let mut merged = (*winner).clone();
    for (hash, document) in ordered.iter().rev().skip(1) {
        for file in &document.files {
            match merged.files.iter().find(|kept| kept.name == file.name) {
                Some(kept) if kept == file => {}
                Some(_) => {
                    let suffix: String = hash.to_hex().chars().take(8).collect();
                    let name = format!("{}.conflict-{suffix}", file.name);
                    if !merged.files.iter().any(|kept| kept.name == name) {
                        merged.files.push(fubix_proto::objects::DocumentFile {
                            name,
                            kind: file.kind.clone(),
                            content: file.content.clone(),
                        });
                    }
                }
                None => merged.files.push(file.clone()),
            }
        }
    }
    merged
}

#[cfg(test)]
mod tests {
    use super::*;
    use fubix_proto::objects::DocumentFile;

    fn document(name: &str, content: &str) -> Document {
        Document {
            title: None,
            files: vec![DocumentFile::text(name, content)],
        }
    }

    #[test]
    fn merging_identical_branches_changes_nothing() {
        let base = document("a.txt", "same");
        let merged = merge_documents(&[
            (Digest::from_bytes([1; 32]), base.clone()),
            (Digest::from_bytes([2; 32]), base.clone()),
        ]);
        assert_eq!(merged, base);
    }

    /// §6.2.5: a merge must never silently discard a branch's work.
    #[test]
    fn merging_divergent_branches_preserves_both() {
        let left = document("a.txt", "left");
        let right = document("a.txt", "right");
        let merged = merge_documents(&[
            (Digest::from_bytes([1; 32]), left),
            (Digest::from_bytes([2; 32]), right),
        ]);
        assert_eq!(merged.files.len(), 2);
        assert!(merged.files.iter().any(|file| file.content == b"right"));
        assert!(merged.files.iter().any(|file| file.content == b"left"));
        assert!(
            merged
                .files
                .iter()
                .any(|file| file.name.starts_with("a.txt.conflict-"))
        );
    }

    #[test]
    fn merging_disjoint_branches_unions_them() {
        let merged = merge_documents(&[
            (Digest::from_bytes([1; 32]), document("a.txt", "alpha")),
            (Digest::from_bytes([2; 32]), document("b.txt", "beta")),
        ]);
        assert_eq!(merged.files.len(), 2);
    }

    #[test]
    fn merging_is_deterministic_regardless_of_branch_order() {
        let left = (Digest::from_bytes([1; 32]), document("a.txt", "left"));
        let right = (Digest::from_bytes([2; 32]), document("a.txt", "right"));
        let forwards = merge_documents(&[left.clone(), right.clone()]);
        let backwards = merge_documents(&[right, left]);
        assert_eq!(forwards, backwards);
    }

    #[test]
    fn merging_nothing_yields_an_empty_document() {
        assert_eq!(merge_documents(&[]), Document::default());
    }
}
