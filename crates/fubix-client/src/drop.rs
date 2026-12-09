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
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use fubix_proto::capability::{Capability, ContentAccess};
use fubix_proto::codec::{Decode, Encode};
use fubix_proto::crypto::{Digest, SymmetricKey};
use fubix_proto::ids::{EventId, GrantId, Locator, ROOT_GRANT_ID, RevisionId};
use fubix_proto::keys::{DropSecrets, LocatorKey, PersonaKeys};
use fubix_proto::objects::head::MAX_WITNESSES;
use fubix_proto::objects::{
    AttributionMode, Audience, AuthorizationIntent, AuthorizedOperation, Checkpoint, ChildContext,
    Discriminator, Document, DocumentPatch, EpochCutover, GrantAuthorityPolicy, GrantRecord,
    HeadAuthorization, HeadChange, HeadState, HeadTransition, MAX_AUTHORIZATION_PROOFS,
    MAX_HISTORY_OBJECTS, ObjectHeader, ObjectKind, PayloadKind, PolicyTransitionEvidence,
    PriorHistoryPolicy, RepairEvidence, Revision, RevisionBody, SealedObject, TransitionKind,
    TransitionRef, VisibilityBody, VisibilityEvent, VisibilityMark, VisibilityTimeSource,
    WitnessCheckpoint,
};
use fubix_proto::padding::Profile;
use fubix_proto::rights::Rights;
use fubix_proto::sigil::Sigil;
use fubix_proto::suite::Version;
use fubix_proto::time::{Duration, Lifetime, MAX_LIFETIME, Timestamp};
use fubix_proto::wire::{Operation, ServerAuthority, StoredObject, body_hash};

use crate::error::{ClientError, Result};
use crate::mutation::{
    DestructivePhase, MutationJournal, MutationPhase, PendingDestructiveOperation, PendingMutation,
};
use crate::session::{PreparedDestructive, Session};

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
    /// Content-attribution policy governing whether the Sigil is authorship.
    pub attribution: AttributionMode,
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
    visibility_target: Option<Digest>,
    parent_manifest: Digest,
    parent_generation: u64,
    grant_id: GrantId,
    grant_commitment: Digest,
    key_epoch: u32,
    selection_lineage: u64,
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

/// Bounded device clock-skew tolerance for authorization chain checks (5 minutes).
pub const CLOCK_SKEW_TOLERANCE_SECS: u64 = 300;

struct AuthenticatedChain {
    locators: BTreeSet<Locator>,
    manifests: BTreeMap<u64, (Digest, Digest)>,
    historical_grants: Vec<GrantRecord>,
    latest_authorized_at: Option<Timestamp>,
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
    transition_locators: BTreeSet<Locator>,
    authorization_locators: BTreeSet<Locator>,
    authorization_manifests: BTreeMap<u64, (Digest, Digest)>,
    historical_grants: Vec<GrantRecord>,
    last_authorized_at: Option<Timestamp>,
    pending_repair_evidence: Option<RepairEvidence>,
    pending_policy_evidence: PolicyTransitionEvidence,
    mutation_journal: Option<Arc<dyn MutationJournal>>,
    options: DropOptions,
}

/// Opaque proof that a Head and its authorization lineage were authenticated
/// together by [`Drop::open_checked_many`].
///
/// Callers may retain and pass this value to the Shelf, but cannot construct or
/// alter it. That separates ancestry-proven checkpoint advancement from the
/// deliberately stricter untrusted import path.
#[derive(Debug, Clone)]
pub struct AuthenticatedObservation {
    pub(crate) verified_ranges: Vec<(
        fubix_proto::witness::SignedTreeHead,
        fubix_proto::witness::SignedTreeHead,
    )>,
    pub(crate) capability: Capability,
    pub(crate) head: HeadState,
    pub(crate) manifest: Digest,
    pub(crate) authorization_manifests: BTreeMap<u64, (Digest, Digest)>,
    pub(crate) observed_at: Timestamp,
}

fn witnessed_checkpoint(
    head: &HeadState,
    manifests: &BTreeMap<u64, (Digest, Digest)>,
    observed_at: Timestamp,
    policy: &fubix_proto::witness::WitnessPolicy,
) -> Option<Checkpoint> {
    let receipts = &head.witnesses;
    let generation = receipts.first()?.manifest_generation;
    let (manifest, authorities) = manifests.get(&generation)?;
    if Some(*manifest) != head.witness_anchor {
        return None;
    }
    let roots: Vec<_> = receipts
        .iter()
        .filter(|r| {
            policy.pinned().contains(&r.tree_head.witness)
                && r.verifies_target(generation, *manifest, r.tree_head.witness)
        })
        .map(|r| r.tree_head)
        .collect();
    if roots
        .iter()
        .map(|root| root.witness)
        .collect::<std::collections::BTreeSet<_>>()
        .len()
        < usize::from(policy.quorum())
    {
        return None;
    }
    Some(Checkpoint {
        generation,
        manifest_digest: *manifest,
        authority_commitment: *authorities,
        observed_at,
        absolute_max_expiry: head.absolute_max_expiry,
        witness_tree_heads: roots,
    })
}

impl AuthenticatedObservation {
    /// Returns the authenticated ancestor witnessed under the supplied operator policy.
    pub fn witnessed_checkpoint(
        &self,
        policy: &fubix_proto::witness::WitnessPolicy,
    ) -> Option<Checkpoint> {
        witnessed_checkpoint(
            &self.head,
            &self.authorization_manifests,
            self.observed_at,
            policy,
        )
    }

    /// Exact durable checkpoint represented by this authenticated observation.
    pub fn checkpoint(&self) -> Checkpoint {
        checkpoint_for(&self.head, self.manifest, self.observed_at)
    }

    pub(crate) fn authenticates_checkpoint(&self, checkpoint: &Checkpoint) -> Result<()> {
        if checkpoint_matches_authenticated_lineage(
            checkpoint,
            self.head.absolute_max_expiry,
            &self.authorization_manifests,
        ) {
            Ok(())
        } else {
            Err(ClientError::Verification(
                "checkpoint conflicts with the authenticated Head lineage".into(),
            ))
        }
    }
}

/// A controller-only recovery handle that has authenticated the Head but has
/// deliberately not trusted or traversed the current history.
///
/// Its restricted interface prevents a caller from accidentally treating
/// unverified history as an ordinary opened Drop. The only state-changing path
/// is a quarantining repair, which returns a normal fully usable [`Drop`].
#[derive(Debug)]
pub struct RepairDrop<'a> {
    drop: Drop<'a>,
    anchors: Option<RepairAnchors>,
}

/// Controller-only deletion handle that authenticates the current Head and its
/// authorization lineage without traversing already-purged semantic history.
#[derive(Debug)]
pub struct DeletionDrop<'a> {
    drop: Drop<'a>,
}

impl DeletionDrop<'_> {
    /// Scope being removed.
    pub const fn scope(&self) -> fubix_proto::ids::DropScope {
        self.drop.capability.scope
    }

    /// Installs the mandatory durability boundary for whole-Drop deletion.
    pub fn set_mutation_journal(&mut self, journal: Arc<dyn MutationJournal>) {
        self.drop.set_mutation_journal(journal);
    }

    /// Deletes the Head and the server's complete child inventory.
    pub async fn delete(&mut self) -> Result<()> {
        self.drop.delete().await
    }
}

/// Authenticated inputs required before a repair may claim rollback safety.
/// `trusted_devices` contains the highest checkpoint obtained from each other
/// trusted device; the caller is responsible for authenticating that exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairAnchors {
    /// Highest checkpoint retained locally by the repairing device.
    pub local: Checkpoint,
    /// Highest checkpoint from each additional trusted device.
    pub trusted_devices: Vec<Checkpoint>,
    /// Highest checkpoint carrying independently signed witness state.
    pub witnessed: Checkpoint,
}

impl<'a> RepairDrop<'a> {
    /// Installs the journal before the repair writes its replacement Head.
    pub fn set_mutation_journal(&mut self, journal: Arc<dyn MutationJournal>) {
        self.drop.set_mutation_journal(journal);
    }

    /// The authenticated Head whose selected history will be quarantined.
    pub const fn head(&self) -> &HeadState {
        &self.drop.head
    }

    /// Writes a controller-authorized snapshot without following the damaged
    /// history, then returns a normal Drop rooted at the new verification floor.
    pub async fn repair(mut self, document: &Document) -> Result<Drop<'a>> {
        let anchors = self.anchors.as_ref().ok_or_else(|| {
            ClientError::Verification(
                "unanchored recovery requires repair_unanchored_destructive".into(),
            )
        })?;
        self.drop.repair_anchored(document, anchors).await?;
        Ok(self.drop)
    }

    /// Performs explicitly labelled destructive recovery when no independent
    /// checkpoint exists. This makes no cryptographic rollback-safety claim.
    pub async fn repair_unanchored_destructive(mut self, document: &Document) -> Result<Drop<'a>> {
        self.drop.repair_unanchored_destructive(document).await?;
        Ok(self.drop)
    }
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
        Self::create_inner(session, secrets, persona, document, options, None).await
    }

    /// Creates a Drop whose first visible Head mutation obeys the same durable
    /// success boundary as later mutations.
    pub async fn create_journaled(
        session: &'a Session,
        secrets: DropSecrets,
        persona: PersonaKeys,
        document: &Document,
        options: DropOptions,
        journal: Arc<dyn MutationJournal>,
    ) -> Result<Self> {
        Self::create_inner(session, secrets, persona, document, options, Some(journal)).await
    }

    async fn create_inner(
        session: &'a Session,
        secrets: DropSecrets,
        persona: PersonaKeys,
        document: &Document,
        options: DropOptions,
        mutation_journal: Option<Arc<dyn MutationJournal>>,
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

        let root_grant = GrantRecord::root_for_attribution(
            secrets.authority.public(),
            persona.public(),
            lifetime.absolute_max_expiry(),
            options.attribution,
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
            transition_locators: BTreeSet::new(),
            authorization_locators: BTreeSet::new(),
            authorization_manifests: BTreeMap::new(),
            historical_grants: Vec::new(),
            last_authorized_at: None,
            pending_repair_evidence: None,
            pending_policy_evidence: PolicyTransitionEvidence::None,
            mutation_journal,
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

    /// Authenticates the current Head and authority set without traversing
    /// history, yielding a restricted controller-only repair handle.
    ///
    /// Use this when ordinary [`Drop::open`] fails because a selected revision,
    /// visibility event, or transition chain is missing or malformed. The
    /// damaged graph is never decrypted or accepted by this path.
    pub async fn open_for_repair(
        session: &'a Session,
        capability: Capability,
        persona: PersonaKeys,
        anchors: RepairAnchors,
    ) -> Result<RepairDrop<'a>> {
        let mut handle =
            Self::open_for_admin_unchecked(session, capability, persona, Rights::CONTROLLER)
                .await?;
        handle.drop.repair_evidence(&anchors).await?;
        handle.anchors = Some(anchors);
        Ok(handle)
    }

    /// Opens damaged history for repair using configured witness pins and a retained local observation.
    pub async fn open_for_pinned_repair(
        session: &'a Session,
        capability: Capability,
        persona: PersonaKeys,
        local: Checkpoint,
        policy: &fubix_proto::witness::WitnessPolicy,
    ) -> Result<RepairDrop<'a>> {
        let mut handle =
            Self::open_for_admin_unchecked(session, capability, persona, Rights::CONTROLLER)
                .await?;
        let witnessed = handle.drop.witnessed_checkpoint(policy).ok_or_else(|| {
            ClientError::Verification("required witnessed ancestor is unavailable".into())
        })?;
        let anchors = RepairAnchors {
            local,
            witnessed,
            trusted_devices: Vec::new(),
        };
        handle.drop.repair_evidence(&anchors).await?;
        handle.anchors = Some(anchors);
        Ok(handle)
    }

    /// Opens a deletion path without accepting or traversing semantic history.
    /// Every retained checkpoint still has to be an exact ancestor of the
    /// authenticated current Head.
    pub async fn open_for_deletion(
        session: &'a Session,
        capability: Capability,
        persona: PersonaKeys,
        checkpoints: Vec<Checkpoint>,
    ) -> Result<DeletionDrop<'a>> {
        let handle =
            Self::open_for_admin_unchecked(session, capability, persona, Rights::DELETE).await?;
        let manifest = handle.drop.head_manifest()?;
        for checkpoint in &checkpoints {
            session
                .verify_checkpoint_floor(handle.drop.head(), manifest, checkpoint)
                .await?;
            handle.drop.authenticates_checkpoint(checkpoint)?;
        }
        Ok(DeletionDrop { drop: handle.drop })
    }

    async fn open_for_admin_unchecked(
        session: &'a Session,
        capability: Capability,
        persona: PersonaKeys,
        required: Rights,
    ) -> Result<RepairDrop<'a>> {
        capability.require(required)?;
        let (head, head_sealed) = fetch_head(session, &capability).await?;
        let authority = capability
            .authority
            .as_ref()
            .ok_or(ClientError::Unauthorized)?;
        if capability.version != head.version
            || capability.content.epoch_key(head.key_epoch).is_err()
            || head.grant(authority.grant).is_none_or(|record| {
                record.api_public_key != authority.seed.public()
                    || !record.authorises(required, session.now())
                    || (head.attribution == AttributionMode::Audit
                        && record.delegate_persona != Some(persona.public()))
            })
        {
            return Err(ClientError::Unauthorized);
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
            transition_locators: BTreeSet::new(),
            authorization_locators: BTreeSet::new(),
            authorization_manifests: BTreeMap::new(),
            historical_grants: Vec::new(),
            last_authorized_at: None,
            pending_repair_evidence: None,
            pending_policy_evidence: PolicyTransitionEvidence::None,
            mutation_journal: None,
            options,
        };
        drop.verify_authorization_chain().await?;
        Ok(RepairDrop {
            drop,
            anchors: None,
        })
    }

    /// Opens damaged history for an explicitly unanchored destructive recovery.
    /// The returned handle cannot call the rollback-safe `repair` method.
    pub async fn open_for_unanchored_destructive_recovery(
        session: &'a Session,
        capability: Capability,
        persona: PersonaKeys,
    ) -> Result<RepairDrop<'a>> {
        let mut handle =
            Self::open_for_admin_unchecked(session, capability, persona, Rights::CONTROLLER)
                .await?;
        handle.anchors = None;
        Ok(handle)
    }

    /// Opens a Drop only after comparing its Head with a locally pinned
    /// checkpoint. The check happens before following any history links.
    pub async fn open_checked(
        session: &'a Session,
        capability: Capability,
        persona: PersonaKeys,
        checkpoint: Option<Checkpoint>,
    ) -> Result<Self> {
        Self::open_checked_many(
            session,
            capability,
            persona,
            checkpoint.into_iter().collect(),
        )
        .await
    }

    /// Opens only after proving the served Head is an exact descendant of every
    /// retained anchor. Equal-generation disagreement is a hard fork error.
    pub async fn open_checked_many(
        session: &'a Session,
        capability: Capability,
        persona: PersonaKeys,
        mut checkpoints: Vec<Checkpoint>,
    ) -> Result<Self> {
        checkpoints.sort_unstable_by_key(|checkpoint| checkpoint.generation);
        for pair in checkpoints.windows(2) {
            if pair[0].generation == pair[1].generation
                && (pair[0].manifest_digest != pair[1].manifest_digest
                    || pair[0].authority_commitment != pair[1].authority_commitment)
            {
                return Err(ClientError::Verification(
                    "retained checkpoints conflict at the same generation".into(),
                ));
            }
        }
        let (head, head_sealed) = fetch_head(session, &capability).await?;
        for previous in &checkpoints {
            let manifest = head_sealed
                .header
                .head_manifest
                .ok_or(ClientError::Tampered)?
                .commitment();
            session
                .verify_checkpoint_floor(&head, manifest, previous)
                .await?;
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
            transition_locators: BTreeSet::new(),
            authorization_locators: BTreeSet::new(),
            authorization_manifests: BTreeMap::new(),
            historical_grants: Vec::new(),
            last_authorized_at: None,
            pending_repair_evidence: None,
            pending_policy_evidence: PolicyTransitionEvidence::None,
            mutation_journal: None,
            options,
        };
        let verified_auth = if checkpoints.is_empty() {
            false
        } else {
            let chain = drop
                .authenticate_authorization_chain(&drop.head, &drop.head_sealed, &checkpoints)
                .await?;
            drop.authorization_locators.extend(chain.locators);
            drop.authorization_manifests = chain.manifests;
            drop.historical_grants = chain.historical_grants;
            drop.last_authorized_at = chain.latest_authorized_at;
            true
        };
        drop.load_history_inner(!verified_auth).await?;
        Ok(drop)
    }

    /// Reconciles one crash-surviving Head mutation before returning an open
    /// Drop to application code.
    ///
    /// Recovery is deliberately predecessor-anchored. If the service still
    /// presents that exact predecessor, the stored canonical request is replayed
    /// byte-for-byte. Otherwise the served Head must authenticate the exact
    /// expected successor in its authorization lineage. Forks and unavailable
    /// responses leave the journal untouched.
    pub fn open_reconciling_mutation(
        session: &'a Session,
        capability: Capability,
        persona: PersonaKeys,
        mut trusted_checkpoints: Vec<Checkpoint>,
        pending: Option<PendingMutation>,
        journal: Option<Arc<dyn MutationJournal>>,
    ) -> Pin<Box<dyn Future<Output = Result<Self>> + 'a>> {
        Box::pin(async move {
            let Some(mutation) = pending else {
                return Self::open_checked_many(session, capability, persona, trusted_checkpoints)
                    .await;
            };
            let journal = journal.ok_or_else(|| {
                ClientError::LocalState("pending mutation has no durability journal".into())
            })?;
            let mutation_capability = Capability::parse(&mutation.capability)?;
            if mutation.scope != capability.scope
                || mutation_capability.scope != capability.scope
                || mutation_capability.head_locator()? != capability.head_locator()?
            {
                return Err(ClientError::LocalState(
                    "pending mutation belongs to a different Drop".into(),
                ));
            }
            let prepared = mutation.prepared_request(&mutation_capability)?;
            let predecessor = mutation.predecessor.clone().ok_or_else(|| {
                ClientError::LocalState("Head mutation journal has no predecessor".into())
            })?;
            trusted_checkpoints.push(predecessor.clone());
            // The journal capability exists solely to authenticate and replay
            // the already-signed request.  The handle returned to application
            // code must retain exactly the authority supplied by this caller.
            let mut drop =
                Self::open_checked_many(session, capability, persona, trusted_checkpoints).await?;
            let current_manifest = drop.head_manifest()?;
            let at_predecessor = drop.head.generation == predecessor.generation
                && current_manifest == predecessor.manifest_digest
                && drop.head.authority_commitment() == predecessor.authority_commitment;

            if at_predecessor {
                if mutation.phase != MutationPhase::Prepared {
                    return Err(ClientError::Verification(
                        "service returned the predecessor of a locally anchored mutation".into(),
                    ));
                }
                // A concurrent writer can move from the predecessor to a fork
                // between fetch and replay. Recovery therefore preserves the
                // evidence on every replay error and reclassifies remote state
                // on the next attempt; it never treats a raced conflict as
                // proof that the crash-surviving intent is disposable.
                let accepted = session.submit_prepared_compare_and_swap(&prepared).await?;
                if accepted.generation != mutation.successor.generation
                    || accepted.expiry != mutation.expiry
                    || accepted.absolute_max_expiry != mutation.successor.absolute_max_expiry
                {
                    return Err(ClientError::Tampered);
                }
                // Refresh is anchored to the predecessor already held by `drop` and
                // authenticates the complete authorization chain before replacing
                // any in-memory state.
                drop.refresh().await?;
            }

            drop.authenticates_checkpoint(&mutation.successor)?;
            let observation = drop.authenticated_observation()?;
            journal.accepted(&mutation, &observation).await?;
            Ok(drop)
        })
    }

    /// Re-reads the Head and the history.
    pub async fn refresh(&mut self) -> Result<()> {
        let (head, head_sealed) = fetch_head(self.session, &self.capability).await?;
        let retained_manifest = self
            .head_sealed
            .header
            .head_manifest
            .ok_or(ClientError::Tampered)?
            .commitment();
        let retained = Checkpoint {
            generation: self.head.generation,
            manifest_digest: retained_manifest,
            authority_commitment: self.head.authority_commitment(),
            absolute_max_expiry: self.head.absolute_max_expiry,
            observed_at: self.session.now(),
            witness_tree_heads: self
                .head
                .witnesses
                .iter()
                .map(|receipt| receipt.tree_head)
                .collect(),
        };
        let served_manifest = head_sealed
            .header
            .head_manifest
            .ok_or(ClientError::Tampered)?
            .commitment();
        self.session
            .verify_checkpoint_floor(&head, served_manifest, &retained)
            .await?;
        let chain = self
            .authenticate_authorization_chain(&head, &head_sealed, core::slice::from_ref(&retained))
            .await?;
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
        self.transition_locators.clear();
        self.authorization_locators = chain.locators;
        self.authorization_manifests = chain.manifests;
        self.historical_grants = chain.historical_grants;
        self.last_authorized_at = match (self.last_authorized_at, chain.latest_authorized_at) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        self.load_history_inner(false).await
    }

    /// The capability this Drop was opened with.
    pub const fn capability(&self) -> &Capability {
        &self.capability
    }

    /// Installs the durability boundary used by every later Head mutation.
    pub fn set_mutation_journal(&mut self, journal: Arc<dyn MutationJournal>) {
        self.mutation_journal = Some(journal);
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

    /// Captures the authenticated Head and exact authorization lineage for a
    /// later durable Shelf update.
    pub fn authenticated_observation(&self) -> Result<AuthenticatedObservation> {
        Ok(AuthenticatedObservation {
            verified_ranges: self.session.verified_ranges(),
            capability: self.capability.clone(),
            head: self.head.clone(),
            manifest: self.head_manifest()?,
            authorization_manifests: self.authorization_manifests.clone(),
            observed_at: self.session.now(),
        })
    }

    pub(crate) fn authenticates_checkpoint(&self, checkpoint: &Checkpoint) -> Result<()> {
        if !checkpoint_matches_authenticated_lineage(
            checkpoint,
            self.head.absolute_max_expiry,
            &self.authorization_manifests,
        ) {
            return Err(ClientError::Verification(
                "checkpoint conflicts with the authenticated Head lineage".into(),
            ));
        }
        Ok(())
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
                attribution: self.head.attribution,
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
        let mut depths = BTreeMap::new();
        for view in &views {
            self.compute_depth(view.hash, &mut depths, &mut BTreeSet::new());
        }
        views.sort_by(|left, right| {
            let left_depth = depths.get(&left.hash).copied().unwrap_or(0);
            let right_depth = depths.get(&right.hash).copied().unwrap_or(0);
            left_depth
                .cmp(&right_depth)
                .then_with(|| left.client_time().cmp(&right.client_time()))
                .then_with(|| left.hash.cmp(&right.hash))
        });
        views
    }

    /// The longest path length (in edges) from any initial revision to `hash`.
    fn compute_depth(
        &self,
        hash: Digest,
        memo: &mut BTreeMap<Digest, usize>,
        visiting: &mut BTreeSet<Digest>,
    ) -> usize {
        if let Some(&cached) = memo.get(&hash) {
            return cached;
        }
        if visiting.len() >= MAX_TRAVERSAL || !visiting.insert(hash) {
            return 0;
        }
        let depth = self.revisions.get(&hash).map_or(0, |revision| {
            revision
                .body
                .parents
                .iter()
                .map(|parent| {
                    self.compute_depth(*parent, memo, visiting)
                        .saturating_add(1)
                })
                .max()
                .unwrap_or(0)
        });
        visiting.remove(&hash);
        memo.insert(hash, depth);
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
        // Any reply after the Head CAS is adversarially ambiguous.  In
        // particular, Conflict may be returned after the exact request was
        // committed; retrying here would begin a second mutation while the
        // first journal still requires reconciliation.
        self.commit(Operation::HeadEdit, next).await?;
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
                    self.head.selection_lineage,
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
        selection_lineage: u64,
    ) -> Result<Digest> {
        let epoch_key = self.epoch_key(key_epoch)?;
        let grant = self
            .head
            .grant(self.grant_id())
            .ok_or(ClientError::Unauthorized)?;
        if !grant.rights.contains(Rights::APPEND)
            || (self.head.attribution == AttributionMode::Audit
                && grant.delegate_persona != Some(self.persona.public()))
        {
            return Err(ClientError::Unauthorized);
        }
        let manifest = self.head_manifest()?;
        let revision = build_revision(
            self.head.version,
            parents,
            key_epoch,
            selection_lineage,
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
        merged.validate()?;
        let parents = self.head.heads.clone();
        let hash = self
            .write_new_revision(parents, PayloadKind::Snapshot, merged.to_canonical())
            .await?;
        let next = self.head.advance(|state| state.heads = vec![hash]);
        self.commit(Operation::HeadMerge, next).await?;
        Ok(hash)
    }

    /// Replaces the selected revision history with a controller-authorized
    /// snapshot and quarantines the exact prior transition chain.
    ///
    /// Repair is deliberately explicit and does not claim that the prior
    /// ciphertext was valid. Readers stop semantic-chain verification at the
    /// repair certificate, while the certificate retains the quarantined tip
    /// for audit and purge accounting.
    pub async fn repair_anchored(
        &mut self,
        document: &Document,
        anchors: &RepairAnchors,
    ) -> Result<Digest> {
        let evidence = self.repair_evidence(anchors).await?;
        self.repair_with_evidence(document, evidence).await
    }

    /// Performs a controller repair without an independent checkpoint. The
    /// method name is intentionally explicit: this is destructive recovery and
    /// does not establish cryptographic rollback safety.
    pub async fn repair_unanchored_destructive(&mut self, document: &Document) -> Result<Digest> {
        let predecessor = self.head_manifest()?;
        let evidence = RepairEvidence {
            local_checkpoint: None,
            trusted_device_checkpoints: Vec::new(),
            witnessed_checkpoint: None,
            served_predecessor: predecessor,
            served_generation: self.head.generation,
            quarantine_start: self
                .head
                .cutover
                .as_ref()
                .map_or(1, |cutover| cutover.parent_generation.saturating_add(1)),
            quarantine_end: self.head.generation,
            quarantined_transition: self.head.transition.ok_or(ClientError::IncompleteHistory)?,
        };
        self.repair_with_evidence(document, evidence).await
    }

    async fn repair_evidence(&self, anchors: &RepairAnchors) -> Result<RepairEvidence> {
        if anchors.witnessed.witness_tree_heads.is_empty() {
            return Err(ClientError::Verification(
                "rollback-safe repair requires an independently witnessed checkpoint".into(),
            ));
        }
        let predecessor = self.head_manifest()?;
        let mut trusted_devices = anchors.trusted_devices.clone();
        trusted_devices
            .sort_by_key(|checkpoint| (checkpoint.generation, checkpoint.manifest_digest));
        if trusted_devices.windows(2).any(|pair| {
            (pair[0].generation, pair[0].manifest_digest)
                == (pair[1].generation, pair[1].manifest_digest)
        }) {
            return Err(ClientError::Verification(
                "repair checkpoints contain duplicates".into(),
            ));
        }
        for checkpoint in core::iter::once(&anchors.local)
            .chain(trusted_devices.iter())
            .chain(core::iter::once(&anchors.witnessed))
        {
            self.session
                .verify_checkpoint_floor(&self.head, predecessor, checkpoint)
                .await?;
        }
        let checkpoints: Vec<_> = core::iter::once(&anchors.local)
            .chain(trusted_devices.iter())
            .chain(core::iter::once(&anchors.witnessed))
            .cloned()
            .collect();
        self.authenticate_authorization_chain(&self.head, &self.head_sealed, &checkpoints)
            .await?;
        let evidence = RepairEvidence {
            local_checkpoint: Some(anchors.local.clone()),
            trusted_device_checkpoints: trusted_devices,
            witnessed_checkpoint: Some(anchors.witnessed.clone()),
            served_predecessor: predecessor,
            served_generation: self.head.generation,
            quarantine_start: self
                .head
                .cutover
                .as_ref()
                .map_or(1, |cutover| cutover.parent_generation.saturating_add(1)),
            quarantine_end: self.head.generation,
            quarantined_transition: self.head.transition.ok_or(ClientError::IncompleteHistory)?,
        };
        if !evidence.validate(predecessor, self.head.generation) {
            return Err(ClientError::Verification(
                "repair checkpoint evidence is not canonical".into(),
            ));
        }
        Ok(evidence)
    }

    async fn repair_with_evidence(
        &mut self,
        document: &Document,
        evidence: RepairEvidence,
    ) -> Result<Digest> {
        self.capability.require(Rights::CONTROLLER)?;
        if self.head.heads.is_empty() || self.head.transition.is_none() {
            return Err(ClientError::IncompleteHistory);
        }
        let snapshot = self
            .write_new_revision_once(
                Vec::new(),
                PayloadKind::Snapshot,
                document.to_canonical(),
                self.head.key_epoch,
                self.head.selection_lineage.saturating_add(1),
            )
            .await?;
        let cutover = EpochCutover {
            snapshot,
            history_floor: snapshot,
            previous_heads: self.head.heads.clone(),
            visibility_floor: None,
            visibility_snapshot: Vec::new(),
            parent_manifest: self.head_manifest()?,
            parent_generation: self.head.generation,
            new_epoch: self.head.key_epoch,
            prior_history: PriorHistoryPolicy::Quarantined,
        };
        let next = self.head.advance(|state| {
            state.heads = vec![snapshot];
            state.visibility_tip = None;
            state.cutover = Some(cutover);
            state.selection_lineage = state.selection_lineage.saturating_add(1);
        });
        self.pending_repair_evidence = Some(evidence);
        let committed = self.commit(Operation::HeadRepair, next).await;
        self.pending_repair_evidence = None;
        committed?;
        self.revisions.retain(|digest, _| *digest == snapshot);
        self.child_evidence.retain(|digest, _| *digest == snapshot);
        self.events.clear();
        self.visibility.clear();
        Ok(snapshot)
    }

    /// Explicitly imports historical plaintext by re-encrypting it as a fresh
    /// parentless snapshot in the current epoch and selection lineage. This is
    /// the only supported way to carry quarantined material forward; an old
    /// ciphertext or permit is never revived.
    pub async fn historical_import(&mut self, document: &Document) -> Result<Digest> {
        self.capability.require(Rights::CONTROLLER)?;
        let snapshot = self
            .write_new_revision_once(
                Vec::new(),
                PayloadKind::Snapshot,
                document.to_canonical(),
                self.head.key_epoch,
                self.head.selection_lineage,
            )
            .await?;
        let cutover = EpochCutover {
            snapshot,
            history_floor: snapshot,
            previous_heads: self.head.heads.clone(),
            visibility_floor: None,
            visibility_snapshot: Vec::new(),
            parent_manifest: self.head_manifest()?,
            parent_generation: self.head.generation,
            new_epoch: self.head.key_epoch,
            prior_history: PriorHistoryPolicy::Quarantined,
        };
        let next = self.head.advance(|state| {
            state.heads = vec![snapshot];
            state.visibility_tip = None;
            state.cutover = Some(cutover);
        });
        self.commit(Operation::HeadHistoricalImport, next).await?;
        self.revisions.retain(|digest, _| *digest == snapshot);
        self.child_evidence.retain(|digest, _| *digest == snapshot);
        Ok(snapshot)
    }

    /// Hides a revision from ordinary interfaces.
    ///
    /// Cosmetic, and the interface must say so: the ciphertext remains, and
    /// anyone holding the key and a client that ignores the flag still reads it.
    /// [`Drop::purge`] is the operation that removes ciphertext.
    pub async fn hide(&mut self, target: Digest, audience: Audience) -> Result<Digest> {
        Box::pin(self.append_visibility(target, true, audience)).await
    }

    /// Restores a previously hidden revision.
    pub async fn restore(&mut self, target: Digest) -> Result<Digest> {
        Box::pin(self.append_visibility(target, false, Audience::Everyone)).await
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
        match (hidden, self.visibility.get(&target)) {
            (true, Some(current)) if *current == audience => {
                return Err(ClientError::Verification(
                    "that revision already has the requested visibility".into(),
                ));
            }
            (false, None) => {
                return Err(ClientError::Verification(
                    "that revision is already visible; no event was written".into(),
                ));
            }
            _ => {}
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
            selection_lineage: self.head.selection_lineage,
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
        let sealed = fubix_proto::objects::seal_visibility(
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
                semantic: Some(fubix_proto::objects::ChildSemantic::visibility(
                    event.body.event_id,
                    event.body.target,
                    event.body.parent,
                    event.body.key_epoch,
                    event.body.selection_lineage,
                )),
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
                visibility_target: Some(event.body.target),
                parent_manifest: event.body.parent_manifest,
                parent_generation: event.body.parent_generation,
                grant_id: event.body.grant_id,
                grant_commitment: event.body.grant_commitment,
                key_epoch: event.body.key_epoch,
                selection_lineage: event.body.selection_lineage,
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
                self.head.selection_lineage.saturating_add(1),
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
            state.selection_lineage = state.selection_lineage.saturating_add(1);
            state.cutover = Some(cutover);
        });
        // As with edits, a post-send Conflict is not proof of non-commit and
        // cannot authorize an automatic second rotation.
        self.commit(Operation::HeadRotate, next).await?;
        Ok(epoch)
    }

    /// Changes the expiry, within the immutable maximum.
    pub async fn set_expiry(&mut self, expiry: Timestamp) -> Result<Timestamp> {
        self.capability.require(Rights::EXPIRY)?;
        let clamped = expiry.min(self.head.absolute_max_expiry);
        if clamped == self.head.expiry {
            return Err(ClientError::Verification(
                "expiry is already set to that value; no transition was written".into(),
            ));
        }
        let next = self.head.advance(|state| state.expiry = clamped);
        let accepted = self.commit(Operation::HeadExpiry, next).await?;
        Ok(accepted)
    }

    /// Finds the witnessed predecessor in the authenticated authorization chain.
    pub fn witnessed_checkpoint(
        &self,
        policy: &fubix_proto::witness::WitnessPolicy,
    ) -> Option<Checkpoint> {
        witnessed_checkpoint(
            &self.head,
            &self.authorization_manifests,
            self.session.now(),
            policy,
        )
    }

    /// Installs independently signed witness receipts for the exact current
    /// manifest, verifying inclusion and append-only consistency before the
    /// receipts become part of the next signed Head.
    pub async fn record_witnesses(&mut self, mut receipts: Vec<WitnessCheckpoint>) -> Result<()> {
        self.capability.require(Rights::CONTROLLER)?;
        if receipts.is_empty() || receipts.len() > MAX_WITNESSES {
            return Err(ClientError::Verification(
                "at least one bounded witness receipt is required".into(),
            ));
        }
        receipts.sort_unstable_by_key(|receipt| receipt.tree_head.witness.to_bytes());
        if receipts.windows(2).any(|pair| {
            pair[0].tree_head.witness.to_bytes() == pair[1].tree_head.witness.to_bytes()
        }) {
            return Err(ClientError::Verification(
                "duplicate witness operator receipt".into(),
            ));
        }
        if self.head.witnesses.iter().any(|prior| {
            !receipts
                .iter()
                .any(|receipt| receipt.tree_head.witness == prior.tree_head.witness)
        }) {
            return Err(ClientError::Verification(
                "a witness transition may not remove a pinned operator".into(),
            ));
        }
        let manifest = self.head_manifest()?;
        for receipt in &receipts {
            let prior = self
                .head
                .witnesses
                .iter()
                .find(|candidate| candidate.tree_head.witness == receipt.tree_head.witness)
                .map(|candidate| &candidate.tree_head);
            if !receipt.verify_for(
                self.head.generation,
                manifest,
                receipt.tree_head.witness,
                prior,
            ) {
                return Err(ClientError::Verification(
                    "witness receipt does not prove the current manifest consistently".into(),
                ));
            }
        }
        let next = self.head.advance(|state| {
            state.witnesses = receipts;
            state.witness_anchor = Some(manifest);
        });
        self.commit(Operation::HeadWitness, next).await.map(|_| ())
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
            self.capability.genesis_authority,
            &self.locator_key()?,
            &epoch_keys,
            self.head.attribution,
            invitation,
            &terms,
            self.capability.rights,
            self.head.key_epoch,
            self.authority_seed()?,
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
            self.capability.genesis_authority,
            &self.locator_key()?,
            &epoch_keys,
            self.head.attribution,
            invitation,
            &terms,
            self.capability.rights,
            self.head.key_epoch,
            self.authority_seed()?,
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
        grant.offer.invitation.verify(self.session.now())?;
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
        grant.offer.invitation.verify(self.session.now())?;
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
                semantic: None,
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
        let next = self.head.advance(|state| {
            // Revocation proof remains in the immutable authorization chain;
            // dead ACL records need not consume the bounded live policy set.
            state.grants.retain(|record| !record.revoked);
            state.grants.push(record);
            state.grants.sort_unstable_by_key(|record| record.grant_id);
            state.policy_epoch = state.policy_epoch.saturating_add(1);
        });
        self.pending_policy_evidence = PolicyTransitionEvidence::Delegate(Box::new(grant.clone()));
        let committed = self.commit(Operation::HeadDelegate, next).await;
        self.pending_policy_evidence = PolicyTransitionEvidence::None;
        committed.map(|_| ())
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
        let target = self
            .head
            .grant(grant)
            .ok_or_else(|| ClientError::Verification("no such grant on this Drop".into()))?
            .clone();
        if target.grant_id == ROOT_GRANT_ID {
            return Err(ClientError::Unauthorized);
        }
        let before = self.head.grants.clone();
        let next = self.head.advance(|state| {
            state.grants.retain(|record| {
                !record.revoked
                    && record.grant_id != grant
                    && !grant_record_descends_from(&before, record, &target)
            });
            state.policy_epoch = state.policy_epoch.saturating_add(1);
            state.revocation_epoch = state.revocation_epoch.saturating_add(1);
        });
        self.pending_policy_evidence = PolicyTransitionEvidence::Revoke(grant);
        let committed = self.commit(Operation::HeadRevoke, next).await;
        self.pending_policy_evidence = PolicyTransitionEvidence::None;
        committed.map(|_| ())
    }

    /// Every immutable child address this client observed for the Drop.
    pub fn reachable_locators(&self) -> Result<Vec<Locator>> {
        let mut locators = self.history_locators()?;
        locators.extend(self.head.grants.iter().filter_map(|grant| grant.envelope));
        locators.sort_unstable();
        locators.dedup();
        Ok(locators)
    }

    fn history_locators(&self) -> Result<Vec<Locator>> {
        let mut locators = self.semantic_history_locators()?;
        locators.extend(self.transition_locators.iter().copied());
        locators.extend(self.authorization_locators.iter().copied());
        locators.sort_unstable();
        locators.dedup();
        Ok(locators)
    }

    /// Content-bearing objects. Transition and authorization proofs are
    /// deliberately excluded: they are the administrative lineage needed to
    /// authenticate the retained parentless snapshot on a clean device.
    fn semantic_history_locators(&self) -> Result<Vec<Locator>> {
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
        locators.extend(self.revisions.values().flat_map(|revision| {
            revision
                .body
                .attachments
                .iter()
                .map(|attachment| locator_key.attachment(attachment.digest))
        }));
        locators.sort_unstable();
        locators.dedup();
        Ok(locators)
    }

    /// Rejects legacy selective revision removal before any side effect.
    /// Full-history removal uses [`Self::compact_history`], whose visible and
    /// physical effects are bound by one typed atomic command.
    #[expect(
        clippy::unused_async,
        reason = "preserve the asynchronous public Purge API while rejecting legacy selective removal"
    )]
    pub async fn purge(&mut self, _revisions: &[Digest]) -> Result<()> {
        Err(ClientError::Verification(
            crate::retained_purge_guard::RETAINED_DROP_PURGE_UNAVAILABLE.into(),
        ))
    }

    /// Compacts all prior content history while retaining the current document.
    /// The snapshot selection and complete destructive intent share one server
    /// transaction; the exact successor is journaled before that request is sent.
    pub async fn purge_history(&mut self) -> Result<()> {
        self.compact_history().await.map(|_| ())
    }

    /// Replaces content history with one parentless snapshot and removes every
    /// other revision, visibility event, and attachment in the server inventory.
    /// Administrative authorization and transition proofs remain available for
    /// a clean client to authenticate the retained snapshot.
    pub async fn compact_history(&mut self) -> Result<Digest> {
        self.capability.require(Rights::CONTROLLER)?;
        if self.mutation_journal.is_none() {
            return Err(ClientError::LocalState(
                "history compaction requires a durable exact-request journal".into(),
            ));
        }
        let document = self.document()?;
        let snapshot = self
            .write_new_revision_once(
                Vec::new(),
                PayloadKind::Snapshot,
                document.to_canonical(),
                self.head.key_epoch,
                self.head.selection_lineage,
            )
            .await?;
        let cutover = EpochCutover {
            snapshot,
            history_floor: snapshot,
            previous_heads: self.head.heads.clone(),
            visibility_floor: None,
            visibility_snapshot: Vec::new(),
            parent_manifest: self.head_manifest()?,
            parent_generation: self.head.generation,
            new_epoch: self.head.key_epoch,
            prior_history: PriorHistoryPolicy::Quarantined,
        };
        let next = self.head.advance(|state| {
            state.heads = vec![snapshot];
            state.visibility_tip = None;
            state.cutover = Some(cutover);
        });
        self.commit(Operation::CompactHistory, next).await?;
        Ok(snapshot)
    }

    /// Deletes the Drop and every server-inventoried child from active service.
    ///
    /// A tombstone keeps the locator unusable until the original 180-day boundary
    /// (§17), so an old capability cannot recreate the Drop under a fresh
    /// lifetime. Nothing here reaches copies a reader already holds.
    pub async fn delete(&mut self) -> Result<()> {
        self.capability.require(Rights::DELETE)?;
        self.execute_destructive(Operation::Delete, Vec::new())
            .await
    }

    async fn execute_destructive(
        &mut self,
        operation: Operation,
        targets: Vec<Locator>,
    ) -> Result<()> {
        let journal = self.mutation_journal.as_ref().ok_or_else(|| {
            ClientError::LocalState("purge/delete requires a durable exact-request journal".into())
        })?;
        let manifest = self.head_manifest()?;
        let predecessor = checkpoint_for(&self.head, manifest, self.session.now());
        let prepared = self.session.prepare_destructive(
            operation,
            self.locator()?,
            targets,
            self.head.generation,
            manifest,
            self.head.absolute_max_expiry,
            &self.authority_seed()?.signing_key(),
            self.grant_id(),
        )?;
        let expected_receipt = prepared.expected_receipt();
        let pending = PendingDestructiveOperation {
            successor: None,
            operation_id: expected_receipt.manifest.operation_id,
            operation,
            scope: self.capability.scope,
            capability: self.capability.to_fragment(),
            predecessor,
            canonical_requests: prepared.canonical_requests(),
            expected_receipt,
            phase: DestructivePhase::Prepared,
        };
        // Verify the round trip before the first durable write or transmission.
        pending.prepared_requests()?;
        journal.prepare_destructive(&pending).await?;
        let receipt = self.session.submit_prepared_destructive(&prepared).await?;
        journal.terminal_destructive(&pending, &receipt).await
    }

    /// Replays a crash-surviving purge/delete request set byte for byte and
    /// clears it only after the exact terminal receipt is durably anchored.
    pub async fn reconcile_destructive(
        session: &Session,
        pending: &PendingDestructiveOperation,
        journal: Arc<dyn MutationJournal>,
    ) -> Result<()> {
        let requests = pending.prepared_requests()?;
        let prepared = PreparedDestructive::from_verified(requests, pending.expected_receipt);
        let receipt = session.submit_prepared_destructive(&prepared).await?;
        if pending.operation == Operation::CompactHistory {
            let capability = Capability::parse(&pending.capability)?;
            // Reconciliation reads and authenticates the successor; it does not
            // author new content, so no original attribution persona is needed.
            let opened = Box::pin(Drop::open_checked(
                session,
                capability,
                PersonaKeys::generate()?,
                Some(pending.predecessor.clone()),
            ))
            .await?;
            let observation = opened.authenticated_observation()?;
            observation.authenticates_checkpoint(
                pending.successor.as_ref().ok_or(ClientError::Tampered)?,
            )?;
            return journal
                .terminal_compaction(pending, &receipt, &observation)
                .await;
        }
        journal.terminal_destructive(pending, &receipt).await
    }

    /// Writes a new Head, refreshing on conflict so the caller sees a live error.
    #[expect(
        clippy::too_many_lines,
        reason = "one commit pipeline binds the semantic transition, authorization proof, and Head CAS"
    )]
    fn commit(
        &mut self,
        operation: Operation,
        mut next: HeadState,
    ) -> Pin<Box<dyn Future<Output = Result<Timestamp>> + '_>> {
        Box::pin(async move {
            if matches!(
                operation,
                Operation::HeadEdit
                    | Operation::HeadMerge
                    | Operation::HeadVisibility
                    | Operation::HeadRotate
                    | Operation::HeadRepair
                    | Operation::HeadHistoricalImport
                    | Operation::CompactHistory
            ) {
                let reference = self.write_transition(operation, &next).await?;
                next.transition = Some(reference);
            }
            let locator = self.locator()?;
            let change = match operation {
                Operation::HeadEdit | Operation::HeadMerge => HeadChange::Selection,
                Operation::HeadVisibility => HeadChange::Visibility,
                Operation::HeadExpiry => HeadChange::Expiry,
                Operation::HeadRotate => HeadChange::EpochCutover,
                Operation::HeadDelegate | Operation::HeadRevoke => HeadChange::Grants,
                Operation::HeadWitness => HeadChange::Witness,
                Operation::HeadRepair => HeadChange::Repair,
                Operation::HeadHistoricalImport | Operation::CompactHistory => {
                    HeadChange::HistoricalImport
                }
                _ => {
                    return Err(ClientError::Verification(
                        "operation is not a Head transition".into(),
                    ));
                }
            };
            let authorized_operation = match operation {
                Operation::HeadEdit => AuthorizedOperation::Edit,
                Operation::HeadMerge => AuthorizedOperation::Merge,
                Operation::HeadVisibility => AuthorizedOperation::Visibility,
                Operation::HeadExpiry => AuthorizedOperation::Expiry,
                Operation::HeadRotate => AuthorizedOperation::Rotate,
                Operation::HeadDelegate => AuthorizedOperation::Delegate,
                Operation::HeadRevoke => AuthorizedOperation::Revoke,
                Operation::HeadWitness => AuthorizedOperation::Witness,
                Operation::HeadRepair => AuthorizedOperation::Repair,
                Operation::HeadHistoricalImport => AuthorizedOperation::HistoricalImport,
                Operation::CompactHistory => AuthorizedOperation::CompactHistory,
                _ => {
                    return Err(ClientError::Verification(
                        "operation has no Head authorization proof".into(),
                    ));
                }
            };
            let predecessor = self
                .head_sealed
                .header
                .head_manifest
                .ok_or(ClientError::Tampered)?;
            let signer = self.authority_seed()?.signing_key();
            let authorized_at = self
                .session
                .now()
                .max(self.last_authorized_at.unwrap_or(Timestamp::EPOCH));
            let intent = AuthorizationIntent {
                version: self.head.version,
                scope: self.capability.scope,
                operation: authorized_operation,
                predecessor_manifest: predecessor.commitment(),
                predecessor_generation: self.head.generation,
                successor_generation: next.generation,
                predecessor_policy: self.head.authority_commitment(),
                successor_policy: next.authority_commitment(),
                required_right: authorized_operation.required_right().normalize(),
                authorizer: self.grant_id(),
                authorizer_key: signer.verifying_key(),
                authorized_at,
                previous: self.head.authorization,
                semantic_transition: if authorized_operation.is_semantic() {
                    next.transition
                } else {
                    None
                },
                predecessor_key_epoch: self.head.key_epoch,
                successor_key_epoch: next.key_epoch,
                predecessor_lineage: self.head.selection_lineage,
                successor_lineage: next.selection_lineage,
                predecessor_policy_epoch: self.head.policy_epoch,
                successor_policy_epoch: next.policy_epoch,
                predecessor_revocation_epoch: self.head.revocation_epoch,
                successor_revocation_epoch: next.revocation_epoch,
                nonce: fubix_proto::ids::RequestNonce::random()?,
            };
            let locator_key = self.locator_key()?;
            let authorization_ref =
                intent.reference(locator_key.authorization(intent.commitment()));
            next.authorization = Some(authorization_ref);
            next.validate()
                .map_err(|error| ClientError::Verification(error.to_string()))?;
            let sealed = fubix_proto::objects::reseal_head(
                locator,
                &locator_key,
                &self.head_sealed,
                &self.head,
                &next,
                change,
                &signer,
                self.grant_id(),
            )?;
            let successor = sealed.header.head_manifest.ok_or(ClientError::Tampered)?;
            let predecessor_authorities: Vec<_> =
                self.head.grants.iter().map(authority_from).collect();
            let successor_authorities: Vec<_> = next.grants.iter().map(authority_from).collect();
            let authorization = HeadAuthorization::sign(
                intent,
                predecessor,
                successor,
                predecessor_authorities,
                successor_authorities,
                self.pending_policy_evidence.clone(),
                &signer,
            );
            let grant_commitment = self
                .head
                .grant(self.grant_id())
                .ok_or(ClientError::Unauthorized)?
                .attribution_commitment();
            let authorization_sealed = fubix_proto::objects::seal_authorization(
                ObjectHeader::new(
                    self.head.version,
                    ObjectKind::HeadAuthorization,
                    next.key_epoch,
                    Discriminator::from_id(intent.nonce.to_bytes()),
                )
                .with_child_context(ChildContext {
                    anchor: locator,
                    scope: self.capability.scope,
                    head_manifest: predecessor.commitment(),
                    head_generation: self.head.generation,
                    grant_id: self.grant_id(),
                    grant_commitment,
                    semantic: None,
                }),
                authorization_ref.locator,
                &locator_key,
                &authorization,
            )?;
            self.session
                .create(
                    ObjectKind::HeadAuthorization,
                    authorization_ref.locator,
                    authorization_sealed,
                    Vec::new(),
                    Some((locator, self.head.generation, predecessor.commitment())),
                    &signer,
                    self.grant_id(),
                    self.head.expiry,
                )
                .await?;

            // The authority set is sent only when it actually changed. Sending it on
            // every write would make every ordinary edit require management
            // authority, since replacing the set is what `DELEGATE` gates — an
            // editor would be unable to edit.
            let authorities: Option<Vec<ServerAuthority>> = (next.grant_state_hash()
                != self.head.grant_state_hash())
            .then(|| next.grants.iter().map(authority_from).collect());
            let request_nonce = fubix_proto::ids::RequestNonce::random()?;
            let prepared = self.session.prepare_compare_and_swap_with_nonce(
                operation,
                locator,
                self.head.generation,
                Some(predecessor.commitment()),
                sealed,
                authorities,
                &signer,
                self.grant_id(),
                next.expiry,
                request_nonce,
            );
            let mutation = PendingMutation::new(
                request_nonce,
                operation_name(operation),
                &self.capability,
                Some(checkpoint_for(
                    &self.head,
                    predecessor.commitment(),
                    self.session.now(),
                )),
                checkpoint_for(&next, successor.commitment(), self.session.now()),
                next.expiry,
                prepared.canonical().to_vec(),
            );
            if operation == Operation::CompactHistory {
                let journal = self.mutation_journal.clone().ok_or_else(|| {
                    ClientError::LocalState("history compaction requires a durable journal".into())
                })?;
                let prepared = self.session.prepare_compaction(
                    prepared.request().clone(),
                    next.absolute_max_expiry,
                    &signer,
                    self.grant_id(),
                )?;
                let expected_receipt = prepared.expected_receipt();
                let pending = PendingDestructiveOperation {
                    operation_id: expected_receipt.manifest.operation_id,
                    operation,
                    scope: self.capability.scope,
                    capability: self.capability.to_fragment(),
                    predecessor: mutation.predecessor.ok_or(ClientError::Tampered)?,
                    successor: Some(mutation.successor.clone()),
                    canonical_requests: prepared.canonical_requests(),
                    expected_receipt,
                    phase: DestructivePhase::Prepared,
                };
                pending.prepared_requests()?;
                journal.prepare_destructive(&pending).await?;
                let receipt = self.session.submit_prepared_destructive(&prepared).await?;
                self.refresh().await?;
                let observation = self.authenticated_observation()?;
                observation.authenticates_checkpoint(&mutation.successor)?;
                journal
                    .terminal_compaction(&pending, &receipt, &observation)
                    .await?;
                return Ok(next.expiry);
            }
            if let Some(journal) = &self.mutation_journal {
                journal.prepare(&mutation).await?;
            }
            let accepted = self
                .session
                .submit_prepared_compare_and_swap(&prepared)
                .await;
            // The service controls both mutation and reply.  Even an ordinary,
            // well-formed rejection may be emitted after this CAS committed, so
            // no post-send outcome can erase the prepared recovery evidence.
            // Only authenticated successor/descendant reconciliation completes
            // the journal.
            let accepted = accepted?;
            if accepted.generation != next.generation
                || accepted.expiry != next.expiry
                || accepted.absolute_max_expiry != next.absolute_max_expiry
            {
                // The CAS may have linearized, so this is an ambiguous hostile
                // acknowledgement. Keep the prepared exact successor for the
                // same restart reconciliation as a lost response.
                return Err(ClientError::Tampered);
            }

            // Accepted is also a service-controlled hint: the server may emit it
            // without committing, or equivocate immediately afterward. Refresh
            // from the retained predecessor and prove the exact expected
            // successor in the authenticated authorization lineage before the
            // journal crosses its local durability boundary.
            self.refresh().await?;
            self.authenticates_checkpoint(&mutation.successor)?;
            if let Some(journal) = &self.mutation_journal {
                let observation = self.authenticated_observation()?;
                journal.accepted(&mutation, &observation).await?;
            }
            Ok(accepted.expiry)
        })
    }

    #[expect(
        clippy::too_many_lines,
        reason = "transition construction binds the complete public child and Head relation"
    )]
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
            Operation::HeadMerge
            | Operation::HeadRotate
            | Operation::HeadRepair
            | Operation::HeadHistoricalImport
            | Operation::CompactHistory => next.heads.first().copied(),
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
            Operation::HeadRepair => TransitionKind::Repair,
            Operation::HeadHistoricalImport => TransitionKind::HistoricalImport,
            Operation::CompactHistory => TransitionKind::CompactHistory,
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
            visibility_target: evidence.visibility_target,
            child_parent_manifest: evidence.parent_manifest,
            child_parent_generation: evidence.parent_generation,
            previous: self.head.transition,
            grant_id: evidence.grant_id,
            grant_commitment: evidence.grant_commitment,
            nonce: fubix_proto::ids::RequestNonce::random()?,
            selection_lineage: evidence.selection_lineage,
            repair_evidence: if kind == TransitionKind::Repair {
                self.pending_repair_evidence.clone()
            } else {
                None
            },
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
                evidence.key_epoch,
                Discriminator::from_id(transition.nonce.to_bytes()),
            )
            .with_child_context(ChildContext {
                anchor: self.locator()?,
                scope: self.capability.scope,
                head_manifest: predecessor_manifest,
                head_generation: self.head.generation,
                grant_id: transition.grant_id,
                grant_commitment: transition.grant_commitment,
                semantic: None,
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
    async fn load_history_inner(&mut self, verify_auth_chain: bool) -> Result<()> {
        if verify_auth_chain {
            self.verify_authorization_chain().await?;
        }
        let mut authenticated_grants = self.head.grants.clone();
        authenticated_grants.extend(self.historical_grants.iter().cloned());
        authenticated_grants
            .sort_unstable_by_key(|grant| (grant.grant_id, grant.attribution_commitment()));
        authenticated_grants.dedup_by(|left, right| {
            left.grant_id == right.grant_id
                && left.attribution_commitment() == right.attribution_commitment()
        });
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
            let revision =
                fubix_proto::objects::open_revision(&stored.payload, locator, &epoch_key)?;
            // The address was derived from the hash, so a mismatch means the
            // service served something other than what was asked for.
            if revision.hash() != hash {
                return Err(ClientError::Tampered);
            }
            if revision.body.version != self.head.version
                || revision.body.key_epoch != stored.payload.header.key_epoch
                || stored
                    .payload
                    .header
                    .child_context
                    .as_ref()
                    .is_none_or(|context| {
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
                    &authenticated_grants,
                )
                .map_err(|error| ClientError::Verification(error.to_string()))?;
            if !full_history
                && (revision.body.key_epoch != self.head.key_epoch
                    || revision.body.selection_lineage != self.head.selection_lineage)
            {
                return Err(ClientError::Tampered);
            }
            let at_floor = Some(hash) == history_floor;
            if at_floor {
                let floor = cutover.as_ref().ok_or(ClientError::Tampered)?;
                let parents_match = match floor.prior_history {
                    PriorHistoryPolicy::RootOnly => revision.body.parents == floor.previous_heads,
                    PriorHistoryPolicy::Quarantined => revision.body.parents.is_empty(),
                };
                if revision.body.payload_kind != PayloadKind::Snapshot
                    || revision.body.key_epoch != floor.new_epoch
                    || revision.body.selection_lineage != self.head.selection_lineage
                    || !parents_match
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
                    visibility_target: None,
                    parent_manifest: revision.body.parent_manifest,
                    parent_generation: revision.body.parent_generation,
                    grant_id: revision.body.grant_id,
                    grant_commitment: revision.body.grant_commitment,
                    key_epoch: revision.body.key_epoch,
                    selection_lineage: revision.body.selection_lineage,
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
            let event =
                fubix_proto::objects::open_visibility(&stored.payload, locator, &epoch_key)?;
            if event.hash() != hash {
                return Err(ClientError::Tampered);
            }
            if event.body.version != self.head.version
                || event.body.key_epoch != stored.payload.header.key_epoch
                || (!full_history
                    && (event.body.key_epoch != self.head.key_epoch
                        || event.body.selection_lineage != self.head.selection_lineage))
                || stored
                    .payload
                    .header
                    .child_context
                    .as_ref()
                    .is_none_or(|context| {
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
                    &authenticated_grants,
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
                    visibility_target: Some(event.body.target),
                    parent_manifest: event.body.parent_manifest,
                    parent_generation: event.body.parent_generation,
                    grant_id: event.body.grant_id,
                    grant_commitment: event.body.grant_commitment,
                    key_epoch: event.body.key_epoch,
                    selection_lineage: event.body.selection_lineage,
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

    #[expect(
        clippy::too_many_lines,
        reason = "chain verification checks every certificate, child, cutover, and repair boundary"
    )]
    async fn verify_transition_chain(&mut self, full_history: bool) -> Result<()> {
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
            if transition.repair_evidence.as_ref().is_some_and(|evidence| {
                evidence
                    .local_checkpoint
                    .iter()
                    .chain(evidence.trusted_device_checkpoints.iter())
                    .chain(evidence.witnessed_checkpoint.iter())
                    .any(|checkpoint| {
                        checkpoint.absolute_max_expiry != self.head.absolute_max_expiry
                            || self
                                .authorization_manifests
                                .get(&checkpoint.generation)
                                .is_none_or(|(manifest, policy)| {
                                    *manifest != checkpoint.manifest_digest
                                        || *policy != checkpoint.authority_commitment
                                })
                    })
            }) {
                return Err(ClientError::Verification(
                    "repair evidence contains a checkpoint outside the authenticated Head lineage"
                        .into(),
                ));
            }
            if first
                && (transition.next_heads != self.head.heads
                    || transition.next_visibility != self.head.visibility_tip
                    || transition.selection_lineage != self.head.selection_lineage
                    || transition.predecessor_generation >= self.head.generation)
            {
                return Err(ClientError::Tampered);
            }
            if first
                && matches!(
                    current_manifest.change,
                    HeadChange::Selection
                        | HeadChange::Visibility
                        | HeadChange::EpochCutover
                        | HeadChange::Repair
                        | HeadChange::HistoricalImport
                )
                && (current_manifest.previous != Some(transition.predecessor_manifest)
                    || current_manifest.generation
                        != transition.predecessor_generation.saturating_add(1))
            {
                return Err(ClientError::Tampered);
            }
            first = false;
            if chain.last().is_some_and(|newer: &HeadTransition| {
                let expected_newer_lineage =
                    if matches!(newer.kind, TransitionKind::Rotate | TransitionKind::Repair) {
                        transition.selection_lineage.saturating_add(1)
                    } else {
                        transition.selection_lineage
                    };
                newer.prior_heads != transition.next_heads
                    || newer.prior_visibility != transition.next_visibility
                    || newer.predecessor_generation <= transition.predecessor_generation
                    || newer.selection_lineage != expected_newer_lineage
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
                || evidence.visibility_target != transition.visibility_target
                || evidence.parent_manifest != transition.child_parent_manifest
                || evidence.parent_generation != transition.child_parent_generation
                || evidence.grant_id != transition.grant_id
                || evidence.grant_commitment != transition.grant_commitment
                || evidence.selection_lineage != transition.selection_lineage
            {
                return Err(ClientError::Tampered);
            }
            self.transition_locators.insert(cursor.locator);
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
            if matches!(
                transition.kind,
                TransitionKind::Repair
                    | TransitionKind::HistoricalImport
                    | TransitionKind::CompactHistory
            ) {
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

    /// Replays every operation-authorization proof back to the capability-pinned
    /// genesis authority.
    /// This is independent of the semantic child walk so a fabricated repair,
    /// revocation, expiry change, or policy transition cannot hide below a later
    /// legitimately signed edit.
    #[expect(
        clippy::too_many_lines,
        reason = "authorization-chain verification checks every proof, authority set, skew bound, and checkpoint"
    )]
    async fn authenticate_authorization_chain(
        &self,
        head: &HeadState,
        head_sealed: &SealedObject,
        checkpoints: &[Checkpoint],
    ) -> Result<AuthenticatedChain> {
        let mut successor = head_sealed
            .header
            .head_manifest
            .ok_or(ClientError::Tampered)?;
        let mut locators = BTreeSet::new();
        let mut manifests = BTreeMap::new();
        let mut expected_authorities: Vec<_> = head.grants.iter().map(authority_from).collect();
        let mut historical_authorities = expected_authorities.clone();
        let pins_root = |authorities: &[ServerAuthority]| {
            authorities
                .iter()
                .find(|authority| authority.grant_id == ROOT_GRANT_ID)
                .is_some_and(|root| root.public_key == self.capability.genesis_authority)
        };
        if !pins_root(&expected_authorities) {
            return Err(ClientError::Tampered);
        }
        manifests.insert(
            successor.generation,
            (successor.commitment(), successor.authority_commitment),
        );
        let locator_key = self.locator_key()?;
        let mut seen = BTreeSet::new();
        let skew = Duration::from_secs(CLOCK_SKEW_TOLERANCE_SECS);
        let future_ceiling = self.session.now().saturating_add(skew);
        let mut min_seen_time: Option<Timestamp> = None;
        let mut max_seen_time: Option<Timestamp> = None;
        while successor.generation != 1 {
            let reference = successor.authorization.ok_or(ClientError::Tampered)?;
            if !seen.insert(reference.commitment) || seen.len() > MAX_AUTHORIZATION_PROOFS as usize
            {
                return Err(ClientError::Tampered);
            }
            let stored = self
                .session
                .fetch(reference.locator)
                .await?
                .ok_or(ClientError::IncompleteHistory)?;
            let authorization = fubix_proto::objects::open_authorization(
                &stored.payload,
                reference.locator,
                &locator_key,
                reference,
                self.capability.scope,
            )?;
            if authorization.successor != successor
                || authorization.successor_authorities != expected_authorities
                || !pins_root(&authorization.predecessor_authorities)
                || !pins_root(&authorization.successor_authorities)
            {
                return Err(ClientError::Tampered);
            }
            let auth_time = authorization.intent.authorized_at;
            let step_ceiling = min_seen_time.map_or(future_ceiling, |seen_time| {
                seen_time.saturating_add(skew).min(future_ceiling)
            });
            if auth_time > step_ceiling {
                return Err(ClientError::Tampered);
            }
            min_seen_time = Some(min_seen_time.map_or(auth_time, |prev| prev.min(auth_time)));
            max_seen_time = Some(max_seen_time.map_or(auth_time, |prev| prev.max(auth_time)));
            locators.insert(reference.locator);
            historical_authorities.extend_from_slice(&authorization.predecessor_authorities);
            historical_authorities.extend_from_slice(&authorization.successor_authorities);
            expected_authorities.clone_from(&authorization.predecessor_authorities);
            successor = authorization.predecessor;
            if manifests
                .insert(
                    successor.generation,
                    (successor.commitment(), successor.authority_commitment),
                )
                .is_some()
            {
                return Err(ClientError::Tampered);
            }
        }
        if !self.pinned_genesis(&successor) {
            return Err(ClientError::Tampered);
        }
        for checkpoint in checkpoints {
            if !checkpoint_matches_authenticated_lineage(
                checkpoint,
                head.absolute_max_expiry,
                &manifests,
            ) {
                return Err(ClientError::Verification(format!(
                    "checkpoint generation {} is on a conflicting Head lineage",
                    checkpoint.generation
                )));
            }
        }
        let mut historical_grants: Vec<_> = historical_authorities
            .iter()
            .map(GrantRecord::from_server_authority)
            .collect();
        historical_grants
            .sort_unstable_by_key(|grant| (grant.grant_id, grant.attribution_commitment()));
        historical_grants.dedup_by(|left, right| {
            left.grant_id == right.grant_id
                && left.attribution_commitment() == right.attribution_commitment()
        });
        Ok(AuthenticatedChain {
            locators,
            manifests,
            historical_grants,
            latest_authorized_at: max_seen_time,
        })
    }

    async fn verify_authorization_chain(&mut self) -> Result<()> {
        let chain = self
            .authenticate_authorization_chain(&self.head, &self.head_sealed, &[])
            .await?;
        self.authorization_locators.extend(chain.locators);
        self.authorization_manifests = chain.manifests;
        self.historical_grants = chain.historical_grants;
        self.last_authorized_at = match (self.last_authorized_at, chain.latest_authorized_at) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        Ok(())
    }

    /// The capability, rather than the server-selected proof graph, supplies
    /// the authorization trust root for a clean client.
    fn pinned_genesis(&self, manifest: &fubix_proto::objects::HeadManifest) -> bool {
        manifest.change == HeadChange::Genesis
            && manifest.previous.is_none()
            && manifest.authorization.is_none()
            && manifest.authorizer == ROOT_GRANT_ID
            && manifest.authorizer_key == self.capability.genesis_authority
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

fn checkpoint_for(head: &HeadState, manifest: Digest, observed_at: Timestamp) -> Checkpoint {
    Checkpoint {
        generation: head.generation,
        manifest_digest: manifest,
        authority_commitment: head.authority_commitment(),
        absolute_max_expiry: head.absolute_max_expiry,
        observed_at,
        witness_tree_heads: head
            .witnesses
            .iter()
            .map(|receipt| receipt.tree_head)
            .collect(),
    }
}

const fn operation_name(operation: Operation) -> &'static str {
    match operation {
        Operation::HeadEdit => "head edit",
        Operation::HeadMerge => "head merge",
        Operation::HeadVisibility => "visibility change",
        Operation::HeadExpiry => "expiry change",
        Operation::HeadRotate => "key rotation",
        Operation::HeadDelegate => "grant install",
        Operation::HeadRevoke => "grant revocation",
        Operation::HeadWitness => "witness update",
        Operation::HeadRepair => "history repair",
        Operation::HeadHistoricalImport => "historical import",
        Operation::CompactHistory => "compact history",
        _ => "head mutation",
    }
}

/// The service-visible form of a Grant record.
fn authority_from(record: &GrantRecord) -> ServerAuthority {
    record.server_authority()
}

fn grant_record_descends_from(
    authorities: &[GrantRecord],
    candidate: &GrantRecord,
    ancestor: &GrantRecord,
) -> bool {
    let mut parent = candidate.parent;
    for _ in 0..authorities.len() {
        let Some(parent_hash) = parent else {
            return false;
        };
        if parent_hash == ancestor.grant_hash {
            return true;
        }
        let Some(record) = authorities
            .iter()
            .find(|record| record.grant_hash == parent_hash)
        else {
            return false;
        };
        parent = record.parent;
    }
    false
}

#[expect(
    clippy::too_many_arguments,
    reason = "a revision body has ten authenticated fields"
)]
fn build_revision(
    version: Version,
    parents: Vec<Digest>,
    key_epoch: u32,
    selection_lineage: u64,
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
        selection_lineage,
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
    let semantic = fubix_proto::objects::ChildSemantic::revision(
        revision.body.revision_id,
        &revision.body.parents,
        revision.body.key_epoch,
        revision.body.selection_lineage,
    )
    .map_err(|error| ClientError::Verification(error.to_string()))?;
    let sealed = fubix_proto::objects::seal_revision(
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
            semantic: Some(semantic),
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
        visibility_target: None,
        parent_manifest: revision.body.parent_manifest,
        parent_generation: revision.body.parent_generation,
        grant_id: revision.body.grant_id,
        grant_commitment: revision.body.grant_commitment,
        key_epoch: revision.body.key_epoch,
        selection_lineage: revision.body.selection_lineage,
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
        || !fubix_proto::objects::authorities_well_formed(&stored.authorities, head.attribution)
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
            if grant.offer.grantor_api_public_key != parent.public_key {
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

fn checkpoint_matches_authenticated_lineage(
    checkpoint: &Checkpoint,
    absolute_max_expiry: Timestamp,
    manifests: &BTreeMap<u64, (Digest, Digest)>,
) -> bool {
    checkpoint.absolute_max_expiry == absolute_max_expiry
        && manifests
            .get(&checkpoint.generation)
            .is_some_and(|(manifest, policy)| {
                *manifest == checkpoint.manifest_digest
                    && *policy == checkpoint.authority_commitment
            })
}

fn truncate_utf8(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}

fn conflict_file_name(base: &str, suffix: &str, attempt: usize) -> String {
    let tag = if attempt == 0 {
        format!(".conflict-{suffix}")
    } else {
        format!(".conflict-{suffix}-{}", attempt + 1)
    };
    let max_prefix = fubix_proto::objects::document::MAX_NAME_LEN.saturating_sub(tag.len());
    let prefix = truncate_utf8(base, max_prefix);
    format!("{prefix}{tag}")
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
                    let mut attempt = 0usize;
                    let name = loop {
                        let candidate = conflict_file_name(&file.name, &suffix, attempt);
                        if !merged.files.iter().any(|kept| kept.name == candidate) {
                            break candidate;
                        }
                        attempt = attempt.saturating_add(1);
                    };
                    merged.files.push(fubix_proto::objects::DocumentFile {
                        name,
                        kind: file.kind.clone(),
                        content: file.content.clone(),
                    });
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

    /// F8-02: witness logging of both branches cannot make a conflicting exact
    /// checkpoint an ancestor of a served higher-generation fork.
    #[test]
    fn higher_generation_and_dual_witnesses_do_not_override_exact_ancestry() {
        let expiry = Timestamp::from_secs(999);
        let checkpoint = Checkpoint {
            generation: 10,
            manifest_digest: Digest::from_bytes([10; 32]),
            authority_commitment: Digest::from_bytes([20; 32]),
            absolute_max_expiry: expiry,
            observed_at: Timestamp::from_secs(100),
            witness_tree_heads: Vec::new(),
        };
        let honest = BTreeMap::from([(
            10,
            (checkpoint.manifest_digest, checkpoint.authority_commitment),
        )]);
        let alternate_higher_fork = BTreeMap::from([
            (
                10,
                (Digest::from_bytes([11; 32]), Digest::from_bytes([21; 32])),
            ),
            (
                11,
                (Digest::from_bytes([12; 32]), Digest::from_bytes([22; 32])),
            ),
        ]);

        assert!(checkpoint_matches_authenticated_lineage(
            &checkpoint,
            expiry,
            &honest,
        ));
        assert!(!checkpoint_matches_authenticated_lineage(
            &checkpoint,
            expiry,
            &alternate_higher_fork,
        ));
    }
}
