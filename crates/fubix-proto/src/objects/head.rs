//! The encrypted, generation-controlled Head of a Drop (§13.3).
//!
//! The Head is the only mutable object in a Drop. It names the current revision
//! head or heads, the visibility chain tip, the Grant set, the content epoch, the
//! expiry, and — when a witness is configured — the last consistency checkpoint.
//!
//! # Why a Head, and why compare-and-swap
//!
//! §6.2.5 records the failure: a server that accepts a mutation capability and
//! replaces a blob has no way to reject a stale write, so two editors who both
//! loaded generation `g` both succeed and whichever arrives last silently
//! destroys the other's work. Every mutation here carries an
//! `expected_generation`, and the server accepts only a transition from exactly
//! that generation. A stale editor is *told* they are stale, refetches, and
//! either creates a branch or merges — [`HeadState::heads`] holds more than one
//! entry precisely so that concurrent work is representable rather than lost.
//!
//! # What the generation does not do
//!
//! §5.2.3 is explicit and worth repeating at the definition site: a generation
//! counter gives optimistic concurrency control, rejection of stale writes by an
//! *honest* server, and detection of gaps by a client that already holds a newer
//! checkpoint. It does **not** let a clean client with no prior state distinguish
//! the latest valid Head from an older valid Head. A malicious server can serve a
//! consistent older generation, or serve different generations to different
//! readers, and no amount of hashing inside the Head detects it. That requires a
//! local checkpoint, gossip, or an independent append-only witness — hence
//! [`WitnessCheckpoint`], and hence the honest wording in the security-state panel.

use crate::codec::{self, Decode, Encode, Reader, Writer};
use crate::crypto::{Digest, Signature, SigningKey, VerifyingKey, hash};
use crate::ids::{DropScope, GrantId, RequestNonce};
use crate::labels;
use crate::padding::Profile;
use crate::rights::Rights;
use crate::suite::Version;
use crate::time::{Lifetime, Timestamp};
use crate::witness::{
    MAX_PROOF_LEN, SignedTreeHead, leaf_hash, verify_consistency, verify_inclusion,
};

use super::HeadChange;
use super::authorization::AuthorizationRef;
use super::grant::{GrantRecord, MAX_GRANTS};
use super::revision::AttributionMode;
use super::transition::TransitionRef;

/// Largest number of concurrent heads the DAG may present before a merge is
/// required.
pub const MAX_HEADS: usize = 32;

/// Maximum number of independent witness receipts carried by one Head.
pub const MAX_WITNESSES: usize = 8;

/// Last content epoch accepted by the v10 format. Rotation cutovers compact a
/// current-state share to one key, so this is a malformed-state bound rather
/// than a capability-size limit.
pub const MAX_CONTENT_EPOCH: u32 = 65_535;

/// Maximum resolved visibility entries carried by one rotation cutover.
pub const MAX_VISIBILITY_SNAPSHOT: usize = 4096;

/// What a current-epoch-only holder is entitled to traverse before a cutover.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PriorHistoryPolicy {
    /// Only a holder of the full Drop root follows links before the floor.
    RootOnly = 1,
    /// A controller repair records the prior tips but deliberately gives the
    /// replacement snapshot no parent edge into the quarantined graph.
    Quarantined = 2,
}

impl Encode for PriorHistoryPolicy {
    fn encode(&self, writer: &mut Writer) {
        writer.uint(*self as u64);
    }
}

impl Decode for PriorHistoryPolicy {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        match reader.uint()? {
            1 => Ok(Self::RootOnly),
            2 => Ok(Self::Quarantined),
            _ => Err(codec::CodecError::Invalid("unknown prior-history policy")),
        }
    }
}

/// One resolved visibility entry authenticated by an epoch cutover.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VisibilityMark {
    /// Revision affected by the current visibility state.
    pub target: Digest,
    /// Audience for which that revision is hidden.
    pub audience: super::visibility::Audience,
}

impl Encode for VisibilityMark {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(2);
        self.target.encode(map.key(1));
        self.audience.encode(map.key(2));
        map.finish();
    }
}

impl Decode for VisibilityMark {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let target = Digest::decode(map.key(1)?)?;
        let audience = super::visibility::Audience::decode(map.key(2)?)?;
        map.end()?;
        Ok(Self { target, audience })
    }
}

/// Authenticated full-state bridge installed atomically with an epoch rotation.
/// The new snapshot remains linked to the old DAG for root holders, while a
/// current-epoch-only holder stops at the explicit floors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochCutover {
    /// Newly selected full snapshot, encrypted under `new_epoch`.
    pub snapshot: Digest,
    /// Revision at which scoped traversal must stop; equal to `snapshot` in v10.
    pub history_floor: Digest,
    /// Exact tips merged by the full snapshot.
    pub previous_heads: Vec<Digest>,
    /// Visibility event immediately before rotation.
    pub visibility_floor: Option<Digest>,
    /// Resolved visibility state at `visibility_floor`, sorted by target.
    pub visibility_snapshot: Vec<VisibilityMark>,
    /// Signed Head manifest that authorized the snapshot child.
    pub parent_manifest: Digest,
    /// Generation of that parent Head.
    pub parent_generation: u64,
    /// Epoch that encrypts the full snapshot.
    pub new_epoch: u32,
    /// Explicit policy for links before either floor.
    pub prior_history: PriorHistoryPolicy,
}

impl EpochCutover {
    fn validate(&self) -> bool {
        self.snapshot != Digest::default()
            && self.snapshot == self.history_floor
            && !self.previous_heads.is_empty()
            && self.previous_heads.len() <= MAX_HEADS
            && self.previous_heads.windows(2).all(|pair| pair[0] < pair[1])
            && self.visibility_snapshot.len() <= MAX_VISIBILITY_SNAPSHOT
            && self
                .visibility_snapshot
                .windows(2)
                .all(|pair| pair[0].target < pair[1].target)
            && self.parent_manifest != Digest::default()
            && self.parent_generation > 0
            && self.new_epoch <= MAX_CONTENT_EPOCH
            && match self.prior_history {
                PriorHistoryPolicy::RootOnly => self.new_epoch > 0,
                PriorHistoryPolicy::Quarantined => {
                    self.visibility_floor.is_none() && self.visibility_snapshot.is_empty()
                }
            }
    }
}

impl Encode for EpochCutover {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(9);
        self.snapshot.encode(map.key(1));
        self.history_floor.encode(map.key(2));
        let mut heads = map.key(3).array(self.previous_heads.len());
        for head in &self.previous_heads {
            head.encode(heads.item());
        }
        heads.finish();
        match self.visibility_floor {
            None => map.key(4).null(),
            Some(floor) => floor.encode(map.key(4)),
        }
        let mut visibility = map.key(5).array(self.visibility_snapshot.len());
        for mark in &self.visibility_snapshot {
            mark.encode(visibility.item());
        }
        visibility.finish();
        self.parent_manifest.encode(map.key(6));
        map.key(7).uint(self.parent_generation);
        map.key(8).uint(u64::from(self.new_epoch));
        self.prior_history.encode(map.key(9));
        map.finish();
    }
}

impl Decode for EpochCutover {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let snapshot = Digest::decode(map.key(1)?)?;
        let history_floor = Digest::decode(map.key(2)?)?;
        let previous_heads = map.key(3)?.array(MAX_HEADS)?.collect(Digest::decode)?;
        let visibility_floor = map.key(4)?.option(Digest::decode)?;
        let visibility_snapshot = map
            .key(5)?
            .array(MAX_VISIBILITY_SNAPSHOT)?
            .collect(VisibilityMark::decode)?;
        let parent_manifest = Digest::decode(map.key(6)?)?;
        let parent_generation = map.key(7)?.uint()?;
        let new_epoch = map.key(8)?.u32()?;
        let prior_history = PriorHistoryPolicy::decode(map.key(9)?)?;
        map.end()?;
        let value = Self {
            snapshot,
            history_floor,
            previous_heads,
            visibility_floor,
            visibility_snapshot,
            parent_manifest,
            parent_generation,
            new_epoch,
            prior_history,
        };
        if !value.validate() {
            return Err(codec::CodecError::Invalid("invalid epoch cutover"));
        }
        Ok(value)
    }
}

/// Signed, canonical commitment to one complete Head generation.
///
/// A generation is one aggregate state, never a bag of independently valid
/// cells. The manifest binds its Drop scope, predecessor, transition kind,
/// complete set of exact inner-ciphertext commitments, epoch and lifetime, and
/// the live Grant that authorized it. The server recomputes all commitments and
/// verifies the signature before accepting the transition; readers additionally
/// verify per-cell AEAD bindings to [`Self::commitment`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeadManifest {
    /// Protocol version and suite covered by the signature.
    pub version: Version,
    /// Opaque Drop scope; prevents cross-Drop transplant even under key reuse.
    pub scope: DropScope,
    /// Clear immutable attribution policy, needed to validate Grant evidence.
    pub attribution: AttributionMode,
    /// Aggregate generation.
    pub generation: u64,
    /// Digest of the complete predecessor manifest, absent only at genesis.
    pub previous: Option<Digest>,
    /// Unique transition nonce, independent of the API request nonce.
    pub transition_nonce: RequestNonce,
    /// The only semantic cell this transition is permitted to replace.
    pub change: HeadChange,
    /// Commitment to the authenticated generation cell.
    pub generation_cell: Digest,
    /// Commitment to immutable Head policy and maximum lifetime.
    pub immutable: Digest,
    /// Commitment to the selected revision-tip set.
    pub revision_selection: Digest,
    /// Commitment to the visibility-log tip.
    pub visibility: Digest,
    /// Commitment to the content-epoch cell.
    pub epoch: Digest,
    /// Commitment to the effective-expiry cell.
    pub expiry: Digest,
    /// Commitment to the complete Grant state.
    pub grants: Digest,
    /// Commitment to the optional witness receipt.
    pub witness: Digest,
    /// Tip of the immutable semantic-transition certificate chain.
    pub transition: Option<TransitionRef>,
    /// Tip of the proof-carrying authorization chain for every Head mutation.
    pub authorization: Option<AuthorizationRef>,
    /// Canonical commitment shared by the signed manifest and server ACL.
    pub authority_commitment: Digest,
    /// Manifest most recently submitted to every receipt in the witness cell.
    ///
    /// This is carried forward unchanged by ordinary transitions. A witness
    /// transition sets it to that transition's exact predecessor manifest,
    /// avoiding a self-referential receipt while preserving an authenticated
    /// ancestry anchor in every later manifest.
    pub witness_anchor: Option<Digest>,
    /// Clear epoch, cross-checked with both the header and decrypted state.
    pub key_epoch: u32,
    /// Monotonic selection lineage. Rotation and repair each advance it.
    pub selection_lineage: u64,
    /// Monotonic policy epoch. Every Grant-set mutation advances it.
    pub policy_epoch: u64,
    /// Monotonic revocation epoch. Every revocation advances it.
    pub revocation_epoch: u64,
    /// Server-enforced effective expiry.
    pub effective_expiry: Timestamp,
    /// Immutable lifetime boundary inherited by all child objects.
    pub absolute_max_expiry: Timestamp,
    /// Grant whose live authority authorized this exact transition.
    pub authorizer: GrantId,
    /// Authorization key, required to match the server's live Grant record.
    pub authorizer_key: VerifyingKey,
    /// Signature over every preceding field.
    pub signature: Signature,
}

impl HeadManifest {
    fn encode_unsigned(&self, writer: &mut Writer) {
        let mut map = writer.map(26);
        self.version.encode(map.key(1));
        self.scope.encode(map.key(2));
        map.key(3).uint(self.generation);
        match self.previous {
            None => map.key(4).null(),
            Some(previous) => previous.encode(map.key(4)),
        }
        self.transition_nonce.encode(map.key(5));
        map.key(6).uint(self.change.code());
        self.generation_cell.encode(map.key(7));
        self.immutable.encode(map.key(8));
        self.revision_selection.encode(map.key(9));
        self.visibility.encode(map.key(10));
        self.epoch.encode(map.key(11));
        self.expiry.encode(map.key(12));
        self.grants.encode(map.key(13));
        self.witness.encode(map.key(14));
        match self.witness_anchor {
            None => map.key(15).null(),
            Some(anchor) => anchor.encode(map.key(15)),
        }
        map.key(16).uint(u64::from(self.key_epoch));
        self.effective_expiry.encode(map.key(17));
        self.absolute_max_expiry.encode(map.key(18));
        {
            let mut authorizer = map.key(19).map(2);
            self.authorizer.encode(authorizer.key(1));
            self.authorizer_key.encode(authorizer.key(2));
            authorizer.finish();
        }
        match self.transition {
            None => map.key(20).null(),
            Some(reference) => reference.encode(map.key(20)),
        }
        map.key(21).uint(u64::from(self.attribution.code()));
        self.authority_commitment.encode(map.key(22));
        map.key(23).uint(self.selection_lineage);
        match self.authorization {
            None => map.key(24).null(),
            Some(reference) => reference.encode(map.key(24)),
        }
        map.key(25).uint(self.policy_epoch);
        map.key(26).uint(self.revocation_epoch);
        map.finish();
    }

    fn unsigned_bytes(&self) -> Vec<u8> {
        let mut writer = Writer::with_capacity(640);
        self.encode_unsigned(&mut writer);
        writer.into_vec()
    }

    /// Signs a fully populated manifest.
    #[must_use]
    pub fn sign(mut self, signer: &SigningKey) -> Self {
        self.authorizer_key = signer.verifying_key();
        self.signature = signer.sign(labels::HEAD_MANIFEST_SIGNATURE, &self.unsigned_bytes());
        self
    }

    /// Verifies the manifest's self-contained authorization signature.
    pub fn verify(&self) -> bool {
        self.generation > 0
            && self.authority_commitment != Digest::default()
            && self.revocation_epoch <= self.policy_epoch
            && self.effective_expiry <= self.absolute_max_expiry
            && ((self.change == HeadChange::Genesis
                && self.previous.is_none()
                && self.witness_anchor.is_none()
                && self.authorization.is_none()
                && self.policy_epoch == 0
                && self.revocation_epoch == 0
                && self.generation == 1)
                || (self.change != HeadChange::Genesis
                    && self.previous.is_some()
                    && self.authorization.is_some()
                    && self.generation > 1))
            && self
                .authorizer_key
                .verify(
                    labels::HEAD_MANIFEST_SIGNATURE,
                    &self.unsigned_bytes(),
                    &self.signature,
                )
                .is_ok()
    }

    /// Digest used for predecessor CAS, cell binding, checkpoints, and witnesses.
    pub fn commitment(&self) -> Digest {
        hash::tagged(labels::HEAD_MANIFEST_HASH, &[&self.to_canonical()])
    }
}

impl Encode for HeadManifest {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(2);
        let mut unsigned = Writer::with_capacity(640);
        self.encode_unsigned(&mut unsigned);
        map.key(1).bytes(&unsigned.into_vec());
        self.signature.encode(map.key(2));
        map.finish();
    }
}

impl Decode for HeadManifest {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let unsigned_bytes = map.key(1)?.bytes_max(2048)?;
        let signature = Signature::decode(map.key(2)?)?;
        map.end()?;
        let mut unsigned = Reader::new(unsigned_bytes);
        let mut fields = unsigned.map()?;
        let version = Version::decode(fields.key(1)?)?;
        let scope = DropScope::decode(fields.key(2)?)?;
        let generation = fields.key(3)?.uint()?;
        let previous = fields.key(4)?.option(Digest::decode)?;
        let transition_nonce = RequestNonce::decode(fields.key(5)?)?;
        let change = HeadChange::from_code(fields.key(6)?.uint()?)
            .ok_or(codec::CodecError::Invalid("unknown Head transition kind"))?;
        let generation_cell = Digest::decode(fields.key(7)?)?;
        let immutable = Digest::decode(fields.key(8)?)?;
        let revision_selection = Digest::decode(fields.key(9)?)?;
        let visibility = Digest::decode(fields.key(10)?)?;
        let epoch = Digest::decode(fields.key(11)?)?;
        let expiry = Digest::decode(fields.key(12)?)?;
        let grants = Digest::decode(fields.key(13)?)?;
        let witness = Digest::decode(fields.key(14)?)?;
        let witness_anchor = fields.key(15)?.option(Digest::decode)?;
        let key_epoch = fields.key(16)?.u32()?;
        let effective_expiry = Timestamp::decode(fields.key(17)?)?;
        let absolute_max_expiry = Timestamp::decode(fields.key(18)?)?;
        let (authorizer, authorizer_key) = {
            let mut auth = fields.key(19)?.map()?;
            let id = GrantId::decode(auth.key(1)?)?;
            let key = VerifyingKey::decode(auth.key(2)?)?;
            auth.end()?;
            (id, key)
        };
        let transition = fields.key(20)?.option(TransitionRef::decode)?;
        let attribution = AttributionMode::from_code(fields.key(21)?.u16()?)
            .ok_or(codec::CodecError::Invalid("unknown Head attribution mode"))?;
        let authority_commitment = Digest::decode(fields.key(22)?)?;
        let selection_lineage = fields.key(23)?.uint()?;
        let authorization = fields.key(24)?.option(AuthorizationRef::decode)?;
        let policy_epoch = fields.key(25)?.uint()?;
        let revocation_epoch = fields.key(26)?.uint()?;
        fields.end()?;
        unsigned.finish()?;
        let manifest = Self {
            version,
            scope,
            attribution,
            generation,
            previous,
            transition_nonce,
            change,
            generation_cell,
            immutable,
            revision_selection,
            visibility,
            epoch,
            expiry,
            grants,
            witness,
            transition,
            authorization,
            authority_commitment,
            witness_anchor,
            key_epoch,
            selection_lineage,
            policy_epoch,
            revocation_epoch,
            effective_expiry,
            absolute_max_expiry,
            authorizer,
            authorizer_key,
            signature,
        };
        if !manifest.verify() {
            return Err(codec::CodecError::Invalid(
                "invalid Head manifest signature or shape",
            ));
        }
        Ok(manifest)
    }
}

/// A signed commitment from an independent consistency witness (§13.3, RFC 9162).
///
/// The witness observes a hash of the Head and appends it to a public
/// append-only log. It does not learn the Drop's content, its locator, or its
/// reader set — only an opaque commitment. What it provides is the ability to
/// detect a server that rolls a Drop back, or shows two readers different
/// histories, by comparing what the witness attested with what the server served.
///
/// §24.10 records the tradeoff honestly: a witness creates durable public
/// commitments and timestamps, which is exactly what a deniable-mode user does
/// not want. It is therefore optional and per-Drop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessCheckpoint {
    /// Generation of the exact signed manifest represented by this receipt.
    pub manifest_generation: u64,
    /// Commitment to the exact signed aggregate Head manifest.
    pub manifest_digest: Digest,
    /// Leaf position in the append-only witness log.
    pub leaf_index: u64,
    /// Witness-signed tree head against which inclusion is proven.
    pub tree_head: SignedTreeHead,
    /// Merkle inclusion path for this Head commitment.
    pub inclusion_proof: Vec<Digest>,
    /// Consistency path from the caller's previously pinned tree head.
    pub consistency_proof: Vec<Digest>,
}

impl WitnessCheckpoint {
    /// Verifies the pinned signer and inclusion of the exact manifest.
    pub fn verifies_target(
        &self,
        manifest_generation: u64,
        manifest_digest: Digest,
        pinned_witness: VerifyingKey,
    ) -> bool {
        self.tree_head.witness == pinned_witness
            && self.tree_head.verify()
            && self.manifest_generation == manifest_generation
            && self.manifest_digest == manifest_digest
            && verify_inclusion(
                leaf_hash(&Self::leaf_bytes(
                    self.manifest_generation,
                    self.manifest_digest,
                )),
                self.leaf_index,
                self.tree_head.tree_size,
                &self.inclusion_proof,
                self.tree_head.root,
            )
    }

    /// Canonical witness-log leaf for one Head observation.
    pub fn leaf_bytes(manifest_generation: u64, manifest_digest: Digest) -> Vec<u8> {
        let mut writer = Writer::with_capacity(48);
        let mut map = writer.map(2);
        map.key(1).uint(manifest_generation);
        manifest_digest.encode(map.key(2));
        map.finish();
        writer.into_vec()
    }

    /// Verifies key pinning, the signed tree head, this Head's inclusion, and
    /// append-only consistency with a prior trusted tree head when supplied.
    pub fn verify_for(
        &self,
        manifest_generation: u64,
        manifest_digest: Digest,
        pinned_witness: VerifyingKey,
        prior: Option<&SignedTreeHead>,
    ) -> bool {
        if !self.verifies_target(manifest_generation, manifest_digest, pinned_witness) {
            return false;
        }
        match prior {
            None => self.consistency_proof.is_empty(),
            Some(previous) => {
                previous.witness == pinned_witness
                    && previous.verify()
                    && verify_consistency(
                        previous.tree_size,
                        previous.root,
                        self.tree_head.tree_size,
                        self.tree_head.root,
                        &self.consistency_proof,
                    )
            }
        }
    }
}

impl Encode for WitnessCheckpoint {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(6);
        map.key(1).uint(self.manifest_generation);
        self.manifest_digest.encode(map.key(2));
        map.key(3).uint(self.leaf_index);
        self.tree_head.encode(map.key(4));
        let mut inclusion = map.key(5).array(self.inclusion_proof.len());
        for node in &self.inclusion_proof {
            node.encode(inclusion.item());
        }
        inclusion.finish();
        let mut consistency = map.key(6).array(self.consistency_proof.len());
        for node in &self.consistency_proof {
            node.encode(consistency.item());
        }
        consistency.finish();
        map.finish();
    }
}

impl Decode for WitnessCheckpoint {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let manifest_generation = map.key(1)?.uint()?;
        let manifest_digest = Digest::decode(map.key(2)?)?;
        let leaf_index = map.key(3)?.uint()?;
        let tree_head = SignedTreeHead::decode(map.key(4)?)?;
        let inclusion_proof = map.key(5)?.array(MAX_PROOF_LEN)?.collect(Digest::decode)?;
        let consistency_proof = map.key(6)?.array(MAX_PROOF_LEN)?.collect(Digest::decode)?;
        map.end()?;
        Ok(Self {
            manifest_generation,
            manifest_digest,
            leaf_index,
            tree_head,
            inclusion_proof,
            consistency_proof,
        })
    }
}

/// The current state of a Drop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadState {
    /// Protocol version and algorithm suite.
    pub version: Version,
    /// Monotonic generation, incremented by exactly one on every accepted write.
    pub generation: u64,
    /// Hashes of the current revision heads, in canonical order. More than one
    /// means concurrent branches await a merge.
    pub heads: Vec<Digest>,
    /// Hash of the latest visibility event, or `None` if none has been appended.
    pub visibility_tip: Option<Digest>,
    /// Tip of the immutable semantic-transition certificate chain.
    pub transition: Option<TransitionRef>,
    /// Tip of the immutable operation-authorization proof chain.
    pub authorization: Option<AuthorizationRef>,
    /// The current content epoch. Rotation increments it.
    pub key_epoch: u32,
    /// Current selection lineage. Rotation and repair increment it, invalidating
    /// every older child permit even when the content epoch is unchanged.
    pub selection_lineage: u64,
    /// Current Grant-policy epoch; delegate and revoke increment it.
    pub policy_epoch: u64,
    /// Current revocation epoch; revoke increments it.
    pub revocation_epoch: u64,
    /// Latest authenticated full-state bridge, absent only before first rotation.
    pub cutover: Option<EpochCutover>,
    /// The attribution mode this Drop operates in.
    pub attribution: AttributionMode,
    /// The padding profile in force.
    pub padding: Profile,
    /// The current expiry, always at or before [`HeadState::absolute_max_expiry`].
    pub expiry: Timestamp,
    /// The immutable creation boundary, recorded so a client can detect a server
    /// that reports a different one.
    pub absolute_max_expiry: Timestamp,
    /// Every Grant issued against this Drop, in canonical order by identifier.
    pub grants: Vec<GrantRecord>,
    /// Independently signed receipts for the last witnessed aggregate manifest.
    pub witnesses: Vec<WitnessCheckpoint>,
    /// Exact signed aggregate manifest proven by every current receipt.
    pub witness_anchor: Option<Digest>,
}

impl HeadState {
    /// Builds the initial Head of a new Drop.
    pub fn initial(
        version: Version,
        lifetime: Lifetime,
        expiry: Timestamp,
        attribution: AttributionMode,
        padding: Profile,
        root_grant: GrantRecord,
    ) -> Self {
        Self {
            version,
            generation: 1,
            heads: Vec::new(),
            visibility_tip: None,
            transition: None,
            authorization: None,
            key_epoch: 0,
            selection_lineage: 0,
            policy_epoch: 0,
            revocation_epoch: 0,
            cutover: None,
            attribution,
            padding,
            expiry: expiry.min(lifetime.absolute_max_expiry()),
            absolute_max_expiry: lifetime.absolute_max_expiry(),
            grants: vec![root_grant],
            witnesses: Vec::new(),
            witness_anchor: None,
        }
    }

    /// The `grant_state_hash` of §13.3.
    ///
    /// Computed rather than stored: a hash of a sibling field held inside the same
    /// object is self-referential, and storing it would create a state where the
    /// field and the thing it commits to can disagree. The value is used exactly
    /// where the specification uses it — in the signed request context — so it is
    /// authenticated by the server on every transition.
    pub fn grant_state_hash(&self) -> Digest {
        let mut writer = Writer::with_capacity(256);
        let mut list = writer.array(self.grants.len());
        for grant in &self.grants {
            grant.encode(list.item());
        }
        list.finish();
        hash::tagged(labels::GRANT_STATE, &[&writer.into_vec()])
    }

    /// One canonical digest for both this state and the service ACL.
    pub fn authority_commitment(&self) -> Digest {
        let authorities: Vec<_> = self
            .grants
            .iter()
            .map(GrantRecord::server_authority)
            .collect();
        crate::wire::canonical_authority_set_hash(&authorities)
    }

    /// A complete commitment for a trusted local rollback checkpoint.
    ///
    /// Generation alone cannot detect a same-generation split view. This digest
    /// covers every canonical Head field, including revision selection, grants,
    /// expiry, content epoch, and any witness receipt.
    pub fn checkpoint_digest(&self) -> Digest {
        hash::tagged(labels::HEAD_CHECKPOINT, &[&self.to_canonical()])
    }

    /// Whether the Drop currently has concurrent branches.
    pub fn is_forked(&self) -> bool {
        self.heads.len() > 1
    }

    /// Looks up a Grant record by identifier.
    pub fn grant(&self, grant_id: GrantId) -> Option<&GrantRecord> {
        self.grants
            .iter()
            .find(|record| record.grant_id == grant_id)
    }

    /// Whether `grant_id` may perform `required` at `now`.
    pub fn authorises(&self, grant_id: GrantId, required: Rights, now: Timestamp) -> bool {
        self.grant(grant_id)
            .is_some_and(|record| record.authorises(required, now))
    }

    /// Produces the next generation of this Head, applying `mutate`.
    ///
    /// Every mutation path goes through here, so the generation cannot be
    /// forgotten — which is precisely the bug §6.2.6 found, where a hide rewrote
    /// the ciphertext without advancing the counter that the associated data
    /// depended on.
    #[must_use]
    pub fn advance(&self, mutate: impl FnOnce(&mut Self)) -> Self {
        let mut next = self.clone();
        next.generation = next.generation.saturating_add(1);
        mutate(&mut next);
        next.normalize();
        next
    }

    /// Restores canonical ordering after a mutation.
    fn normalize(&mut self) {
        self.heads.sort_unstable();
        self.heads.dedup();
        if let Some(cutover) = &mut self.cutover {
            cutover.previous_heads.sort_unstable();
            cutover.previous_heads.dedup();
            cutover
                .visibility_snapshot
                .sort_unstable_by_key(|mark| mark.target);
            cutover.visibility_snapshot.dedup_by_key(|mark| mark.target);
        }
        self.grants.sort_unstable_by_key(|record| record.grant_id);
        self.grants.dedup_by_key(|record| record.grant_id);
        self.witnesses
            .sort_unstable_by_key(|checkpoint| checkpoint.tree_head.witness.to_bytes());
        self.witnesses
            .dedup_by_key(|checkpoint| checkpoint.tree_head.witness.to_bytes());
        self.expiry = self.expiry.min(self.absolute_max_expiry);
    }

    /// Checks the invariants that must hold for any Head this build accepts.
    pub fn validate(&self) -> Result<(), HeadError> {
        if self.generation == 0 {
            return Err(HeadError::ZeroGeneration);
        }
        if self.heads.len() > MAX_HEADS {
            return Err(HeadError::TooManyHeads);
        }
        if self.key_epoch > MAX_CONTENT_EPOCH {
            return Err(HeadError::EpochLimit);
        }
        if self.revocation_epoch > self.policy_epoch || self.policy_epoch >= self.generation {
            return Err(HeadError::InvalidPolicyEpoch);
        }
        if self.grants.len() > MAX_GRANTS {
            return Err(HeadError::TooManyGrants);
        }
        if self.witnesses.len() > MAX_WITNESSES {
            return Err(HeadError::TooManyWitnesses);
        }
        if self.heads.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(HeadError::UnorderedHeads);
        }
        let cutover_valid = match (&self.cutover, self.key_epoch) {
            (None, 0) => true,
            (Some(cutover), epoch) => {
                cutover.validate()
                    && cutover.new_epoch == epoch
                    && cutover.parent_generation.saturating_add(1) <= self.generation
            }
            (None, _) => false,
        };
        if !cutover_valid {
            return Err(HeadError::InvalidCutover);
        }
        if self
            .grants
            .windows(2)
            .any(|pair| pair[0].grant_id >= pair[1].grant_id)
        {
            return Err(HeadError::UnorderedGrants);
        }
        // `R-LIFE-01`: the current expiry can never exceed the creation boundary.
        if self.expiry > self.absolute_max_expiry {
            return Err(HeadError::ExpiryBeyondMaximum);
        }
        // §17: a Grant may never outlive the Drop it grants access to.
        //
        // The bound is the *immutable* maximum, not the current expiry, and the
        // distinction is load-bearing. The current expiry moves within the
        // boundary in both directions; binding a Grant to it would mean that
        // shortening a Drop permanently shortened every Grant on it, including
        // the creator's own, so extending the Drop again would leave its owner
        // locked out of a Drop that still exists. Nothing is lost by using the
        // boundary: past the current expiry the object is unavailable, so no
        // Grant on it can be exercised whatever its own window says.
        if self
            .grants
            .iter()
            .any(|grant| grant.valid_until > self.absolute_max_expiry)
        {
            return Err(HeadError::GrantOutlivesDrop);
        }
        let witness_shape_valid = match self.witness_anchor {
            None => self.witnesses.is_empty(),
            Some(anchor) => {
                !self.witnesses.is_empty()
                    && self
                        .witnesses
                        .iter()
                        .all(|checkpoint| checkpoint.manifest_generation < self.generation)
                    && self
                        .witnesses
                        .windows(2)
                        .all(|pair| pair[0].manifest_generation == pair[1].manifest_generation)
                    && self.witnesses.windows(2).all(|pair| {
                        pair[0].tree_head.witness.to_bytes() < pair[1].tree_head.witness.to_bytes()
                    })
                    && self.witnesses.iter().all(|checkpoint| {
                        checkpoint.verifies_target(
                            checkpoint.manifest_generation,
                            anchor,
                            checkpoint.tree_head.witness,
                        )
                    })
            }
        };
        if !witness_shape_valid {
            return Err(HeadError::InvalidWitness);
        }
        Ok(())
    }
}

/// A Head violates an invariant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HeadError {
    /// Generation zero is reserved for "no object".
    #[error("head generation must be at least one")]
    ZeroGeneration,
    /// More concurrent heads than [`MAX_HEADS`].
    #[error("a Drop may present at most {MAX_HEADS} concurrent heads")]
    TooManyHeads,
    /// Heads are not a canonically ordered set.
    #[error("head hashes must be a strictly ascending set")]
    UnorderedHeads,
    /// More Grants than [`MAX_GRANTS`].
    #[error("a Drop may record at most {MAX_GRANTS} grants")]
    TooManyGrants,
    /// More independent witness receipts than the bounded Head format permits.
    #[error("a Drop may carry at most {MAX_WITNESSES} witness receipts")]
    TooManyWitnesses,
    /// Grants are not a canonically ordered set.
    #[error("grant records must be a strictly ascending set")]
    UnorderedGrants,
    /// The expiry exceeds the immutable creation boundary.
    #[error("expiry exceeds the immutable maximum established at creation")]
    ExpiryBeyondMaximum,
    /// A Grant outlives the Drop.
    #[error("a grant may not outlive the Drop it grants access to")]
    GrantOutlivesDrop,
    /// The embedded witness receipt is not bound to this exact Head.
    #[error("witness receipt does not prove inclusion of this Head")]
    InvalidWitness,
    /// The content epoch exceeds the explicit v10 state bound.
    #[error("content epoch exceeds the protocol limit")]
    EpochLimit,
    /// Rotation state does not form an authenticated full-snapshot cutover.
    #[error("epoch cutover is missing or inconsistent")]
    InvalidCutover,
    /// Grant-policy/revocation epochs are not monotonic-compatible with the Head.
    #[error("policy and revocation epochs are inconsistent")]
    InvalidPolicyEpoch,
}

impl Encode for HeadState {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(17);
        self.version.encode(map.key(1));
        map.key(2).uint(self.generation);
        {
            let mut list = map.key(3).array(self.heads.len());
            for head in &self.heads {
                head.encode(list.item());
            }
            list.finish();
        }
        match &self.visibility_tip {
            None => map.key(4).null(),
            Some(tip) => tip.encode(map.key(4)),
        }
        map.key(5).uint(u64::from(self.key_epoch));
        map.key(6).uint(u64::from(self.attribution.code()));
        self.padding.encode(map.key(7));
        {
            let mut inner = map.key(8).map(2);
            self.expiry.encode(inner.key(1));
            self.absolute_max_expiry.encode(inner.key(2));
            inner.finish();
        }
        {
            let mut list = map.key(9).array(self.grants.len());
            for grant in &self.grants {
                grant.encode(list.item());
            }
            list.finish();
        }
        {
            let mut list = map.key(10).array(self.witnesses.len());
            for checkpoint in &self.witnesses {
                checkpoint.encode(list.item());
            }
            list.finish();
        }
        match self.witness_anchor {
            None => map.key(11).null(),
            Some(anchor) => anchor.encode(map.key(11)),
        }
        match &self.cutover {
            None => map.key(12).null(),
            Some(cutover) => cutover.encode(map.key(12)),
        }
        match self.transition {
            None => map.key(13).null(),
            Some(reference) => reference.encode(map.key(13)),
        }
        map.key(14).uint(self.selection_lineage);
        match self.authorization {
            None => map.key(15).null(),
            Some(reference) => reference.encode(map.key(15)),
        }
        map.key(16).uint(self.policy_epoch);
        map.key(17).uint(self.revocation_epoch);
        map.finish();
    }
}

impl Decode for HeadState {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let version = Version::decode(map.key(1)?)?;
        let generation = map.key(2)?.uint()?;
        let heads = map.key(3)?.array(MAX_HEADS)?.collect(Digest::decode)?;
        let visibility_tip = map.key(4)?.option(Digest::decode)?;
        let key_epoch = map.key(5)?.u32()?;
        let attribution = AttributionMode::from_code(map.key(6)?.u16()?)
            .ok_or(codec::CodecError::Invalid("unknown attribution mode"))?;
        let padding = Profile::decode(map.key(7)?)?;
        let (expiry, absolute_max_expiry) = {
            let mut inner = map.key(8)?.map()?;
            let expiry = Timestamp::decode(inner.key(1)?)?;
            let maximum = Timestamp::decode(inner.key(2)?)?;
            inner.end()?;
            (expiry, maximum)
        };
        let grants = map
            .key(9)?
            .array(MAX_GRANTS)?
            .collect(GrantRecord::decode)?;
        let witnesses = map
            .key(10)?
            .array(MAX_WITNESSES)?
            .collect(WitnessCheckpoint::decode)?;
        let witness_anchor = map.key(11)?.option(Digest::decode)?;
        let cutover = map.key(12)?.option(EpochCutover::decode)?;
        let transition = map.key(13)?.option(TransitionRef::decode)?;
        let selection_lineage = map.key(14)?.uint()?;
        let authorization = map.key(15)?.option(AuthorizationRef::decode)?;
        let policy_epoch = map.key(16)?.uint()?;
        let revocation_epoch = map.key(17)?.uint()?;
        map.end()?;

        let head = Self {
            version,
            generation,
            heads,
            visibility_tip,
            transition,
            authorization,
            key_epoch,
            selection_lineage,
            policy_epoch,
            revocation_epoch,
            cutover,
            attribution,
            padding,
            expiry,
            absolute_max_expiry,
            grants,
            witnesses,
            witness_anchor,
        };
        head.validate()
            .map_err(|_| codec::CodecError::Invalid("head violates an invariant"))?;
        Ok(head)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{SigningKey, SymmetricKey};
    use crate::time::{Duration, MAX_LIFETIME};
    use crate::witness::MerkleLog;

    const CREATED: Timestamp = Timestamp::from_secs(1_700_000_000 - 1_700_000_000 % 3600);

    fn api_key(byte: u8) -> VerifyingKey {
        SigningKey::from_seed(&SymmetricKey::new([byte; 32])).verifying_key()
    }

    fn head() -> HeadState {
        let lifetime = Lifetime::new(CREATED);
        HeadState::initial(
            Version::CURRENT,
            lifetime,
            CREATED.saturating_add(Duration::from_days(30)),
            AttributionMode::Audit,
            Profile::PowerOfTwo,
            GrantRecord::root(api_key(1), api_key(9), lifetime.absolute_max_expiry()),
        )
    }

    #[test]
    fn the_initial_head_is_valid_and_round_trips() {
        let head = head();
        head.validate().unwrap();
        assert_eq!(head.generation, 1);
        assert!(head.heads.is_empty());
        assert!(!head.is_forked());
        assert_eq!(
            HeadState::from_canonical(&head.to_canonical()).unwrap(),
            head
        );
    }

    #[test]
    fn advancing_always_increments_the_generation() {
        let head = head();
        let next = head.advance(|state| state.key_epoch = 1);
        assert_eq!(next.generation, head.generation + 1);
        assert_eq!(next.key_epoch, 1);
        // §6.2.6: even a change that touches nothing else advances the counter.
        let third = next.advance(|_| {});
        assert_eq!(third.generation, next.generation + 1);
    }

    #[test]
    fn advancing_restores_canonical_order() {
        let head = head().advance(|state| {
            state.heads = vec![
                Digest::from_bytes([3; 32]),
                Digest::from_bytes([1; 32]),
                Digest::from_bytes([3; 32]),
            ];
        });
        assert_eq!(
            head.heads,
            vec![Digest::from_bytes([1; 32]), Digest::from_bytes([3; 32])]
        );
        head.validate().unwrap();
    }

    /// `R-LIFE-01` and `A-14`: the expiry cannot escape the creation boundary.
    #[test]
    fn expiry_is_clamped_to_the_immutable_maximum() {
        let head = head();
        let extended = head.advance(|state| {
            state.expiry = Timestamp::MAX;
        });
        assert_eq!(extended.expiry, head.absolute_max_expiry);
        assert_eq!(
            extended.absolute_max_expiry,
            CREATED.saturating_add(MAX_LIFETIME)
        );
        extended.validate().unwrap();

        // A Head that claims a longer expiry is refused on decode, so a hostile
        // peer cannot smuggle one past a client.
        let mut forged = head.clone();
        forged.expiry = forged
            .absolute_max_expiry
            .saturating_add(Duration::from_secs(1));
        assert_eq!(forged.validate(), Err(HeadError::ExpiryBeyondMaximum));
        assert!(HeadState::from_canonical(&forged.to_canonical()).is_err());
    }

    /// §17: a Grant may not outlive the Drop's immutable maximum.
    #[test]
    fn a_grant_may_not_outlive_the_drops_boundary() {
        let mut head = head();
        head.grants[0].valid_until = head
            .absolute_max_expiry
            .saturating_add(Duration::from_secs(1));
        assert_eq!(head.validate(), Err(HeadError::GrantOutlivesDrop));
        assert!(HeadState::from_canonical(&head.to_canonical()).is_err());
    }

    /// Shortening a Drop must not permanently shorten the authority over it.
    #[test]
    fn shortening_a_drop_does_not_strand_its_owner() {
        let head = head();
        let grant_until = head.grants[0].valid_until;
        assert_eq!(grant_until, head.absolute_max_expiry);

        let shortened =
            head.advance(|state| state.expiry = CREATED.saturating_add(Duration::from_days(1)));
        shortened.validate().unwrap();
        assert_eq!(
            shortened.grants[0].valid_until, grant_until,
            "the grant window must not move"
        );

        // And the Drop can be extended again, with its authority intact.
        let extended = shortened
            .advance(|state| state.expiry = CREATED.saturating_add(Duration::from_days(90)));
        extended.validate().unwrap();
        let now = CREATED.saturating_add(Duration::from_days(45));
        assert!(extended.authorises(crate::ids::ROOT_GRANT_ID, Rights::EDIT, now));
    }

    #[test]
    fn concurrent_heads_are_representable_rather_than_lost() {
        let head = head().advance(|state| {
            state.heads = vec![Digest::from_bytes([1; 32]), Digest::from_bytes([2; 32])];
        });
        assert!(head.is_forked());
        head.validate().unwrap();

        // Merging collapses them.
        let merged = head.advance(|state| state.heads = vec![Digest::from_bytes([9; 32])]);
        assert!(!merged.is_forked());
    }

    #[test]
    fn the_grant_state_hash_covers_every_record() {
        let head = head();
        let baseline = head.grant_state_hash();
        let revoked = head.advance(|state| state.grants[0].revoked = true);
        assert_ne!(revoked.grant_state_hash(), baseline);

        let added = head.advance(|state| {
            let mut record = GrantRecord::root(api_key(2), api_key(8), state.expiry);
            record.grant_id = GrantId::from_bytes([5; 16]);
            record.rights = Rights::READER;
            state.grants.push(record);
        });
        assert_ne!(added.grant_state_hash(), baseline);
        assert_eq!(added.grants.len(), 2);
    }

    #[test]
    fn authorisation_consults_the_grant_set() {
        let head = head();
        let now = CREATED.saturating_add(Duration::from_secs(60));
        assert!(head.authorises(crate::ids::ROOT_GRANT_ID, Rights::DELETE, now));
        assert!(!head.authorises(GrantId::from_bytes([7; 16]), Rights::READ, now));

        let revoked = head.advance(|state| state.grants[0].revoked = true);
        assert!(!revoked.authorises(crate::ids::ROOT_GRANT_ID, Rights::READ, now));
    }

    #[test]
    fn structural_limits_are_enforced() {
        let mut head = head();
        head.generation = 0;
        assert_eq!(head.validate(), Err(HeadError::ZeroGeneration));

        let many = self::head().advance(|state| {
            state.heads = (0..=MAX_HEADS)
                .map(|i| Digest::from_bytes([u8::try_from(i).unwrap(); 32]))
                .collect();
        });
        assert_eq!(many.validate(), Err(HeadError::TooManyHeads));
    }

    #[test]
    fn a_nonzero_epoch_requires_a_cutover() {
        let mut head = head();
        head.key_epoch = 1;
        assert_eq!(head.validate(), Err(HeadError::InvalidCutover));
        assert!(HeadState::from_canonical(&head.to_canonical()).is_err());
    }

    #[test]
    fn witness_checkpoints_verify_and_round_trip() {
        let signer = SigningKey::from_seed(&SymmetricKey::new([42; 32]));
        let mut witnessed = head().advance(|_| {});
        let commitment = Digest::from_bytes([7; 32]);
        let manifest_generation = witnessed.generation.saturating_sub(1);
        let mut log = MerkleLog::new();
        log.append(&WitnessCheckpoint::leaf_bytes(
            manifest_generation,
            commitment,
        ));
        let checkpoint = WitnessCheckpoint {
            manifest_generation,
            manifest_digest: commitment,
            leaf_index: 0,
            tree_head: log.sign(&signer, CREATED),
            inclusion_proof: log.inclusion_proof(0).unwrap(),
            consistency_proof: Vec::new(),
        };
        assert!(checkpoint.verify_for(
            manifest_generation,
            commitment,
            signer.verifying_key(),
            None,
        ));
        assert_eq!(
            WitnessCheckpoint::from_canonical(&checkpoint.to_canonical()).unwrap(),
            checkpoint
        );

        let mut tampered = checkpoint.clone();
        tampered.manifest_digest = Digest::from_bytes([8; 32]);
        assert!(!tampered.verify_for(
            manifest_generation,
            commitment,
            signer.verifying_key(),
            None,
        ));

        witnessed.witnesses = vec![checkpoint];
        witnessed.witness_anchor = Some(commitment);
        witnessed.validate().unwrap();
        assert_eq!(
            HeadState::from_canonical(&witnessed.to_canonical()).unwrap(),
            witnessed
        );
    }
}
