//! Immutable certificates for semantic Head-pointer transitions.
//!
//! The service cannot decrypt revision or visibility bodies. A transition
//! certificate therefore exposes only their opaque digests and DAG relation,
//! and binds those claims to the exact persisted sealed child. The signed Head
//! manifest commits to the certificate. Readers decrypt the named child and
//! independently cross-check every exposed claim before following the previous
//! certificate link.

use crate::codec::{self, Decode, Encode, Reader, Writer};
use crate::crypto::{Digest, hash};
use crate::ids::{DropScope, GrantId, Locator, RequestNonce};
use crate::suite::Version;

use super::Checkpoint;
use super::ObjectKind;
use super::head::MAX_HEADS;

/// Maximum number of revision and visibility objects authorized for one Drop.
///
/// Transition certificates are one-for-one with selected history objects, so a
/// clean client can verify both walks below its resource bound. Pending
/// reservations expire, and only a successful semantic Head CAS commits one to
/// this counter.
pub const MAX_HISTORY_OBJECTS: u32 = 2_048;
/// Maximum number of operation-authorization proofs in one Drop lineage.
///
/// This is independent of semantic history: expiry, policy, witness, and other
/// non-semantic Head mutations also append authorization proofs.
pub const MAX_AUTHORIZATION_PROOFS: u32 = 4_096;
/// Maximum reconciled local/device checkpoints committed by one repair.
pub const MAX_REPAIR_CHECKPOINTS: usize = 16;

/// Checkpoint floor and exact quarantine interval committed by a repair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairEvidence {
    /// Highest checkpoint retained by the repairing device.
    pub local_checkpoint: Option<Checkpoint>,
    /// Highest checkpoint supplied by each additional trusted device.
    pub trusted_device_checkpoints: Vec<Checkpoint>,
    /// Highest independently witnessed checkpoint.
    pub witnessed_checkpoint: Option<Checkpoint>,
    /// Exact predecessor served by storage after reconciliation.
    pub served_predecessor: Digest,
    /// Generation of that predecessor.
    pub served_generation: u64,
    /// First quarantined generation.
    pub quarantine_start: u64,
    /// Last quarantined generation.
    pub quarantine_end: u64,
    /// Semantic transition tip whose ancestry is quarantined.
    pub quarantined_transition: TransitionRef,
}

impl RepairEvidence {
    /// Whether this is a rollback-checked repair rather than explicitly
    /// unanchored destructive recovery.
    pub fn independently_anchored(&self) -> bool {
        self.local_checkpoint.is_some() && self.witnessed_checkpoint.is_some()
    }

    /// Validates canonical ordering, the predecessor, and the advertised safety level.
    pub fn validate(&self, predecessor: Digest, generation: u64) -> bool {
        let checkpoint_count = usize::from(self.local_checkpoint.is_some())
            .saturating_add(self.trusted_device_checkpoints.len())
            .saturating_add(usize::from(self.witnessed_checkpoint.is_some()));
        let all_below_served = self
            .local_checkpoint
            .iter()
            .chain(self.trusted_device_checkpoints.iter())
            .chain(self.witnessed_checkpoint.iter())
            .all(|checkpoint| checkpoint.generation <= generation);
        let anchored_shape = match (&self.local_checkpoint, &self.witnessed_checkpoint) {
            (Some(_), Some(witnessed)) => !witnessed.witness_tree_heads.is_empty(),
            (None, None) => self.trusted_device_checkpoints.is_empty(),
            _ => false,
        };
        self.served_predecessor == predecessor
            && self.served_generation == generation
            && self.quarantine_start > 0
            && self.quarantine_start <= self.quarantine_end
            && self.quarantine_end == generation
            && checkpoint_count <= MAX_REPAIR_CHECKPOINTS
            && self.trusted_device_checkpoints.windows(2).all(|pair| {
                (pair[0].generation, pair[0].manifest_digest)
                    < (pair[1].generation, pair[1].manifest_digest)
            })
            && all_below_served
            && anchored_shape
    }
}

impl Encode for RepairEvidence {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(8);
        match &self.local_checkpoint {
            None => map.key(1).null(),
            Some(checkpoint) => checkpoint.encode(map.key(1)),
        }
        let mut checkpoints = map.key(2).array(self.trusted_device_checkpoints.len());
        for checkpoint in &self.trusted_device_checkpoints {
            checkpoint.encode(checkpoints.item());
        }
        checkpoints.finish();
        match &self.witnessed_checkpoint {
            None => map.key(3).null(),
            Some(checkpoint) => checkpoint.encode(map.key(3)),
        }
        self.served_predecessor.encode(map.key(4));
        map.key(5).uint(self.served_generation);
        map.key(6).uint(self.quarantine_start);
        map.key(7).uint(self.quarantine_end);
        self.quarantined_transition.encode(map.key(8));
        map.finish();
    }
}

impl Decode for RepairEvidence {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let local_checkpoint = map.key(1)?.option(Checkpoint::decode)?;
        let trusted_device_checkpoints = map
            .key(2)?
            .array(MAX_REPAIR_CHECKPOINTS)?
            .collect(Checkpoint::decode)?;
        let witnessed_checkpoint = map.key(3)?.option(Checkpoint::decode)?;
        let served_predecessor = Digest::decode(map.key(4)?)?;
        let served_generation = map.key(5)?.uint()?;
        let quarantine_start = map.key(6)?.uint()?;
        let quarantine_end = map.key(7)?.uint()?;
        let quarantined_transition = TransitionRef::decode(map.key(8)?)?;
        map.end()?;
        Ok(Self {
            local_checkpoint,
            trusted_device_checkpoints,
            witnessed_checkpoint,
            served_predecessor,
            served_generation,
            quarantine_start,
            quarantine_end,
            quarantined_transition,
        })
    }
}

/// A content-addressed link in the immutable transition-certificate chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransitionRef {
    /// Secret-derived service address of the certificate.
    pub locator: Locator,
    /// Hash of the exact canonical certificate bytes.
    pub commitment: Digest,
}

impl Encode for TransitionRef {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(2);
        self.locator.encode(map.key(1));
        self.commitment.encode(map.key(2));
        map.finish();
    }
}

impl Decode for TransitionRef {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let value = Self {
            locator: Locator::decode(map.key(1)?)?,
            commitment: Digest::decode(map.key(2)?)?,
        };
        map.end()?;
        if value.commitment == Digest::default() {
            return Err(codec::CodecError::Invalid(
                "empty Head-transition commitment",
            ));
        }
        Ok(value)
    }
}

/// The semantic relation certified by a transition object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitionKind {
    /// Select the first revision after the empty Head genesis.
    GenesisRevision = 1,
    /// Replace the sole current tip with its exact one-parent successor.
    Edit = 2,
    /// Preserve every current tip and add a child authorized on an observed tip set.
    BranchAdd = 3,
    /// Replace every current tip with their exact merge child.
    Merge = 4,
    /// Replace every current tip with the new-epoch cutover snapshot.
    Rotate = 5,
    /// Advance the visibility chain by its exact next event.
    Visibility = 6,
    /// Replace the current tips with a controller snapshot and quarantine the
    /// exact prior transition chain.
    Repair = 7,
    /// Explicit controller-only import, re-encrypted into the current lineage.
    HistoricalImport = 8,
    /// Parentless snapshot selected atomically with the complete destructive intent.
    CompactHistory = 9,
}

impl TransitionKind {
    /// Stable canonical code.
    pub const fn code(self) -> u64 {
        self as u64
    }

    fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::GenesisRevision),
            2 => Some(Self::Edit),
            3 => Some(Self::BranchAdd),
            4 => Some(Self::Merge),
            5 => Some(Self::Rotate),
            6 => Some(Self::Visibility),
            7 => Some(Self::Repair),
            8 => Some(Self::HistoricalImport),
            9 => Some(Self::CompactHistory),
            _ => None,
        }
    }
}

/// One exact, immutable child-to-Head semantic transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadTransition {
    /// Protocol version and suite.
    pub version: Version,
    /// Opaque Drop scope.
    pub scope: DropScope,
    /// Semantic transition type.
    pub kind: TransitionKind,
    /// Exact predecessor Head manifest.
    pub predecessor_manifest: Digest,
    /// Exact predecessor Head generation.
    pub predecessor_generation: u64,
    /// Selected tips immediately before this transition.
    pub prior_heads: Vec<Digest>,
    /// Selected tips immediately after this transition.
    pub next_heads: Vec<Digest>,
    /// Visibility tip immediately before this transition.
    pub prior_visibility: Option<Digest>,
    /// Visibility tip immediately after this transition.
    pub next_visibility: Option<Digest>,
    /// Exact immutable child type.
    pub child_kind: ObjectKind,
    /// Exact persisted child locator.
    pub child_locator: Locator,
    /// Logical revision/event digest selected by the Head.
    pub child_digest: Digest,
    /// Commitment to the complete canonical sealed child object.
    pub child_ciphertext: Digest,
    /// Exact revision parent set; empty for visibility events.
    pub child_parents: Vec<Digest>,
    /// Exact visibility-event parent; absent for revisions.
    pub visibility_parent: Option<Digest>,
    /// Exact visibility target from the authoritative public child envelope;
    /// absent for revisions.
    pub visibility_target: Option<Digest>,
    /// Head manifest against which the child create permit was issued.
    pub child_parent_manifest: Digest,
    /// Head generation against which the child create permit was issued.
    pub child_parent_generation: u64,
    /// Prior semantic certificate, if any.
    pub previous: Option<TransitionRef>,
    /// Grant authorizing both child creation and publication.
    pub grant_id: GrantId,
    /// Stable commitment to that Grant.
    pub grant_commitment: Digest,
    /// Unique certificate nonce.
    pub nonce: RequestNonce,
    /// Selection lineage of the exact child semantic envelope.
    pub selection_lineage: u64,
    /// Present exactly for repair; records checkpoint reconciliation and the
    /// exact quarantined interval.
    pub repair_evidence: Option<RepairEvidence>,
}

impl HeadTransition {
    /// Content address of this exact certificate.
    pub fn commitment(&self) -> Digest {
        hash::tagged(crate::labels::HEAD_TRANSITION, &[&self.to_canonical()])
    }

    /// Validates shape and the complete before/after relation.
    pub fn validate(&self) -> Result<(), TransitionError> {
        let ordered = |values: &[Digest]| values.windows(2).all(|pair| pair[0] < pair[1]);
        if self.predecessor_manifest == Digest::default()
            || self.predecessor_generation == 0
            || self.child_digest == Digest::default()
            || self.child_ciphertext == Digest::default()
            || self.child_parent_manifest == Digest::default()
            || self.child_parent_generation == 0
            || self.grant_commitment == Digest::default()
            || self.prior_heads.len() > MAX_HEADS
            || self.next_heads.len() > MAX_HEADS
            || self.child_parents.len() > MAX_HEADS
            || self.child_parents.contains(&self.child_digest)
            || !ordered(&self.prior_heads)
            || !ordered(&self.next_heads)
            || !ordered(&self.child_parents)
            || (self.kind != TransitionKind::GenesisRevision && self.previous.is_none())
            || (self.kind == TransitionKind::Repair) != self.repair_evidence.is_some()
            || self.repair_evidence.as_ref().is_some_and(|evidence| {
                !evidence.validate(self.predecessor_manifest, self.predecessor_generation)
                    || Some(evidence.quarantined_transition) != self.previous
            })
        {
            return Err(TransitionError::Malformed);
        }
        let revision = self.child_kind == ObjectKind::Revision
            && self.visibility_parent.is_none()
            && self.visibility_target.is_none()
            && self.next_visibility == self.prior_visibility;
        let visibility = self.child_kind == ObjectKind::Visibility
            && self.child_parents.is_empty()
            && self
                .visibility_target
                .is_some_and(|target| target != Digest::default())
            && self.next_heads == self.prior_heads
            && self.next_visibility == Some(self.child_digest)
            && self.visibility_parent == self.prior_visibility;
        let relation = match self.kind {
            TransitionKind::GenesisRevision => {
                revision
                    && self.prior_heads.is_empty()
                    && self.child_parents.is_empty()
                    && self.next_heads == [self.child_digest]
                    && self.previous.is_none()
                    && self.child_parent_manifest == self.predecessor_manifest
                    && self.child_parent_generation == self.predecessor_generation
            }
            TransitionKind::Edit => {
                revision
                    && self.prior_heads.len() == 1
                    && self.child_parents == self.prior_heads
                    && self.next_heads == [self.child_digest]
                    && self.child_parent_manifest == self.predecessor_manifest
                    && self.child_parent_generation == self.predecessor_generation
            }
            TransitionKind::BranchAdd => {
                let mut expected = self.prior_heads.clone();
                expected.push(self.child_digest);
                expected.sort_unstable();
                expected.dedup();
                revision
                    && !self.child_parents.is_empty()
                    && self.next_heads == expected
                    && self.next_heads.len() == self.prior_heads.len().saturating_add(1)
            }
            TransitionKind::Merge | TransitionKind::Rotate => {
                revision
                    && !self.prior_heads.is_empty()
                    && self.child_parents == self.prior_heads
                    && self.next_heads == [self.child_digest]
                    && self.child_parent_manifest == self.predecessor_manifest
                    && self.child_parent_generation == self.predecessor_generation
            }
            TransitionKind::Visibility => {
                visibility
                    && self.child_parent_manifest == self.predecessor_manifest
                    && self.child_parent_generation == self.predecessor_generation
            }
            TransitionKind::Repair
            | TransitionKind::HistoricalImport
            | TransitionKind::CompactHistory => {
                self.child_kind == ObjectKind::Revision
                    && self.visibility_parent.is_none()
                    && self.visibility_target.is_none()
                    && !self.prior_heads.is_empty()
                    && self.child_parents.is_empty()
                    && self.next_heads == [self.child_digest]
                    && self.next_visibility.is_none()
                    && self.child_parent_manifest == self.predecessor_manifest
                    && self.child_parent_generation == self.predecessor_generation
                    && self.previous.is_some()
            }
        };
        if !relation {
            return Err(TransitionError::InvalidRelation);
        }
        Ok(())
    }

    /// Reference carried by the signed Head manifest and the next certificate.
    pub fn reference(&self, locator: Locator) -> TransitionRef {
        TransitionRef {
            locator,
            commitment: self.commitment(),
        }
    }
}

impl Encode for HeadTransition {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(22);
        self.version.encode(map.key(1));
        self.scope.encode(map.key(2));
        map.key(3).uint(self.kind.code());
        self.predecessor_manifest.encode(map.key(4));
        map.key(5).uint(self.predecessor_generation);
        encode_digests(map.key(6), &self.prior_heads);
        encode_digests(map.key(7), &self.next_heads);
        encode_optional_digest(map.key(8), self.prior_visibility);
        encode_optional_digest(map.key(9), self.next_visibility);
        self.child_kind.encode(map.key(10));
        self.child_locator.encode(map.key(11));
        self.child_digest.encode(map.key(12));
        self.child_ciphertext.encode(map.key(13));
        encode_digests(map.key(14), &self.child_parents);
        encode_optional_digest(map.key(15), self.visibility_parent);
        self.child_parent_manifest.encode(map.key(16));
        map.key(17).uint(self.child_parent_generation);
        {
            let mut auth = map.key(18).map(3);
            self.grant_id.encode(auth.key(1));
            self.grant_commitment.encode(auth.key(2));
            map_optional_transition(auth.key(3), self.previous);
            auth.finish();
        }
        self.nonce.encode(map.key(19));
        encode_optional_digest(map.key(20), self.visibility_target);
        map.key(21).uint(self.selection_lineage);
        match &self.repair_evidence {
            None => map.key(22).null(),
            Some(evidence) => evidence.encode(map.key(22)),
        }
        map.finish();
    }
}

impl Decode for HeadTransition {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let version = Version::decode(map.key(1)?)?;
        let scope = DropScope::decode(map.key(2)?)?;
        let kind = TransitionKind::from_code(map.key(3)?.uint()?)
            .ok_or(codec::CodecError::Invalid("unknown Head-transition kind"))?;
        let predecessor_manifest = Digest::decode(map.key(4)?)?;
        let predecessor_generation = map.key(5)?.uint()?;
        let prior_heads = decode_digests(map.key(6)?)?;
        let next_heads = decode_digests(map.key(7)?)?;
        let prior_visibility = map.key(8)?.option(Digest::decode)?;
        let next_visibility = map.key(9)?.option(Digest::decode)?;
        let child_kind = ObjectKind::decode(map.key(10)?)?;
        let child_locator = Locator::decode(map.key(11)?)?;
        let child_digest = Digest::decode(map.key(12)?)?;
        let child_ciphertext = Digest::decode(map.key(13)?)?;
        let child_parents = decode_digests(map.key(14)?)?;
        let visibility_parent = map.key(15)?.option(Digest::decode)?;
        let child_parent_manifest = Digest::decode(map.key(16)?)?;
        let child_parent_generation = map.key(17)?.uint()?;
        let (grant_id, grant_commitment, previous) = {
            let mut auth = map.key(18)?.map()?;
            let grant_id = GrantId::decode(auth.key(1)?)?;
            let grant_commitment = Digest::decode(auth.key(2)?)?;
            let previous = auth.key(3)?.option(TransitionRef::decode)?;
            auth.end()?;
            (grant_id, grant_commitment, previous)
        };
        let nonce = RequestNonce::decode(map.key(19)?)?;
        let visibility_target = map.key(20)?.option(Digest::decode)?;
        let selection_lineage = map.key(21)?.uint()?;
        let repair_evidence = map.key(22)?.option(RepairEvidence::decode)?;
        map.end()?;
        let value = Self {
            version,
            scope,
            kind,
            predecessor_manifest,
            predecessor_generation,
            prior_heads,
            next_heads,
            prior_visibility,
            next_visibility,
            child_kind,
            child_locator,
            child_digest,
            child_ciphertext,
            child_parents,
            visibility_parent,
            visibility_target,
            child_parent_manifest,
            child_parent_generation,
            previous,
            grant_id,
            grant_commitment,
            nonce,
            selection_lineage,
            repair_evidence,
        };
        value
            .validate()
            .map_err(|_| codec::CodecError::Invalid("invalid Head-transition relation"))?;
        Ok(value)
    }
}

fn encode_digests(writer: &mut Writer, values: &[Digest]) {
    let mut list = writer.array(values.len());
    for value in values {
        value.encode(list.item());
    }
    list.finish();
}

fn decode_digests(reader: &mut Reader<'_>) -> codec::Result<Vec<Digest>> {
    reader.array(MAX_HEADS)?.collect(Digest::decode)
}

fn encode_optional_digest(writer: &mut Writer, value: Option<Digest>) {
    match value {
        None => writer.null(),
        Some(value) => value.encode(writer),
    }
}

fn map_optional_transition(writer: &mut Writer, value: Option<TransitionRef>) {
    match value {
        None => writer.null(),
        Some(value) => value.encode(writer),
    }
}

/// A transition certificate is malformed or violates its typed relation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TransitionError {
    /// A mandatory value, set ordering, or bound is invalid.
    #[error("Head-transition certificate is malformed")]
    Malformed,
    /// The typed before/after relation does not match its exact child.
    #[error("Head-transition relation is invalid")]
    InvalidRelation,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{Decode, Encode};

    fn digest(byte: u8) -> Digest {
        Digest::from_bytes([byte; 32])
    }

    fn reference(byte: u8) -> TransitionRef {
        TransitionRef {
            locator: Locator::from_bytes([byte; 32]),
            commitment: digest(byte),
        }
    }

    fn revision(kind: TransitionKind, prior: Vec<Digest>, parents: Vec<Digest>) -> HeadTransition {
        let child = digest(240);
        let next_heads = match kind {
            TransitionKind::BranchAdd => {
                let mut next = prior.clone();
                next.push(child);
                next.sort_unstable();
                next
            }
            _ => vec![child],
        };
        HeadTransition {
            version: Version::CURRENT,
            scope: DropScope::from_bytes([1; 16]),
            kind,
            predecessor_manifest: digest(2),
            predecessor_generation: 7,
            prior_heads: prior,
            next_heads,
            prior_visibility: None,
            next_visibility: None,
            child_kind: ObjectKind::Revision,
            child_locator: Locator::from_bytes([3; 32]),
            child_digest: child,
            child_ciphertext: digest(4),
            child_parents: parents,
            visibility_parent: None,
            visibility_target: None,
            child_parent_manifest: digest(2),
            child_parent_generation: 7,
            previous: (kind != TransitionKind::GenesisRevision).then(|| reference(5)),
            grant_id: GrantId::from_bytes([6; 16]),
            grant_commitment: digest(7),
            nonce: RequestNonce::from_bytes([8; 16]),
            selection_lineage: 0,
            repair_evidence: (kind == TransitionKind::Repair).then(|| RepairEvidence {
                local_checkpoint: None,
                trusted_device_checkpoints: Vec::new(),
                witnessed_checkpoint: None,
                served_predecessor: digest(2),
                served_generation: 7,
                quarantine_start: 1,
                quarantine_end: 7,
                quarantined_transition: reference(5),
            }),
        }
    }

    #[test]
    fn exact_revision_relations_round_trip() {
        let genesis = revision(TransitionKind::GenesisRevision, Vec::new(), Vec::new());
        let edit = revision(TransitionKind::Edit, vec![digest(1)], vec![digest(1)]);
        let branch = revision(TransitionKind::BranchAdd, vec![digest(1)], vec![digest(1)]);
        let merge = revision(
            TransitionKind::Merge,
            vec![digest(1), digest(2)],
            vec![digest(1), digest(2)],
        );
        let rotate = revision(
            TransitionKind::Rotate,
            vec![digest(1), digest(2)],
            vec![digest(1), digest(2)],
        );
        let repair = revision(TransitionKind::Repair, vec![digest(1)], Vec::new());
        for transition in [genesis, edit, branch, merge, rotate, repair] {
            transition.validate().unwrap();
            assert_eq!(
                HeadTransition::from_canonical(&transition.to_canonical()).unwrap(),
                transition
            );
        }
        let mut visibility = revision(TransitionKind::Visibility, vec![digest(1)], Vec::new());
        visibility.next_heads.clone_from(&visibility.prior_heads);
        visibility.child_kind = ObjectKind::Visibility;
        visibility.prior_visibility = Some(digest(10));
        visibility.next_visibility = Some(visibility.child_digest);
        visibility.visibility_parent = visibility.prior_visibility;
        visibility.visibility_target = Some(digest(11));
        visibility.validate().unwrap();
        assert_eq!(
            HeadTransition::from_canonical(&visibility.to_canonical()).unwrap(),
            visibility
        );
    }

    #[test]
    fn arbitrary_authorized_pointer_messages_are_rejected() {
        let valid = revision(TransitionKind::Edit, vec![digest(1)], vec![digest(1)]);
        let mut random_selected = valid.clone();
        random_selected.next_heads = vec![digest(99)];
        assert!(random_selected.validate().is_err());

        let mut parentless = valid.clone();
        parentless.child_parents.clear();
        assert!(parentless.validate().is_err());

        let mut rollback = valid.clone();
        rollback.child_digest = digest(1);
        rollback.next_heads = vec![digest(1)];
        assert!(rollback.validate().is_err());

        let mut incomplete = revision(
            TransitionKind::Merge,
            vec![digest(1), digest(2), digest(3)],
            vec![digest(1), digest(2), digest(3)],
        );
        incomplete.child_parents.pop();
        assert!(incomplete.validate().is_err());

        let mut broken_chain = valid;
        broken_chain.previous = None;
        assert!(broken_chain.validate().is_err());

        let mut stale_visibility =
            revision(TransitionKind::Visibility, vec![digest(1)], Vec::new());
        stale_visibility
            .next_heads
            .clone_from(&stale_visibility.prior_heads);
        stale_visibility.child_kind = ObjectKind::Visibility;
        stale_visibility.prior_visibility = Some(digest(10));
        stale_visibility.next_visibility = Some(stale_visibility.child_digest);
        stale_visibility.visibility_parent = Some(digest(11));
        assert!(stale_visibility.validate().is_err());
    }

    #[test]
    fn the_maximum_tip_state_has_a_valid_merge_and_rotation() {
        let tips: Vec<_> = (1..=u8::try_from(MAX_HEADS).unwrap()).map(digest).collect();
        assert_eq!(tips.len(), MAX_HEADS);
        assert!(
            revision(TransitionKind::Merge, tips.clone(), tips.clone())
                .validate()
                .is_ok()
        );
        assert!(
            revision(TransitionKind::Rotate, tips.clone(), tips)
                .validate()
                .is_ok()
        );
    }
}
