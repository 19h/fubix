//! Proof-carrying authorization for every Head mutation.
//!
//! A Head manifest proves that one key signed the successor state. This object
//! proves the stronger statement required by the malicious-server model: that
//! the key held the operation-specific right in the exact predecessor policy.

use crate::codec::{self, Decode, Encode, Reader, Writer};
use crate::crypto::{Digest, Signature, SigningKey, VerifyingKey, hash};
use crate::ids::{DropScope, GrantId, Locator, ROOT_GRANT_ID, RequestNonce};
use crate::labels;
use crate::rights::Rights;
use crate::suite::Version;
use crate::time::Timestamp;
use crate::wire::{MAX_AUTHORITIES, ServerAuthority, canonical_authority_set_hash};

use super::grant::{MAX_DELEGATION_DEPTH, MAX_GRANTS};
use super::{
    AttributionMode, Grant, GrantAuthorityPolicy, HeadChange, HeadManifest, TransitionRef,
};

/// Stable reference carried by a successor manifest and the next authorization.
///
/// The commitment covers the immutable intent, which is known before the
/// successor Head is sealed. The completed object then carries and signs the
/// exact successor manifest. This deliberate two-stage construction avoids a
/// circular hash (`manifest -> authorization -> manifest`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorizationRef {
    /// Secret-derived address of the immutable proof.
    pub locator: Locator,
    /// Commitment to the authorization intent.
    pub commitment: Digest,
}

impl Encode for AuthorizationRef {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(2);
        self.locator.encode(map.key(1));
        self.commitment.encode(map.key(2));
        map.finish();
    }
}

impl Decode for AuthorizationRef {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let value = Self {
            locator: Locator::decode(map.key(1)?)?,
            commitment: Digest::decode(map.key(2)?)?,
        };
        map.end()?;
        if value.commitment == Digest::default() {
            return Err(codec::CodecError::Invalid(
                "empty Head-authorization commitment",
            ));
        }
        Ok(value)
    }
}

/// Exact operation whose authority is proven.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizedOperation {
    /// Ordinary edit or branch publication.
    Edit = 1,
    /// Merge every current branch.
    Merge = 2,
    /// Append one visibility event.
    Visibility = 3,
    /// Change effective expiry.
    Expiry = 4,
    /// Advance content epoch and selection lineage.
    Rotate = 5,
    /// Install one new Grant.
    Delegate = 6,
    /// Revoke one Grant subtree.
    Revoke = 7,
    /// Install new witness receipts.
    Witness = 8,
    /// Quarantine prior lineage and install a recovery snapshot.
    Repair = 9,
    /// Explicitly re-encrypt historical material into the current lineage.
    HistoricalImport = 10,
    /// Select a parentless snapshot as part of one atomic destructive command.
    CompactHistory = 11,
}

impl AuthorizedOperation {
    /// Operation-specific right.
    pub const fn required_right(self) -> Rights {
        match self {
            Self::Edit => Rights::EDIT,
            Self::Merge => Rights::MERGE,
            Self::Visibility => Rights::HIDE,
            Self::Expiry => Rights::EXPIRY,
            Self::Rotate => Rights::ROTATE,
            Self::Delegate => Rights::DELEGATE,
            Self::Revoke => Rights::REVOKE,
            Self::Witness | Self::Repair | Self::HistoricalImport | Self::CompactHistory => {
                Rights::CONTROLLER
            }
        }
    }

    /// Expected aggregate Head change.
    pub const fn head_change(self) -> HeadChange {
        match self {
            Self::Edit | Self::Merge => HeadChange::Selection,
            Self::Visibility => HeadChange::Visibility,
            Self::Expiry => HeadChange::Expiry,
            Self::Rotate => HeadChange::EpochCutover,
            Self::Delegate | Self::Revoke => HeadChange::Grants,
            Self::Witness => HeadChange::Witness,
            Self::Repair => HeadChange::Repair,
            Self::HistoricalImport | Self::CompactHistory => HeadChange::HistoricalImport,
        }
    }

    /// Whether this operation must name a semantic transition certificate.
    pub const fn is_semantic(self) -> bool {
        matches!(
            self,
            Self::Edit
                | Self::Merge
                | Self::Visibility
                | Self::Rotate
                | Self::Repair
                | Self::HistoricalImport
                | Self::CompactHistory
        )
    }

    const fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::Edit),
            2 => Some(Self::Merge),
            3 => Some(Self::Visibility),
            4 => Some(Self::Expiry),
            5 => Some(Self::Rotate),
            6 => Some(Self::Delegate),
            7 => Some(Self::Revoke),
            8 => Some(Self::Witness),
            9 => Some(Self::Repair),
            10 => Some(Self::HistoricalImport),
            11 => Some(Self::CompactHistory),
            _ => None,
        }
    }
}

impl Encode for AuthorizedOperation {
    fn encode(&self, writer: &mut Writer) {
        writer.uint(*self as u64);
    }
}

impl Decode for AuthorizedOperation {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        Self::from_code(reader.uint()?).ok_or(codec::CodecError::Invalid(
            "unknown authorized Head operation",
        ))
    }
}

/// Operation-specific evidence for an exact authority-policy transition.
///
/// Ordinary Head mutations carry [`Self::None`]. A delegation embeds the
/// complete countersigned Grant whose canonical record is added; a revocation
/// names the one record whose revocation bit changes. Keeping this evidence in
/// the authorization chain lets a clean client replay policy history without
/// trusting the service's current ACL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyTransitionEvidence {
    /// No authority-policy mutation.
    None,
    /// Exactly one countersigned Grant is installed.
    Delegate(Box<Grant>),
    /// Exactly one existing Grant subtree root is revoked.
    Revoke(GrantId),
}

impl Encode for PolicyTransitionEvidence {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(2);
        match self {
            Self::None => {
                map.key(1).uint(0);
                map.key(2).null();
            }
            Self::Delegate(grant) => {
                map.key(1).uint(1);
                grant.encode(map.key(2));
            }
            Self::Revoke(grant) => {
                map.key(1).uint(2);
                grant.encode(map.key(2));
            }
        }
        map.finish();
    }
}

impl Decode for PolicyTransitionEvidence {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let tag = map.key(1)?.uint()?;
        let value = match tag {
            0 => {
                map.key(2)?.null()?;
                Self::None
            }
            1 => Self::Delegate(Box::new(Grant::decode(map.key(2)?)?)),
            2 => Self::Revoke(GrantId::decode(map.key(2)?)?),
            _ => {
                return Err(codec::CodecError::Invalid(
                    "unknown policy-transition evidence",
                ));
            }
        };
        map.end()?;
        Ok(value)
    }
}

/// Immutable intent known before the successor Head is sealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorizationIntent {
    /// Protocol version and suite.
    pub version: Version,
    /// Opaque Drop scope.
    pub scope: DropScope,
    /// Exact operation.
    pub operation: AuthorizedOperation,
    /// Exact signed predecessor manifest commitment.
    pub predecessor_manifest: Digest,
    /// Exact predecessor generation.
    pub predecessor_generation: u64,
    /// Intended successor generation.
    pub successor_generation: u64,
    /// Commitment to the complete predecessor policy.
    pub predecessor_policy: Digest,
    /// Commitment to the complete intended successor policy.
    pub successor_policy: Digest,
    /// Explicit operation-specific right.
    pub required_right: Rights,
    /// Grant authorizing the operation.
    pub authorizer: GrantId,
    /// API key required to match that Grant.
    pub authorizer_key: VerifyingKey,
    /// Signed client assertion checked against the Grant validity interval.
    pub authorized_at: Timestamp,
    /// Prior authorization proof.
    pub previous: Option<AuthorizationRef>,
    /// Semantic transition selected by this mutation, when applicable.
    pub semantic_transition: Option<TransitionRef>,
    /// Predecessor content epoch.
    pub predecessor_key_epoch: u32,
    /// Successor content epoch.
    pub successor_key_epoch: u32,
    /// Predecessor selection lineage.
    pub predecessor_lineage: u64,
    /// Successor selection lineage.
    pub successor_lineage: u64,
    /// Predecessor and successor Grant-policy epochs.
    pub predecessor_policy_epoch: u64,
    /// Successor Grant-policy epoch.
    pub successor_policy_epoch: u64,
    /// Predecessor revocation epoch.
    pub predecessor_revocation_epoch: u64,
    /// Successor revocation epoch.
    pub successor_revocation_epoch: u64,
    /// Unique intent identity.
    pub nonce: RequestNonce,
}

impl AuthorizationIntent {
    /// Stable commitment placed in the successor manifest.
    pub fn commitment(&self) -> Digest {
        hash::tagged(labels::HEAD_AUTHORIZATION_INTENT, &[&self.to_canonical()])
    }

    /// Builds its stable reference at a derived locator.
    pub fn reference(&self, locator: Locator) -> AuthorizationRef {
        AuthorizationRef {
            locator,
            commitment: self.commitment(),
        }
    }
}

impl Encode for AuthorizationIntent {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(22);
        self.version.encode(map.key(1));
        self.scope.encode(map.key(2));
        self.operation.encode(map.key(3));
        self.predecessor_manifest.encode(map.key(4));
        map.key(5).uint(self.predecessor_generation);
        map.key(6).uint(self.successor_generation);
        self.predecessor_policy.encode(map.key(7));
        self.successor_policy.encode(map.key(8));
        self.required_right.encode(map.key(9));
        self.authorizer.encode(map.key(10));
        self.authorizer_key.encode(map.key(11));
        self.authorized_at.encode(map.key(12));
        match self.previous {
            None => map.key(13).null(),
            Some(reference) => reference.encode(map.key(13)),
        }
        match self.semantic_transition {
            None => map.key(14).null(),
            Some(reference) => reference.encode(map.key(14)),
        }
        map.key(15).uint(u64::from(self.predecessor_key_epoch));
        map.key(16).uint(u64::from(self.successor_key_epoch));
        {
            let mut lineages = map.key(17).array(2);
            lineages.item().uint(self.predecessor_lineage);
            lineages.item().uint(self.successor_lineage);
            lineages.finish();
        }
        map.key(18).uint(self.predecessor_policy_epoch);
        map.key(19).uint(self.successor_policy_epoch);
        map.key(20).uint(self.predecessor_revocation_epoch);
        map.key(21).uint(self.successor_revocation_epoch);
        self.nonce.encode(map.key(22));
        map.finish();
    }
}

impl Decode for AuthorizationIntent {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let version = Version::decode(map.key(1)?)?;
        let scope = DropScope::decode(map.key(2)?)?;
        let operation = AuthorizedOperation::decode(map.key(3)?)?;
        let predecessor_manifest = Digest::decode(map.key(4)?)?;
        let predecessor_generation = map.key(5)?.uint()?;
        let successor_generation = map.key(6)?.uint()?;
        let predecessor_policy = Digest::decode(map.key(7)?)?;
        let successor_policy = Digest::decode(map.key(8)?)?;
        let required_right = Rights::decode(map.key(9)?)?;
        let authorizer = GrantId::decode(map.key(10)?)?;
        let authorizer_key = VerifyingKey::decode(map.key(11)?)?;
        let authorized_at = Timestamp::decode(map.key(12)?)?;
        let previous = map.key(13)?.option(AuthorizationRef::decode)?;
        let semantic_transition = map.key(14)?.option(TransitionRef::decode)?;
        let predecessor_key_epoch = map.key(15)?.u32()?;
        let successor_key_epoch = map.key(16)?.u32()?;
        let (predecessor_lineage, successor_lineage) = {
            let mut values = map.key(17)?.array(2)?;
            let before = values
                .next_item()
                .ok_or(codec::CodecError::Invalid("missing predecessor lineage"))?
                .uint()?;
            let after = values
                .next_item()
                .ok_or(codec::CodecError::Invalid("missing successor lineage"))?
                .uint()?;
            if values.remaining() != 0 {
                return Err(codec::CodecError::Invalid("extra lineage value"));
            }
            (before, after)
        };
        let predecessor_policy_epoch = map.key(18)?.uint()?;
        let successor_policy_epoch = map.key(19)?.uint()?;
        let predecessor_revocation_epoch = map.key(20)?.uint()?;
        let successor_revocation_epoch = map.key(21)?.uint()?;
        let nonce = RequestNonce::decode(map.key(22)?)?;
        map.end()?;
        let value = Self {
            version,
            scope,
            operation,
            predecessor_manifest,
            predecessor_generation,
            successor_generation,
            predecessor_policy,
            successor_policy,
            required_right,
            authorizer,
            authorizer_key,
            authorized_at,
            previous,
            semantic_transition,
            predecessor_key_epoch,
            successor_key_epoch,
            predecessor_lineage,
            successor_lineage,
            predecessor_policy_epoch,
            successor_policy_epoch,
            predecessor_revocation_epoch,
            successor_revocation_epoch,
            nonce,
        };
        if value.predecessor_manifest == Digest::default()
            || value.predecessor_policy == Digest::default()
            || value.successor_policy == Digest::default()
            || value.predecessor_generation == 0
            || value.predecessor_generation.checked_add(1) != Some(value.successor_generation)
            || value.required_right != value.operation.required_right().normalize()
            || value.operation.is_semantic() != value.semantic_transition.is_some()
        {
            return Err(codec::CodecError::Invalid(
                "malformed Head-authorization intent",
            ));
        }
        Ok(value)
    }
}

/// Complete signed proof for one Head transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadAuthorization {
    /// Stable intent referenced by the successor Head.
    pub intent: AuthorizationIntent,
    /// Exact signed predecessor manifest.
    pub predecessor: HeadManifest,
    /// Exact signed successor manifest.
    pub successor: HeadManifest,
    /// Complete policy in force at the predecessor.
    pub predecessor_authorities: Vec<ServerAuthority>,
    /// Complete intended policy at the successor.
    pub successor_authorities: Vec<ServerAuthority>,
    /// Typed evidence for the exact policy mutation, if any.
    pub policy_evidence: PolicyTransitionEvidence,
    /// Operation-authorized signature over the complete proof.
    pub signature: Signature,
}

impl HeadAuthorization {
    fn unsigned_bytes(&self) -> Vec<u8> {
        let mut writer = Writer::with_capacity(4096);
        let mut map = writer.map(6);
        self.intent.encode(map.key(1));
        self.predecessor.encode(map.key(2));
        self.successor.encode(map.key(3));
        let mut authorities = map.key(4).array(self.predecessor_authorities.len());
        for authority in &self.predecessor_authorities {
            authority.encode(authorities.item());
        }
        authorities.finish();
        let mut successor_authorities = map.key(5).array(self.successor_authorities.len());
        for authority in &self.successor_authorities {
            authority.encode(successor_authorities.item());
        }
        successor_authorities.finish();
        self.policy_evidence.encode(map.key(6));
        map.finish();
        writer.into_vec()
    }

    /// Completes and signs an authorization intent after sealing the successor.
    pub fn sign(
        intent: AuthorizationIntent,
        predecessor: HeadManifest,
        successor: HeadManifest,
        predecessor_authorities: Vec<ServerAuthority>,
        successor_authorities: Vec<ServerAuthority>,
        policy_evidence: PolicyTransitionEvidence,
        signer: &SigningKey,
    ) -> Self {
        let mut proof = Self {
            intent,
            predecessor,
            successor,
            predecessor_authorities,
            successor_authorities,
            policy_evidence,
            signature: Signature::from_bytes([0; 64]),
        };
        proof.signature = signer.sign(
            labels::HEAD_AUTHORIZATION_SIGNATURE,
            &proof.unsigned_bytes(),
        );
        proof
    }

    /// Verifies signatures, exact manifests, operation, policy, validity,
    /// revocation, scope, ancestry, epoch, and selection-lineage monotonicity.
    pub fn verify(&self, expected: AuthorizationRef) -> bool {
        if self.intent.commitment() != expected.commitment
            || !self.predecessor.verify()
            || !self.successor.verify()
            || self.predecessor.scope != self.intent.scope
            || self.successor.scope != self.intent.scope
            || self.predecessor.version != self.intent.version
            || self.successor.version != self.intent.version
            || self.predecessor.commitment() != self.intent.predecessor_manifest
            || self.predecessor.generation != self.intent.predecessor_generation
            || self.successor.generation != self.intent.successor_generation
            || self.successor.previous != Some(self.predecessor.commitment())
            || self.successor.change != self.intent.operation.head_change()
            || self.successor.authorizer != self.intent.authorizer
            || self.successor.authorizer_key != self.intent.authorizer_key
            || self.predecessor.authority_commitment != self.intent.predecessor_policy
            || self.successor.authority_commitment != self.intent.successor_policy
            || canonical_authority_set_hash(&self.predecessor_authorities)
                != self.intent.predecessor_policy
            || canonical_authority_set_hash(&self.successor_authorities)
                != self.intent.successor_policy
            || self.predecessor.authorization != self.intent.previous
            || self.successor.authorization != Some(expected)
            || self.predecessor.key_epoch != self.intent.predecessor_key_epoch
            || self.successor.key_epoch != self.intent.successor_key_epoch
            || self.predecessor.selection_lineage != self.intent.predecessor_lineage
            || self.successor.selection_lineage != self.intent.successor_lineage
            || self.predecessor.policy_epoch != self.intent.predecessor_policy_epoch
            || self.successor.policy_epoch != self.intent.successor_policy_epoch
            || self.predecessor.revocation_epoch != self.intent.predecessor_revocation_epoch
            || self.successor.revocation_epoch != self.intent.successor_revocation_epoch
            || self.intent.required_right != self.intent.operation.required_right().normalize()
            || self.intent.operation.is_semantic() != self.intent.semantic_transition.is_some()
            || (self.intent.operation.is_semantic()
                && self.successor.transition != self.intent.semantic_transition)
            || (!self.intent.operation.is_semantic()
                && self.successor.transition != self.predecessor.transition)
            || !manifest_delta_valid(&self.predecessor, &self.successor, self.intent.operation)
            || !monotonic_epochs_valid(&self.intent)
            || !policy_transition_valid(
                &self.predecessor_authorities,
                &self.successor_authorities,
                self.intent.operation,
                &self.policy_evidence,
                self.intent.authorizer,
                self.intent.authorized_at,
                &self.predecessor,
            )
            || !authority_valid(
                &self.predecessor_authorities,
                self.intent.authorizer,
                self.intent.authorizer_key,
                self.intent.required_right,
                self.intent.authorized_at,
            )
            || self
                .intent
                .authorizer_key
                .verify(
                    labels::HEAD_AUTHORIZATION_SIGNATURE,
                    &self.unsigned_bytes(),
                    &self.signature,
                )
                .is_err()
        {
            return false;
        }
        true
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "the closed operation table compares every signed Head cell and monotonic epoch"
)]
fn manifest_delta_valid(
    before: &HeadManifest,
    after: &HeadManifest,
    operation: AuthorizedOperation,
) -> bool {
    let common = before.version == after.version
        && before.scope == after.scope
        && before.attribution == after.attribution
        && before.immutable == after.immutable
        && before.absolute_max_expiry == after.absolute_max_expiry;
    if !common || before.generation_cell == after.generation_cell {
        return false;
    }
    let selection_same = before.revision_selection == after.revision_selection;
    let visibility_same = before.visibility == after.visibility;
    let epoch_same = before.epoch == after.epoch && before.key_epoch == after.key_epoch;
    let expiry_same =
        before.expiry == after.expiry && before.effective_expiry == after.effective_expiry;
    let grants_same =
        before.grants == after.grants && before.authority_commitment == after.authority_commitment;
    let witness_same =
        before.witness == after.witness && before.witness_anchor == after.witness_anchor;
    let lineage_same = before.selection_lineage == after.selection_lineage;
    let policy_same = before.policy_epoch == after.policy_epoch;
    let revocation_same = before.revocation_epoch == after.revocation_epoch;
    match operation {
        AuthorizedOperation::Edit | AuthorizedOperation::Merge => {
            !selection_same
                && visibility_same
                && epoch_same
                && expiry_same
                && grants_same
                && witness_same
                && lineage_same
                && policy_same
                && revocation_same
        }
        AuthorizedOperation::Visibility => {
            selection_same
                && !visibility_same
                && epoch_same
                && expiry_same
                && grants_same
                && witness_same
                && lineage_same
                && policy_same
                && revocation_same
        }
        AuthorizedOperation::Expiry => {
            selection_same
                && visibility_same
                && epoch_same
                && !expiry_same
                && grants_same
                && witness_same
                && policy_same
                && revocation_same
                && lineage_same
        }
        AuthorizedOperation::Rotate => {
            !selection_same
                && visibility_same
                && !epoch_same
                && expiry_same
                && grants_same
                && witness_same
                && !lineage_same
                && policy_same
                && revocation_same
        }
        AuthorizedOperation::Delegate => {
            selection_same
                && visibility_same
                && epoch_same
                && expiry_same
                && !grants_same
                && witness_same
                && lineage_same
                && before.policy_epoch.checked_add(1) == Some(after.policy_epoch)
                && revocation_same
        }
        AuthorizedOperation::Revoke => {
            selection_same
                && visibility_same
                && epoch_same
                && expiry_same
                && !grants_same
                && witness_same
                && lineage_same
                && before.policy_epoch.checked_add(1) == Some(after.policy_epoch)
                && before.revocation_epoch.checked_add(1) == Some(after.revocation_epoch)
        }
        AuthorizedOperation::Witness => {
            selection_same
                && visibility_same
                && epoch_same
                && expiry_same
                && grants_same
                && !witness_same
                && lineage_same
                && policy_same
                && revocation_same
        }
        AuthorizedOperation::Repair => {
            !selection_same
                && !visibility_same
                && !epoch_same
                && expiry_same
                && grants_same
                && witness_same
                && !lineage_same
                && policy_same
                && revocation_same
        }
        AuthorizedOperation::HistoricalImport | AuthorizedOperation::CompactHistory => {
            !selection_same
                && !visibility_same
                && !epoch_same
                && expiry_same
                && grants_same
                && witness_same
                && lineage_same
                && before.key_epoch == after.key_epoch
                && policy_same
                && revocation_same
        }
    }
}

impl Encode for HeadAuthorization {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(2);
        map.key(1).bytes(&self.unsigned_bytes());
        self.signature.encode(map.key(2));
        map.finish();
    }
}

impl Decode for HeadAuthorization {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let unsigned_bytes = map.key(1)?.bytes_max(crate::wire::MAX_FRAME)?;
        let signature = Signature::decode(map.key(2)?)?;
        map.end()?;
        let mut unsigned = Reader::new(unsigned_bytes);
        let mut fields = unsigned.map()?;
        let intent = AuthorizationIntent::decode(fields.key(1)?)?;
        let predecessor = HeadManifest::decode(fields.key(2)?)?;
        let successor = HeadManifest::decode(fields.key(3)?)?;
        let predecessor_authorities = fields
            .key(4)?
            .array(MAX_AUTHORITIES)?
            .collect(ServerAuthority::decode)?;
        let successor_authorities = fields
            .key(5)?
            .array(MAX_AUTHORITIES)?
            .collect(ServerAuthority::decode)?;
        let policy_evidence = PolicyTransitionEvidence::decode(fields.key(6)?)?;
        fields.end()?;
        unsigned.finish()?;
        Ok(Self {
            intent,
            predecessor,
            successor,
            predecessor_authorities,
            successor_authorities,
            policy_evidence,
            signature,
        })
    }
}

/// Validates a complete authority state and its exact operation-specific
/// transition. This is the one policy predicate used by proof verification in
/// both the store and clean clients.
pub fn policy_transition_valid(
    before: &[ServerAuthority],
    after: &[ServerAuthority],
    operation: AuthorizedOperation,
    evidence: &PolicyTransitionEvidence,
    authorizer: GrantId,
    at: Timestamp,
    predecessor: &HeadManifest,
) -> bool {
    if !authorities_well_formed(before, predecessor.attribution)
        || !authorities_well_formed(after, predecessor.attribution)
    {
        return false;
    }
    let Some(actor) = before
        .iter()
        .find(|authority| authority.grant_id == authorizer)
    else {
        return false;
    };
    match (operation, evidence) {
        (AuthorizedOperation::Delegate, PolicyTransitionEvidence::Delegate(grant)) => {
            delegated_authorities(before, after, actor, grant, at, predecessor)
        }
        (AuthorizedOperation::Revoke, PolicyTransitionEvidence::Revoke(target)) => {
            revoked_authorities(before, after, actor, *target)
        }
        (AuthorizedOperation::Delegate | AuthorizedOperation::Revoke, _) => false,
        (_, PolicyTransitionEvidence::None) => before == after,
        _ => false,
    }
}

/// Validates the canonical authority tree, including the unique immutable-shape
/// controller root and every attenuation edge.
pub fn authorities_well_formed(
    authorities: &[ServerAuthority],
    attribution: AttributionMode,
) -> bool {
    let Some(root) = authorities
        .iter()
        .find(|authority| authority.grant_id == ROOT_GRANT_ID)
    else {
        return false;
    };
    if root.grant_hash != Digest::default()
        || root.envelope.is_some()
        || root.parent_grant_hash.is_some()
        || root.depth != MAX_DELEGATION_DEPTH
        || root.rights != Rights::CONTROLLER
        || root.valid_from != Timestamp::EPOCH
        || root.revoked
        || authorities.len() > MAX_GRANTS
        || authorities
            .windows(2)
            .any(|pair| pair[0].grant_id >= pair[1].grant_id)
        || authorities.iter().any(|authority| {
            authority.valid_from >= authority.valid_until
                || authority.depth > MAX_DELEGATION_DEPTH
                || match attribution {
                    AttributionMode::Audit => authority.delegate_persona.is_none(),
                    _ => authority.delegate_persona.is_some(),
                }
                || (authority.grant_id != ROOT_GRANT_ID
                    && (authority.grant_hash == Digest::default()
                        || authority.envelope.is_none()
                        || authority.parent_grant_hash == Some(Digest::default())))
        })
    {
        return false;
    }
    for (index, authority) in authorities.iter().enumerate() {
        if authority.grant_id == ROOT_GRANT_ID {
            continue;
        }
        if authorities[..index]
            .iter()
            .any(|candidate| candidate.grant_hash == authority.grant_hash)
        {
            return false;
        }
        let parent = match authority.parent_grant_hash {
            None => root,
            Some(parent_hash) => {
                let Some(parent) = authorities
                    .iter()
                    .find(|candidate| candidate.grant_hash == parent_hash)
                else {
                    return false;
                };
                parent
            }
        };
        let depth_ok = if parent.grant_id == ROOT_GRANT_ID {
            authority.depth <= parent.depth
        } else {
            authority.depth < parent.depth
        };
        if !parent.rights.contains(Rights::DELEGATE)
            || !parent.rights.attenuates_to(authority.rights)
            || !parent.quota.attenuates_to(authority.quota)
            || authority.valid_from < parent.valid_from
            || authority.valid_until > parent.valid_until
            || !depth_ok
        {
            return false;
        }
    }
    true
}

fn delegated_authorities(
    old: &[ServerAuthority],
    new: &[ServerAuthority],
    delegator: &ServerAuthority,
    grant: &Grant,
    at: Timestamp,
    predecessor: &HeadManifest,
) -> bool {
    let retained: Vec<_> = old.iter().filter(|authority| !authority.revoked).collect();
    if new.len() != retained.len().saturating_add(1)
        || !retained.iter().all(|authority| new.contains(authority))
        || new.iter().any(|authority| authority.revoked)
    {
        return false;
    }
    let Some(child) = new.iter().find(|candidate| !retained.contains(candidate)) else {
        return false;
    };
    let Some(envelope) = child.envelope else {
        return false;
    };
    let expected = grant.record().with_envelope(envelope).server_authority();
    let parent = (delegator.grant_id != ROOT_GRANT_ID).then_some(delegator);
    let Some(root) = old
        .iter()
        .find(|authority| authority.grant_id == ROOT_GRANT_ID)
    else {
        return false;
    };
    *child == expected
        && grant.offer.grantor_api_public_key == delegator.public_key
        && grant
            .verify_for_authority(
                parent,
                GrantAuthorityPolicy {
                    root_rights: root.rights,
                    version: predecessor.version,
                    scope: predecessor.scope,
                    attribution: predecessor.attribution,
                    current_epoch: predecessor.key_epoch,
                    now: at,
                },
            )
            .is_ok()
}

fn is_descendant_of(
    authorities: &[ServerAuthority],
    candidate: &ServerAuthority,
    ancestor: &ServerAuthority,
) -> bool {
    if ancestor.grant_id == ROOT_GRANT_ID {
        return candidate.grant_id != ROOT_GRANT_ID;
    }
    let mut parent_hash = candidate.parent_grant_hash;
    for _ in 0..authorities.len() {
        let Some(hash) = parent_hash else {
            return false;
        };
        if hash == ancestor.grant_hash {
            return true;
        }
        let Some(parent) = authorities
            .iter()
            .find(|authority| authority.grant_hash == hash)
        else {
            return false;
        };
        parent_hash = parent.parent_grant_hash;
    }
    false
}

fn revoked_authorities(
    old: &[ServerAuthority],
    new: &[ServerAuthority],
    revoker: &ServerAuthority,
    target_id: GrantId,
) -> bool {
    let Some(target) = old
        .iter()
        .find(|authority| authority.grant_id == target_id && !authority.revoked)
    else {
        return false;
    };
    if target.grant_id == revoker.grant_id || !is_descendant_of(old, target, revoker) {
        return false;
    }
    let expected: Vec<_> = old
        .iter()
        .filter(|authority| {
            !authority.revoked
                && authority.grant_id != target_id
                && !is_descendant_of(old, authority, target)
        })
        .copied()
        .collect();
    new == expected
}

fn monotonic_epochs_valid(intent: &AuthorizationIntent) -> bool {
    let policy_same = intent.successor_policy_epoch == intent.predecessor_policy_epoch;
    let revocation_same = intent.successor_revocation_epoch == intent.predecessor_revocation_epoch;
    match intent.operation {
        AuthorizedOperation::Rotate => {
            intent.predecessor_key_epoch.checked_add(1) == Some(intent.successor_key_epoch)
                && intent.predecessor_lineage.checked_add(1) == Some(intent.successor_lineage)
                && policy_same
                && revocation_same
        }
        AuthorizedOperation::Repair => {
            intent.successor_key_epoch == intent.predecessor_key_epoch
                && intent.predecessor_lineage.checked_add(1) == Some(intent.successor_lineage)
                && policy_same
                && revocation_same
        }
        AuthorizedOperation::Delegate => {
            intent.successor_key_epoch == intent.predecessor_key_epoch
                && intent.successor_lineage == intent.predecessor_lineage
                && intent.predecessor_policy_epoch.checked_add(1)
                    == Some(intent.successor_policy_epoch)
                && revocation_same
        }
        AuthorizedOperation::Revoke => {
            intent.successor_key_epoch == intent.predecessor_key_epoch
                && intent.successor_lineage == intent.predecessor_lineage
                && intent.predecessor_policy_epoch.checked_add(1)
                    == Some(intent.successor_policy_epoch)
                && intent.predecessor_revocation_epoch.checked_add(1)
                    == Some(intent.successor_revocation_epoch)
        }
        _ => {
            intent.successor_key_epoch == intent.predecessor_key_epoch
                && intent.successor_lineage == intent.predecessor_lineage
                && policy_same
                && revocation_same
        }
    }
}

fn authority_valid(
    authorities: &[ServerAuthority],
    grant: GrantId,
    key: VerifyingKey,
    required: Rights,
    at: Timestamp,
) -> bool {
    if authorities.is_empty()
        || authorities
            .windows(2)
            .any(|pair| pair[0].grant_id >= pair[1].grant_id)
    {
        return false;
    }
    let Some(authority) = authorities
        .iter()
        .find(|candidate| candidate.grant_id == grant && candidate.public_key == key)
    else {
        return false;
    };
    if !authority.permits(required, at) {
        return false;
    }
    if grant == ROOT_GRANT_ID {
        return authority.parent_grant_hash.is_none();
    }
    let Some(root) = authorities
        .iter()
        .find(|candidate| candidate.grant_id == ROOT_GRANT_ID)
    else {
        return false;
    };
    let mut child = authority;
    for _ in 0..authorities.len() {
        let parent = match child.parent_grant_hash {
            None => root,
            Some(commitment) => {
                let Some(parent) = authorities
                    .iter()
                    .find(|candidate| candidate.grant_hash == commitment)
                else {
                    return false;
                };
                parent
            }
        };
        if !parent.permits(Rights::DELEGATE, at)
            || !parent.rights.attenuates_to(child.rights)
            || child.valid_from < parent.valid_from
            || child.valid_until > parent.valid_until
        {
            return false;
        }
        if parent.grant_id == ROOT_GRANT_ID {
            return true;
        }
        child = parent;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SymmetricKey;
    use crate::objects::AttributionMode;
    use crate::objects::grant::MAX_DELEGATION_DEPTH;

    const AT: Timestamp = Timestamp::from_secs(50);

    fn key(marker: u8) -> SigningKey {
        SigningKey::from_seed(&SymmetricKey::new([marker; 32]))
    }

    fn digest(marker: u8) -> Digest {
        Digest::from_bytes([marker; 32])
    }

    fn authority(
        id: GrantId,
        signer: &SigningKey,
        rights: Rights,
        parent: Option<Digest>,
        valid_until: u64,
        revoked: bool,
    ) -> ServerAuthority {
        ServerAuthority {
            grant_id: id,
            grant_hash: if id == ROOT_GRANT_ID {
                Digest::default()
            } else {
                digest(id.as_bytes()[0])
            },
            envelope: (id != ROOT_GRANT_ID).then(|| Locator::from_bytes([id.as_bytes()[0]; 32])),
            parent_grant_hash: parent,
            depth: MAX_DELEGATION_DEPTH,
            public_key: signer.verifying_key(),
            delegate_persona: Some(signer.verifying_key()),
            rights,
            valid_from: Timestamp::EPOCH,
            valid_until: Timestamp::from_secs(valid_until),
            quota: crate::objects::GrantQuota::CONTROLLER,
            revoked,
        }
    }

    fn genesis(authorities: &[ServerAuthority], root: &SigningKey) -> HeadManifest {
        HeadManifest {
            version: Version::CURRENT,
            scope: DropScope::from_bytes([0x31; 16]),
            attribution: AttributionMode::Audit,
            generation: 1,
            previous: None,
            transition_nonce: RequestNonce::from_bytes([0x32; 16]),
            change: HeadChange::Genesis,
            generation_cell: digest(1),
            immutable: digest(2),
            revision_selection: digest(3),
            visibility: digest(4),
            epoch: digest(5),
            expiry: digest(6),
            grants: digest(7),
            witness: digest(8),
            transition: None,
            authorization: None,
            authority_commitment: canonical_authority_set_hash(authorities),
            witness_anchor: None,
            key_epoch: 0,
            selection_lineage: 0,
            policy_epoch: 0,
            revocation_epoch: 0,
            effective_expiry: Timestamp::from_secs(90),
            absolute_max_expiry: Timestamp::from_secs(100),
            authorizer: ROOT_GRANT_ID,
            authorizer_key: root.verifying_key(),
            signature: Signature::from_bytes([0; 64]),
        }
        .sign(root)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "the proof fixture constructs every closed Head-operation delta"
    )]
    fn proof(
        operation: AuthorizedOperation,
        actor_id: GrantId,
        actor: &SigningKey,
        predecessor_authorities: &[ServerAuthority],
        proof_authorities: Vec<ServerAuthority>,
    ) -> (HeadAuthorization, AuthorizationRef) {
        let root = key(1);
        let predecessor = genesis(predecessor_authorities, &root);
        let semantic_transition = operation.is_semantic().then(|| TransitionRef {
            locator: Locator::from_bytes([0x41; 32]),
            commitment: digest(0x42),
        });
        let successor_policy = match operation {
            AuthorizedOperation::Delegate | AuthorizedOperation::Revoke => digest(0x43),
            _ => predecessor.authority_commitment,
        };
        let (policy_epoch, revocation_epoch) = match operation {
            AuthorizedOperation::Delegate => (1, 0),
            AuthorizedOperation::Revoke => (1, 1),
            _ => (0, 0),
        };
        let intent = AuthorizationIntent {
            version: predecessor.version,
            scope: predecessor.scope,
            operation,
            predecessor_manifest: predecessor.commitment(),
            predecessor_generation: 1,
            successor_generation: 2,
            predecessor_policy: predecessor.authority_commitment,
            successor_policy,
            required_right: operation.required_right().normalize(),
            authorizer: actor_id,
            authorizer_key: actor.verifying_key(),
            authorized_at: AT,
            previous: None,
            semantic_transition,
            predecessor_key_epoch: 0,
            successor_key_epoch: u32::from(operation == AuthorizedOperation::Rotate),
            predecessor_lineage: 0,
            successor_lineage: u64::from(matches!(
                operation,
                AuthorizedOperation::Rotate | AuthorizedOperation::Repair
            )),
            predecessor_policy_epoch: 0,
            successor_policy_epoch: policy_epoch,
            predecessor_revocation_epoch: 0,
            successor_revocation_epoch: revocation_epoch,
            nonce: RequestNonce::from_bytes([0x44; 16]),
        };
        let reference = intent.reference(Locator::from_bytes([0x45; 32]));
        let mut successor = predecessor;
        successor.generation = 2;
        successor.previous = Some(predecessor.commitment());
        successor.transition_nonce = RequestNonce::from_bytes([0x46; 16]);
        successor.change = operation.head_change();
        successor.generation_cell = digest(0x47);
        successor.transition = semantic_transition;
        successor.authorization = Some(reference);
        successor.authority_commitment = successor_policy;
        successor.authorizer = actor_id;
        successor.authorizer_key = actor.verifying_key();
        successor.policy_epoch = policy_epoch;
        successor.revocation_epoch = revocation_epoch;
        match operation {
            AuthorizedOperation::Edit | AuthorizedOperation::Merge => {
                successor.revision_selection = digest(0x48);
            }
            AuthorizedOperation::Visibility => successor.visibility = digest(0x49),
            AuthorizedOperation::Expiry => {
                successor.expiry = digest(0x4a);
                successor.effective_expiry = Timestamp::from_secs(80);
            }
            AuthorizedOperation::Rotate => {
                successor.revision_selection = digest(0x4b);
                successor.epoch = digest(0x4c);
                successor.key_epoch = 1;
                successor.selection_lineage = 1;
            }
            AuthorizedOperation::Delegate | AuthorizedOperation::Revoke => {
                successor.grants = digest(0x4d);
            }
            AuthorizedOperation::Witness => {
                successor.witness = digest(0x4e);
                successor.witness_anchor = Some(predecessor.commitment());
            }
            AuthorizedOperation::Repair => {
                successor.revision_selection = digest(0x4f);
                successor.visibility = digest(0x50);
                successor.epoch = digest(0x51);
                successor.selection_lineage = 1;
            }
            AuthorizedOperation::HistoricalImport | AuthorizedOperation::CompactHistory => {
                successor.revision_selection = digest(0x52);
                successor.visibility = digest(0x53);
                successor.epoch = digest(0x54);
            }
        }
        successor = successor.sign(actor);
        (
            HeadAuthorization::sign(
                intent,
                predecessor,
                successor,
                proof_authorities.clone(),
                proof_authorities,
                PolicyTransitionEvidence::None,
                actor,
            ),
            reference,
        )
    }

    /// Binary regression for the pre-v10 transition-authority-laundering shape.
    #[test]
    fn an_editor_signature_cannot_launder_a_controller_only_repair() {
        let root = key(1);
        let editor = key(2);
        let editor_id = GrantId::from_bytes([2; 16]);
        let authorities = vec![
            authority(ROOT_GRANT_ID, &root, Rights::CONTROLLER, None, 100, false),
            authority(editor_id, &editor, Rights::EDITOR, None, 90, false),
        ];
        let (valid_edit, edit_ref) = proof(
            AuthorizedOperation::Edit,
            editor_id,
            &editor,
            &authorities,
            authorities.clone(),
        );
        assert!(valid_edit.verify(edit_ref));

        let (laundered_repair, repair_ref) = proof(
            AuthorizedOperation::Repair,
            editor_id,
            &editor,
            &authorities,
            authorities.clone(),
        );
        assert!(!laundered_repair.verify(repair_ref));
    }

    #[test]
    fn revoked_expired_ancestor_revoked_and_stale_policy_proofs_are_rejected() {
        let root = key(1);
        let editor = key(2);
        let editor_id = GrantId::from_bytes([2; 16]);
        for invalid in [
            authority(editor_id, &editor, Rights::EDITOR, None, 40, false),
            authority(editor_id, &editor, Rights::EDITOR, None, 90, true),
        ] {
            let authorities = vec![
                authority(ROOT_GRANT_ID, &root, Rights::CONTROLLER, None, 100, false),
                invalid,
            ];
            let (proof, reference) = proof(
                AuthorizedOperation::Edit,
                editor_id,
                &editor,
                &authorities,
                authorities.clone(),
            );
            assert!(!proof.verify(reference));
        }

        let parent = key(3);
        let parent_id = GrantId::from_bytes([1; 16]);
        let parent_hash = digest(1);
        let authorities = vec![
            authority(ROOT_GRANT_ID, &root, Rights::CONTROLLER, None, 100, false),
            authority(parent_id, &parent, Rights::CONTROLLER, None, 90, true),
            authority(
                editor_id,
                &editor,
                Rights::EDITOR,
                Some(parent_hash),
                80,
                false,
            ),
        ];
        let (ancestor_revoked, reference) = proof(
            AuthorizedOperation::Edit,
            editor_id,
            &editor,
            &authorities,
            authorities.clone(),
        );
        assert!(!ancestor_revoked.verify(reference));

        let mut stale = authorities;
        stale.pop();
        let (stale_policy, reference) = proof(
            AuthorizedOperation::Edit,
            editor_id,
            &editor,
            &[
                authority(ROOT_GRANT_ID, &root, Rights::CONTROLLER, None, 100, false),
                authority(editor_id, &editor, Rights::EDITOR, None, 90, false),
            ],
            stale,
        );
        assert!(!stale_policy.verify(reference));
    }

    /// Regression for F8-01: a limited live delegator cannot temporarily swap
    /// in a fake controller root and later restore the honest policy.
    #[test]
    fn temporary_policy_and_root_laundering_is_rejected() {
        let root = key(1);
        let delegator = key(2);
        let fake_root = key(3);
        let delegator_id = GrantId::from_bytes([2; 16]);
        let valid = vec![
            authority(ROOT_GRANT_ID, &root, Rights::CONTROLLER, None, 100, false),
            authority(
                delegator_id,
                &delegator,
                Rights::READER | Rights::DELEGATE,
                None,
                90,
                false,
            ),
        ];
        let mut replaced = valid.clone();
        replaced[0] = authority(
            ROOT_GRANT_ID,
            &fake_root,
            Rights::CONTROLLER,
            None,
            100,
            false,
        );
        let predecessor = genesis(&valid, &root);

        assert!(authorities_well_formed(&valid, AttributionMode::Audit));
        assert!(authorities_well_formed(&replaced, AttributionMode::Audit));
        assert!(!policy_transition_valid(
            &valid,
            &replaced,
            AuthorizedOperation::Delegate,
            &PolicyTransitionEvidence::None,
            delegator_id,
            AT,
            &predecessor,
        ));
        assert!(!policy_transition_valid(
            &replaced,
            &valid,
            AuthorizedOperation::Delegate,
            &PolicyTransitionEvidence::None,
            ROOT_GRANT_ID,
            AT,
            &predecessor,
        ));
        assert!(authority_valid(
            &replaced,
            ROOT_GRANT_ID,
            fake_root.verifying_key(),
            Rights::CONTROLLER,
            AT,
        ));
    }
}
