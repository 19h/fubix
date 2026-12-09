//! The transactional state machine.
//!
//! Every function here executes **inside one write transaction**, which is what
//! makes the store's guarantees composable: expiry evaluation, authorization,
//! generation checking, and the state change itself either all happen or none of
//! them do. Splitting authorization from mutation — checking a capability in one
//! request and applying the change in another — is what allows the check to be
//! made against state that no longer holds.
//!
//! # The order of checks is load-bearing
//!
//! §6.2.3 requires that *every mutation checks expiry before authorization and
//! state transition*, and that expired state produce the same external response
//! as missing state. §16.3 requires that missing, expired, deleted, and
//! unauthorized be indistinguishable. Together they fix one order, used by every
//! mutation in this module:
//!
//! ```text
//! 1. replayed nonce?      -> replay the recorded outcome, unchanged
//! 2. tombstoned locator?  -> Unavailable            (§17: no resurrection)
//! 3. object present?      -> Unavailable if not
//! 4. expired?             -> Unavailable            (before authorization)
//! 5. boundary intact?     -> Unavailable if not
//! 6. authorized?          -> Unavailable if not
//! -- everything from here is visible only to an authorized caller --
//! 7. applicable? generation? body hash? expiry range?  -> specific rejection
//! 8. apply
//! ```
//!
//! Steps 2 through 6 all produce the single [`Outcome::Unavailable`]. An
//! unauthenticated prober therefore cannot distinguish a locator that never
//! existed from one that expired, was deleted, or that it simply may not touch.

use fubix_proto::codec::{self, Decode, Encode, Reader, Writer};
use fubix_proto::crypto::Digest;
use fubix_proto::ids::{GrantId, InvitationId, Locator, ROOT_GRANT_ID, RequestNonce};
use fubix_proto::objects::catalog::EPOCH_SECS;
use fubix_proto::objects::grant::MAX_DELEGATION_DEPTH;
use fubix_proto::objects::{
    AttributionMode, AuthorizedOperation, ChildSemantic, Discriminator, Grant,
    GrantAuthorityPolicy, GrantRecord, HeadAuthorization, HeadCiphertexts, HeadTransition,
    MAX_AUTHORIZATION_PROOFS, MAX_HISTORY_OBJECTS, ObjectKind, SealedObject, TargetScope,
    TransitionKind,
};
use fubix_proto::rights::Rights;
use fubix_proto::suite::PROTOCOL_VERSION;
use fubix_proto::time::{Duration, Lifetime, MAX_LIFETIME, Timestamp};
use fubix_proto::wire::{
    DestructiveReceipt, Operation, PurgeManifest, PurgeRequest, RejectionCode, ServerAuthority,
    SignedRequest, authority_set_hash, body_hash, destructive_request_commitment,
    purge_target_set_hash,
};
use redb::{ReadableTable, ReadableTableMetadata, TableDefinition, WriteTransaction};

use crate::command::{
    CasCommand, CreateCommand, IdempotencyBinding, IdempotencyNamespace, PurgeCommand,
};
use crate::error::{Result, StoreError};
use crate::record::{Burial, NonceClaim, NonceRecord, ObjectRecord, Outcome, Tombstone};

/// Trusted result of linearizing a child create against its live Head anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChildPersistence {
    Pending = 1,
    Persisted = 2,
    Retired = 3,
    QuarantinedPending = 4,
    QuarantinedPersisted = 5,
}

impl ChildPersistence {
    const fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::Pending),
            2 => Some(Self::Persisted),
            3 => Some(Self::Retired),
            4 => Some(Self::QuarantinedPending),
            5 => Some(Self::QuarantinedPersisted),
            _ => None,
        }
    }
}

/// Trusted result of linearizing a child create against its live Head anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ChildPermit {
    pub(crate) anchor: Locator,
    pub(crate) head_manifest: Digest,
    pub(crate) head_generation: u64,
    pub(crate) selection_lineage: u64,
    pub(crate) grant_id: fubix_proto::ids::GrantId,
    /// Top-level non-root Grant whose quota is shared by this delegation subtree.
    pub(crate) budget_grant_id: fubix_proto::ids::GrantId,
    pub(crate) required_right: Rights,
    pub(crate) child_kind: ObjectKind,
    pub(crate) child_locator: Locator,
    pub(crate) child_body_hash: Digest,
    pub(crate) child_semantic: Option<ChildSemantic>,
    pub(crate) child_semantic_digest: Option<Digest>,
    pub(crate) grant_commitment: Digest,
    pub(crate) observed_heads: Vec<Digest>,
    pub(crate) observed_visibility: Option<Digest>,
    pub(crate) observed_transition: Option<fubix_proto::objects::TransitionRef>,
    pub(crate) requested_expiry: Timestamp,
    pub(crate) request_commitment: Digest,
    pub(crate) created_at: Timestamp,
    pub(crate) effective_expiry: Timestamp,
    pub(crate) absolute_max_expiry: Timestamp,
    pub(crate) permit_expiry: Timestamp,
    state: ChildPersistence,
    pub(crate) consumed: bool,
    pub(crate) transition: Option<HeadTransition>,
    pub(crate) authorization: Option<HeadAuthorization>,
    pub(crate) grant_envelope: Option<Grant>,
    pub(crate) payload_len: u64,
    pub(crate) history_reserved: bool,
}

impl ChildPermit {
    fn matches(&self, command: &CreateCommand, commitment: Digest) -> bool {
        let context = &command.request.context;
        !matches!(
            self.state,
            ChildPersistence::Retired
                | ChildPersistence::QuarantinedPending
                | ChildPersistence::QuarantinedPersisted
        ) && self.anchor == command.control_anchor.unwrap_or(command.locator)
            && self.head_manifest == context.expected_manifest.unwrap_or_default()
            && self.head_generation == context.expected_generation
            && self.grant_id == context.grant_id
            && (Some(self.required_right) == child_right(command.kind)
                || matches!(
                    command.kind,
                    ObjectKind::HeadTransition | ObjectKind::HeadAuthorization
                ))
            && self.child_kind == command.kind
            && self.child_locator == command.locator
            && self.child_body_hash == body_hash(&command.payload)
            && self.requested_expiry == context.requested_expiry
            && self.request_commitment == commitment
            && command.now < self.permit_expiry
    }
}

impl Encode for ChildPermit {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(29);
        self.anchor.encode(map.key(1));
        self.head_manifest.encode(map.key(2));
        map.key(3).uint(self.head_generation);
        self.grant_id.encode(map.key(4));
        self.required_right.encode(map.key(5));
        self.child_kind.encode(map.key(6));
        self.child_locator.encode(map.key(7));
        self.child_body_hash.encode(map.key(8));
        self.requested_expiry.encode(map.key(9));
        self.request_commitment.encode(map.key(10));
        self.created_at.encode(map.key(11));
        self.effective_expiry.encode(map.key(12));
        self.absolute_max_expiry.encode(map.key(13));
        self.permit_expiry.encode(map.key(14));
        self.grant_commitment.encode(map.key(15));
        {
            let mut heads = map.key(16).array(self.observed_heads.len());
            for head in &self.observed_heads {
                head.encode(heads.item());
            }
            heads.finish();
        }
        match self.observed_visibility {
            None => map.key(17).null(),
            Some(tip) => tip.encode(map.key(17)),
        }
        map.key(18).uint(self.state as u64);
        map.key(19).bool(self.consumed);
        match self.observed_transition {
            None => map.key(20).null(),
            Some(reference) => reference.encode(map.key(20)),
        }
        match &self.transition {
            None => map.key(21).null(),
            Some(transition) => transition.encode(map.key(21)),
        }
        match &self.grant_envelope {
            None => map.key(22).null(),
            Some(grant) => grant.encode(map.key(22)),
        }
        match &self.child_semantic {
            None => map.key(23).null(),
            Some(semantic) => semantic.encode(map.key(23)),
        }
        match self.child_semantic_digest {
            None => map.key(24).null(),
            Some(digest) => digest.encode(map.key(24)),
        }
        map.key(25).uint(self.payload_len);
        map.key(26).bool(self.history_reserved);
        map.key(27).uint(self.selection_lineage);
        match &self.authorization {
            None => map.key(28).null(),
            Some(authorization) => authorization.encode(map.key(28)),
        }
        self.budget_grant_id.encode(map.key(29));
        map.finish();
    }
}

impl Decode for ChildPermit {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let mut value = Self {
            anchor: Locator::decode(map.key(1)?)?,
            head_manifest: Digest::decode(map.key(2)?)?,
            head_generation: map.key(3)?.uint()?,
            selection_lineage: 0,
            grant_id: fubix_proto::ids::GrantId::decode(map.key(4)?)?,
            budget_grant_id: fubix_proto::ids::ROOT_GRANT_ID,
            required_right: Rights::decode(map.key(5)?)?,
            child_kind: ObjectKind::decode(map.key(6)?)?,
            child_locator: Locator::decode(map.key(7)?)?,
            child_body_hash: Digest::decode(map.key(8)?)?,
            requested_expiry: Timestamp::decode(map.key(9)?)?,
            request_commitment: Digest::decode(map.key(10)?)?,
            created_at: Timestamp::decode(map.key(11)?)?,
            effective_expiry: Timestamp::decode(map.key(12)?)?,
            absolute_max_expiry: Timestamp::decode(map.key(13)?)?,
            permit_expiry: Timestamp::decode(map.key(14)?)?,
            grant_commitment: Digest::default(),
            observed_heads: Vec::new(),
            observed_visibility: None,
            state: ChildPersistence::Pending,
            consumed: false,
            observed_transition: None,
            transition: None,
            authorization: None,
            grant_envelope: None,
            child_semantic: None,
            child_semantic_digest: None,
            payload_len: 0,
            history_reserved: false,
        };
        value.grant_commitment = Digest::decode(map.key(15)?)?;
        value.observed_heads = map
            .key(16)?
            .array(fubix_proto::objects::head::MAX_HEADS)?
            .collect(Digest::decode)?;
        value.observed_visibility = map.key(17)?.option(Digest::decode)?;
        value.state = ChildPersistence::from_code(map.key(18)?.uint()?).ok_or(
            codec::CodecError::Invalid("invalid child persistence state"),
        )?;
        value.consumed = map.key(19)?.bool()?;
        value.observed_transition = map
            .key(20)?
            .option(fubix_proto::objects::TransitionRef::decode)?;
        value.transition = map.key(21)?.option(HeadTransition::decode)?;
        value.grant_envelope = map.key(22)?.option(Grant::decode)?;
        value.child_semantic = map.key(23)?.option(ChildSemantic::decode)?;
        value.child_semantic_digest = map.key(24)?.option(Digest::decode)?;
        value.payload_len = map.key(25)?.uint()?;
        value.history_reserved = map.key(26)?.bool()?;
        value.selection_lineage = map.key(27)?.uint()?;
        value.authorization = map.key(28)?.option(HeadAuthorization::decode)?;
        value.budget_grant_id = fubix_proto::ids::GrantId::decode(map.key(29)?)?;
        map.end()?;
        Ok(value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct GrantUsage {
    live_objects: u32,
    live_bytes: u64,
    pending_objects: u32,
    pending_bytes: u64,
}

impl Encode for GrantUsage {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(4);
        map.key(1).uint(u64::from(self.live_objects));
        map.key(2).uint(self.live_bytes);
        map.key(3).uint(u64::from(self.pending_objects));
        map.key(4).uint(self.pending_bytes);
        map.finish();
    }
}

impl Decode for GrantUsage {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let value = Self {
            live_objects: map.key(1)?.u32()?,
            live_bytes: map.key(2)?.uint()?,
            pending_objects: map.key(3)?.u32()?,
            pending_bytes: map.key(4)?.uint()?,
        };
        map.end()?;
        Ok(value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ChildIndexRecord {
    grant_id: GrantId,
    budget_grant_id: GrantId,
    kind: ObjectKind,
    payload_len: u64,
    permit_nonce: RequestNonce,
    permit_expiry: Timestamp,
    state: ChildPersistence,
    selection_lineage: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InvitationClaim {
    pub(crate) anchor: Locator,
    pub(crate) grant: Digest,
    pub(crate) expires_at: Timestamp,
}

impl Encode for InvitationClaim {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(3);
        self.anchor.encode(map.key(1));
        self.grant.encode(map.key(2));
        self.expires_at.encode(map.key(3));
        map.finish();
    }
}

impl Decode for InvitationClaim {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let value = Self {
            anchor: Locator::decode(map.key(1)?)?,
            grant: Digest::decode(map.key(2)?)?,
            expires_at: Timestamp::decode(map.key(3)?)?,
        };
        map.end()?;
        Ok(value)
    }
}

impl Encode for ChildIndexRecord {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(8);
        self.grant_id.encode(map.key(1));
        self.kind.encode(map.key(2));
        map.key(3).uint(self.payload_len);
        self.permit_nonce.encode(map.key(4));
        self.permit_expiry.encode(map.key(5));
        map.key(6).uint(self.state as u64);
        map.key(7).uint(self.selection_lineage);
        self.budget_grant_id.encode(map.key(8));
        map.finish();
    }
}

impl Decode for ChildIndexRecord {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let value = Self {
            grant_id: GrantId::decode(map.key(1)?)?,
            budget_grant_id: ROOT_GRANT_ID,
            kind: ObjectKind::decode(map.key(2)?)?,
            payload_len: map.key(3)?.uint()?,
            permit_nonce: RequestNonce::decode(map.key(4)?)?,
            permit_expiry: Timestamp::decode(map.key(5)?)?,
            state: ChildPersistence::from_code(map.key(6)?.uint()?)
                .ok_or(codec::CodecError::Invalid("invalid child inventory state"))?,
            selection_lineage: map.key(7)?.uint()?,
        };
        let mut value = value;
        value.budget_grant_id = GrantId::decode(map.key(8)?)?;
        map.end()?;
        Ok(value)
    }
}

/// Object metadata, keyed by locator.
pub(crate) const META: TableDefinition<'static, &[u8; 32], &[u8]> = TableDefinition::new("meta");
/// Sealed payloads, keyed by locator.
pub(crate) const DATA: TableDefinition<'static, &[u8; 32], &[u8]> = TableDefinition::new("data");
/// Expiry index: `u64be(expiry) || locator`.
pub(crate) const EXPIRY: TableDefinition<'static, &[u8; 40], ()> = TableDefinition::new("expiry");
/// Tombstones, keyed by locator.
pub(crate) const TOMB: TableDefinition<'static, &[u8; 32], &[u8]> = TableDefinition::new("tomb");
/// Tombstone expiry index: `u64be(absolute_max_expiry) || locator`.
pub(crate) const TOMB_EXPIRY: TableDefinition<'static, &[u8; 40], ()> =
    TableDefinition::new("tomb_expiry");
/// Exact phase outcomes, keyed by `namespace || locator || request_nonce`.
pub(crate) const NONCE: TableDefinition<'static, &[u8; 49], &[u8]> =
    TableDefinition::new("nonce_v10");
/// Outcome expiry index: `u64be(expiry) || namespace || locator || nonce`.
pub(crate) const NONCE_EXPIRY: TableDefinition<'static, &[u8; 57], ()> =
    TableDefinition::new("nonce_expiry_v10");
/// Shard-local ownership of a nonce by one complete external command.
pub(crate) const NONCE_CLAIM: TableDefinition<'static, &[u8; 16], &[u8]> =
    TableDefinition::new("nonce_claim_v10");
/// Nonce-claim expiry index: `u64be(expiry) || nonce`.
pub(crate) const NONCE_CLAIM_EXPIRY: TableDefinition<'static, &[u8; 24], ()> =
    TableDefinition::new("nonce_claim_expiry_v10");
/// Durable child authorization permits, keyed by `anchor || request_nonce`.
pub(crate) const CHILD_PERMIT: TableDefinition<'static, &[u8; 48], &[u8]> =
    TableDefinition::new("child_permit_v10");
/// Permit expiry index: `u64be(expiry) || anchor || request_nonce`.
pub(crate) const CHILD_PERMIT_EXPIRY: TableDefinition<'static, &[u8; 56], ()> =
    TableDefinition::new("child_permit_expiry_v10");
/// Permit lookup by exact `anchor || immutable child locator`.
pub(crate) const CHILD_PERMIT_LOCATOR: TableDefinition<'static, &[u8; 64], &[u8; 16]> =
    TableDefinition::new("child_permit_locator_v10");
/// At most one live transition permit may name a given semantic child.
pub(crate) const TRANSITION_RESERVATION: TableDefinition<'static, &[u8; 64], &[u8; 16]> =
    TableDefinition::new("transition_reservation_v10");
/// Authoritative inventory of every pending or live immutable Drop child.
pub(crate) const CHILD_INDEX: TableDefinition<'static, &[u8; 64], &[u8]> =
    TableDefinition::new("child_index_v10");
/// Anchor-specific locator fences for expired or deleted child authorizations.
pub(crate) const CHILD_FENCE: TableDefinition<'static, &[u8; 64], u64> =
    TableDefinition::new("child_fence_v10");
/// Fence expiry index: `u64be(expiry) || anchor || child`.
pub(crate) const CHILD_FENCE_EXPIRY: TableDefinition<'static, &[u8; 72], ()> =
    TableDefinition::new("child_fence_expiry_v10");
/// Bounded object and byte usage keyed by `anchor || GrantId`.
pub(crate) const GRANT_USAGE: TableDefinition<'static, &[u8; 48], &[u8]> =
    TableDefinition::new("grant_usage_v10");
/// Globally sharded one-use Invitation claims, keyed by InvitationId.
pub(crate) const INVITATION_CLAIM: TableDefinition<'static, &[u8; 16], &[u8]> =
    TableDefinition::new("invitation_claim_v10");
/// Claim expiry index: `u64be(expiry) || InvitationId`.
pub(crate) const INVITATION_CLAIM_EXPIRY: TableDefinition<'static, &[u8; 24], ()> =
    TableDefinition::new("invitation_claim_expiry_v10");
/// Hard storage-schema marker. A populated pre-v10 shard is never reinterpreted.
pub(crate) const SCHEMA: TableDefinition<'static, u64, u64> = TableDefinition::new("schema_v10");
/// Durable server-owned purge operations, keyed by anchor, operation id, and
/// the reserved zero batch index.
pub(crate) const PURGE_BATCH: TableDefinition<'static, &[u8; 52], &[u8]> =
    TableDefinition::new("purge_batch");
/// Destructive operations with unfinished target work or terminal-evidence
/// synchronization, keyed exactly like [`PURGE_BATCH`].
///
/// Keeping a dedicated index is a liveness requirement: scanning the complete
/// receipt table and counting only nonterminal rows makes a nominal budget of
/// one decode an unbounded number of terminal records before finding work.
pub(crate) const PURGE_PENDING: TableDefinition<'static, &[u8; 52], ()> =
    TableDefinition::new("purge_pending_v10_1");
/// Anchor-shard acknowledgement that terminal evidence reached every target
/// shard participating in an operation.
pub(crate) const PURGE_SYNCED: TableDefinition<'static, &[u8; 52], ()> =
    TableDefinition::new("purge_synced_v10_1");
/// Replicated terminal receipt authorizing one target shard to reclaim its
/// operation dispositions after the immutable lifetime boundary.
pub(crate) const PURGE_TERMINAL_EVIDENCE: TableDefinition<'static, &[u8; 52], &[u8]> =
    TableDefinition::new("purge_terminal_evidence_v10_1");
/// Persistent round-robin cursor for nonterminal destructive operations.
///
/// A permanently unavailable target shard must not let the lexicographically
/// first operation consume every bounded collector pass on its anchor shard.
pub(crate) const PURGE_PENDING_CURSOR: TableDefinition<'static, u8, &[u8; 52]> =
    TableDefinition::new("purge_pending_cursor_v10_1");
/// Expiry index for terminal purge operations and target-shard dispositions.
pub(crate) const PURGE_BATCH_EXPIRY: TableDefinition<'static, &[u8; 60], ()> =
    TableDefinition::new("purge_batch_expiry");
/// Durable per-target disposition, keyed by `anchor || operation_id || target`.
///
/// This record is committed in the same target-shard transaction as deletion.
/// It is therefore the idempotent bridge across the target/anchor shard commit
/// boundary: an anchor cursor may lag, but replay recovers the same accounting.
pub(crate) const PURGE_DISPOSITION: TableDefinition<'static, &[u8; 80], u8> =
    TableDefinition::new("purge_disposition_v10_1");
/// Marker for the v10.1 destructive-operation row/index format.
///
/// Protocol v10 used the same `purge_batch` table with a weaker record shape.
/// Those rows cannot be resumed safely because they do not carry the complete
/// signed begin command, authorizing authority, or durable cursor. A separate
/// marker prevents them from being discovered only after the service is live.
pub(crate) const PURGE_STATE_SCHEMA: TableDefinition<'static, u64, u64> =
    TableDefinition::new("purge_state_schema_v10_1");
// Version 3 installs mandatory signed node boundaries. Version-2 binaries
// reject this marker instead of silently reopening a store without verification.
const PURGE_STATE_SCHEMA_VERSION: u64 = 3;
/// Persistent bounded-scan cursor for the object-expiry index.
///
/// A frozen Head at the beginning of the expiry index must not permanently
/// consume every bounded pass. Persisting the last examined key gives later
/// passes a fair starting point without turning `budget` into an unbounded scan.
pub(crate) const OBJECT_EXPIRY_CURSOR: TableDefinition<'static, u8, &[u8; 40]> =
    TableDefinition::new("object_expiry_cursor_v10_1");
/// Persistent bounded-scan cursor for the child-permit expiry index.
pub(crate) const CHILD_PERMIT_EXPIRY_CURSOR: TableDefinition<'static, u8, &[u8; 56]> =
    TableDefinition::new("child_permit_expiry_cursor_v10_1");
/// Persistent bounded-scan cursor for destructive-operation expiry.
///
/// This is an exclusive scan boundary, not a reference to a live index row.
/// Collection and repair may remove that row without invalidating the boundary.
/// A complete sweep wraps it; a boundary beyond the horizon starts a new sweep.
pub(crate) const PURGE_BATCH_EXPIRY_CURSOR: TableDefinition<'static, u8, &[u8; 60]> =
    TableDefinition::new("purge_batch_expiry_cursor_v10_1");
const COLLECT_CURSOR_KEY: u8 = 0;

/// How long a recorded request outcome is retained for idempotent replay.
pub const NONCE_RETENTION: Duration = Duration::from_secs(24 * 3600);
/// Maximum time between a linearized child authorization and its persistence.
pub(crate) const CHILD_PERMIT_TTL: Duration = Duration::from_secs(10 * 60);
/// Maximum immutable children (including pending reservations) per Drop.
pub(crate) const MAX_DROP_CHILD_OBJECTS: u32 = 4_096;
/// Maximum immutable ciphertext bytes per Drop.
pub(crate) const MAX_DROP_CHILD_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum outstanding create reservations held by one Grant.
pub(crate) const MAX_GRANT_PENDING_OBJECTS: u32 = 8;
/// Capacity unavailable to delegated writers so a controller can repair/delete.
pub(crate) const CONTROLLER_OBJECT_RESERVE: u32 = 64;
/// Byte capacity unavailable to delegated writers.
pub(crate) const CONTROLLER_BYTE_RESERVE: u64 = 8 * 1024 * 1024;
/// History capacity unavailable to delegated writers.
pub(crate) const CONTROLLER_HISTORY_RESERVE: u32 = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
struct PurgeOperationRecord {
    operation: Operation,
    expected_generation: u64,
    expected_manifest: Digest,
    manifest: PurgeManifest,
    batch_index: u32,
    finalize: bool,
    targets: Vec<Locator>,
    request_commitment: Digest,
    authorized_at: Timestamp,
    absolute_max_expiry: Timestamp,
    completed: bool,
    terminal: bool,
    expires_at: Timestamp,
    next_index: u32,
    removed_count: u32,
    missing_count: u32,
    canonical_begin_request: Vec<u8>,
    predecessor_authority_commitment: Digest,
    authorizing_authority: Option<ServerAuthority>,
    terminal_sync_next: u32,
}

impl Encode for PurgeOperationRecord {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(20);
        map.key(1).uint(match self.operation {
            Operation::Purge => 1,
            Operation::Delete => 2,
            Operation::CompactHistory => 3,
            _ => 0,
        });
        map.key(2).uint(self.expected_generation);
        self.expected_manifest.encode(map.key(3));
        self.manifest.encode(map.key(4));
        map.key(5).uint(u64::from(self.batch_index));
        map.key(6).bool(self.finalize);
        let mut targets = map.key(7).array(self.targets.len());
        for target in &self.targets {
            target.encode(targets.item());
        }
        targets.finish();
        self.request_commitment.encode(map.key(8));
        self.authorized_at.encode(map.key(9));
        map.key(10).bool(self.completed);
        self.expires_at.encode(map.key(11));
        self.absolute_max_expiry.encode(map.key(12));
        map.key(13).bool(self.terminal);
        map.key(14).uint(u64::from(self.next_index));
        map.key(15).uint(u64::from(self.removed_count));
        map.key(16).uint(u64::from(self.missing_count));
        map.key(17).bytes(&self.canonical_begin_request);
        self.predecessor_authority_commitment.encode(map.key(18));
        match self.authorizing_authority {
            Some(authority) => authority.encode(map.key(19)),
            None => map.key(19).null(),
        }
        map.key(20).uint(u64::from(self.terminal_sync_next));
        map.finish();
    }
}

impl Decode for PurgeOperationRecord {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let operation = match map.key(1)?.uint()? {
            1 => Operation::Purge,
            2 => Operation::Delete,
            3 => Operation::CompactHistory,
            _ => return Err(codec::CodecError::Invalid("invalid purge operation")),
        };
        let expected_generation = map.key(2)?.uint()?;
        let expected_manifest = Digest::decode(map.key(3)?)?;
        let manifest = PurgeManifest::decode(map.key(4)?)?;
        let batch_index = map.key(5)?.u32()?;
        let finalize = map.key(6)?.bool()?;
        let targets = map
            .key(7)?
            .array(MAX_DROP_CHILD_OBJECTS as usize)?
            .collect(Locator::decode)?;
        let request_commitment = Digest::decode(map.key(8)?)?;
        let authorized_at = Timestamp::decode(map.key(9)?)?;
        let completed = map.key(10)?.bool()?;
        let expires_at = Timestamp::decode(map.key(11)?)?;
        let absolute_max_expiry = Timestamp::decode(map.key(12)?)?;
        let terminal = if map.remaining() == 0 {
            false
        } else {
            map.key(13)?.bool()?
        };
        // Old v10 chunk records decode fail-closed: they can be retained for
        // replay-window cleanup, but never become an executable v10.1 plan.
        let next_index = if map.remaining() == 0 {
            u32::MAX
        } else {
            map.key(14)?.u32()?
        };
        let removed_count = if map.remaining() == 0 {
            0
        } else {
            map.key(15)?.u32()?
        };
        let missing_count = if map.remaining() == 0 {
            0
        } else {
            map.key(16)?.u32()?
        };
        let canonical_begin_request = if map.remaining() == 0 {
            Vec::new()
        } else {
            map.key(17)?
                .bytes_max(fubix_proto::wire::MAX_FRAME)?
                .to_vec()
        };
        let predecessor_authority_commitment = if map.remaining() == 0 {
            Digest::default()
        } else {
            Digest::decode(map.key(18)?)?
        };
        let authorizing_authority = if map.remaining() == 0 {
            // Old rows remain decodable for fail-closed diagnosis, but the
            // absent evidence prevents them from becoming executable v10.1
            // operations.
            None
        } else {
            map.key(19)?.option(ServerAuthority::decode)?
        };
        // v10.1 rows produced before terminal evidence was replicated have no
        // synchronization cursor. Treat them as wholly unsynchronized so the
        // schema upgrade safely replays the idempotent fan-out.
        let terminal_sync_next = if map.remaining() == 0 {
            0
        } else {
            map.key(20)?.u32()?
        };
        map.end()?;
        Ok(Self {
            operation,
            expected_generation,
            expected_manifest,
            manifest,
            batch_index,
            finalize,
            targets,
            request_commitment,
            authorized_at,
            absolute_max_expiry,
            completed,
            terminal,
            expires_at,
            next_index,
            removed_count,
            missing_count,
            canonical_begin_request,
            predecessor_authority_commitment,
            authorizing_authority,
            terminal_sync_next,
        })
    }
}

/// The only state the facade may use to execute a purge after authorization.
/// Every field is reloaded from the durable anchor-shard record on a retry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PurgeExecution {
    pub(crate) anchor: Locator,
    pub(crate) operation: Operation,
    pub(crate) expected_generation: u64,
    pub(crate) expected_manifest: Digest,
    pub(crate) manifest: PurgeManifest,
    pub(crate) batch_index: u32,
    pub(crate) finalize: bool,
    pub(crate) targets: Vec<Locator>,
    pub(crate) request_commitment: Digest,
    pub(crate) authorized_at: Timestamp,
    pub(crate) absolute_max_expiry: Timestamp,
    pub(crate) next_index: u32,
    pub(crate) removed_count: u32,
    pub(crate) missing_count: u32,
    pub(crate) terminal: bool,
    pub(crate) terminal_sync_next: u32,
}

/// One bounded round-robin scan of the durable destructive-operation queue.
///
/// Corrupt operation records are reported separately from valid executions so
/// the cursor transaction can commit and later operations on the same shard can
/// still make progress. The facade surfaces the corruption after attempting the
/// valid work returned by this scan.
#[derive(Debug, Default)]
pub(crate) struct PendingPurgeScan {
    pub(crate) executions: Vec<PurgeExecution>,
    pub(crate) corrupt_records: usize,
    pub(crate) had_work: bool,
}

impl PurgeExecution {
    pub(crate) fn receipt(&self) -> DestructiveReceipt {
        DestructiveReceipt {
            operation: self.operation,
            locator: self.anchor,
            expected_generation: self.expected_generation,
            expected_manifest: self.expected_manifest,
            manifest: self.manifest,
            request_commitment: self.request_commitment,
            absolute_max_expiry: self.absolute_max_expiry,
            target_count: u32::try_from(self.targets.len()).unwrap_or(u32::MAX),
            removed_count: self.removed_count,
            missing_count: self.missing_count,
            terminal_manifest: purge_target_set_hash(&self.targets),
        }
    }

    pub(crate) fn same_operation(&self, other: &Self) -> bool {
        self.anchor == other.anchor
            && self.operation == other.operation
            && self.expected_generation == other.expected_generation
            && self.expected_manifest == other.expected_manifest
            && self.manifest == other.manifest
            && self.batch_index == other.batch_index
            && self.finalize == other.finalize
            && self.targets == other.targets
            && self.request_commitment == other.request_commitment
            && self.authorized_at == other.authorized_at
            && self.absolute_max_expiry == other.absolute_max_expiry
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthorizedPurge {
    pub(crate) outcome: Outcome,
    pub(crate) execution: Option<PurgeExecution>,
}

impl PurgeOperationRecord {
    fn execution(&self, anchor: Locator) -> PurgeExecution {
        PurgeExecution {
            anchor,
            operation: self.operation,
            expected_generation: self.expected_generation,
            expected_manifest: self.expected_manifest,
            manifest: self.manifest,
            batch_index: self.batch_index,
            finalize: self.finalize,
            targets: self.targets.clone(),
            request_commitment: self.request_commitment,
            authorized_at: self.authorized_at,
            absolute_max_expiry: self.absolute_max_expiry,
            next_index: self.next_index,
            removed_count: self.removed_count,
            missing_count: self.missing_count,
            terminal: self.terminal,
            terminal_sync_next: self.terminal_sync_next,
        }
    }

    fn matches_execution(&self, execution: &PurgeExecution) -> bool {
        self.execution(execution.anchor) == *execution
    }

    fn receipt(&self, anchor: Locator) -> DestructiveReceipt {
        DestructiveReceipt {
            operation: self.operation,
            locator: anchor,
            expected_generation: self.expected_generation,
            expected_manifest: self.expected_manifest,
            manifest: self.manifest,
            request_commitment: self.request_commitment,
            absolute_max_expiry: self.absolute_max_expiry,
            target_count: u32::try_from(self.targets.len()).unwrap_or(u32::MAX),
            removed_count: self.removed_count,
            missing_count: self.missing_count,
            terminal_manifest: purge_target_set_hash(&self.targets),
        }
    }
}

/// Loads one exact durable operation, including terminal state, for racing
/// drivers to reconcile without reauthorization.
pub(crate) fn purge_execution(
    txn: &WriteTransaction,
    anchor: Locator,
    operation_id: RequestNonce,
) -> Result<Option<PurgeExecution>> {
    let key = purge_batch_key(anchor, operation_id, 0);
    txn.open_table(PURGE_BATCH)?
        .get(&key)?
        .map(|stored| {
            let record: PurgeOperationRecord = decode(stored.value(), "purge operation")?;
            if !purge_record_is_executable(anchor, &record)
                || (!record.terminal && !purge_anchor_state_valid(txn, anchor, &record)?)
            {
                return Err(StoreError::Corrupt {
                    context: "purge operation is malformed",
                });
            }
            Ok(record.execution(anchor))
        })
        .transpose()
}

fn terminal_purge_receipt(
    txn: &WriteTransaction,
    anchor: Locator,
    manifest: PurgeManifest,
    batch_index: u32,
    request_commitment: Digest,
    now: Timestamp,
) -> Result<Option<DestructiveReceipt>> {
    let Some(record) = load_purge_record(txn, anchor, manifest, batch_index)? else {
        return Ok(None);
    };
    if !record.terminal
        || record.request_commitment != request_commitment
        || now.is_at_or_after(record.expires_at)
    {
        return Ok(None);
    }
    if !purge_record_is_executable(anchor, &record)
        || !purge_anchor_state_valid(txn, anchor, &record)?
        || record.next_index as usize != record.targets.len()
        || !record.completed
    {
        return Err(StoreError::Corrupt {
            context: "terminal purge operation has invalid accounting",
        });
    }
    let receipt = record.receipt(anchor);
    if record.operation == Operation::Delete {
        let tombstones = txn.open_table(TOMB)?;
        let Some(stored) = tombstones.get(anchor.as_bytes())? else {
            return Err(StoreError::Corrupt {
                context: "terminal Delete has no Head tombstone",
            });
        };
        let tombstone: Tombstone = decode(stored.value(), "terminal Delete tombstone")?;
        if tombstone.cause != Burial::Deleted
            || tombstone.absolute_max_expiry != receipt.absolute_max_expiry
            || tombstone.terminal_commitment != Some(receipt.commitment())
        {
            return Err(StoreError::Corrupt {
                context: "terminal Delete tombstone does not match its receipt",
            });
        }
    }
    Ok(Some(receipt))
}

fn purge_record_is_executable(anchor: Locator, record: &PurgeOperationRecord) -> bool {
    let Ok(begin) = PurgeRequest::from_canonical(&record.canonical_begin_request) else {
        return false;
    };
    let Some(authorizer) = record.authorizing_authority else {
        return false;
    };
    let context = begin.request.context;
    let target_count = u32::try_from(record.targets.len()).ok();
    let processed = record.removed_count.checked_add(record.missing_count);
    let ordered = record.targets.windows(2).all(|pair| pair[0] < pair[1]);
    let expected_batches = target_count.map(|count| {
        count.div_ceil(u32::try_from(fubix_proto::wire::MAX_PURGE_TARGETS).unwrap_or(u32::MAX))
    });
    let signed_targets_match = match record.operation {
        Operation::Purge => begin.targets == record.targets,
        Operation::Delete | Operation::CompactHistory => begin.targets.is_empty(),
        _ => false,
    };
    context.protocol_version == PROTOCOL_VERSION
        && context.operation == record.operation
        && context.locator == anchor
        && context.expected_generation == record.expected_generation
        && context.expected_manifest == Some(record.expected_manifest)
        && context.object_kind == ObjectKind::Head
        && context.body_hash == body_hash(&begin.body())
        && (begin.compaction.is_some() == (record.operation == Operation::CompactHistory))
        && begin.compaction.as_ref().is_none_or(|cutover| {
            compaction_context_matches(&begin.request, cutover)
                && cutover.request.verify(authorizer.public_key)
        })
        && context.authority_set_hash == authority_set_hash(None)
        && context.control_anchor.is_none()
        && context.requested_expiry == Timestamp::EPOCH
        && context.key_epoch == 0
        && context.grant_id == authorizer.grant_id
        && authorizer.permits(record.operation.required_rights(), record.authorized_at)
        && begin.request.verify(authorizer.public_key)
        && begin.manifest == record.manifest
        && begin.batch_index == record.batch_index
        && begin.finalize == record.finalize
        && signed_targets_match
        && destructive_request_commitment(&begin) == record.request_commitment
        && record.batch_index == 0
        && record.finalize
        && record.expires_at == record.absolute_max_expiry
        && !record
            .authorized_at
            .is_at_or_after(record.absolute_max_expiry)
        && ordered
        && target_count.is_some_and(|count| count <= fubix_proto::wire::MAX_PURGE_TOTAL_TARGETS)
        && processed == Some(record.next_index)
        && target_count.is_some_and(|count| record.next_index <= count)
        && target_count.is_some_and(|count| record.terminal_sync_next <= count)
        && (record.terminal || record.terminal_sync_next == 0)
        && (record.completed == record.terminal)
        && (!record.terminal || target_count.is_some_and(|count| record.next_index == count))
        && match record.operation {
            Operation::Purge => {
                target_count.is_some_and(|count| {
                    count > 0
                        && record.manifest.total_targets == count
                        && Some(record.manifest.batch_count) == expected_batches
                }) && record.manifest.target_set_hash == purge_target_set_hash(&record.targets)
            }
            Operation::Delete | Operation::CompactHistory => {
                record.manifest.total_targets == 0
                    && record.manifest.batch_count == 0
                    && record.manifest.target_set_hash == purge_target_set_hash(&[])
            }
            _ => false,
        }
}

fn purge_anchor_state_valid(
    txn: &WriteTransaction,
    anchor: Locator,
    record: &PurgeOperationRecord,
) -> Result<bool> {
    if record.terminal {
        if record.operation == Operation::Delete {
            if load(txn, anchor)?.is_some() {
                return Ok(false);
            }
            let receipt = record.receipt(anchor);
            return txn
                .open_table(TOMB)?
                .get(anchor.as_bytes())?
                .map(|stored| decode::<Tombstone>(stored.value(), "terminal Delete tombstone"))
                .transpose()
                .map(|tombstone| {
                    tombstone.is_some_and(|tombstone| {
                        tombstone.cause == Burial::Deleted
                            && tombstone.absolute_max_expiry == record.absolute_max_expiry
                            && tombstone.terminal_commitment == Some(receipt.commitment())
                    })
                });
        }
        // Purge retains a live Drop and releases the freeze. Its Head may
        // legitimately advance immediately afterward, so terminal replay must
        // not require the old generation or authority set to remain current.
        // The exact signed begin command and predecessor commitments remain in
        // the operation record; the surviving anchor need only preserve its
        // immutable identity/lifetime. A later operation may own a new freeze.
        if load(txn, anchor)?.is_some_and(|head| {
            head.kind == ObjectKind::Head && head.absolute_max_expiry == record.absolute_max_expiry
        }) {
            return Ok(true);
        }
        // A later, separately authorized Delete may already have removed the
        // retained Head. That lifecycle transition does not invalidate this
        // earlier Purge receipt.
        return txn
            .open_table(TOMB)?
            .get(anchor.as_bytes())?
            .map(|stored| decode::<Tombstone>(stored.value(), "post-Purge Delete tombstone"))
            .transpose()
            .map(|tombstone| {
                tombstone.is_some_and(|tombstone| {
                    matches!(tombstone.cause, Burial::Deleted | Burial::Expired)
                        && tombstone.absolute_max_expiry == record.absolute_max_expiry
                })
            });
    }
    let Some(head) = load(txn, anchor)? else {
        return Ok(false);
    };
    let Some(sealed) = load_sealed(txn, anchor)? else {
        return Ok(false);
    };
    let Some(manifest) = sealed.header.head_manifest else {
        return Ok(false);
    };
    let Some(authorizer) = record.authorizing_authority else {
        return Ok(false);
    };
    let begin = PurgeRequest::from_canonical(&record.canonical_begin_request).map_err(|_| {
        StoreError::Corrupt {
            context: "purge begin command is malformed",
        }
    })?;
    let expected = match &begin.compaction {
        Some(cutover) => {
            let Some(manifest) = cutover.payload.header.head_manifest else {
                return Ok(false);
            };
            (manifest.generation, manifest.commitment())
        }
        None => (record.expected_generation, record.expected_manifest),
    };
    Ok(head.kind == ObjectKind::Head
        && head.generation == expected.0
        && head.absolute_max_expiry == record.absolute_max_expiry
        && head.deleting != record.terminal
        && manifest.generation == expected.0
        && manifest.absolute_max_expiry == record.absolute_max_expiry
        && manifest.commitment() == expected.1
        && manifest.authority_commitment == record.predecessor_authority_commitment
        && authorize(
            &head.authorities,
            &begin.request,
            record.operation.required_rights(),
            record.authorized_at,
        ) == Some(&authorizer))
}

fn validate_pending_purge(txn: &WriteTransaction, key: [u8; 52]) -> Result<PurgeExecution> {
    let table = txn.open_table(PURGE_BATCH)?;
    let Some(value) = table.get(&key)? else {
        return Err(StoreError::Corrupt {
            context: "pending purge index has no operation record",
        });
    };
    let record: PurgeOperationRecord = decode(value.value(), "purge operation")?;
    let anchor = Locator::from_slice(&key[..32]).ok_or(StoreError::Corrupt {
        context: "purge operation anchor key",
    })?;
    if key[32..48] != *record.manifest.operation_id.as_bytes()
        || key[48..] != 0u32.to_be_bytes()
        || !purge_record_is_executable(anchor, &record)
    {
        return Err(StoreError::Corrupt {
            context: "purge operation is malformed",
        });
    }
    if !record.terminal && !purge_anchor_state_valid(txn, anchor, &record)? {
        return Err(StoreError::Corrupt {
            context: "purge operation lost its authenticated anchor state",
        });
    }
    Ok(record.execution(anchor))
}

/// Loads bounded server-owned operation work for autonomous restart.
///
/// Selection is round-robin and persists its last returned key. Consequently a
/// transiently failing operation cannot permanently starve later operations on
/// the same anchor shard when the configured budget is smaller than the queue.
pub(crate) fn pending_purges(txn: &WriteTransaction, budget: usize) -> Result<PendingPurgeScan> {
    if budget == 0 {
        return Ok(PendingPurgeScan::default());
    }

    let previous_cursor = txn
        .open_table(PURGE_PENDING_CURSOR)?
        .get(&COLLECT_CURSOR_KEY)?
        .map(|stored| *stored.value());
    let index = txn.open_table(PURGE_PENDING)?;
    if index.len()? == 0 {
        txn.open_table(PURGE_PENDING_CURSOR)?
            .remove(&COLLECT_CURSOR_KEY)?;
        return Ok(PendingPurgeScan::default());
    }

    let mut keys = Vec::with_capacity(budget);
    if let Some(cursor) = previous_cursor {
        for entry in index.range::<&[u8; 52]>(&cursor..)? {
            let (key, _) = entry?;
            let key = *key.value();
            if key == cursor {
                continue;
            }
            keys.push(key);
            if keys.len() == budget {
                break;
            }
        }
        if keys.len() < budget {
            for entry in index.range::<&[u8; 52]>(..&cursor)? {
                let (key, _) = entry?;
                keys.push(*key.value());
                if keys.len() == budget {
                    break;
                }
            }
        }
        // The previous cursor is the least-recently attempted operation. Include
        // it only after every other key in the ring, so a single failing operation
        // is retried rather than becoming permanently invisible.
        if keys.len() < budget && index.get(&cursor)?.is_some() {
            keys.push(cursor);
        }
    } else {
        for entry in index.iter()?.take(budget) {
            let (key, _) = entry?;
            keys.push(*key.value());
        }
    }
    drop(index);

    if let Some(last) = keys.last() {
        txn.open_table(PURGE_PENDING_CURSOR)?
            .insert(&COLLECT_CURSOR_KEY, last)?;
    }
    let mut scan = PendingPurgeScan {
        executions: Vec::with_capacity(keys.len()),
        corrupt_records: 0,
        had_work: true,
    };
    for key in keys {
        match validate_pending_purge(txn, key) {
            Ok(execution) => scan.executions.push(execution),
            Err(StoreError::Corrupt { .. }) => {
                scan.corrupt_records = scan.corrupt_records.saturating_add(1);
            }
            Err(error) => return Err(error),
        }
    }
    Ok(scan)
}

fn remove_pending_purge(txn: &WriteTransaction, key: &[u8; 52]) -> Result<()> {
    txn.open_table(PURGE_PENDING)?.remove(key)?;
    let cursor_matches = txn
        .open_table(PURGE_PENDING_CURSOR)?
        .get(&COLLECT_CURSOR_KEY)?
        .is_some_and(|stored| stored.value() == key);
    if cursor_matches {
        txn.open_table(PURGE_PENDING_CURSOR)?
            .remove(&COLLECT_CURSOR_KEY)?;
    }
    Ok(())
}

fn purge_batch_key(anchor: Locator, operation_id: RequestNonce, batch_index: u32) -> [u8; 52] {
    let mut key = [0u8; 52];
    key[..32].copy_from_slice(anchor.as_bytes());
    key[32..48].copy_from_slice(operation_id.as_bytes());
    key[48..].copy_from_slice(&batch_index.to_be_bytes());
    key
}

fn purge_batch_expiry_key(expiry: Timestamp, batch_key: [u8; 52]) -> [u8; 60] {
    let mut key = [0u8; 60];
    key[..8].copy_from_slice(&expiry.as_secs().to_be_bytes());
    key[8..].copy_from_slice(&batch_key);
    key
}

fn purge_disposition_key(anchor: Locator, operation_id: RequestNonce, target: Locator) -> [u8; 80] {
    let mut key = [0u8; 80];
    key[..32].copy_from_slice(anchor.as_bytes());
    key[32..48].copy_from_slice(operation_id.as_bytes());
    key[48..].copy_from_slice(target.as_bytes());
    key
}

fn clear_purge_dispositions(txn: &WriteTransaction, batch_key: &[u8; 52]) -> Result<()> {
    let mut first = [0u8; 80];
    first[..48].copy_from_slice(&batch_key[..48]);
    let mut last = [0xff; 80];
    last[..48].copy_from_slice(&batch_key[..48]);
    let keys = txn
        .open_table(PURGE_DISPOSITION)?
        .range::<&[u8; 80]>(&first..=&last)?
        .map(|entry| entry.map(|(key, _)| *key.value()))
        .collect::<core::result::Result<Vec<_>, _>>()?;
    let mut table = txn.open_table(PURGE_DISPOSITION)?;
    for key in keys {
        table.remove(&key)?;
    }
    Ok(())
}

fn child_permit_key(anchor: Locator, nonce: RequestNonce) -> [u8; 48] {
    let mut key = [0u8; 48];
    key[..32].copy_from_slice(anchor.as_bytes());
    key[32..].copy_from_slice(nonce.as_bytes());
    key
}

fn child_permit_expiry_key(expiry: Timestamp, permit_key: [u8; 48]) -> [u8; 56] {
    let mut key = [0u8; 56];
    key[..8].copy_from_slice(&expiry.as_secs().to_be_bytes());
    key[8..].copy_from_slice(&permit_key);
    key
}

fn child_permit_locator_key(anchor: Locator, child: Locator) -> [u8; 64] {
    let mut key = [0u8; 64];
    key[..32].copy_from_slice(anchor.as_bytes());
    key[32..].copy_from_slice(child.as_bytes());
    key
}

fn child_fence_expiry_key(expiry: Timestamp, fence_key: [u8; 64]) -> [u8; 72] {
    let mut key = [0u8; 72];
    key[..8].copy_from_slice(&expiry.as_secs().to_be_bytes());
    key[8..].copy_from_slice(&fence_key);
    key
}

fn is_child_fenced(
    txn: &WriteTransaction,
    anchor: Locator,
    child: Locator,
    now: Timestamp,
) -> Result<bool> {
    Ok(txn
        .open_table(CHILD_FENCE)?
        .get(&child_permit_locator_key(anchor, child))?
        .is_some_and(|expiry| now.as_secs() < expiry.value()))
}

fn fence_child_authorization(
    txn: &WriteTransaction,
    anchor: Locator,
    child: Locator,
    absolute_max_expiry: Timestamp,
) -> Result<()> {
    let key = child_permit_locator_key(anchor, child);
    let mut table = txn.open_table(CHILD_FENCE)?;
    if let Some(existing) = table.get(&key)? {
        let existing = Timestamp::from_secs(existing.value());
        if existing >= absolute_max_expiry {
            return Ok(());
        }
        txn.open_table(CHILD_FENCE_EXPIRY)?
            .remove(&child_fence_expiry_key(existing, key))?;
    }
    table.insert(&key, absolute_max_expiry.as_secs())?;
    drop(table);
    txn.open_table(CHILD_FENCE_EXPIRY)?
        .insert(&child_fence_expiry_key(absolute_max_expiry, key), ())?;
    Ok(())
}

fn indexed_children(
    txn: &WriteTransaction,
    anchor: Locator,
) -> Result<Vec<(Locator, ChildIndexRecord)>> {
    let mut first = [0u8; 64];
    first[..32].copy_from_slice(anchor.as_bytes());
    let mut last = [0xff; 64];
    last[..32].copy_from_slice(anchor.as_bytes());
    let table = txn.open_table(CHILD_INDEX)?;
    let entries = table
        .range::<&[u8; 64]>(&first..=&last)?
        .map(|entry| {
            let (key, value) = entry?;
            let locator = Locator::from_slice(&key.value()[32..]).ok_or(StoreError::Corrupt {
                context: "child inventory locator",
            })?;
            let record = decode(value.value(), "child inventory entry")?;
            Ok((locator, record))
        })
        .collect::<Result<Vec<_>>>()?;
    if entries.len() > MAX_DROP_CHILD_OBJECTS as usize {
        return Err(StoreError::Corrupt {
            context: "child inventory bound",
        });
    }
    Ok(entries)
}

fn has_inflight_head_mutation(
    txn: &WriteTransaction,
    anchor: Locator,
    inventory: &[(Locator, ChildIndexRecord)],
    purge_targets: &[Locator],
) -> Result<bool> {
    for (child, indexed) in inventory {
        if purge_targets.binary_search(child).is_ok() {
            continue;
        }
        if indexed.state != ChildPersistence::Persisted || indexed.kind == ObjectKind::Attachment {
            continue;
        }
        let key = child_permit_key(anchor, indexed.permit_nonce);
        let permit = txn
            .open_table(CHILD_PERMIT)?
            .get(&key)?
            .map(|stored| decode::<ChildPermit>(stored.value(), "child permit"))
            .transpose()?
            .ok_or(StoreError::Corrupt {
                context: "child inventory has no permit",
            })?;
        if !permit.consumed
            && !matches!(
                permit.state,
                ChildPersistence::Retired
                    | ChildPersistence::QuarantinedPending
                    | ChildPersistence::QuarantinedPersisted
            )
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn remove_child_accounting(
    txn: &WriteTransaction,
    anchor: Locator,
    child: Locator,
    indexed: ChildIndexRecord,
) -> Result<()> {
    let permit_key = child_permit_key(anchor, indexed.permit_nonce);
    let permit = txn
        .open_table(CHILD_PERMIT)?
        .get(&permit_key)?
        .map(|stored| decode::<ChildPermit>(stored.value(), "child permit"))
        .transpose()?;
    if let Some(permit) = permit.as_ref() {
        if permit.anchor != anchor
            || permit.child_locator != child
            || permit.grant_id != indexed.grant_id
            || permit.budget_grant_id != indexed.budget_grant_id
            || permit.permit_expiry != indexed.permit_expiry
        {
            return Err(StoreError::Corrupt {
                context: "child permit inventory binding",
            });
        }
        release_transition_reservation(txn, indexed.permit_nonce, permit)?;
    }
    txn.open_table(CHILD_PERMIT)?.remove(&permit_key)?;
    txn.open_table(CHILD_PERMIT_EXPIRY)?
        .remove(&child_permit_expiry_key(indexed.permit_expiry, permit_key))?;
    txn.open_table(CHILD_PERMIT_LOCATOR)?
        .remove(&child_permit_locator_key(anchor, child))?;
    // If the removed object is itself a semantic child, invalidate any
    // certificate reservation that named it before the certificate can commit.
    txn.open_table(TRANSITION_RESERVATION)?
        .remove(&child_permit_locator_key(anchor, child))?;

    let Some(mut anchor_record) = load(txn, anchor)? else {
        txn.open_table(CHILD_INDEX)?
            .remove(&child_permit_locator_key(anchor, child))?;
        return Ok(());
    };
    let mut usage = load_grant_usage(txn, anchor, indexed.grant_id)?;
    let mut budget_usage = (indexed.budget_grant_id != indexed.grant_id)
        .then(|| load_grant_usage(txn, anchor, indexed.budget_grant_id))
        .transpose()?;
    if indexed.state == ChildPersistence::Retired {
        // Collection already released the pending counters before asking the
        // facade to durably fence the possible cross-shard write.
    } else if matches!(
        indexed.state,
        ChildPersistence::Persisted | ChildPersistence::QuarantinedPersisted
    ) {
        if permit
            .as_ref()
            .is_some_and(|permit| permit.history_reserved)
        {
            anchor_record.pending_history_objects =
                anchor_record.pending_history_objects.saturating_sub(1);
        }
        anchor_record.child_objects = anchor_record.child_objects.saturating_sub(1);
        anchor_record.child_bytes = anchor_record
            .child_bytes
            .saturating_sub(indexed.payload_len);
        usage.live_objects = usage.live_objects.saturating_sub(1);
        usage.live_bytes = usage.live_bytes.saturating_sub(indexed.payload_len);
        if let Some(budget) = &mut budget_usage {
            budget.live_objects = budget.live_objects.saturating_sub(1);
            budget.live_bytes = budget.live_bytes.saturating_sub(indexed.payload_len);
        }
    } else {
        anchor_record.pending_child_objects = anchor_record.pending_child_objects.saturating_sub(1);
        anchor_record.pending_child_bytes = anchor_record
            .pending_child_bytes
            .saturating_sub(indexed.payload_len);
        usage.pending_objects = usage.pending_objects.saturating_sub(1);
        usage.pending_bytes = usage.pending_bytes.saturating_sub(indexed.payload_len);
        if let Some(budget) = &mut budget_usage {
            budget.pending_objects = budget.pending_objects.saturating_sub(1);
            budget.pending_bytes = budget.pending_bytes.saturating_sub(indexed.payload_len);
        }
        if matches!(indexed.kind, ObjectKind::Revision | ObjectKind::Visibility) {
            anchor_record.pending_history_objects =
                anchor_record.pending_history_objects.saturating_sub(1);
        }
    }
    txn.open_table(META)?
        .insert(anchor.as_bytes(), anchor_record.to_canonical().as_slice())?;
    store_grant_usage(txn, anchor, indexed.grant_id, usage)?;
    if let Some(budget) = budget_usage {
        store_grant_usage(txn, anchor, indexed.budget_grant_id, budget)?;
    }
    txn.open_table(CHILD_INDEX)?
        .remove(&child_permit_locator_key(anchor, child))?;
    Ok(())
}

fn cancel_pending_child(
    txn: &WriteTransaction,
    anchor: Locator,
    child: Locator,
    indexed: ChildIndexRecord,
) -> Result<()> {
    if indexed.state == ChildPersistence::Persisted {
        return Ok(());
    }
    remove_child_accounting(txn, anchor, child, indexed)
}

fn reserve_transition(
    txn: &WriteTransaction,
    anchor: Locator,
    semantic_child: Locator,
    transition_nonce: RequestNonce,
) -> Result<bool> {
    let key = child_permit_locator_key(anchor, semantic_child);
    let mut table = txn.open_table(TRANSITION_RESERVATION)?;
    if let Some(existing) = table.get(&key)? {
        return Ok(existing.value() == transition_nonce.as_bytes());
    }
    table.insert(&key, transition_nonce.as_bytes())?;
    Ok(true)
}

fn transition_reservation_matches(
    txn: &WriteTransaction,
    anchor: Locator,
    semantic_child: Locator,
    transition_nonce: RequestNonce,
) -> Result<bool> {
    Ok(txn
        .open_table(TRANSITION_RESERVATION)?
        .get(&child_permit_locator_key(anchor, semantic_child))?
        .is_some_and(|stored| stored.value() == transition_nonce.as_bytes()))
}

fn release_transition_reservation(
    txn: &WriteTransaction,
    transition_nonce: RequestNonce,
    permit: &ChildPermit,
) -> Result<()> {
    let Some(certificate) = permit.transition.as_ref() else {
        return Ok(());
    };
    let key = child_permit_locator_key(permit.anchor, certificate.child_locator);
    let matches = txn
        .open_table(TRANSITION_RESERVATION)?
        .get(&key)?
        .is_some_and(|stored| stored.value() == transition_nonce.as_bytes());
    if matches {
        txn.open_table(TRANSITION_RESERVATION)?.remove(&key)?;
    }
    Ok(())
}

/// Establishes the repair/rotation cut as one transaction with the Head CAS.
/// Every unconsumed permit from an older selection lineage becomes permanently
/// unusable, and every reservation it held is released. Persisted ciphertext is
/// retained for explicit purge or a future controller-only historical import,
/// but ordinary publication can no longer name it.
fn quarantine_prior_lineage_permits(
    txn: &WriteTransaction,
    anchor: Locator,
    current_lineage: u64,
) -> Result<()> {
    for (child, mut indexed) in indexed_children(txn, anchor)? {
        if indexed.selection_lineage >= current_lineage {
            continue;
        }
        let permit_key = child_permit_key(anchor, indexed.permit_nonce);
        let mut permit: ChildPermit = {
            let table = txn.open_table(CHILD_PERMIT)?;
            let Some(stored) = table.get(&permit_key)? else {
                return Err(StoreError::Corrupt {
                    context: "lineage child has no permit",
                });
            };
            decode(stored.value(), "child permit")?
        };
        if permit.selection_lineage != indexed.selection_lineage
            || permit.child_locator != child
            || permit.anchor != anchor
        {
            return Err(StoreError::Corrupt {
                context: "lineage permit inventory binding",
            });
        }
        if permit.consumed
            || matches!(
                permit.state,
                ChildPersistence::QuarantinedPending | ChildPersistence::QuarantinedPersisted
            )
        {
            continue;
        }
        release_transition_reservation(txn, indexed.permit_nonce, &permit)?;
        txn.open_table(TRANSITION_RESERVATION)?
            .remove(&child_permit_locator_key(anchor, child))?;
        let quarantined_state = if permit.state == ChildPersistence::Pending {
            release_pending_child(txn, &permit)?;
            permit.history_reserved = false;
            ChildPersistence::QuarantinedPending
        } else {
            ChildPersistence::QuarantinedPersisted
        };
        permit.consumed = true;
        permit.state = quarantined_state;
        indexed.state = quarantined_state;
        txn.open_table(CHILD_PERMIT)?
            .insert(&permit_key, permit.to_canonical().as_slice())?;
        txn.open_table(CHILD_INDEX)?.insert(
            &child_permit_locator_key(anchor, child),
            indexed.to_canonical().as_slice(),
        )?;
    }
    Ok(())
}

fn grant_usage_key(anchor: Locator, grant_id: GrantId) -> [u8; 48] {
    let mut key = [0u8; 48];
    key[..32].copy_from_slice(anchor.as_bytes());
    key[32..].copy_from_slice(grant_id.as_bytes());
    key
}

fn invitation_claim_expiry_key(expiry: Timestamp, invitation: InvitationId) -> [u8; 24] {
    let mut key = [0u8; 24];
    key[..8].copy_from_slice(&expiry.as_secs().to_be_bytes());
    key[8..].copy_from_slice(invitation.as_bytes());
    key
}

/// Atomically claims a globally sharded Invitation. Exact retries are accepted;
/// a different Drop or Grant can never reuse the identifier during its lifetime.
pub(crate) fn claim_invitation(
    txn: &WriteTransaction,
    invitation: InvitationId,
    claim: InvitationClaim,
) -> Result<bool> {
    let mut table = txn.open_table(INVITATION_CLAIM)?;
    if let Some(stored) = table.get(invitation.as_bytes())? {
        let existing: InvitationClaim = decode(stored.value(), "Invitation claim")?;
        return Ok(existing == claim);
    }
    table.insert(invitation.as_bytes(), claim.to_canonical().as_slice())?;
    drop(table);
    txn.open_table(INVITATION_CLAIM_EXPIRY)?.insert(
        &invitation_claim_expiry_key(claim.expires_at, invitation),
        (),
    )?;
    Ok(true)
}

/// Releases an unpersisted authorization when a cross-shard prerequisite (such
/// as the global Invitation claim) fails.
pub(crate) fn cancel_child_authorization(
    txn: &WriteTransaction,
    permit: &ChildPermit,
) -> Result<bool> {
    let Some(indexed) = txn
        .open_table(CHILD_INDEX)?
        .get(&child_permit_locator_key(
            permit.anchor,
            permit.child_locator,
        ))?
        .map(|stored| decode::<ChildIndexRecord>(stored.value(), "child inventory entry"))
        .transpose()?
    else {
        return Ok(true);
    };
    if indexed.state == ChildPersistence::Retired {
        // Expiry collection already released the counters and owns the durable
        // fence-before-retire follow-up.
        return Ok(true);
    }
    let key = child_permit_key(permit.anchor, indexed.permit_nonce);
    let matches = txn
        .open_table(CHILD_PERMIT)?
        .get(&key)?
        .map(|stored| decode::<ChildPermit>(stored.value(), "child permit"))
        .transpose()?
        .is_some_and(|stored| stored == *permit && stored.state == ChildPersistence::Pending);
    if indexed.state != ChildPersistence::Pending || !matches {
        return Ok(false);
    }
    cancel_pending_child(txn, permit.anchor, permit.child_locator, indexed)?;
    Ok(true)
}

fn load_grant_usage(
    txn: &WriteTransaction,
    anchor: Locator,
    grant_id: GrantId,
) -> Result<GrantUsage> {
    txn.open_table(GRANT_USAGE)?
        .get(&grant_usage_key(anchor, grant_id))?
        .map(|stored| decode(stored.value(), "Grant resource usage"))
        .transpose()
        .map(Option::unwrap_or_default)
}

fn store_grant_usage(
    txn: &WriteTransaction,
    anchor: Locator,
    grant_id: GrantId,
    usage: GrantUsage,
) -> Result<()> {
    let key = grant_usage_key(anchor, grant_id);
    let mut table = txn.open_table(GRANT_USAGE)?;
    if usage == GrantUsage::default() {
        table.remove(&key)?;
    } else {
        table.insert(&key, usage.to_canonical().as_slice())?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, Default)]
struct GrantClassUsage {
    history_objects: u32,
    attachment_bytes: u64,
    grant_objects: u32,
    authorization_objects: u32,
}

fn grant_class_usage(
    txn: &WriteTransaction,
    anchor: Locator,
    grant_id: GrantId,
) -> Result<GrantClassUsage> {
    let mut usage = GrantClassUsage::default();
    for (_, child) in indexed_children(txn, anchor)? {
        if (child.grant_id != grant_id && child.budget_grant_id != grant_id)
            || child.state == ChildPersistence::Retired
        {
            continue;
        }
        match child.kind {
            ObjectKind::Revision | ObjectKind::Visibility => {
                usage.history_objects = usage.history_objects.saturating_add(1);
            }
            ObjectKind::Attachment => {
                usage.attachment_bytes = usage.attachment_bytes.saturating_add(child.payload_len);
            }
            ObjectKind::GrantEnvelope => {
                usage.grant_objects = usage.grant_objects.saturating_add(1);
            }
            ObjectKind::HeadAuthorization => {
                usage.authorization_objects = usage.authorization_objects.saturating_add(1);
            }
            _ => {}
        }
    }
    Ok(usage)
}

/// Finds the top-level non-root Grant that owns the aggregate budget for a
/// delegation subtree. Direct usage is still charged to the leaf Grant too.
fn subtree_budget_authority<'a>(
    authorities: &'a [ServerAuthority],
    authority: &'a ServerAuthority,
) -> Option<&'a ServerAuthority> {
    if authority.grant_id == ROOT_GRANT_ID {
        return Some(authority);
    }
    let mut child = authority;
    for _ in 0..authorities.len() {
        let Some(parent_hash) = child.parent_grant_hash else {
            return Some(child);
        };
        let parent = authorities
            .iter()
            .find(|candidate| candidate.grant_hash == parent_hash)?;
        if parent.grant_id == ROOT_GRANT_ID {
            return Some(child);
        }
        child = parent;
    }
    None
}

fn quota_allows(
    record: &ObjectRecord,
    usage: GrantUsage,
    classes: GrantClassUsage,
    kind: ObjectKind,
    payload_len: u64,
    history: bool,
    authority: &ServerAuthority,
) -> bool {
    let controller = authority.rights.contains(Rights::CONTROLLER);
    let quota = authority.quota;
    let drop_object_limit = if controller {
        MAX_DROP_CHILD_OBJECTS
    } else {
        MAX_DROP_CHILD_OBJECTS.saturating_sub(CONTROLLER_OBJECT_RESERVE)
    };
    let drop_byte_limit = if controller {
        MAX_DROP_CHILD_BYTES
    } else {
        MAX_DROP_CHILD_BYTES.saturating_sub(CONTROLLER_BYTE_RESERVE)
    };
    let history_limit = if controller {
        MAX_HISTORY_OBJECTS
    } else {
        MAX_HISTORY_OBJECTS.saturating_sub(CONTROLLER_HISTORY_RESERVE)
    };
    record
        .child_objects
        .saturating_add(record.pending_child_objects)
        < drop_object_limit
        && record
            .child_bytes
            .saturating_add(record.pending_child_bytes)
            .saturating_add(payload_len)
            <= drop_byte_limit
        && usage.live_objects.saturating_add(usage.pending_objects) < quota.child_objects
        && usage
            .live_bytes
            .saturating_add(usage.pending_bytes)
            .saturating_add(payload_len)
            <= quota.child_bytes
        && usage.pending_objects < MAX_GRANT_PENDING_OBJECTS
        && (!history || classes.history_objects < quota.history_objects)
        && (!matches!(kind, ObjectKind::Attachment)
            || classes.attachment_bytes.saturating_add(payload_len) <= quota.attachment_bytes)
        && (!matches!(kind, ObjectKind::GrantEnvelope)
            || classes.grant_objects < quota.grant_objects)
        && (!matches!(kind, ObjectKind::HeadAuthorization)
            || classes.authorization_objects < quota.authorization_objects)
        && (!history
            || record
                .history_objects
                .saturating_add(record.pending_history_objects)
                < history_limit)
}

const fn authorization_proof_budget(
    kind: ObjectKind,
    predecessor_generation: u64,
    controller: bool,
) -> bool {
    let reserve = if controller {
        0
    } else {
        CONTROLLER_HISTORY_RESERVE
    };
    !matches!(kind, ObjectKind::HeadAuthorization)
        || predecessor_generation <= MAX_AUTHORIZATION_PROOFS.saturating_sub(reserve) as u64
}

fn reserve_child(
    txn: &WriteTransaction,
    anchor: Locator,
    nonce: RequestNonce,
    permit: &ChildPermit,
) -> Result<bool> {
    let key = child_permit_locator_key(anchor, permit.child_locator);
    if txn.open_table(CHILD_INDEX)?.get(&key)?.is_some() {
        return Ok(false);
    }
    let Some(mut record) = load(txn, anchor)? else {
        return Ok(false);
    };
    let mut usage = load_grant_usage(txn, anchor, permit.grant_id)?;
    let mut budget_usage = (permit.budget_grant_id != permit.grant_id)
        .then(|| load_grant_usage(txn, anchor, permit.budget_grant_id))
        .transpose()?;
    record.pending_child_objects = record.pending_child_objects.saturating_add(1);
    record.pending_child_bytes = record
        .pending_child_bytes
        .saturating_add(permit.payload_len);
    if permit.history_reserved {
        record.pending_history_objects = record.pending_history_objects.saturating_add(1);
    }
    usage.pending_objects = usage.pending_objects.saturating_add(1);
    usage.pending_bytes = usage.pending_bytes.saturating_add(permit.payload_len);
    if let Some(budget) = &mut budget_usage {
        budget.pending_objects = budget.pending_objects.saturating_add(1);
        budget.pending_bytes = budget.pending_bytes.saturating_add(permit.payload_len);
    }
    txn.open_table(META)?
        .insert(anchor.as_bytes(), record.to_canonical().as_slice())?;
    store_grant_usage(txn, anchor, permit.grant_id, usage)?;
    if let Some(budget) = budget_usage {
        store_grant_usage(txn, anchor, permit.budget_grant_id, budget)?;
    }
    let child = ChildIndexRecord {
        grant_id: permit.grant_id,
        budget_grant_id: permit.budget_grant_id,
        kind: permit.child_kind,
        payload_len: permit.payload_len,
        permit_nonce: nonce,
        permit_expiry: permit.permit_expiry,
        state: ChildPersistence::Pending,
        selection_lineage: permit.selection_lineage,
    };
    txn.open_table(CHILD_INDEX)?
        .insert(&key, child.to_canonical().as_slice())?;
    Ok(true)
}

fn release_pending_child(txn: &WriteTransaction, permit: &ChildPermit) -> Result<()> {
    let Some(mut record) = load(txn, permit.anchor)? else {
        return Ok(());
    };
    let mut usage = load_grant_usage(txn, permit.anchor, permit.grant_id)?;
    let mut budget_usage = (permit.budget_grant_id != permit.grant_id)
        .then(|| load_grant_usage(txn, permit.anchor, permit.budget_grant_id))
        .transpose()?;
    record.pending_child_objects = record.pending_child_objects.saturating_sub(1);
    record.pending_child_bytes = record
        .pending_child_bytes
        .saturating_sub(permit.payload_len);
    if permit.history_reserved {
        record.pending_history_objects = record.pending_history_objects.saturating_sub(1);
    }
    usage.pending_objects = usage.pending_objects.saturating_sub(1);
    usage.pending_bytes = usage.pending_bytes.saturating_sub(permit.payload_len);
    if let Some(budget) = &mut budget_usage {
        budget.pending_objects = budget.pending_objects.saturating_sub(1);
        budget.pending_bytes = budget.pending_bytes.saturating_sub(permit.payload_len);
    }
    txn.open_table(META)?
        .insert(permit.anchor.as_bytes(), record.to_canonical().as_slice())?;
    store_grant_usage(txn, permit.anchor, permit.grant_id, usage)?;
    if let Some(budget) = budget_usage {
        store_grant_usage(txn, permit.anchor, permit.budget_grant_id, budget)?;
    }
    Ok(())
}

fn release_unselected_persisted_child(txn: &WriteTransaction, permit: &ChildPermit) -> Result<()> {
    let Some(mut record) = load(txn, permit.anchor)? else {
        return Ok(());
    };
    let mut usage = load_grant_usage(txn, permit.anchor, permit.grant_id)?;
    let mut budget_usage = (permit.budget_grant_id != permit.grant_id)
        .then(|| load_grant_usage(txn, permit.anchor, permit.budget_grant_id))
        .transpose()?;
    record.child_objects = record.child_objects.saturating_sub(1);
    record.child_bytes = record.child_bytes.saturating_sub(permit.payload_len);
    if permit.history_reserved {
        record.pending_history_objects = record.pending_history_objects.saturating_sub(1);
    }
    usage.live_objects = usage.live_objects.saturating_sub(1);
    usage.live_bytes = usage.live_bytes.saturating_sub(permit.payload_len);
    if let Some(budget) = &mut budget_usage {
        budget.live_objects = budget.live_objects.saturating_sub(1);
        budget.live_bytes = budget.live_bytes.saturating_sub(permit.payload_len);
    }
    txn.open_table(META)?
        .insert(permit.anchor.as_bytes(), record.to_canonical().as_slice())?;
    store_grant_usage(txn, permit.anchor, permit.grant_id, usage)?;
    if let Some(budget) = budget_usage {
        store_grant_usage(txn, permit.anchor, permit.budget_grant_id, budget)?;
    }
    Ok(())
}

/// Builds an expiry-index key. Big-endian time first, so the index is ordered by
/// time and a range scan finds exactly the entries due.
fn expiry_key(expiry: Timestamp, locator: Locator) -> [u8; 40] {
    let mut key = [0u8; 40];
    let (time, tail) = key.split_at_mut(8);
    time.copy_from_slice(&expiry.as_secs().to_be_bytes());
    tail.copy_from_slice(locator.as_bytes());
    key
}

fn nonce_record_key(binding: &IdempotencyBinding) -> [u8; 49] {
    let mut key = [0u8; 49];
    key[0] = binding.namespace.code();
    key[1..33].copy_from_slice(binding.locator.as_bytes());
    key[33..].copy_from_slice(binding.nonce.as_bytes());
    key
}

fn nonce_expiry_key(expiry: Timestamp, record_key: [u8; 49]) -> [u8; 57] {
    let mut key = [0u8; 57];
    key[..8].copy_from_slice(&expiry.as_secs().to_be_bytes());
    key[8..].copy_from_slice(&record_key);
    key
}

fn nonce_claim_expiry_key(expiry: Timestamp, nonce: RequestNonce) -> [u8; 24] {
    let mut key = [0u8; 24];
    key[..8].copy_from_slice(&expiry.as_secs().to_be_bytes());
    key[8..].copy_from_slice(nonce.as_bytes());
    key
}

fn locator_from_index_key(key: &[u8; 40]) -> Result<Locator> {
    Locator::from_slice(key.get(8..).ok_or(StoreError::Corrupt {
        context: "expiry index key",
    })?)
    .ok_or(StoreError::Corrupt {
        context: "expiry index key",
    })
}

fn decode<T: Decode>(bytes: &[u8], context: &'static str) -> Result<T> {
    T::from_canonical(bytes).map_err(|_| StoreError::Corrupt { context })
}

#[expect(
    clippy::large_enum_variant,
    reason = "replay is transaction-local and keeping Outcome by value preserves exact Copy semantics"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Replay {
    Miss,
    Exact(Outcome),
    Mismatch,
}

/// Looks up a response only for the exact command that originally claimed the
/// nonce. A changed command receives the uniform failure and cannot replace the
/// claim or reuse any cached authorization effect.
fn replay(txn: &WriteTransaction, binding: &IdempotencyBinding, now: Timestamp) -> Result<Replay> {
    let claim = {
        let claims = txn.open_table(NONCE_CLAIM)?;
        let Some(stored_claim) = claims.get(binding.nonce.as_bytes())? else {
            return Ok(Replay::Miss);
        };
        decode::<NonceClaim>(stored_claim.value(), "nonce claim")?
    };
    if now.is_at_or_after(claim.expiry) {
        return Ok(Replay::Miss);
    }
    if claim.request_commitment != binding.request_commitment {
        return Ok(Replay::Mismatch);
    }
    let key = nonce_record_key(binding);
    let outcomes = txn.open_table(NONCE)?;
    let Some(stored) = outcomes.get(&key)? else {
        // The same external child-create command legitimately moves from its
        // authorization namespace into its persistence namespace.
        return Ok(Replay::Miss);
    };
    let record: NonceRecord = decode(stored.value(), "nonce record")?;
    if record.namespace != binding.namespace
        || record.locator != binding.locator
        || record.nonce != binding.nonce
        || record.request_commitment != binding.request_commitment
    {
        return Err(StoreError::Corrupt {
            context: "nonce record binding",
        });
    }
    Ok(if now.is_at_or_after(record.expiry) {
        Replay::Miss
    } else {
        Replay::Exact(record.outcome)
    })
}

/// Records the outcome of a mutation against its nonce.
fn remember(
    txn: &WriteTransaction,
    binding: &IdempotencyBinding,
    now: Timestamp,
    outcome: Outcome,
) -> Result<Outcome> {
    let expiry = now.saturating_add(NONCE_RETENTION);
    let existing_claim = txn
        .open_table(NONCE_CLAIM)?
        .get(binding.nonce.as_bytes())?
        .map(|stored| decode::<NonceClaim>(stored.value(), "nonce claim"))
        .transpose()?;
    if existing_claim.is_some_and(|claim| {
        !now.is_at_or_after(claim.expiry) && claim.request_commitment != binding.request_commitment
    }) {
        return Ok(Outcome::Unavailable);
    }
    if let Some(claim) = existing_claim {
        txn.open_table(NONCE_CLAIM_EXPIRY)?
            .remove(&nonce_claim_expiry_key(claim.expiry, binding.nonce))?;
    }
    let claim = NonceClaim {
        request_commitment: binding.request_commitment,
        expiry,
    };
    txn.open_table(NONCE_CLAIM)?
        .insert(binding.nonce.as_bytes(), claim.to_canonical().as_slice())?;
    txn.open_table(NONCE_CLAIM_EXPIRY)?
        .insert(&nonce_claim_expiry_key(expiry, binding.nonce), ())?;

    let key = nonce_record_key(binding);
    if let Some(stored) = txn.open_table(NONCE)?.get(&key)? {
        let previous: NonceRecord = decode(stored.value(), "nonce record")?;
        txn.open_table(NONCE_EXPIRY)?
            .remove(&nonce_expiry_key(previous.expiry, key))?;
    }
    let record = NonceRecord {
        namespace: binding.namespace,
        locator: binding.locator,
        nonce: binding.nonce,
        request_commitment: binding.request_commitment,
        outcome,
        expiry,
    };
    txn.open_table(NONCE)?
        .insert(&key, record.to_canonical().as_slice())?;
    txn.open_table(NONCE_EXPIRY)?
        .insert(&nonce_expiry_key(expiry, key), ())?;
    Ok(outcome)
}

/// Whether a locator is blocked by a tombstone that has not yet lapsed.
fn is_tombstoned(txn: &WriteTransaction, locator: Locator, now: Timestamp) -> Result<bool> {
    let table = txn.open_table(TOMB)?;
    let Some(stored) = table.get(locator.as_bytes())? else {
        return Ok(false);
    };
    let tombstone: Tombstone = decode(stored.value(), "tombstone")?;
    Ok(!now.is_at_or_after(tombstone.absolute_max_expiry))
}

/// Loads an object's metadata.
fn load(txn: &WriteTransaction, locator: Locator) -> Result<Option<ObjectRecord>> {
    let table = txn.open_table(META)?;
    let Some(stored) = table.get(locator.as_bytes())? else {
        return Ok(None);
    };
    decode(stored.value(), "object record").map(Some)
}

/// Loads and strictly decodes the current sealed payload.
fn load_sealed(txn: &WriteTransaction, locator: Locator) -> Result<Option<SealedObject>> {
    let table = txn.open_table(DATA)?;
    let Some(stored) = table.get(locator.as_bytes())? else {
        return Ok(None);
    };
    decode(stored.value(), "sealed object").map(Some)
}

fn authorities_well_formed(
    authorities: &[ServerAuthority],
    attribution: Option<AttributionMode>,
) -> bool {
    if let Some(attribution) = attribution {
        return fubix_proto::objects::authorities_well_formed(authorities, attribution);
    }
    let Some(root) = authorities
        .iter()
        .find(|authority| authority.grant_id == ROOT_GRANT_ID)
    else {
        return false;
    };
    if root.grant_hash != fubix_proto::crypto::Digest::default()
        || root.envelope.is_some()
        || root.parent_grant_hash.is_some()
        || root.depth != MAX_DELEGATION_DEPTH
        || authorities.len() > fubix_proto::objects::grant::MAX_GRANTS
        || authorities
            .windows(2)
            .any(|pair| pair[0].grant_id >= pair[1].grant_id)
        || authorities.iter().any(|authority| {
            authority.valid_from >= authority.valid_until
                || authority.depth > MAX_DELEGATION_DEPTH
                || authority.delegate_persona.is_none()
                || (authority.grant_id != ROOT_GRANT_ID
                    && (authority.grant_hash == fubix_proto::crypto::Digest::default()
                        || authority.envelope.is_none()
                        || authority.parent_grant_hash
                            == Some(fubix_proto::crypto::Digest::default())))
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

/// Validates the actual encrypted-cell transition for a Head without decrypting it.
#[expect(
    clippy::too_many_lines,
    clippy::too_many_arguments,
    reason = "each Head operation has an explicit cell-delta rule"
)]
fn transition_allowed(
    operation: Operation,
    record: &ObjectRecord,
    old: &SealedObject,
    new: &SealedObject,
    authorities: Option<&[ServerAuthority]>,
    signer: &ServerAuthority,
    requested_expiry: Timestamp,
    certificate: Option<&HeadTransition>,
    authorization: Option<&HeadAuthorization>,
) -> bool {
    if record.kind == ObjectKind::CatalogSlot {
        return operation == Operation::CatalogCas
            && old.header.head_manifest.is_none()
            && new.header.head_manifest.is_none();
    }
    if record.kind != ObjectKind::Head {
        return false;
    }
    let (Ok(before), Ok(after)) = (
        HeadCiphertexts::from_canonical(&old.ciphertext),
        HeadCiphertexts::from_canonical(&new.ciphertext),
    ) else {
        return false;
    };
    let (Some(old_manifest), Some(new_manifest)) =
        (old.header.head_manifest, new.header.head_manifest)
    else {
        return false;
    };
    let expected_change = match operation {
        Operation::HeadEdit | Operation::HeadMerge => fubix_proto::objects::HeadChange::Selection,
        Operation::HeadVisibility => fubix_proto::objects::HeadChange::Visibility,
        Operation::HeadExpiry => fubix_proto::objects::HeadChange::Expiry,
        Operation::HeadRotate => fubix_proto::objects::HeadChange::EpochCutover,
        Operation::HeadDelegate | Operation::HeadRevoke => fubix_proto::objects::HeadChange::Grants,
        Operation::HeadWitness => fubix_proto::objects::HeadChange::Witness,
        Operation::HeadRepair => fubix_proto::objects::HeadChange::Repair,
        Operation::HeadHistoricalImport | Operation::CompactHistory => {
            fubix_proto::objects::HeadChange::HistoricalImport
        }
        _ => return false,
    };
    let witness_anchor_valid = if expected_change == fubix_proto::objects::HeadChange::Witness {
        new_manifest.witness_anchor == Some(old_manifest.commitment())
    } else {
        new_manifest.witness_anchor == old_manifest.witness_anchor
    };
    let semantic_operation = matches!(
        operation,
        Operation::HeadEdit
            | Operation::HeadMerge
            | Operation::HeadVisibility
            | Operation::HeadRotate
            | Operation::HeadRepair
            | Operation::HeadHistoricalImport
            | Operation::CompactHistory
    );
    let certificate_valid = if semantic_operation {
        certificate.is_some_and(|certificate| {
            let kind_matches = match operation {
                Operation::HeadEdit => matches!(
                    certificate.kind,
                    TransitionKind::GenesisRevision
                        | TransitionKind::Edit
                        | TransitionKind::BranchAdd
                ),
                Operation::HeadMerge => certificate.kind == TransitionKind::Merge,
                Operation::HeadVisibility => certificate.kind == TransitionKind::Visibility,
                Operation::HeadRotate => certificate.kind == TransitionKind::Rotate,
                Operation::HeadRepair => certificate.kind == TransitionKind::Repair,
                Operation::HeadHistoricalImport => {
                    certificate.kind == TransitionKind::HistoricalImport
                }
                Operation::CompactHistory => certificate.kind == TransitionKind::CompactHistory,
                _ => false,
            };
            kind_matches
                && certificate.validate().is_ok()
                && certificate.version == new_manifest.version
                && certificate.scope == new_manifest.scope
                && certificate.predecessor_manifest == old_manifest.commitment()
                && certificate.predecessor_generation == old_manifest.generation
                && certificate.prior_heads == before.selected_heads
                && certificate.next_heads == after.selected_heads
                && certificate.prior_visibility == before.visibility_tip
                && certificate.next_visibility == after.visibility_tip
                && certificate.previous == old_manifest.transition
                && certificate.grant_id == signer.grant_id
                && certificate.selection_lineage == new_manifest.selection_lineage
                && new_manifest
                    .transition
                    .is_some_and(|reference| reference.commitment == certificate.commitment())
        })
    } else {
        certificate.is_none() && new_manifest.transition == old_manifest.transition
    };
    let next_authorities = authorities.unwrap_or(&record.authorities);
    let policy_proof_valid = authorization.is_some_and(|proof| {
        proof.predecessor_authorities == record.authorities
            && proof.successor_authorities == next_authorities
            && fubix_proto::objects::policy_transition_valid(
                &proof.predecessor_authorities,
                &proof.successor_authorities,
                proof.intent.operation,
                &proof.policy_evidence,
                proof.intent.authorizer,
                proof.intent.authorized_at,
                &proof.predecessor,
            )
    });
    if !old_manifest.verify()
        || !new_manifest.verify()
        || !before.matches_manifest(&old_manifest)
        || !after.matches_manifest(&new_manifest)
        || old.header.version != new.header.version
        || old.header.kind != new.header.kind
        || old_manifest.version != old.header.version
        || new_manifest.version != new.header.version
        || old_manifest.scope != new_manifest.scope
        || old_manifest.attribution != new_manifest.attribution
        || old_manifest.authority_commitment
            != fubix_proto::wire::canonical_authority_set_hash(&record.authorities)
        || new_manifest.authority_commitment
            != fubix_proto::wire::canonical_authority_set_hash(next_authorities)
        || old_manifest.generation != record.generation
        || new_manifest.generation != record.generation.saturating_add(1)
        || new_manifest.previous != Some(old_manifest.commitment())
        || new_manifest.change != expected_change
        || !witness_anchor_valid
        || !certificate_valid
        || new_manifest.authorizer != signer.grant_id
        || new_manifest.authorizer_key != signer.public_key
        || old_manifest.effective_expiry != record.expiry
        || new_manifest.effective_expiry != requested_expiry.min(record.absolute_max_expiry)
        || old_manifest.absolute_max_expiry != record.absolute_max_expiry
        || new_manifest.absolute_max_expiry != record.absolute_max_expiry
        || old_manifest.key_epoch != old.header.key_epoch
        || new_manifest.key_epoch != new.header.key_epoch
        || before.generation == after.generation
        || before.immutable != after.immutable
        || !policy_proof_valid
    {
        return false;
    }

    let selection_same =
        before.selected_heads == after.selected_heads && before.selection == after.selection;
    let visibility_same = before.visibility == after.visibility;
    let grants_same = before.grants == after.grants;
    let witness_same = before.witness == after.witness;
    let epoch_header_same = old.header.key_epoch == new.header.key_epoch;
    let epoch_cell_same = before.epoch == after.epoch;
    let epoch_same = epoch_header_same && epoch_cell_same;
    let lineage_same = old_manifest.selection_lineage == new_manifest.selection_lineage;
    let lineage_advanced =
        new_manifest.selection_lineage == old_manifest.selection_lineage.saturating_add(1);
    let policy_same = new_manifest.policy_epoch == old_manifest.policy_epoch;
    let policy_advanced = new_manifest.policy_epoch == old_manifest.policy_epoch.saturating_add(1);
    let revocation_same = new_manifest.revocation_epoch == old_manifest.revocation_epoch;
    let revocation_advanced =
        new_manifest.revocation_epoch == old_manifest.revocation_epoch.saturating_add(1);
    let requested_expiry_same = requested_expiry == record.expiry;
    let expiry_cell_same = before.expiry == after.expiry;
    let expiry_same = requested_expiry_same && expiry_cell_same;
    match operation {
        Operation::HeadEdit => {
            !selection_same
                && visibility_same
                && grants_same
                && witness_same
                && epoch_same
                && lineage_same
                && policy_same
                && revocation_same
                && expiry_same
                && authorities.is_none()
        }
        Operation::HeadMerge => {
            !selection_same
                && before.selected_heads.len() > 1
                && after.selected_heads.len() == 1
                && visibility_same
                && grants_same
                && witness_same
                && epoch_same
                && lineage_same
                && policy_same
                && revocation_same
                && expiry_same
                && authorities.is_none()
        }
        Operation::HeadVisibility => {
            selection_same
                && !visibility_same
                && grants_same
                && witness_same
                && epoch_same
                && lineage_same
                && policy_same
                && revocation_same
                && expiry_same
                && authorities.is_none()
        }
        Operation::HeadExpiry => {
            selection_same
                && visibility_same
                && grants_same
                && witness_same
                && epoch_same
                && lineage_same
                && policy_same
                && revocation_same
                && !requested_expiry_same
                && !expiry_cell_same
                && authorities.is_none()
        }
        Operation::HeadRotate => {
            !selection_same
                && after.selected_heads.len() == 1
                && visibility_same
                && grants_same
                && witness_same
                && !epoch_header_same
                && !epoch_cell_same
                && new.header.key_epoch == old.header.key_epoch.saturating_add(1)
                && lineage_advanced
                && policy_same
                && revocation_same
                && expiry_same
                && authorities.is_none()
        }
        Operation::HeadRepair => {
            !selection_same
                && after.selected_heads.len() == 1
                && !visibility_same
                && after.visibility_tip.is_none()
                && grants_same
                && witness_same
                && epoch_header_same
                && !epoch_cell_same
                && lineage_advanced
                && policy_same
                && revocation_same
                && expiry_same
                && authorities.is_none()
        }
        Operation::HeadHistoricalImport | Operation::CompactHistory => {
            !selection_same
                && after.selected_heads.len() == 1
                && !visibility_same
                && after.visibility_tip.is_none()
                && grants_same
                && witness_same
                && epoch_header_same
                && !epoch_cell_same
                && lineage_same
                && policy_same
                && revocation_same
                && expiry_same
                && authorities.is_none()
        }
        Operation::HeadDelegate => {
            selection_same
                && visibility_same
                && witness_same
                && epoch_same
                && lineage_same
                && policy_advanced
                && revocation_same
                && expiry_same
                && !grants_same
                && authorities.is_some()
        }
        Operation::HeadRevoke => {
            selection_same
                && visibility_same
                && witness_same
                && epoch_same
                && lineage_same
                && policy_advanced
                && revocation_advanced
                && expiry_same
                && !grants_same
                && authorities.is_some()
        }
        Operation::HeadWitness => {
            selection_same
                && visibility_same
                && grants_same
                && !witness_same
                && epoch_same
                && lineage_same
                && policy_same
                && revocation_same
                && expiry_same
                && authorities.is_none()
        }
        _ => false,
    }
}

/// Verifies a signed request against a record's registered authorities.
///
/// Returns the authority that signed, or `None`. Every failure — unknown grant,
/// bad signature, insufficient rights, revoked, outside its window — is the same
/// `None`, because they must be externally indistinguishable.
fn authorize<'a>(
    authorities: &'a [ServerAuthority],
    request: &SignedRequest,
    required: Rights,
    now: Timestamp,
) -> Option<&'a ServerAuthority> {
    let authority = authorities
        .iter()
        .find(|authority| authority.grant_id == request.context.grant_id)?;
    if !authority.permits(required, now) || !request.verify(authority.public_key) {
        return None;
    }
    if authority.grant_id == ROOT_GRANT_ID {
        return Some(authority);
    }

    // A revoked or expired ancestor disables its complete subtree. Walking the
    // clear commitment chain avoids leaving nested descendants live after their
    // parent Grant is revoked.
    let root = authorities
        .iter()
        .find(|candidate| candidate.grant_id == ROOT_GRANT_ID)?;
    let mut child = authority;
    for _ in 0..authorities.len() {
        let parent = match child.parent_grant_hash {
            None => root,
            Some(parent_hash) => authorities
                .iter()
                .find(|candidate| candidate.grant_hash == parent_hash)?,
        };
        if !parent.permits(Rights::DELEGATE, now)
            || !parent.rights.attenuates_to(child.rights)
            || child.valid_from < parent.valid_from
            || child.valid_until > parent.valid_until
        {
            return None;
        }
        if parent.grant_id == ROOT_GRANT_ID {
            return Some(authority);
        }
        child = parent;
    }
    None
}

const USAGE: TableDefinition<'_, u8, u64> = TableDefinition::new("live_payload_usage");

pub(crate) fn set_live_bytes(txn: &WriteTransaction, bytes: u64) -> Result<()> {
    txn.open_table(USAGE)?.insert(0, bytes)?;
    Ok(())
}

pub(crate) fn live_bytes(txn: &WriteTransaction) -> Result<u64> {
    Ok(txn.open_table(USAGE)?.get(0)?.map_or(0, |row| row.value()))
}

fn replace_size(txn: &WriteTransaction, previous: u64, next: u64) -> Result<()> {
    let bytes = live_bytes(txn)?
        .saturating_sub(previous)
        .checked_add(next)
        .ok_or(StoreError::Corrupt {
            context: "live payload accounting overflow",
        })?;
    set_live_bytes(txn, bytes)
}

/// Inserts or replaces an object's metadata, payload, and expiry-index entry.
fn write_object(
    txn: &WriteTransaction,
    locator: Locator,
    record: &ObjectRecord,
    payload: Option<&[u8]>,
    previous_expiry: Option<Timestamp>,
) -> Result<()> {
    if let Some(previous) = previous_expiry {
        txn.open_table(EXPIRY)?
            .remove(&expiry_key(previous, locator))?;
    }
    txn.open_table(META)?
        .insert(locator.as_bytes(), record.to_canonical().as_slice())?;
    if let Some(payload) = payload {
        let previous = txn
            .open_table(DATA)?
            .insert(locator.as_bytes(), payload)?
            .map_or(0, |value| value.value().len() as u64);
        replace_size(txn, previous, payload.len() as u64)?;
    }
    txn.open_table(EXPIRY)?
        .insert(&expiry_key(record.expiry, locator), ())?;
    Ok(())
}

/// Removes an object and leaves a tombstone that blocks its locator until the
/// original creation boundary lapses (§17).
fn bury(
    txn: &WriteTransaction,
    locator: Locator,
    record: &ObjectRecord,
    now: Timestamp,
    cause: Burial,
) -> Result<()> {
    txn.open_table(META)?.remove(locator.as_bytes())?;
    let previous = txn
        .open_table(DATA)?
        .remove(locator.as_bytes())?
        .map_or(0, |value| value.value().len() as u64);
    replace_size(txn, previous, 0)?;
    txn.open_table(EXPIRY)?
        .remove(&expiry_key(record.expiry, locator))?;

    let tombstone = Tombstone {
        absolute_max_expiry: record.absolute_max_expiry,
        buried_at: now.coarse(),
        cause,
        control_anchor: record.control_anchor,
        terminal_commitment: None,
    };
    txn.open_table(TOMB)?
        .insert(locator.as_bytes(), tombstone.to_canonical().as_slice())?;
    txn.open_table(TOMB_EXPIRY)?
        .insert(&expiry_key(record.absolute_max_expiry, locator), ())?;
    Ok(())
}

/// Creates a new object.
#[expect(
    clippy::too_many_lines,
    reason = "creation validates admission, authority, lifetime, and replay invariants atomically"
)]
pub(crate) fn create(txn: &WriteTransaction, command: &CreateCommand) -> Result<Outcome> {
    let now = command.now;
    let context = &command.request.context;
    let idempotency = command.idempotency(IdempotencyNamespace::Create);
    match replay(txn, &idempotency, now)? {
        Replay::Exact(outcome) => return Ok(outcome),
        Replay::Mismatch => return Ok(Outcome::Unavailable),
        Replay::Miss => {}
    }

    // Immutable Drop children are never self-registering authorities. They use
    // `authorize_child` on the current Head shard followed by
    // `create_authorized_child` on their locator shard.
    // Pre-authorization failures return `Unavailable` without writing nonce rows
    // to redb, closing the unauthenticated 24-hour disk-fill DoS vector.
    if command.control_anchor.is_some()
        || !matches!(command.kind, ObjectKind::Head | ObjectKind::CatalogSlot)
    {
        return Ok(Outcome::Unavailable);
    }

    // A locator that is occupied, or that a tombstone still guards, is refused
    // with the same answer as one that is simply unavailable.
    if is_tombstoned(txn, command.locator, now)? || load(txn, command.locator)?.is_some() {
        return Ok(Outcome::Unavailable);
    }

    // The creator proves possession of the key it is registering by signing the
    // request with it. There is no prior state to authorize against, so this
    // self-registration is what binds the object to a keyholder.
    let sealed = SealedObject::from_canonical(&command.payload).ok();
    let header_matches = sealed.as_ref().is_some_and(|sealed| {
        sealed.header.kind == command.kind
            && sealed.header.key_epoch == context.key_epoch
            && (!command.kind.is_mutable()
                || sealed.header.discriminator == Discriminator::from_generation(1))
            && (command.kind != ObjectKind::Head
                || sealed.header.head_manifest.is_some_and(|manifest| {
                    HeadCiphertexts::from_canonical(&sealed.ciphertext)
                        .is_ok_and(|cells| cells.matches_manifest(&manifest))
                }))
    });
    let signer = authorize(&command.authorities, &command.request, Rights::NONE, now);
    let well_formed = context.operation == Operation::Create
        && context.locator == command.locator
        && context.object_kind == command.kind
        && context.expected_generation == 0
        && context.body_hash == body_hash(&command.payload)
        && context.authority_set_hash == authority_set_hash(Some(&command.authorities))
        && context.control_anchor == command.control_anchor
        && context.expected_manifest.is_none()
        && authorities_well_formed(
            &command.authorities,
            sealed
                .as_ref()
                .and_then(|sealed| sealed.header.head_manifest)
                .map(|manifest| manifest.attribution),
        )
        && (command.kind != ObjectKind::Head
            || (command.authorities.len() == 1
                && command.authorities[0].grant_id == ROOT_GRANT_ID))
        && (!command.kind.is_mutable() || command.control_anchor.is_none())
        && header_matches
        && signer.is_some();
    if !well_formed {
        return Ok(Outcome::Unavailable);
    }

    let lifetime = if command.kind == ObjectKind::CatalogSlot {
        Lifetime::with_maximum(
            now,
            MAX_LIFETIME.saturating_add(Duration::from_secs(EPOCH_SECS)),
        )
    } else {
        Lifetime::new(now)
    };
    let Some(expiry) = lifetime.clamp(context.requested_expiry, now) else {
        return remember(
            txn,
            &idempotency,
            now,
            Outcome::Rejected(RejectionCode::Expiry),
        );
    };
    if command.kind == ObjectKind::Head {
        let Some(head_sealed) = sealed.as_ref() else {
            return Ok(Outcome::Unavailable);
        };
        let Some(manifest) = head_sealed.header.head_manifest else {
            return Ok(Outcome::Unavailable);
        };
        let Some(signer) = signer else {
            return Ok(Outcome::Unavailable);
        };
        if !manifest.verify()
            || manifest.change != fubix_proto::objects::HeadChange::Genesis
            || manifest.generation != 1
            || manifest.previous.is_some()
            || manifest.authorizer != signer.grant_id
            || manifest.authorizer_key != signer.public_key
            || manifest.version != head_sealed.header.version
            || manifest.key_epoch != head_sealed.header.key_epoch
            || manifest.effective_expiry != expiry
            || manifest.absolute_max_expiry != lifetime.absolute_max_expiry()
            || manifest.authority_commitment
                != fubix_proto::wire::canonical_authority_set_hash(&command.authorities)
            || command
                .authorities
                .first()
                .is_none_or(|root| root.valid_until > lifetime.absolute_max_expiry())
        {
            return Ok(Outcome::Unavailable);
        }
    }

    let payload_len = u32::try_from(command.payload.len())
        .map_err(|_| StoreError::Config("payload length exceeds u32"))?;
    let record = ObjectRecord {
        kind: command.kind,
        generation: 1,
        created_at: lifetime.created_at(),
        updated_at: now.coarse(),
        expiry,
        absolute_max_expiry: lifetime.absolute_max_expiry(),
        // Controlled immutable children are managed exclusively through their
        // live anchor. Retaining the Drop ACL here would create a cleartext
        // cross-object fingerprint and would preserve stale revoke authority.
        authorities: if command.control_anchor.is_some() {
            Vec::new()
        } else {
            command.authorities.clone()
        },
        payload_len,
        control_anchor: command.control_anchor,
        history_objects: 0,
        pending_history_objects: 0,
        child_objects: 0,
        child_bytes: 0,
        pending_child_objects: 0,
        pending_child_bytes: 0,
        deleting: false,
    };
    write_object(txn, command.locator, &record, Some(&command.payload), None)?;

    remember(
        txn,
        &idempotency,
        now,
        Outcome::Accepted {
            generation: record.generation,
            expiry: record.expiry,
            absolute_max_expiry: record.absolute_max_expiry,
        },
    )
}

fn child_right(kind: ObjectKind) -> Option<Rights> {
    match kind {
        ObjectKind::Revision | ObjectKind::Attachment => Some(Rights::APPEND),
        ObjectKind::Visibility => Some(Rights::HIDE),
        ObjectKind::GrantEnvelope => Some(Rights::DELEGATE.normalize()),
        // Parsed certificates select their right from the authenticated type.
        _ => None,
    }
}

const fn authorized_operation(operation: Operation) -> Option<AuthorizedOperation> {
    match operation {
        Operation::HeadEdit => Some(AuthorizedOperation::Edit),
        Operation::HeadMerge => Some(AuthorizedOperation::Merge),
        Operation::HeadVisibility => Some(AuthorizedOperation::Visibility),
        Operation::HeadExpiry => Some(AuthorizedOperation::Expiry),
        Operation::HeadRotate => Some(AuthorizedOperation::Rotate),
        Operation::HeadDelegate => Some(AuthorizedOperation::Delegate),
        Operation::HeadRevoke => Some(AuthorizedOperation::Revoke),
        Operation::HeadWitness => Some(AuthorizedOperation::Witness),
        Operation::HeadRepair => Some(AuthorizedOperation::Repair),
        Operation::HeadHistoricalImport => Some(AuthorizedOperation::HistoricalImport),
        Operation::CompactHistory => Some(AuthorizedOperation::CompactHistory),
        _ => None,
    }
}

fn child_semantics_match_transition(child: &ChildPermit, transition: &HeadTransition) -> bool {
    let Some(semantic) = child.child_semantic.as_ref() else {
        return false;
    };
    semantic_matches_observation(
        semantic,
        &child.observed_heads,
        child.observed_visibility,
        transition.kind,
    ) && match semantic {
        ChildSemantic::Revision { parents, .. } => {
            parents == &transition.child_parents
                && transition.child_kind == ObjectKind::Revision
                && transition.visibility_parent.is_none()
                && transition.visibility_target.is_none()
        }
        ChildSemantic::Visibility { target, parent, .. } => {
            transition.child_kind == ObjectKind::Visibility
                && transition.child_parents.is_empty()
                && transition.visibility_parent == *parent
                && transition.visibility_target == Some(*target)
        }
    }
}

fn child_epoch_lineage_match(
    child: &ChildPermit,
    transition: &HeadTransition,
    current_epoch: u32,
    current_lineage: u64,
) -> bool {
    let Some(semantic) = child.child_semantic.as_ref() else {
        return false;
    };
    let (expected_epoch, expected_lineage) = match transition.kind {
        TransitionKind::Rotate => (
            current_epoch.saturating_add(1),
            current_lineage.saturating_add(1),
        ),
        TransitionKind::Repair => (current_epoch, current_lineage.saturating_add(1)),
        _ => (current_epoch, current_lineage),
    };
    semantic.key_epoch() == expected_epoch
        && semantic.selection_lineage() == expected_lineage
        && child.selection_lineage == expected_lineage
        && transition.selection_lineage == expected_lineage
}

fn semantic_matches_observation(
    semantic: &ChildSemantic,
    observed_heads: &[Digest],
    observed_visibility: Option<Digest>,
    transition_kind: TransitionKind,
) -> bool {
    match semantic {
        ChildSemantic::Revision { parents, .. } => {
            if matches!(
                transition_kind,
                TransitionKind::Repair
                    | TransitionKind::HistoricalImport
                    | TransitionKind::CompactHistory
            ) {
                // Repair is the one explicit controller-only operation that
                // snapshots over, rather than descends from, the observed tips.
                parents.is_empty()
            } else {
                parents == observed_heads
            }
        }
        ChildSemantic::Visibility { parent, .. } => *parent == observed_visibility,
    }
}

fn store_child_permit(
    txn: &WriteTransaction,
    nonce: RequestNonce,
    permit: &ChildPermit,
) -> Result<()> {
    let key = child_permit_key(permit.anchor, nonce);
    let mut table = txn.open_table(CHILD_PERMIT)?;
    if let Some(stored) = table.get(&key)? {
        let existing: ChildPermit = decode(stored.value(), "child permit")?;
        if existing != *permit {
            return Err(StoreError::Corrupt {
                context: "child permit binding",
            });
        }
        return Ok(());
    }
    table.insert(&key, permit.to_canonical().as_slice())?;
    drop(table);
    let locator_key = child_permit_locator_key(permit.anchor, permit.child_locator);
    let mut by_locator = txn.open_table(CHILD_PERMIT_LOCATOR)?;
    if let Some(existing) = by_locator.get(&locator_key)? {
        if existing.value() != nonce.as_bytes() {
            return Err(StoreError::Corrupt {
                context: "child permit locator binding",
            });
        }
    } else {
        by_locator.insert(&locator_key, nonce.as_bytes())?;
    }
    drop(by_locator);
    txn.open_table(CHILD_PERMIT_EXPIRY)?
        .insert(&child_permit_expiry_key(permit.permit_expiry, key), ())?;
    Ok(())
}

fn load_child_permit_by_locator(
    txn: &WriteTransaction,
    anchor: Locator,
    child: Locator,
) -> Result<Option<(RequestNonce, ChildPermit)>> {
    let key = child_permit_locator_key(anchor, child);
    let nonce = {
        let index = txn.open_table(CHILD_PERMIT_LOCATOR)?;
        let Some(stored_nonce) = index.get(&key)? else {
            return Ok(None);
        };
        RequestNonce::from_bytes(*stored_nonce.value())
    };
    let permits = txn.open_table(CHILD_PERMIT)?;
    let Some(stored) = permits.get(&child_permit_key(anchor, nonce))? else {
        return Ok(None);
    };
    let permit = decode(stored.value(), "child permit")?;
    Ok(Some((nonce, permit)))
}

/// Marks an exact immutable child as durably persisted on its locator shard.
pub(crate) fn confirm_child(
    txn: &WriteTransaction,
    anchor: Locator,
    child: Locator,
    body: Digest,
    now: Timestamp,
) -> Result<bool> {
    let Some((nonce, mut permit)) = load_child_permit_by_locator(txn, anchor, child)? else {
        return Ok(false);
    };
    if permit.child_body_hash != body
        || permit.consumed
        || matches!(
            permit.state,
            ChildPersistence::Retired
                | ChildPersistence::QuarantinedPending
                | ChildPersistence::QuarantinedPersisted
        )
        || now.is_at_or_after(permit.permit_expiry)
    {
        return Ok(false);
    }
    if permit.state != ChildPersistence::Persisted {
        let index_key = child_permit_locator_key(anchor, child);
        let mut child_index: ChildIndexRecord = {
            let index_table = txn.open_table(CHILD_INDEX)?;
            let Some(stored_index) = index_table.get(&index_key)? else {
                return Ok(false);
            };
            decode(stored_index.value(), "child inventory entry")?
        };
        if child_index.grant_id != permit.grant_id
            || child_index.budget_grant_id != permit.budget_grant_id
            || child_index.kind != permit.child_kind
            || child_index.payload_len != permit.payload_len
            || child_index.permit_nonce != nonce
            || child_index.state != ChildPersistence::Pending
        {
            return Ok(false);
        }
        let Some(mut record) = load(txn, anchor)? else {
            return Ok(false);
        };
        let mut usage = load_grant_usage(txn, anchor, permit.grant_id)?;
        let mut budget_usage = (permit.budget_grant_id != permit.grant_id)
            .then(|| load_grant_usage(txn, anchor, permit.budget_grant_id))
            .transpose()?;
        record.pending_child_objects = record.pending_child_objects.saturating_sub(1);
        record.pending_child_bytes = record
            .pending_child_bytes
            .saturating_sub(permit.payload_len);
        record.child_objects = record.child_objects.saturating_add(1);
        record.child_bytes = record.child_bytes.saturating_add(permit.payload_len);
        usage.pending_objects = usage.pending_objects.saturating_sub(1);
        usage.pending_bytes = usage.pending_bytes.saturating_sub(permit.payload_len);
        usage.live_objects = usage.live_objects.saturating_add(1);
        usage.live_bytes = usage.live_bytes.saturating_add(permit.payload_len);
        if let Some(budget) = &mut budget_usage {
            budget.pending_objects = budget.pending_objects.saturating_sub(1);
            budget.pending_bytes = budget.pending_bytes.saturating_sub(permit.payload_len);
            budget.live_objects = budget.live_objects.saturating_add(1);
            budget.live_bytes = budget.live_bytes.saturating_add(permit.payload_len);
        }
        txn.open_table(META)?
            .insert(anchor.as_bytes(), record.to_canonical().as_slice())?;
        store_grant_usage(txn, anchor, permit.grant_id, usage)?;
        if let Some(budget) = budget_usage {
            store_grant_usage(txn, anchor, permit.budget_grant_id, budget)?;
        }
        child_index.state = ChildPersistence::Persisted;
        txn.open_table(CHILD_INDEX)?
            .insert(&index_key, child_index.to_canonical().as_slice())?;
        permit.state = ChildPersistence::Persisted;
        txn.open_table(CHILD_PERMIT)?.insert(
            &child_permit_key(anchor, nonce),
            permit.to_canonical().as_slice(),
        )?;
    }
    Ok(true)
}

fn load_child_permit(
    txn: &WriteTransaction,
    command: &CreateCommand,
    request_commitment: Digest,
) -> Result<Option<ChildPermit>> {
    let Some(anchor) = command.control_anchor else {
        return Ok(None);
    };
    let key = child_permit_key(anchor, command.request.context.request_nonce);
    let table = txn.open_table(CHILD_PERMIT)?;
    let Some(stored) = table.get(&key)? else {
        return Ok(None);
    };
    let permit: ChildPermit = decode(stored.value(), "child permit")?;
    Ok(permit
        .matches(command, request_commitment)
        .then_some(permit))
}

/// Linearizes immutable-child authorization against the live Head state.
#[expect(
    clippy::too_many_lines,
    reason = "authorization validates the complete child, transition, and Grant evidence atomically"
)]
pub(crate) fn authorize_child(
    txn: &WriteTransaction,
    command: &CreateCommand,
) -> Result<Option<ChildPermit>> {
    let context = &command.request.context;
    let idempotency = command.idempotency(IdempotencyNamespace::ChildAuthorize);
    match replay(txn, &idempotency, command.now)? {
        Replay::Exact(Outcome::Accepted { .. }) => {
            return load_child_permit(txn, command, idempotency.request_commitment);
        }
        Replay::Exact(Outcome::Unavailable | Outcome::Rejected(_) | Outcome::Terminal(_))
        | Replay::Mismatch => {
            return Ok(None);
        }
        Replay::Miss => {}
    }
    let Some(anchor) = command.control_anchor else {
        return Ok(None);
    };
    let sealed_child = SealedObject::from_canonical(&command.payload)
        .ok()
        .filter(|sealed| sealed.header.kind == command.kind);
    let child_header = sealed_child
        .as_ref()
        .and_then(|sealed| sealed.header.child_context.as_ref());
    let transition = sealed_child
        .as_ref()
        .filter(|_| command.kind == ObjectKind::HeadTransition)
        .and_then(|sealed| HeadTransition::from_canonical(&sealed.ciphertext).ok());
    let head_authorization = sealed_child
        .as_ref()
        .filter(|_| command.kind == ObjectKind::HeadAuthorization)
        .and_then(|sealed| HeadAuthorization::from_canonical(&sealed.ciphertext).ok());
    let grant_envelope = sealed_child
        .as_ref()
        .filter(|_| command.kind == ObjectKind::GrantEnvelope)
        .and_then(|sealed| Grant::from_canonical(&sealed.ciphertext).ok());
    let required = head_authorization.as_ref().map_or_else(
        || {
            transition.as_ref().map_or_else(
                || child_right(command.kind),
                |certificate| {
                    Some(
                        match certificate.kind {
                            TransitionKind::GenesisRevision
                            | TransitionKind::Edit
                            | TransitionKind::BranchAdd => Rights::EDIT,
                            TransitionKind::Merge => Rights::MERGE,
                            TransitionKind::Rotate => Rights::ROTATE,
                            TransitionKind::Visibility => Rights::HIDE,
                            TransitionKind::Repair
                            | TransitionKind::HistoricalImport
                            | TransitionKind::CompactHistory => Rights::CONTROLLER,
                        }
                        .normalize(),
                    )
                },
            )
        },
        |authorization| Some(authorization.intent.required_right),
    );
    let structurally_valid = required.is_some()
        && context.operation == Operation::Create
        && context.locator == command.locator
        && context.object_kind == command.kind
        && context.control_anchor == Some(anchor)
        && context.body_hash == body_hash(&command.payload)
        && context.authority_set_hash == authority_set_hash(Some(&[]))
        && command.authorities.is_empty()
        && !command.kind.is_mutable()
        && child_header.is_some();
    let permit = if structurally_valid {
        let payload_len = u64::try_from(command.payload.len())
            .map_err(|_| StoreError::Config("payload length exceeds u64"))?;
        let anchor_record = load(txn, anchor)?;
        // Verify anchor presence and Ed25519 request signature ONCE before
        // running any B-tree grant-class usage scans.
        let signing_authority = anchor_record.as_ref().and_then(|record| {
            authorize(
                &record.authorities,
                &command.request,
                required.unwrap_or(Rights::NONE),
                command.now,
            )
            .copied()
        });
        if signing_authority.is_none() {
            None
        } else {
            let usage = load_grant_usage(txn, anchor, context.grant_id)?;
            let class_usage = grant_class_usage(txn, anchor, context.grant_id)?;
            let anchor_sealed = load_sealed(txn, anchor)?;
            let budget_grant_id = anchor_record.as_ref().and_then(|record| {
                let authority = signing_authority.as_ref()?;
                subtree_budget_authority(&record.authorities, authority).map(|owner| owner.grant_id)
            });
            let budget_usage = match budget_grant_id {
                Some(grant_id) if grant_id != context.grant_id => {
                    Some(load_grant_usage(txn, anchor, grant_id)?)
                }
                Some(_) => Some(usage),
                None => None,
            };
            let budget_class_usage = match budget_grant_id {
                Some(grant_id) if grant_id != context.grant_id => {
                    Some(grant_class_usage(txn, anchor, grant_id)?)
                }
                Some(_) => Some(class_usage),
                None => None,
            };
            anchor_record
                .zip(anchor_sealed)
                .and_then(|(record, sealed)| {
                    let manifest = sealed.header.head_manifest?;
                    let cells = HeadCiphertexts::from_canonical(&sealed.ciphertext).ok()?;
                    let child = child_header?;
                    let child_semantic_digest = sealed_child.as_ref().and_then(|sealed| {
                        child.semantic_digest(sealed.header.version, sealed.header.kind)
                    });
                    let signing_authority = signing_authority.as_ref();
                    let grant_valid = grant_envelope.as_ref().is_none_or(|grant| {
                        let Some(signer) = signing_authority else {
                            return false;
                        };
                        let Some(root) = record
                            .authorities
                            .iter()
                            .find(|authority| authority.grant_id == ROOT_GRANT_ID)
                        else {
                            return false;
                        };
                        let expected_parent =
                            (signer.grant_id != ROOT_GRANT_ID).then_some(signer.grant_hash);
                        let parent = expected_parent.and_then(|hash| {
                            record
                                .authorities
                                .iter()
                                .find(|authority| authority.grant_hash == hash)
                        });
                        sealed_child.as_ref().is_some_and(|sealed| {
                            sealed.header.version == grant.offer.version
                                && sealed.header.key_epoch == grant.offer.content_key_epoch
                                && sealed.header.discriminator
                                    == Discriminator::from_id(grant.offer.grant_id.to_bytes())
                        }) && grant.offer.parent_grant_hash == expected_parent
                            && grant.offer.content_key_epoch == manifest.key_epoch
                            && grant.offer.grantor_api_public_key == signer.public_key
                            && grant
                                .verify_for_authority(
                                    parent,
                                    GrantAuthorityPolicy {
                                        root_rights: root.rights,
                                        version: manifest.version,
                                        scope: manifest.scope,
                                        attribution: manifest.attribution,
                                        current_epoch: manifest.key_epoch,
                                        now: command.now,
                                    },
                                )
                                .is_ok()
                            && grant.offer.target == TargetScope::Drop(manifest.scope)
                    });
                    let authorizer_commitment = signing_authority.map(|authority| {
                        GrantRecord::from_server_authority(authority).attribution_commitment()
                    });
                    let history_reserved =
                        matches!(command.kind, ObjectKind::Revision | ObjectKind::Visibility);
                    let resource_budget = signing_authority.is_some_and(|authority| {
                        let direct = quota_allows(
                            &record,
                            usage,
                            class_usage,
                            command.kind,
                            payload_len,
                            history_reserved,
                            authority,
                        );
                        let subtree = subtree_budget_authority(&record.authorities, authority)
                            .is_some_and(|owner| {
                                owner.grant_id == authority.grant_id
                                    || (budget_grant_id == Some(owner.grant_id)
                                        && budget_usage.is_some_and(|usage| {
                                            budget_class_usage.is_some_and(|classes| {
                                                quota_allows(
                                                    &record,
                                                    usage,
                                                    classes,
                                                    command.kind,
                                                    payload_len,
                                                    history_reserved,
                                                    owner,
                                                )
                                            })
                                        }))
                            });
                        direct && subtree
                    });
                    let semantic_epoch_lineage_valid =
                        child.semantic.as_ref().is_none_or(|semantic| {
                            let current = semantic.key_epoch() == manifest.key_epoch
                                && semantic.selection_lineage() == manifest.selection_lineage;
                            let future_controller = signing_authority.is_some_and(|authority| {
                                authority.rights.contains(Rights::CONTROLLER)
                                    && semantic.selection_lineage()
                                        == manifest.selection_lineage.saturating_add(1)
                                    && (semantic.key_epoch() == manifest.key_epoch
                                        || semantic.key_epoch()
                                            == manifest.key_epoch.saturating_add(1))
                            });
                            sealed_child.as_ref().is_some_and(|sealed| {
                                sealed.header.key_epoch == semantic.key_epoch()
                            }) && (current || future_controller)
                        });
                    let authorization_valid =
                        head_authorization.as_ref().is_none_or(|authorization| {
                            let Some(reference) = authorization.successor.authorization else {
                                return false;
                            };
                            reference.locator == command.locator
                                && authorization.verify(reference)
                                && authorization.predecessor == manifest
                                && authorization.predecessor_authorities == record.authorities
                                && authorization.intent.authorizer == context.grant_id
                                && authorization.intent.authorized_at
                                    <= command
                                        .now
                                        .saturating_add(fubix_proto::time::Duration::from_secs(300))
                                && authorization.intent.predecessor_lineage
                                    == manifest.selection_lineage
                        });
                    let authorization_budget = signing_authority.is_some_and(|authority| {
                        authorization_proof_budget(
                            command.kind,
                            record.generation,
                            authority.rights.contains(Rights::CONTROLLER),
                        )
                    });
                    let live = record.kind == ObjectKind::Head
                        && !record.deleting
                        && !record.is_expired(command.now)
                        && record.lifetime().is_some()
                        && context.expected_generation == record.generation
                        && context.expected_manifest == Some(manifest.commitment())
                        && context.requested_expiry > command.now
                        && context.requested_expiry <= record.expiry
                        && manifest.generation == record.generation
                        && manifest.effective_expiry == record.expiry
                        && manifest.absolute_max_expiry == record.absolute_max_expiry
                        && child.anchor == anchor
                        && child.scope == manifest.scope
                        && child.head_manifest == manifest.commitment()
                        && child.head_generation == record.generation
                        && child.grant_id == context.grant_id
                        && authorizer_commitment == Some(child.grant_commitment)
                        && semantic_epoch_lineage_valid
                        && authorization_valid
                        && authorization_budget
                        && resource_budget
                        && signing_authority.is_some()
                        && (command.kind != ObjectKind::GrantEnvelope || grant_envelope.is_some())
                        && grant_valid;
                    live.then_some(ChildPermit {
                        anchor,
                        head_manifest: manifest.commitment(),
                        head_generation: record.generation,
                        selection_lineage: child
                            .semantic
                            .as_ref()
                            .map_or(manifest.selection_lineage, ChildSemantic::selection_lineage),
                        grant_id: context.grant_id,
                        budget_grant_id: budget_grant_id?,
                        required_right: required.unwrap_or(Rights::NONE),
                        child_kind: command.kind,
                        child_locator: command.locator,
                        child_body_hash: body_hash(&command.payload),
                        child_semantic: child.semantic.clone(),
                        child_semantic_digest,
                        grant_commitment: child.grant_commitment,
                        observed_heads: cells.selected_heads,
                        observed_visibility: cells.visibility_tip,
                        observed_transition: manifest.transition,
                        requested_expiry: context.requested_expiry,
                        request_commitment: idempotency.request_commitment,
                        created_at: record.created_at,
                        effective_expiry: record.expiry,
                        absolute_max_expiry: record.absolute_max_expiry,
                        permit_expiry: command
                            .now
                            .saturating_add(CHILD_PERMIT_TTL)
                            .min(record.expiry),
                        state: ChildPersistence::Pending,
                        consumed: false,
                        transition: transition.clone(),
                        authorization: head_authorization.clone(),
                        grant_envelope: grant_envelope.clone(),
                        payload_len,
                        history_reserved,
                    })
                })
        }
    } else {
        None
    };
    let mut permit = permit;
    if let (Some(certificate), Some(candidate)) = (&transition, permit.as_ref()) {
        let current_manifest =
            load_sealed(txn, anchor)?.and_then(|sealed| sealed.header.head_manifest);
        let referenced = load_child_permit_by_locator(txn, anchor, certificate.child_locator)?;
        let reservation_free = txn
            .open_table(TRANSITION_RESERVATION)?
            .get(&child_permit_locator_key(anchor, certificate.child_locator))?
            .is_none();
        let valid = reservation_free
            && referenced.as_ref().is_some_and(|(_, child)| {
                child.state == ChildPersistence::Persisted
                    && !child.consumed
                    && command.now < child.permit_expiry
                    && child.child_kind == certificate.child_kind
                    && child.child_body_hash == certificate.child_ciphertext
                    && child.child_semantic_digest == Some(certificate.child_digest)
                    && child.head_manifest == certificate.child_parent_manifest
                    && child.head_generation == certificate.child_parent_generation
                    && child.grant_id == certificate.grant_id
                    && child.grant_commitment == certificate.grant_commitment
                    && child_semantics_match_transition(child, certificate)
                    && current_manifest.is_some_and(|manifest| {
                        child_epoch_lineage_match(
                            child,
                            certificate,
                            manifest.key_epoch,
                            manifest.selection_lineage,
                        )
                    })
                    && candidate.head_manifest == certificate.predecessor_manifest
                    && candidate.head_generation == certificate.predecessor_generation
                    && candidate.observed_heads == certificate.prior_heads
                    && candidate.observed_visibility == certificate.prior_visibility
                    && candidate.observed_transition == certificate.previous
                    && current_manifest.is_some_and(|manifest| {
                        candidate.selection_lineage == manifest.selection_lineage
                    })
                    && candidate.grant_id == certificate.grant_id
                    && candidate.grant_commitment == certificate.grant_commitment
            });
        if !valid {
            permit = None;
        }
    }
    if let (Some(certificate), Some(_)) = (&transition, permit.as_ref())
        && !reserve_transition(
            txn,
            anchor,
            certificate.child_locator,
            context.request_nonce,
        )?
    {
        permit = None;
    }
    if let Some(candidate) = permit.as_ref()
        && !reserve_child(txn, anchor, context.request_nonce, candidate)?
    {
        release_transition_reservation(txn, context.request_nonce, candidate)?;
        permit = None;
    }
    let outcome = permit
        .as_ref()
        .map_or(Outcome::Unavailable, |permit| Outcome::Accepted {
            generation: context.expected_generation,
            expiry: permit.effective_expiry,
            absolute_max_expiry: permit.absolute_max_expiry,
        });
    if let Some(permit) = &permit {
        store_child_permit(txn, context.request_nonce, permit)?;
        remember(txn, &idempotency, command.now, outcome)?;
    }
    Ok(permit)
}

/// Persists a child only after `authorize_child` committed on its Head shard.
pub(crate) fn create_authorized_child(
    txn: &WriteTransaction,
    command: &CreateCommand,
    permit: &ChildPermit,
) -> Result<Outcome> {
    let context = &command.request.context;
    let idempotency = command.idempotency(IdempotencyNamespace::ChildPersist);
    match replay(txn, &idempotency, command.now)? {
        Replay::Exact(outcome) => return Ok(outcome),
        Replay::Mismatch => return Ok(Outcome::Unavailable),
        Replay::Miss => {}
    }
    if is_tombstoned(txn, command.locator, command.now)?
        || is_child_fenced(
            txn,
            command.control_anchor.unwrap_or(command.locator),
            command.locator,
            command.now,
        )?
        || load(txn, command.locator)?.is_some()
        || command.control_anchor.is_none()
        || !command.authorities.is_empty()
        || (child_right(command.kind).is_none()
            && !matches!(
                command.kind,
                ObjectKind::HeadTransition | ObjectKind::HeadAuthorization
            ))
        || context.body_hash != body_hash(&command.payload)
        || context.control_anchor != command.control_anchor
        || context.requested_expiry > permit.effective_expiry
        || !permit.matches(command, idempotency.request_commitment)
    {
        return Ok(Outcome::Unavailable);
    }
    let Some(sealed) = SealedObject::from_canonical(&command.payload).ok() else {
        return Ok(Outcome::Unavailable);
    };
    if sealed.header.kind != command.kind
        || sealed.header.key_epoch != context.key_epoch
        || sealed.header.head_manifest.is_some()
        || sealed.header.child_context.is_none_or(|child| {
            child.anchor != command.control_anchor.unwrap_or(command.locator)
                || child.head_generation != context.expected_generation
                || Some(child.head_manifest) != context.expected_manifest
                || child.grant_id != context.grant_id
        })
    {
        return Ok(Outcome::Unavailable);
    }
    let payload_len = u32::try_from(command.payload.len())
        .map_err(|_| StoreError::Config("payload length exceeds u32"))?;
    let record = ObjectRecord {
        kind: command.kind,
        generation: 1,
        created_at: permit.created_at,
        updated_at: command.now.coarse(),
        // Retain ciphertext to the immutable group boundary; availability is
        // gated by the live Head's effective expiry on every fetch.
        expiry: permit.absolute_max_expiry,
        absolute_max_expiry: permit.absolute_max_expiry,
        authorities: Vec::new(),
        payload_len,
        control_anchor: command.control_anchor,
        history_objects: 0,
        pending_history_objects: 0,
        child_objects: 0,
        child_bytes: 0,
        pending_child_objects: 0,
        pending_child_bytes: 0,
        deleting: false,
    };
    if record.lifetime().is_none() {
        return Ok(Outcome::Unavailable);
    }
    write_object(txn, command.locator, &record, Some(&command.payload), None)?;
    remember(
        txn,
        &idempotency,
        command.now,
        Outcome::Accepted {
            generation: 1,
            expiry: permit.effective_expiry,
            absolute_max_expiry: permit.absolute_max_expiry,
        },
    )
}

/// Applies a compare-and-swap update to a mutable object.
pub(crate) fn compare_and_swap(txn: &WriteTransaction, command: &CasCommand) -> Result<Outcome> {
    if command.request.context.operation == Operation::CompactHistory {
        return Ok(Outcome::Unavailable);
    }
    compare_and_swap_inner(txn, command, false)
}

#[expect(
    clippy::too_many_lines,
    reason = "CAS validates the complete signed transition and commits it atomically"
)]
fn compare_and_swap_inner(
    txn: &WriteTransaction,
    command: &CasCommand,
    compaction: bool,
) -> Result<Outcome> {
    let now = command.now;
    let context = &command.request.context;
    let idempotency = command.idempotency();
    match replay(txn, &idempotency, now)? {
        Replay::Exact(outcome) => return Ok(outcome),
        Replay::Mismatch => return Ok(Outcome::Unavailable),
        Replay::Miss => {}
    }

    let Some(mut record) = load(txn, command.locator)? else {
        return Ok(Outcome::Unavailable);
    };
    if record.is_expired(now) {
        return Ok(Outcome::Unavailable);
    }
    if record.deleting {
        return Ok(Outcome::Unavailable);
    }
    let Some(lifetime) = record.lifetime() else {
        return Ok(Outcome::Unavailable);
    };
    if context.locator != command.locator
        || context.object_kind != record.kind
        || !(context.operation.is_compare_and_swap()
            || (compaction && context.operation == Operation::CompactHistory))
    {
        return Ok(Outcome::Unavailable);
    }
    let Some(signer) = authorize(
        &record.authorities,
        &command.request,
        context.operation.required_rights(),
        now,
    ) else {
        return Ok(Outcome::Unavailable);
    };

    // Past this point the caller is authorized, so specific rejections are safe.
    let reject =
        |txn: &WriteTransaction, code| remember(txn, &idempotency, now, Outcome::Rejected(code));
    if !record.kind.is_mutable() {
        return reject(txn, RejectionCode::NotApplicable);
    }
    if context.expected_generation != record.generation {
        return reject(txn, RejectionCode::Conflict);
    }
    if context.body_hash != body_hash(&command.payload) {
        return reject(txn, RejectionCode::Malformed);
    }
    if context.authority_set_hash != authority_set_hash(command.authorities.as_deref()) {
        return reject(txn, RejectionCode::Malformed);
    }
    let next_generation = record.generation.saturating_add(1);
    let Some(next_sealed) = SealedObject::from_canonical(&command.payload).ok() else {
        return reject(txn, RejectionCode::Malformed);
    };
    let header_matches = next_sealed.header.kind == record.kind
        && next_sealed.header.kind.is_mutable()
        && next_sealed.header.key_epoch == context.key_epoch
        && next_sealed.header.discriminator == Discriminator::from_generation(next_generation)
        && (record.kind != ObjectKind::Head
            || next_sealed.header.head_manifest.is_some_and(|manifest| {
                HeadCiphertexts::from_canonical(&next_sealed.ciphertext)
                    .is_ok_and(|cells| cells.matches_manifest(&manifest))
            }));
    if !header_matches {
        return reject(txn, RejectionCode::Malformed);
    }
    let Some(current_sealed) = load_sealed(txn, command.locator)? else {
        return reject(txn, RejectionCode::Malformed);
    };
    let expected_manifest = if record.kind == ObjectKind::Head {
        current_sealed
            .header
            .head_manifest
            .map(|manifest| manifest.commitment())
    } else {
        None
    };
    if context.expected_manifest != expected_manifest {
        return reject(txn, RejectionCode::Conflict);
    }
    let mut authorization_permit = if record.kind == ObjectKind::Head {
        let Some(expected_operation) = authorized_operation(context.operation) else {
            return reject(txn, RejectionCode::NotApplicable);
        };
        let Some(authorization_ref) = next_sealed
            .header
            .head_manifest
            .and_then(|manifest| manifest.authorization)
        else {
            return reject(txn, RejectionCode::NotApplicable);
        };
        let Some((authorization_nonce, authorization_permit)) =
            load_child_permit_by_locator(txn, command.locator, authorization_ref.locator)?
        else {
            return reject(txn, RejectionCode::NotApplicable);
        };
        let authorization_valid = authorization_permit.state == ChildPersistence::Persisted
            && !authorization_permit.consumed
            && now < authorization_permit.permit_expiry
            && authorization_permit.child_kind == ObjectKind::HeadAuthorization
            && authorization_permit.child_locator == authorization_ref.locator
            && authorization_permit.selection_lineage
                == current_sealed
                    .header
                    .head_manifest
                    .map_or(u64::MAX, |manifest| manifest.selection_lineage)
            && authorization_permit
                .authorization
                .as_ref()
                .is_some_and(|authorization| {
                    authorization.intent.operation == expected_operation
                        && Some(authorization.predecessor) == current_sealed.header.head_manifest
                        && Some(authorization.successor) == next_sealed.header.head_manifest
                        && authorization.verify(authorization_ref)
                });
        if !authorization_valid {
            return reject(txn, RejectionCode::NotApplicable);
        }
        Some((authorization_nonce, authorization_permit))
    } else {
        None
    };
    let semantic = record.kind == ObjectKind::Head
        && matches!(
            context.operation,
            Operation::HeadEdit
                | Operation::HeadMerge
                | Operation::HeadVisibility
                | Operation::HeadRotate
                | Operation::HeadRepair
                | Operation::HeadHistoricalImport
                | Operation::CompactHistory
        );
    let mut transition_permit = if semantic {
        let Some(reference) = next_sealed
            .header
            .head_manifest
            .and_then(|manifest| manifest.transition)
        else {
            return reject(txn, RejectionCode::NotApplicable);
        };
        let Some((nonce, permit)) =
            load_child_permit_by_locator(txn, command.locator, reference.locator)?
        else {
            return reject(txn, RejectionCode::NotApplicable);
        };
        let valid = permit.state == ChildPersistence::Persisted
            && !permit.consumed
            && now < permit.permit_expiry
            && current_sealed
                .header
                .head_manifest
                .is_some_and(|manifest| permit.selection_lineage == manifest.selection_lineage)
            && permit.child_kind == ObjectKind::HeadTransition
            && permit.child_locator == reference.locator
            && permit
                .transition
                .as_ref()
                .is_some_and(|certificate| certificate.commitment() == reference.commitment);
        if !valid {
            return reject(txn, RejectionCode::NotApplicable);
        }
        Some((nonce, permit))
    } else {
        None
    };
    let mut grant_permit = if context.operation == Operation::HeadDelegate {
        let Some(next_authorities) = command.authorities.as_deref() else {
            return reject(txn, RejectionCode::NotApplicable);
        };
        let Some(added) = next_authorities.iter().find(|candidate| {
            record
                .authorities
                .iter()
                .all(|existing| existing.grant_id != candidate.grant_id)
        }) else {
            return reject(txn, RejectionCode::NotApplicable);
        };
        let Some(envelope) = added.envelope else {
            return reject(txn, RejectionCode::NotApplicable);
        };
        let Some((nonce, permit)) = load_child_permit_by_locator(txn, command.locator, envelope)?
        else {
            return reject(txn, RejectionCode::NotApplicable);
        };
        let mut expected = permit
            .grant_envelope
            .as_ref()
            .map(Grant::record)
            .map(|record| record.with_envelope(envelope));
        if let Some(record) = &mut expected {
            record.revoked = added.revoked;
        }
        let valid = permit.state == ChildPersistence::Persisted
            && !permit.consumed
            && now < permit.permit_expiry
            && permit.child_kind == ObjectKind::GrantEnvelope
            && permit.child_locator == envelope
            && permit.head_manifest == expected_manifest.unwrap_or_default()
            && permit.head_generation == record.generation
            && permit.grant_id == signer.grant_id
            && expected.is_some_and(|record| record.server_authority() == *added);
        if !valid {
            return reject(txn, RejectionCode::NotApplicable);
        }
        Some((nonce, permit))
    } else {
        None
    };
    let transition_certificate = transition_permit
        .as_ref()
        .and_then(|(_, permit)| permit.transition.clone());
    let mut semantic_child_permit = if let Some(certificate) = &transition_certificate {
        let Some((nonce, permit)) =
            load_child_permit_by_locator(txn, command.locator, certificate.child_locator)?
        else {
            return reject(txn, RejectionCode::NotApplicable);
        };
        let valid = permit.state == ChildPersistence::Persisted
            && !permit.consumed
            && now < permit.permit_expiry
            && permit.child_kind == certificate.child_kind
            && permit.child_body_hash == certificate.child_ciphertext
            && permit.child_semantic_digest == Some(certificate.child_digest)
            && permit.head_manifest == certificate.child_parent_manifest
            && permit.head_generation == certificate.child_parent_generation
            && permit.grant_id == certificate.grant_id
            && permit.grant_commitment == certificate.grant_commitment
            && child_semantics_match_transition(&permit, certificate);
        let current_manifest = current_sealed.header.head_manifest;
        let valid = valid
            && current_manifest.is_some_and(|manifest| {
                child_epoch_lineage_match(
                    &permit,
                    certificate,
                    manifest.key_epoch,
                    manifest.selection_lineage,
                )
            });
        if !valid {
            return reject(txn, RejectionCode::NotApplicable);
        }
        Some((nonce, permit))
    } else {
        None
    };
    if let (Some((transition_nonce, _)), Some(certificate)) =
        (&transition_permit, &transition_certificate)
        && !transition_reservation_matches(
            txn,
            command.locator,
            certificate.child_locator,
            *transition_nonce,
        )?
    {
        return reject(txn, RejectionCode::NotApplicable);
    }
    if !transition_allowed(
        context.operation,
        &record,
        &current_sealed,
        &next_sealed,
        command.authorities.as_deref(),
        signer,
        context.requested_expiry,
        transition_certificate.as_ref(),
        authorization_permit
            .as_ref()
            .and_then(|(_, permit)| permit.authorization.as_ref()),
    ) {
        return reject(txn, RejectionCode::NotApplicable);
    }
    let Some(expiry) = lifetime.clamp(context.requested_expiry, now) else {
        return reject(txn, RejectionCode::Expiry);
    };
    if let Some((nonce, permit)) = &mut transition_permit {
        release_transition_reservation(txn, *nonce, permit)?;
        permit.consumed = true;
        txn.open_table(CHILD_PERMIT)?.insert(
            &child_permit_key(command.locator, *nonce),
            permit.to_canonical().as_slice(),
        )?;
    }
    if let Some((nonce, permit)) = &mut semantic_child_permit {
        if permit.history_reserved {
            record.pending_history_objects = record.pending_history_objects.saturating_sub(1);
            record.history_objects = if matches!(
                context.operation,
                Operation::HeadRepair | Operation::CompactHistory
            ) {
                1
            } else {
                record.history_objects.saturating_add(1)
            };
            permit.history_reserved = false;
        }
        permit.consumed = true;
        txn.open_table(CHILD_PERMIT)?.insert(
            &child_permit_key(command.locator, *nonce),
            permit.to_canonical().as_slice(),
        )?;
    }
    if let Some((nonce, permit)) = &mut grant_permit {
        permit.consumed = true;
        txn.open_table(CHILD_PERMIT)?.insert(
            &child_permit_key(command.locator, *nonce),
            permit.to_canonical().as_slice(),
        )?;
    }
    if let Some((nonce, permit)) = &mut authorization_permit {
        permit.consumed = true;
        txn.open_table(CHILD_PERMIT)?.insert(
            &child_permit_key(command.locator, *nonce),
            permit.to_canonical().as_slice(),
        )?;
    }
    let previous_expiry = record.expiry;
    record.generation = record.generation.saturating_add(1);
    record.updated_at = now.coarse();
    record.expiry = expiry;
    record.payload_len = u32::try_from(command.payload.len())
        .map_err(|_| StoreError::Config("payload length exceeds u32"))?;
    if let Some(authorities) = command.authorities.clone() {
        record.authorities = authorities;
    }

    write_object(
        txn,
        command.locator,
        &record,
        Some(&command.payload),
        Some(previous_expiry),
    )?;
    if matches!(
        context.operation,
        Operation::HeadRepair | Operation::HeadRotate
    ) {
        let lineage = next_sealed
            .header
            .head_manifest
            .ok_or(StoreError::Corrupt {
                context: "accepted Head has no manifest",
            })?
            .selection_lineage;
        quarantine_prior_lineage_permits(txn, command.locator, lineage)?;
    }

    remember(
        txn,
        &idempotency,
        now,
        Outcome::Accepted {
            generation: record.generation,
            expiry: record.expiry,
            absolute_max_expiry: record.absolute_max_expiry,
        },
    )
}

fn compaction_context_matches(
    outer: &fubix_proto::wire::SignedRequest,
    cutover: &fubix_proto::wire::CasRequest,
) -> bool {
    let inner = &cutover.request.context;
    inner.operation == Operation::CompactHistory
        && inner.protocol_version == outer.context.protocol_version
        && inner.locator == outer.context.locator
        && inner.expected_generation == outer.context.expected_generation
        && inner.expected_manifest == outer.context.expected_manifest
        && inner.grant_id == outer.context.grant_id
        && inner.object_kind == ObjectKind::Head
        && inner.control_anchor.is_none()
        && inner.body_hash == body_hash(&cutover.payload.to_canonical())
        && inner.authority_set_hash == authority_set_hash(None)
        && cutover.authorities.is_none()
}

/// Resolve the retained child through the exact persisted transition proof.
fn compaction_snapshot(
    txn: &WriteTransaction,
    command: &PurgeCommand,
    inventory: &[(Locator, ChildIndexRecord)],
) -> Result<Option<Locator>> {
    let Some(cutover) = &command.compaction else {
        return Ok(None);
    };
    if !compaction_context_matches(&command.request, cutover) {
        return Ok(None);
    }
    let Some(reference) = cutover
        .payload
        .header
        .head_manifest
        .and_then(|manifest| manifest.transition)
    else {
        return Ok(None);
    };
    let Some((_, permit)) = load_child_permit_by_locator(txn, command.locator, reference.locator)?
    else {
        return Ok(None);
    };
    let Some(transition) = permit.transition else {
        return Ok(None);
    };
    if transition.kind != TransitionKind::CompactHistory
        || transition.commitment() != reference.commitment
        || transition.child_kind != ObjectKind::Revision
        || !transition.child_parents.is_empty()
        || transition.next_heads.as_slice() != [transition.child_digest]
        || transition.next_visibility.is_some()
    {
        return Ok(None);
    }
    Ok(inventory
        .binary_search_by_key(&transition.child_locator, |(child, _)| *child)
        .ok()
        .and_then(|index| inventory.get(index))
        .filter(|(_, indexed)| {
            indexed.kind == ObjectKind::Revision && indexed.state == ChildPersistence::Persisted
        })
        .map(|(child, _)| *child))
}

/// Atomically freezes a Head and records one complete signed destructive plan.
///
/// No ciphertext is removed until this transaction commits. Every later batch
/// is derived from this server-owned record, so authority changes, initiator
/// loss, retries, and restarts cannot alter the authorized target inventory.
#[expect(
    clippy::too_many_lines,
    reason = "purge authorization validates and persists one complete atomic security record"
)]
pub(crate) fn authorize_purge(
    txn: &WriteTransaction,
    command: &PurgeCommand,
) -> Result<AuthorizedPurge> {
    let now = command.now;
    let context = &command.request.context;
    let idempotency = command.idempotency();
    let request_commitment = command.destructive_request_commitment();
    if let Some(receipt) = terminal_purge_receipt(
        txn,
        command.locator,
        command.manifest,
        command.batch_index,
        request_commitment,
        now,
    )? {
        let key = purge_batch_key(command.locator, command.manifest.operation_id, 0);
        let execution = if txn.open_table(PURGE_SYNCED)?.get(&key)?.is_some() {
            None
        } else {
            purge_execution(txn, command.locator, command.manifest.operation_id)?
        };
        return Ok(AuthorizedPurge {
            outcome: Outcome::Terminal(receipt),
            execution,
        });
    }
    match replay(txn, &idempotency, now)? {
        Replay::Exact(outcome) => {
            if matches!(
                outcome,
                Outcome::Accepted {
                    absolute_max_expiry,
                    ..
                } if now.is_at_or_after(absolute_max_expiry)
            ) {
                return Ok(AuthorizedPurge {
                    outcome: Outcome::Unavailable,
                    execution: None,
                });
            }
            let execution = if outcome.is_accepted() {
                match load_purge_record(
                    txn,
                    command.locator,
                    command.manifest,
                    command.batch_index,
                )? {
                    Some(record) if record.terminal && now.is_at_or_after(record.expires_at) => {
                        return Ok(AuthorizedPurge {
                            outcome: Outcome::Unavailable,
                            execution: None,
                        });
                    }
                    Some(record)
                        if record.request_commitment == request_commitment
                            && purge_record_is_executable(command.locator, &record)
                            && purge_anchor_state_valid(txn, command.locator, &record)? =>
                    {
                        Some(record.execution(command.locator))
                    }
                    Some(_) => {
                        return Err(StoreError::Corrupt {
                            context: "accepted purge has malformed durable authorization",
                        });
                    }
                    None => None,
                }
            } else {
                None
            };
            if outcome.is_accepted() && execution.is_none() {
                return Err(StoreError::Corrupt {
                    context: "accepted purge without durable authorization",
                });
            }
            return Ok(AuthorizedPurge { outcome, execution });
        }
        Replay::Mismatch => {
            return Ok(AuthorizedPurge {
                outcome: Outcome::Unavailable,
                execution: None,
            });
        }
        Replay::Miss => {}
    }

    // Retained-Drop purge creation is disabled until its snapshot cutover and
    // destructive intent share one client/server linearization point. Exact
    // replay above and autonomous execution of an existing durable operation
    // remain available; Delete follows its separate inventory-owned path.
    if context.operation == Operation::Purge && !fubix_proto::wire::NEW_RETAINED_DROP_PURGE_ALLOWED
    {
        return Ok(AuthorizedPurge {
            outcome: Outcome::Unavailable,
            execution: None,
        });
    }

    let required = context.operation.required_rights();
    let expected_body = body_hash(&command.wire_request().body());
    let expected_batches = command
        .manifest
        .total_targets
        .div_ceil(u32::try_from(fubix_proto::wire::MAX_PURGE_TARGETS).unwrap_or(u32::MAX));
    let ordered = command.targets.windows(2).all(|pair| pair[0] < pair[1]);
    let purge_shape = context.operation != Operation::Purge
        || (!command.targets.is_empty()
            && u32::try_from(command.targets.len()) == Ok(command.manifest.total_targets)
            && command.manifest.target_set_hash == purge_target_set_hash(&command.targets));
    let delete_shape = !context.operation.has_server_owned_inventory()
        || (command.targets.is_empty()
            && command.manifest.total_targets == 0
            && command.manifest.batch_count == 0
            && command.manifest.target_set_hash == purge_target_set_hash(&[]));
    if context.protocol_version != PROTOCOL_VERSION
        || !matches!(
            context.operation,
            Operation::Purge | Operation::Delete | Operation::CompactHistory
        )
        || (command.compaction.is_some() != (context.operation == Operation::CompactHistory))
        || context.locator != command.locator
        || context.body_hash != expected_body
        || context.authority_set_hash != authority_set_hash(None)
        || context.control_anchor.is_some()
        || context.object_kind != ObjectKind::Head
        || context.expected_manifest.is_none()
        || context.requested_expiry != Timestamp::EPOCH
        || context.key_epoch != 0
        || command.manifest.total_targets > fubix_proto::wire::MAX_PURGE_TOTAL_TARGETS
        || command.manifest.batch_count > fubix_proto::wire::MAX_PURGE_BATCHES
        || command.manifest.batch_count != expected_batches
        || !ordered
        || command.targets.contains(&command.locator)
        || command.batch_index != 0
        || !command.finalize
        || !purge_shape
        || !delete_shape
    {
        return Ok(AuthorizedPurge {
            outcome: Outcome::Unavailable,
            execution: None,
        });
    }

    let mut execution = None;
    let outcome = if let Some(record) = load(txn, command.locator)?
        && record.kind == ObjectKind::Head
        && !record.is_expired(now)
        && !record.deleting
        && context.expected_generation == record.generation
        && load_sealed(txn, command.locator)?.is_some_and(|sealed| {
            sealed
                .header
                .head_manifest
                .map(|manifest| manifest.commitment())
                == context.expected_manifest
        })
        && authorize(&record.authorities, &command.request, required, now).is_some()
    {
        let inventory = indexed_children(txn, command.locator)?;
        let inventory_targets: Vec<Locator> = inventory.iter().map(|(child, _)| *child).collect();
        let snapshot = if context.operation == Operation::CompactHistory {
            let Some(snapshot) = compaction_snapshot(txn, command, &inventory)? else {
                return Ok(AuthorizedPurge {
                    outcome: remember(txn, &idempotency, now, Outcome::Unavailable)?,
                    execution: None,
                });
            };
            Some(snapshot)
        } else {
            None
        };
        let targets = if context.operation == Operation::Delete {
            inventory_targets
        } else if let Some(snapshot) = snapshot {
            inventory
                .iter()
                .filter_map(|(child, indexed)| {
                    (matches!(
                        indexed.kind,
                        ObjectKind::Revision | ObjectKind::Visibility | ObjectKind::Attachment
                    ) && *child != snapshot)
                        .then_some(*child)
                })
                .collect()
        } else if command.targets.iter().all(|target| {
            inventory
                .binary_search_by_key(target, |(child, _)| *child)
                .is_ok()
        }) {
            command.targets.clone()
        } else {
            Vec::new()
        };
        let purge_ready = context.operation == Operation::Delete
            || (record.pending_child_objects == 0
                && record.pending_child_bytes == 0
                && (context.operation == Operation::CompactHistory
                    || !has_inflight_head_mutation(
                        txn,
                        command.locator,
                        &inventory,
                        &command.targets,
                    )?));
        if (context.operation.has_server_owned_inventory() || !targets.is_empty()) && purge_ready {
            // Pending child authorizations are part of Delete's frozen
            // inventory. Retire their anchor-side reservations now; the
            // target-side operation will durably fence their locators.
            if context.operation == Operation::Delete {
                for (child, indexed) in inventory.iter().copied() {
                    if indexed.state != ChildPersistence::Persisted {
                        cancel_pending_child(txn, command.locator, child, indexed)?;
                    }
                }
            }
            let expected_manifest = context.expected_manifest.ok_or(StoreError::Corrupt {
                context: "authorized destructive request has no Head manifest",
            })?;
            let predecessor = load_sealed(txn, command.locator)?
                .and_then(|sealed| sealed.header.head_manifest)
                .ok_or(StoreError::Corrupt {
                    context: "authorized destructive request lost its Head manifest",
                })?;
            let authorizing_authority =
                record
                    .authority(context.grant_id)
                    .copied()
                    .ok_or(StoreError::Corrupt {
                        context: "authorized destructive request lost its signing authority",
                    })?;
            let canonical_begin_request = command.wire_request().to_canonical();
            let authorized = PurgeOperationRecord {
                operation: context.operation,
                expected_generation: context.expected_generation,
                expected_manifest,
                manifest: command.manifest,
                batch_index: 0,
                finalize: true,
                targets,
                request_commitment,
                authorized_at: now,
                absolute_max_expiry: record.absolute_max_expiry,
                completed: false,
                terminal: false,
                expires_at: record.absolute_max_expiry,
                next_index: 0,
                removed_count: 0,
                missing_count: 0,
                canonical_begin_request,
                predecessor_authority_commitment: predecessor.authority_commitment,
                authorizing_authority: Some(authorizing_authority),
                terminal_sync_next: 0,
            };
            let key = purge_batch_key(command.locator, command.manifest.operation_id, 0);
            if txn.open_table(PURGE_BATCH)?.get(&key)?.is_some() {
                return Ok(AuthorizedPurge {
                    outcome: Outcome::Unavailable,
                    execution: None,
                });
            }
            if let Some(cutover) = &command.compaction {
                let outcome = compare_and_swap_inner(
                    txn,
                    &CasCommand {
                        locator: command.locator,
                        payload: cutover.payload.to_canonical(),
                        authorities: cutover.authorities.clone(),
                        request: cutover.request,
                        now,
                    },
                    true,
                )?;
                if !outcome.is_accepted() {
                    return Ok(AuthorizedPurge {
                        outcome: remember(txn, &idempotency, now, outcome)?,
                        execution: None,
                    });
                }
                // From this point every failure is transaction-fatal. The
                // successor, complete inventory, freeze and recovery cursor
                // become visible in one commit, or none of them does.
            }
            txn.open_table(PURGE_BATCH)?
                .insert(&key, authorized.to_canonical().as_slice())?;
            txn.open_table(PURGE_PENDING)?.insert(&key, ())?;
            txn.open_table(PURGE_BATCH_EXPIRY)?
                .insert(&purge_batch_expiry_key(authorized.expires_at, key), ())?;
            let Some(mut current) = load(txn, command.locator)? else {
                return Err(StoreError::Corrupt {
                    context: "destructive anchor disappeared during authorization",
                });
            };
            current.deleting = true;
            txn.open_table(META)?.insert(
                command.locator.as_bytes(),
                current.to_canonical().as_slice(),
            )?;
            execution = Some(authorized.execution(command.locator));
            Outcome::Accepted {
                generation: record.generation,
                expiry: record.expiry,
                absolute_max_expiry: record.absolute_max_expiry,
            }
        } else {
            Outcome::Unavailable
        }
    } else {
        Outcome::Unavailable
    };

    let outcome = if outcome.is_accepted() {
        remember(txn, &idempotency, now, outcome)?
    } else {
        execution = None;
        outcome
    };
    Ok(AuthorizedPurge { outcome, execution })
}

fn load_purge_record(
    txn: &WriteTransaction,
    anchor: Locator,
    manifest: PurgeManifest,
    batch_index: u32,
) -> Result<Option<PurgeOperationRecord>> {
    let key = purge_batch_key(anchor, manifest.operation_id, batch_index);
    txn.open_table(PURGE_BATCH)?
        .get(&key)?
        .map(|stored| decode(stored.value(), "purge batch"))
        .transpose()
}

fn terminalize_delete(
    txn: &WriteTransaction,
    anchor_locator: Locator,
    operation: &PurgeOperationRecord,
) -> Result<()> {
    let head = load(txn, anchor_locator)?.ok_or(StoreError::Corrupt {
        context: "Delete anchor disappeared before terminalization",
    })?;
    if head.kind != ObjectKind::Head
        || head.generation != operation.expected_generation
        || !head.deleting
        || head.child_objects != 0
        || head.pending_child_objects != 0
        || head.child_bytes != 0
        || head.pending_child_bytes != 0
        || !indexed_children(txn, anchor_locator)?.is_empty()
        || !load_sealed(txn, anchor_locator)?.is_some_and(|sealed| {
            sealed
                .header
                .head_manifest
                .map(|manifest| manifest.commitment())
                == Some(operation.expected_manifest)
        })
    {
        return Err(StoreError::Corrupt {
            context: "Delete anchor changed after its atomic freeze",
        });
    }
    clear_anchor_auxiliary(txn, anchor_locator)?;
    bury(
        txn,
        anchor_locator,
        &head,
        operation.authorized_at,
        Burial::Deleted,
    )?;
    let receipt = operation.receipt(anchor_locator);
    let mut tombstones = txn.open_table(TOMB)?;
    let mut tombstone = tombstones
        .get(anchor_locator.as_bytes())?
        .map(|stored| decode::<Tombstone>(stored.value(), "terminal Delete tombstone"))
        .transpose()?
        .ok_or(StoreError::Corrupt {
            context: "terminal Delete has no Head tombstone",
        })?;
    tombstone.terminal_commitment = Some(receipt.commitment());
    tombstones.insert(
        anchor_locator.as_bytes(),
        tombstone.to_canonical().as_slice(),
    )?;
    Ok(())
}

/// Advances one server-derived batch and atomically terminalizes the operation
/// when its authoritative inventory is exhausted.
pub(crate) fn complete_purge_batch(
    txn: &WriteTransaction,
    execution: &PurgeExecution,
    targets: &[Locator],
    removed_count: u32,
    missing_count: u32,
) -> Result<bool> {
    let Some(processed) = removed_count.checked_add(missing_count) else {
        return Ok(false);
    };
    let key = purge_batch_key(execution.anchor, execution.manifest.operation_id, 0);
    let mut table = txn.open_table(PURGE_BATCH)?;
    let mut record: PurgeOperationRecord = {
        let Some(stored) = table.get(&key)? else {
            return Ok(false);
        };
        decode(stored.value(), "purge operation")?
    };
    let start = record.next_index as usize;
    let end = start.saturating_add(targets.len());
    if record.terminal
        || !record.matches_execution(execution)
        || (targets.is_empty() && !record.targets.is_empty())
        || targets.len() > fubix_proto::wire::MAX_PURGE_TARGETS
        || processed as usize != targets.len()
        || record.targets.get(start..end) != Some(targets)
    {
        return Ok(false);
    }
    if !purge_record_is_executable(execution.anchor, &record)
        || !purge_anchor_state_valid(txn, execution.anchor, &record)?
    {
        return Err(StoreError::Corrupt {
            context: "purge anchor or authorization changed before batch accounting",
        });
    }
    account_purged_children(txn, execution.anchor, targets)?;
    record.next_index = u32::try_from(end).map_err(|_| StoreError::Corrupt {
        context: "purge progress exceeds u32",
    })?;
    record.removed_count =
        record
            .removed_count
            .checked_add(removed_count)
            .ok_or(StoreError::Corrupt {
                context: "purge removed count overflow",
            })?;
    record.missing_count =
        record
            .missing_count
            .checked_add(missing_count)
            .ok_or(StoreError::Corrupt {
                context: "purge missing count overflow",
            })?;
    if end == record.targets.len() {
        record.completed = true;
        record.terminal = true;
        if record.operation == Operation::Delete {
            terminalize_delete(txn, execution.anchor, &record)?;
        } else {
            let Some(mut anchor) = load(txn, execution.anchor)? else {
                return Err(StoreError::Corrupt {
                    context: "retained purge anchor disappeared during terminalization",
                });
            };
            let expected_generation = if record.operation == Operation::CompactHistory {
                record.expected_generation.checked_add(1)
            } else {
                Some(record.expected_generation)
            };
            if !anchor.deleting || Some(anchor.generation) != expected_generation {
                return Err(StoreError::Corrupt {
                    context: "retained purge anchor changed during terminalization",
                });
            }
            anchor.deleting = false;
            txn.open_table(META)?.insert(
                execution.anchor.as_bytes(),
                anchor.to_canonical().as_slice(),
            )?;
        }
    }
    table.insert(&key, record.to_canonical().as_slice())?;
    Ok(true)
}

fn terminal_evidence_matches(
    batch_key: &[u8; 52],
    receipt: &DestructiveReceipt,
    expiry: Timestamp,
) -> bool {
    batch_key[48..] == 0u32.to_be_bytes()
        && batch_key[..32] == *receipt.locator.as_bytes()
        && batch_key[32..48] == *receipt.manifest.operation_id.as_bytes()
        && receipt.absolute_max_expiry == expiry
        && receipt.accounting_valid()
}

/// Replicates authoritative terminal evidence onto one participating target
/// shard. The marker is idempotent and remains coupled to the local disposition
/// expiry, so collection never has to infer global operation state.
pub(crate) fn mark_purge_terminal(
    txn: &WriteTransaction,
    execution: &PurgeExecution,
) -> Result<bool> {
    let receipt = execution.receipt();
    let key = purge_batch_key(execution.anchor, execution.manifest.operation_id, 0);
    if !execution.terminal
        || execution.next_index as usize != execution.targets.len()
        || execution.terminal_sync_next as usize > execution.targets.len()
        || !terminal_evidence_matches(&key, &receipt, execution.absolute_max_expiry)
    {
        return Err(StoreError::Corrupt {
            context: "invalid terminal purge evidence",
        });
    }
    let canonical = receipt.to_canonical();
    if let Some(stored) = txn.open_table(PURGE_TERMINAL_EVIDENCE)?.get(&key)?
        && stored.value() != canonical.as_slice()
    {
        return Err(StoreError::Corrupt {
            context: "conflicting terminal purge evidence",
        });
    }
    txn.open_table(PURGE_TERMINAL_EVIDENCE)?
        .insert(&key, canonical.as_slice())?;
    txn.open_table(PURGE_BATCH_EXPIRY)?.insert(
        &purge_batch_expiry_key(execution.absolute_max_expiry, key),
        (),
    )?;
    Ok(true)
}

/// Verifies and commits the signed terminal envelope with its semantic receipt.
pub(crate) fn mark_purge_terminal_signed(
    txn: &WriteTransaction,
    execution: &PurgeExecution,
    proof: &fubix_proto::node::NodeEvidence,
) -> Result<bool> {
    let marked = mark_purge_terminal(txn, execution)?;
    let key = purge_batch_key(execution.anchor, execution.manifest.operation_id, 0);
    crate::node::store_terminal(txn, &key, proof)?;
    crate::node::verify_terminal(txn, &key, &execution.receipt())?;
    Ok(marked)
}

/// Advances the anchor's durable terminal-evidence cursor after the named
/// target slice has been synchronized. Completion atomically acknowledges the
/// fan-out and removes the operation from the work queue.
pub(crate) fn advance_terminal_sync(
    txn: &WriteTransaction,
    execution: &PurgeExecution,
    synchronized_count: usize,
) -> Result<bool> {
    let key = purge_batch_key(execution.anchor, execution.manifest.operation_id, 0);
    let mut table = txn.open_table(PURGE_BATCH)?;
    let mut record: PurgeOperationRecord = table
        .get(&key)?
        .map(|stored| decode(stored.value(), "purge operation"))
        .transpose()?
        .ok_or(StoreError::Corrupt {
            context: "terminal purge disappeared during evidence synchronization",
        })?;
    if !record.terminal
        || !record.execution(execution.anchor).same_operation(execution)
        || !purge_record_is_executable(execution.anchor, &record)
    {
        return Err(StoreError::Corrupt {
            context: "terminal purge changed during evidence synchronization",
        });
    }
    let start = record.terminal_sync_next as usize;
    if start != execution.terminal_sync_next as usize {
        return Ok(start == record.targets.len());
    }
    let end = start.saturating_add(synchronized_count);
    if end > record.targets.len() || (synchronized_count == 0 && start != record.targets.len()) {
        return Err(StoreError::Corrupt {
            context: "invalid terminal purge evidence progress",
        });
    }
    record.terminal_sync_next = u32::try_from(end).map_err(|_| StoreError::Corrupt {
        context: "terminal purge evidence cursor exceeds u32",
    })?;
    table.insert(&key, record.to_canonical().as_slice())?;
    drop(table);
    if end == record.targets.len() {
        txn.open_table(PURGE_SYNCED)?.insert(&key, ())?;
        remove_pending_purge(txn, &key)?;
        return Ok(true);
    }
    Ok(false)
}

/// Authoritative result of one target-shard operation batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct PurgeTargetReport {
    pub(crate) removed_count: u32,
    pub(crate) missing_count: u32,
}

impl PurgeTargetReport {
    pub(crate) fn merge(&mut self, other: Self) -> Result<()> {
        self.removed_count =
            self.removed_count
                .checked_add(other.removed_count)
                .ok_or(StoreError::Corrupt {
                    context: "purge removed count overflow",
                })?;
        self.missing_count =
            self.missing_count
                .checked_add(other.missing_count)
                .ok_or(StoreError::Corrupt {
                    context: "purge missing count overflow",
                })?;
        Ok(())
    }
}

/// Removes a server-derived operation batch and atomically records each
/// target's disposition on the target shard.
///
/// If the process dies after this commit but before anchor progress advances,
/// replay reads these dispositions and returns byte-for-byte identical counts.
pub(crate) fn purge_operation_targets(
    txn: &WriteTransaction,
    anchor: Locator,
    operation_id: RequestNonce,
    targets: &[Locator],
    now: Timestamp,
    cause: Burial,
    absolute_max_expiry: Timestamp,
) -> Result<PurgeTargetReport> {
    if !matches!(cause, Burial::Purged | Burial::Deleted) {
        return Err(StoreError::Config("invalid destructive operation cause"));
    }
    let mut report = PurgeTargetReport::default();
    for locator in targets {
        let disposition_key = purge_disposition_key(anchor, operation_id, *locator);
        if let Some(stored) = txn.open_table(PURGE_DISPOSITION)?.get(&disposition_key)? {
            match stored.value() {
                1 => report.removed_count = report.removed_count.saturating_add(1),
                2 => report.missing_count = report.missing_count.saturating_add(1),
                _ => {
                    return Err(StoreError::Corrupt {
                        context: "invalid purge target disposition",
                    });
                }
            }
            continue;
        }

        let removed = if let Some(record) = load(txn, *locator)? {
            if record.control_anchor != Some(anchor) {
                if cause == Burial::Purged {
                    return Err(StoreError::Corrupt {
                        context: "authorized purge target lost its control-anchor binding",
                    });
                }
                false
            } else if record.absolute_max_expiry != absolute_max_expiry {
                return Err(StoreError::Corrupt {
                    context: "purge target lifetime differs from its anchor",
                });
            } else {
                bury(txn, *locator, &record, now, cause)?;
                true
            }
        } else {
            // Membership was frozen and authenticated on the anchor shard.
            // Absence can result from expiry, an earlier authorized purge, or
            // a tombstone reaching its boundary while this operation was
            // offline; it is durably accounted as Missing rather than guessed.
            false
        };

        if cause == Burial::Deleted {
            if now.is_at_or_after(absolute_max_expiry) {
                return Err(StoreError::Corrupt {
                    context: "Delete resumed after its immutable lifetime boundary",
                });
            }
            fence_child_authorization(txn, anchor, *locator, absolute_max_expiry)?;
            if !removed && txn.open_table(TOMB)?.get(locator.as_bytes())?.is_none() {
                let tombstone = Tombstone {
                    absolute_max_expiry,
                    buried_at: now.coarse(),
                    cause,
                    control_anchor: Some(anchor),
                    terminal_commitment: None,
                };
                txn.open_table(TOMB)?
                    .insert(locator.as_bytes(), tombstone.to_canonical().as_slice())?;
                txn.open_table(TOMB_EXPIRY)?
                    .insert(&expiry_key(absolute_max_expiry, *locator), ())?;
            }
        }

        let disposition = if removed { 1 } else { 2 };
        txn.open_table(PURGE_DISPOSITION)?
            .insert(&disposition_key, disposition)?;
        if removed {
            report.removed_count = report.removed_count.saturating_add(1);
        } else {
            report.missing_count = report.missing_count.saturating_add(1);
        }
    }
    // Dispositions live on target shards, while the operation record lives on
    // the anchor shard. Give every participating shard its own durable cleanup
    // index. Store::collect resumes all nonterminal operations before any
    // shard processes this boundary, so cursor-lag replay remains exact.
    let operation_key = purge_batch_key(anchor, operation_id, 0);
    txn.open_table(PURGE_BATCH_EXPIRY)?.insert(
        &purge_batch_expiry_key(absolute_max_expiry, operation_key),
        (),
    )?;
    Ok(report)
}

/// Removes an already-authorized bounded target set, accepting only objects cryptographically
/// registered under the authorized Head anchor. Tombstones retain that binding,
/// which makes retries both idempotent and fully accounted.
pub(crate) fn purge_targets(
    txn: &WriteTransaction,
    anchor: Locator,
    targets: &[Locator],
    now: Timestamp,
    cause: Burial,
    absolute_max_expiry: Timestamp,
) -> Result<bool> {
    let mut accounted = true;
    let fence_absent = matches!(cause, Burial::Deleted | Burial::Expired);
    for locator in targets {
        if fence_absent {
            if now.is_at_or_after(absolute_max_expiry) {
                accounted = false;
                continue;
            }
            // Unlike a locator tombstone, this fence can coexist with an
            // object owned by another anchor. That makes a malicious
            // cross-Drop locator collision collectible without deleting the
            // foreign object or allowing this authorization to persist later.
            fence_child_authorization(txn, anchor, *locator, absolute_max_expiry)?;
        }
        if let Some(record) = load(txn, *locator)? {
            if record.control_anchor != Some(anchor) {
                accounted &= fence_absent;
                continue;
            }
            if fence_absent && record.absolute_max_expiry != absolute_max_expiry {
                accounted = false;
                continue;
            }
            bury(txn, *locator, &record, now, cause)?;
            continue;
        }
        let already_accounted =
            txn.open_table(TOMB)?
                .get(locator.as_bytes())?
                .is_some_and(|stored| {
                    decode::<Tombstone>(stored.value(), "tombstone").is_ok_and(|tombstone| {
                        tombstone.control_anchor == Some(anchor)
                            && (!fence_absent
                                || tombstone.absolute_max_expiry == absolute_max_expiry)
                    })
                });
        if already_accounted {
            continue;
        }
        if !fence_absent {
            accounted = false;
            continue;
        }
        let occupied_by_another_anchor = txn.open_table(TOMB)?.get(locator.as_bytes())?.is_some();
        if occupied_by_another_anchor {
            // The anchor-specific fence installed above is sufficient. Keep
            // the other Drop's locator tombstone intact.
            continue;
        }
        if now.is_at_or_after(absolute_max_expiry) {
            accounted = false;
            continue;
        }

        // Delete and expired-permit collection inventory pending children
        // before cancelling them. Fencing an absent locator makes the
        // cross-shard race safe in both orders: an earlier create is buried,
        // and a later create is rejected.
        let tombstone = Tombstone {
            absolute_max_expiry,
            buried_at: now.coarse(),
            cause,
            control_anchor: Some(anchor),
            terminal_commitment: None,
        };
        txn.open_table(TOMB)?
            .insert(locator.as_bytes(), tombstone.to_canonical().as_slice())?;
        txn.open_table(TOMB_EXPIRY)?
            .insert(&expiry_key(absolute_max_expiry, *locator), ())?;
    }
    Ok(accounted)
}

/// Removes successfully purged children from the authoritative Head-shard
/// inventory and releases their per-Drop/per-Grant resource usage.
pub(crate) fn account_purged_children(
    txn: &WriteTransaction,
    anchor: Locator,
    targets: &[Locator],
) -> Result<bool> {
    for child in targets {
        let key = child_permit_locator_key(anchor, *child);
        let indexed = txn
            .open_table(CHILD_INDEX)?
            .get(&key)?
            .map(|stored| decode::<ChildIndexRecord>(stored.value(), "child inventory entry"))
            .transpose()?;
        if let Some(indexed) = indexed {
            remove_child_accounting(txn, anchor, *child, indexed)?;
        }
    }
    Ok(true)
}

fn clear_anchor_auxiliary(txn: &WriteTransaction, anchor: Locator) -> Result<Vec<Locator>> {
    let mut children = std::collections::BTreeSet::new();
    let mut first_permit = [0u8; 48];
    first_permit[..32].copy_from_slice(anchor.as_bytes());
    let mut last_permit = [0xff; 48];
    last_permit[..32].copy_from_slice(anchor.as_bytes());
    let permits = {
        let table = txn.open_table(CHILD_PERMIT)?;
        table
            .range::<&[u8; 48]>(&first_permit..=&last_permit)?
            .map(|entry| {
                let (key, value) = entry?;
                Ok((
                    *key.value(),
                    decode::<ChildPermit>(value.value(), "child permit")?,
                ))
            })
            .collect::<Result<Vec<_>>>()?
    };
    for (key, permit) in permits {
        children.insert(permit.child_locator);
        let nonce =
            RequestNonce::from_bytes(key[32..].try_into().map_err(|_| StoreError::Corrupt {
                context: "child permit nonce",
            })?);
        release_transition_reservation(txn, nonce, &permit)?;
        txn.open_table(CHILD_PERMIT)?.remove(&key)?;
        txn.open_table(CHILD_PERMIT_EXPIRY)?
            .remove(&child_permit_expiry_key(permit.permit_expiry, key))?;
        txn.open_table(CHILD_PERMIT_LOCATOR)?
            .remove(&child_permit_locator_key(anchor, permit.child_locator))?;
    }

    let mut first_transition = [0u8; 64];
    first_transition[..32].copy_from_slice(anchor.as_bytes());
    let mut last_transition = [0xff; 64];
    last_transition[..32].copy_from_slice(anchor.as_bytes());
    let transition_keys = {
        let table = txn.open_table(TRANSITION_RESERVATION)?;
        table
            .range::<&[u8; 64]>(&first_transition..=&last_transition)?
            .map(|entry| entry.map(|(key, _)| *key.value()))
            .collect::<core::result::Result<Vec<_>, _>>()?
    };
    for key in transition_keys {
        txn.open_table(TRANSITION_RESERVATION)?.remove(&key)?;
    }

    let inventory_keys = {
        let table = txn.open_table(CHILD_INDEX)?;
        table
            .range::<&[u8; 64]>(&first_transition..=&last_transition)?
            .map(|entry| entry.map(|(key, _)| *key.value()))
            .collect::<core::result::Result<Vec<_>, _>>()?
    };
    for key in inventory_keys {
        if let Some(child) = Locator::from_slice(&key[32..]) {
            children.insert(child);
        }
        txn.open_table(CHILD_INDEX)?.remove(&key)?;
    }

    let mut first_usage = [0u8; 48];
    first_usage[..32].copy_from_slice(anchor.as_bytes());
    let mut last_usage = [0xff; 48];
    last_usage[..32].copy_from_slice(anchor.as_bytes());
    let usage_keys = {
        let table = txn.open_table(GRANT_USAGE)?;
        table
            .range::<&[u8; 48]>(&first_usage..=&last_usage)?
            .map(|entry| entry.map(|(key, _)| *key.value()))
            .collect::<core::result::Result<Vec<_>, _>>()?
    };
    for key in usage_keys {
        txn.open_table(GRANT_USAGE)?.remove(&key)?;
    }
    Ok(children.into_iter().collect())
}

/// Durable follow-up needed before an expired unconfirmed child reservation can
/// leave the authoritative Head inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExpiredChildFence {
    pub(crate) anchor: Locator,
    pub(crate) child: Locator,
    pub(crate) absolute_max_expiry: Timestamp,
}

/// What one collection pass did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CollectReport {
    /// Objects that reached their expiry and were buried.
    pub objects_expired: usize,
    /// Tombstones whose creation boundary lapsed and were released.
    pub tombstones_released: usize,
    /// Recorded request outcomes that were reclaimed.
    pub nonces_reclaimed: usize,
    /// Shard-local nonce ownership claims that were reclaimed.
    pub nonce_claims_reclaimed: usize,
    /// Expired child-authorization permits that were reclaimed.
    pub child_permits_reclaimed: usize,
    /// Expired one-use Invitation claims that were reclaimed.
    pub invitation_claims_reclaimed: usize,
    /// Terminal destructive-operation or target-disposition records reclaimed.
    pub purge_batches_reclaimed: usize,
    /// Whether the budget was exhausted, meaning more work remains.
    pub more_work: bool,
    /// A bounded expiry cursor advanced even if no object could yet be removed.
    ///
    /// Kept internal so callers cannot infer per-object state from it; the
    /// public [`Self::made_progress`] predicate lets the collector distinguish
    /// useful scanning from a no-op retry loop.
    pub(crate) scan_progress: bool,
    /// A durable destructive-operation cursor advanced during this pass.
    pub(crate) destructive_progress: bool,
    /// Malformed destructive-cleanup records skipped during this bounded pass.
    ///
    /// These are reported to the facade only after the transaction commits, so
    /// one poisoned operation cannot roll back unrelated terminal cleanup on the
    /// same shard. Storage and I/O errors still abort the transaction normally.
    pub(crate) corrupt_purge_cleanup_entries: usize,
    /// Internal cross-shard fences. The facade drains these before returning.
    pub(crate) expired_child_fences: Vec<ExpiredChildFence>,
    /// Children belonging to an expired Head that should be buried promptly
    /// across shards instead of waiting up to 180 days.
    pub(crate) expired_head_children: Vec<ExpiredChildFence>,
}

impl CollectReport {
    /// Whether the pass changed externally visible storage accounting.
    pub const fn is_empty(&self) -> bool {
        self.objects_expired == 0
            && self.tombstones_released == 0
            && self.nonces_reclaimed == 0
            && self.nonce_claims_reclaimed == 0
            && self.child_permits_reclaimed == 0
            && self.invitation_claims_reclaimed == 0
            && self.purge_batches_reclaimed == 0
            && self.expired_child_fences.is_empty()
            && self.expired_head_children.is_empty()
    }

    /// Whether an immediate bounded follow-up can make additional progress.
    ///
    /// This includes cursor movement over frozen records and durable purge
    /// progress. It deliberately differs from [`Self::is_empty`]: cursor-only
    /// progress should drain a long frozen prefix without causing a permanent
    /// zero-delay loop once the cursor has no further entry to inspect.
    pub const fn made_progress(&self) -> bool {
        !self.is_empty() || self.scan_progress || self.destructive_progress
    }

    pub(crate) fn merge(&mut self, mut other: Self) {
        self.objects_expired = self.objects_expired.saturating_add(other.objects_expired);
        self.tombstones_released = self
            .tombstones_released
            .saturating_add(other.tombstones_released);
        self.nonces_reclaimed = self.nonces_reclaimed.saturating_add(other.nonces_reclaimed);
        self.nonce_claims_reclaimed = self
            .nonce_claims_reclaimed
            .saturating_add(other.nonce_claims_reclaimed);
        self.child_permits_reclaimed = self
            .child_permits_reclaimed
            .saturating_add(other.child_permits_reclaimed);
        self.invitation_claims_reclaimed = self
            .invitation_claims_reclaimed
            .saturating_add(other.invitation_claims_reclaimed);
        self.purge_batches_reclaimed = self
            .purge_batches_reclaimed
            .saturating_add(other.purge_batches_reclaimed);
        self.scan_progress |= other.scan_progress;
        self.destructive_progress |= other.destructive_progress;
        self.corrupt_purge_cleanup_entries = self
            .corrupt_purge_cleanup_entries
            .saturating_add(other.corrupt_purge_cleanup_entries);
        self.expired_child_fences
            .append(&mut other.expired_child_fences);
        self.expired_head_children
            .append(&mut other.expired_head_children);
        self.more_work |= other.more_work;
    }
}

fn selectable_expired_objects(
    txn: &WriteTransaction,
    horizon: &[u8; 40],
    budget: usize,
) -> Result<(Vec<[u8; 40]>, bool, bool)> {
    if budget == 0 {
        return Ok((Vec::new(), false, false));
    }

    let previous_cursor = txn
        .open_table(OBJECT_EXPIRY_CURSOR)?
        .get(&COLLECT_CURSOR_KEY)?
        .map(|stored| *stored.value());
    let resumed = previous_cursor.is_some_and(|cursor| cursor < *horizon);
    let start = previous_cursor
        .filter(|cursor| cursor < horizon)
        .unwrap_or([0; 40]);
    let index = txn.open_table(EXPIRY)?;
    let metadata = txn.open_table(META)?;
    let mut selected = Vec::with_capacity(budget);
    let mut examined = 0usize;
    let mut last_examined = None;

    for entry in index.range::<&[u8; 40]>(&start..horizon)? {
        let (key, _) = entry?;
        let key = *key.value();
        // The lower bound is inclusive. Skip only the exact cursor retained by
        // the preceding pass; a removed cursor naturally starts at its successor.
        if resumed && key == start {
            continue;
        }
        if examined == budget {
            break;
        }
        examined = examined.saturating_add(1);
        last_examined = Some(key);

        let locator = locator_from_index_key(&key)?;
        let frozen = metadata
            .get(locator.as_bytes())?
            .map(|stored| decode::<ObjectRecord>(stored.value(), "object record"))
            .transpose()?
            .is_some_and(|record| record.deleting);
        if !frozen {
            selected.push(key);
        }
    }

    let exhausted_budget = examined == budget;
    {
        let mut cursor = txn.open_table(OBJECT_EXPIRY_CURSOR)?;
        if exhausted_budget {
            if let Some(last_examined) = last_examined {
                cursor.insert(&COLLECT_CURSOR_KEY, &last_examined)?;
            }
        } else {
            // Reaching the current horizon wraps the next pass to the beginning,
            // so keys inserted behind the prior cursor are not starved.
            cursor.remove(&COLLECT_CURSOR_KEY)?;
        }
    }
    // Frozen records are not immediately actionable. `exhausted_budget` asks
    // for another bounded pass only while unseen entries may remain beyond the
    // cursor. Once a complete sweep reaches the horizon, the collector waits
    // for its normal interval (or destructive-operation progress) instead of
    // cycling forever over an all-frozen index.
    Ok((selected, exhausted_budget, examined > 0))
}

fn selectable_expired_child_permits(
    txn: &WriteTransaction,
    horizon: &[u8; 56],
    budget: usize,
) -> Result<(Vec<[u8; 56]>, bool, bool)> {
    if budget == 0 {
        return Ok((Vec::new(), false, false));
    }

    let previous_cursor = txn
        .open_table(CHILD_PERMIT_EXPIRY_CURSOR)?
        .get(&COLLECT_CURSOR_KEY)?
        .map(|stored| *stored.value());
    let resumed = previous_cursor.is_some_and(|cursor| cursor < *horizon);
    let start = previous_cursor
        .filter(|cursor| cursor < horizon)
        .unwrap_or([0; 56]);
    let index = txn.open_table(CHILD_PERMIT_EXPIRY)?;
    let permits = txn.open_table(CHILD_PERMIT)?;
    let metadata = txn.open_table(META)?;
    let mut selected = Vec::with_capacity(budget);
    let mut examined = 0usize;
    let mut last_examined = None;

    for entry in index.range::<&[u8; 56]>(&start..horizon)? {
        let (key, _) = entry?;
        let key = *key.value();
        if resumed && key == start {
            continue;
        }
        if examined == budget {
            break;
        }
        examined = examined.saturating_add(1);
        last_examined = Some(key);

        let permit_key = <[u8; 48]>::try_from(key.get(8..).ok_or(StoreError::Corrupt {
            context: "child permit index key",
        })?)
        .map_err(|_| StoreError::Corrupt {
            context: "child permit index key",
        })?;
        let indexed_expiry =
            Timestamp::from_secs(u64::from_be_bytes(key[..8].try_into().map_err(|_| {
                StoreError::Corrupt {
                    context: "child permit index expiry",
                }
            })?));
        let permit = permits
            .get(&permit_key)?
            .map(|stored| decode::<ChildPermit>(stored.value(), "child permit"))
            .transpose()?;
        let frozen = if let Some(permit) = permit {
            permit.permit_expiry == indexed_expiry
                && metadata
                    .get(permit.anchor.as_bytes())?
                    .map(|stored| decode::<ObjectRecord>(stored.value(), "object record"))
                    .transpose()?
                    .is_some_and(|record| record.deleting)
        } else {
            false
        };
        if !frozen {
            selected.push(key);
        }
    }

    let exhausted_budget = examined == budget;
    {
        let mut cursor = txn.open_table(CHILD_PERMIT_EXPIRY_CURSOR)?;
        if exhausted_budget {
            if let Some(last_examined) = last_examined {
                cursor.insert(&COLLECT_CURSOR_KEY, &last_examined)?;
            }
        } else {
            cursor.remove(&COLLECT_CURSOR_KEY)?;
        }
    }
    // As for object expiry, a frozen permit remains for a later interval but
    // does not by itself justify a zero-delay collector loop.
    Ok((selected, exhausted_budget, examined > 0))
}

fn purge_cleanup_ready(txn: &WriteTransaction, key: &[u8; 60]) -> Result<bool> {
    let batch_key = <[u8; 52]>::try_from(&key[8..]).map_err(|_| StoreError::Corrupt {
        context: "purge expiry index key",
    })?;
    let expiry = Timestamp::from_secs(u64::from_be_bytes(key[..8].try_into().map_err(|_| {
        StoreError::Corrupt {
            context: "purge expiry index expiry",
        }
    })?));
    if let Some(stored) = txn.open_table(PURGE_BATCH)?.get(&batch_key)? {
        let record: PurgeOperationRecord = decode(stored.value(), "purge operation")?;
        let anchor = Locator::from_slice(&batch_key[..32]).ok_or(StoreError::Corrupt {
            context: "purge operation anchor key",
        })?;
        if batch_key[32..48] != *record.manifest.operation_id.as_bytes()
            || batch_key[48..] != 0u32.to_be_bytes()
            || record.absolute_max_expiry != expiry
            || !purge_record_is_executable(anchor, &record)
            || (!record.terminal && !purge_anchor_state_valid(txn, anchor, &record)?)
        {
            return Err(StoreError::Corrupt {
                context: "purge operation is malformed at collection boundary",
            });
        }
        return Ok(record.terminal && txn.open_table(PURGE_SYNCED)?.get(&batch_key)?.is_some());
    }
    let evidence = txn.open_table(PURGE_TERMINAL_EVIDENCE)?;
    let Some(stored) = evidence.get(&batch_key)? else {
        // A target disposition may be committed before its anchor operation
        // terminalizes. Absence of local terminal evidence is never authority
        // to reclaim it.
        return Ok(false);
    };
    let receipt: DestructiveReceipt = decode(stored.value(), "terminal purge evidence")?;
    if !terminal_evidence_matches(&batch_key, &receipt, expiry) {
        return Err(StoreError::Corrupt {
            context: "terminal purge evidence does not match its expiry index",
        });
    }
    crate::node::verify_terminal(txn, &batch_key, &receipt)?;
    Ok(true)
}

fn selectable_expired_purge_batches(
    txn: &WriteTransaction,
    horizon: &[u8; 60],
    budget: usize,
) -> Result<(Vec<[u8; 60]>, bool, bool, usize)> {
    if budget == 0 {
        return Ok((Vec::new(), false, false, 0));
    }
    let previous_cursor = txn
        .open_table(PURGE_BATCH_EXPIRY_CURSOR)?
        .get(&COLLECT_CURSOR_KEY)?
        .map(|stored| *stored.value());
    let resumed = previous_cursor.is_some_and(|cursor| cursor < *horizon);
    let start = previous_cursor
        .filter(|cursor| cursor < horizon)
        .unwrap_or([0; 60]);
    let index = txn.open_table(PURGE_BATCH_EXPIRY)?;
    let mut selected = Vec::with_capacity(budget);
    let mut examined = 0usize;
    let mut last_examined = None;
    let mut corrupt_entries = 0usize;
    for entry in index.range::<&[u8; 60]>(&start..horizon)? {
        let (key, _) = entry?;
        let key = *key.value();
        if resumed && key == start {
            continue;
        }
        if examined == budget {
            break;
        }
        examined = examined.saturating_add(1);
        last_examined = Some(key);
        match purge_cleanup_ready(txn, &key) {
            Ok(true) => selected.push(key),
            Ok(false) => {}
            Err(StoreError::Corrupt { .. }) => {
                // Keep the row and surface corruption after this transaction
                // commits. Failing here would roll back every unrelated cleanup
                // selected earlier in the same bounded pass and would leave the
                // cursor pinned forever on this poisoned prefix.
                corrupt_entries = corrupt_entries.saturating_add(1);
            }
            Err(error) => return Err(error),
        }
    }
    let exhausted_budget = examined == budget;
    drop(index);
    let mut cursor = txn.open_table(PURGE_BATCH_EXPIRY_CURSOR)?;
    if exhausted_budget {
        if let Some(last_examined) = last_examined {
            cursor.insert(&COLLECT_CURSOR_KEY, &last_examined)?;
        }
    } else {
        cursor.remove(&COLLECT_CURSOR_KEY)?;
    }
    Ok((selected, exhausted_budget, examined > 0, corrupt_entries))
}

/// Reclaims expired objects, lapsed tombstones, and stale nonces.
///
/// Bounded by `budget` so that collection never holds the shard's writer for an
/// unbounded time. §6.2.25 records the failure this avoids: a garbage collector
/// that scans every record while holding a global lock makes collection latency
/// into API latency.
#[expect(
    clippy::too_many_lines,
    reason = "collection walks each typed expiry index under one shared budget"
)]
pub(crate) fn collect(
    txn: &WriteTransaction,
    now: Timestamp,
    budget: usize,
) -> Result<CollectReport> {
    let mut report = CollectReport::default();
    let horizon = expiry_key(now, Locator::from_bytes([0u8; 32]));

    // Objects whose expiry has passed.
    let (due, object_work_remains, object_scan_progress) =
        selectable_expired_objects(txn, &horizon, budget)?;
    report.more_work |= object_work_remains;
    report.scan_progress |= object_scan_progress;
    for key in due {
        let locator = locator_from_index_key(&key)?;
        if let Some(record) = load(txn, locator)? {
            // A destructive operation owns this anchor until it terminalizes.
            // Expiry cannot tear down the freeze or mutate its inventory.
            if record.deleting {
                report.more_work = true;
                continue;
            }
            if record.kind == ObjectKind::Head {
                let expired_children = clear_anchor_auxiliary(txn, locator)?;
                for child in expired_children {
                    report.expired_head_children.push(ExpiredChildFence {
                        anchor: locator,
                        child,
                        absolute_max_expiry: record.absolute_max_expiry,
                    });
                }
            }
            bury(txn, locator, &record, now, Burial::Expired)?;
            report.objects_expired = report.objects_expired.saturating_add(1);
        } else {
            // An index entry with no record: the object was already removed by a
            // purge or delete. Drop the stale index entry.
            txn.open_table(EXPIRY)?.remove(&key)?;
        }
    }
    let stale_object_cursor = {
        let cursors = txn.open_table(OBJECT_EXPIRY_CURSOR)?;
        let cursor = cursors
            .get(&COLLECT_CURSOR_KEY)?
            .map(|stored| *stored.value());
        drop(cursors);
        if let Some(cursor) = cursor {
            txn.open_table(EXPIRY)?.get(&cursor)?.is_none()
        } else {
            false
        }
    };
    if stale_object_cursor {
        txn.open_table(OBJECT_EXPIRY_CURSOR)?
            .remove(&COLLECT_CURSOR_KEY)?;
    }

    // Tombstones whose creation boundary has lapsed. Once it has, the locator is
    // free again: no capability minted before it can still be within lifetime.
    let lapsed: Vec<[u8; 40]> = {
        let index = txn.open_table(TOMB_EXPIRY)?;
        index
            .range::<&[u8; 40]>(..&horizon)?
            .take(budget)
            .map(|entry| entry.map(|(key, _)| *key.value()))
            .collect::<core::result::Result<_, _>>()?
    };
    report.more_work |= lapsed.len() == budget;
    for key in lapsed {
        let locator = locator_from_index_key(&key)?;
        let expected_boundary =
            Timestamp::from_secs(u64::from_be_bytes(key[..8].try_into().map_err(|_| {
                StoreError::Corrupt {
                    context: "tombstone expiry key",
                }
            })?));
        let should_remove = txn
            .open_table(TOMB)?
            .get(locator.as_bytes())?
            .map(|stored| decode::<Tombstone>(stored.value(), "tombstone"))
            .transpose()?
            .is_some_and(|tomb| {
                tomb.absolute_max_expiry == expected_boundary
                    && now.is_at_or_after(tomb.absolute_max_expiry)
            });
        if should_remove {
            txn.open_table(TOMB)?.remove(locator.as_bytes())?;
            report.tombstones_released = report.tombstones_released.saturating_add(1);
        }
        txn.open_table(TOMB_EXPIRY)?.remove(&key)?;
    }

    // Anchor-specific child fences whose immutable lifetime boundary lapsed.
    let mut child_fence_horizon = [0u8; 72];
    child_fence_horizon[..8].copy_from_slice(&now.as_secs().to_be_bytes());
    let lapsed_child_fences: Vec<[u8; 72]> = {
        let index = txn.open_table(CHILD_FENCE_EXPIRY)?;
        index
            .range::<&[u8; 72]>(..&child_fence_horizon)?
            .take(budget)
            .map(|entry| entry.map(|(key, _)| *key.value()))
            .collect::<core::result::Result<_, _>>()?
    };
    report.more_work |= lapsed_child_fences.len() == budget;
    for key in lapsed_child_fences {
        let fence_key = <[u8; 64]>::try_from(key.get(8..).ok_or(StoreError::Corrupt {
            context: "child fence expiry key",
        })?)
        .map_err(|_| StoreError::Corrupt {
            context: "child fence expiry key",
        })?;
        let expiry = u64::from_be_bytes(key[..8].try_into().map_err(|_| StoreError::Corrupt {
            context: "child fence expiry",
        })?);
        let should_remove = txn
            .open_table(CHILD_FENCE)?
            .get(&fence_key)?
            .is_some_and(|stored| stored.value() == expiry);
        if should_remove {
            txn.open_table(CHILD_FENCE)?.remove(&fence_key)?;
            report.tombstones_released = report.tombstones_released.saturating_add(1);
        }
        txn.open_table(CHILD_FENCE_EXPIRY)?.remove(&key)?;
    }

    // Recorded outcomes past their replay window.
    let mut nonce_horizon = [0u8; 57];
    if let Some(head) = nonce_horizon.get_mut(..8) {
        head.copy_from_slice(&now.as_secs().to_be_bytes());
    }
    let stale: Vec<[u8; 57]> = {
        let index = txn.open_table(NONCE_EXPIRY)?;
        index
            .range::<&[u8; 57]>(..&nonce_horizon)?
            .take(budget)
            .map(|entry| entry.map(|(key, _)| *key.value()))
            .collect::<core::result::Result<_, _>>()?
    };
    report.more_work |= stale.len() == budget;
    for key in stale {
        let record_key = <[u8; 49]>::try_from(key.get(8..).ok_or(StoreError::Corrupt {
            context: "nonce index key",
        })?)
        .map_err(|_| StoreError::Corrupt {
            context: "nonce index key",
        })?;
        let expiry =
            Timestamp::from_secs(u64::from_be_bytes(key[..8].try_into().map_err(|_| {
                StoreError::Corrupt {
                    context: "nonce index expiry",
                }
            })?));
        let should_remove = txn
            .open_table(NONCE)?
            .get(&record_key)?
            .map(|stored| decode::<NonceRecord>(stored.value(), "nonce record"))
            .transpose()?
            .is_some_and(|record| record.expiry == expiry && now.is_at_or_after(expiry));
        if should_remove {
            txn.open_table(NONCE)?.remove(&record_key)?;
            report.nonces_reclaimed = report.nonces_reclaimed.saturating_add(1);
        }
        txn.open_table(NONCE_EXPIRY)?.remove(&key)?;
    }

    // Nonce ownership claims past their replay window. An old index entry may
    // survive a refreshed claim, so it may delete only the exact expiry it names.
    let mut claim_horizon = [0u8; 24];
    claim_horizon[..8].copy_from_slice(&now.as_secs().to_be_bytes());
    let stale_claims: Vec<[u8; 24]> = {
        let index = txn.open_table(NONCE_CLAIM_EXPIRY)?;
        index
            .range::<&[u8; 24]>(..&claim_horizon)?
            .take(budget)
            .map(|entry| entry.map(|(key, _)| *key.value()))
            .collect::<core::result::Result<_, _>>()?
    };
    report.more_work |= stale_claims.len() == budget;
    for key in stale_claims {
        let nonce = <[u8; 16]>::try_from(key.get(8..).ok_or(StoreError::Corrupt {
            context: "nonce claim index key",
        })?)
        .map_err(|_| StoreError::Corrupt {
            context: "nonce claim index key",
        })?;
        let expiry =
            Timestamp::from_secs(u64::from_be_bytes(key[..8].try_into().map_err(|_| {
                StoreError::Corrupt {
                    context: "nonce claim index expiry",
                }
            })?));
        let should_remove = txn
            .open_table(NONCE_CLAIM)?
            .get(&nonce)?
            .map(|stored| decode::<NonceClaim>(stored.value(), "nonce claim"))
            .transpose()?
            .is_some_and(|claim| claim.expiry == expiry && now.is_at_or_after(expiry));
        if should_remove {
            txn.open_table(NONCE_CLAIM)?.remove(&nonce)?;
            report.nonce_claims_reclaimed = report.nonce_claims_reclaimed.saturating_add(1);
        }
        txn.open_table(NONCE_CLAIM_EXPIRY)?.remove(&key)?;
    }

    // One-use Invitation claims remain until the original Drop lifetime has
    // ended, preventing reuse across Drops throughout capability validity.
    let mut invitation_horizon = [0u8; 24];
    invitation_horizon[..8].copy_from_slice(&now.as_secs().to_be_bytes());
    let expired_invitations: Vec<[u8; 24]> = {
        let index = txn.open_table(INVITATION_CLAIM_EXPIRY)?;
        index
            .range::<&[u8; 24]>(..&invitation_horizon)?
            .take(budget)
            .map(|entry| entry.map(|(key, _)| *key.value()))
            .collect::<core::result::Result<_, _>>()?
    };
    report.more_work |= expired_invitations.len() == budget;
    for key in expired_invitations {
        let invitation = InvitationId::from_slice(&key[8..]).ok_or(StoreError::Corrupt {
            context: "Invitation claim expiry key",
        })?;
        let expiry =
            Timestamp::from_secs(u64::from_be_bytes(key[..8].try_into().map_err(|_| {
                StoreError::Corrupt {
                    context: "Invitation claim expiry",
                }
            })?));
        let should_remove = txn
            .open_table(INVITATION_CLAIM)?
            .get(invitation.as_bytes())?
            .map(|stored| decode::<InvitationClaim>(stored.value(), "Invitation claim"))
            .transpose()?
            .is_some_and(|claim| claim.expires_at == expiry && now.is_at_or_after(expiry));
        if should_remove {
            txn.open_table(INVITATION_CLAIM)?
                .remove(invitation.as_bytes())?;
            report.invitation_claims_reclaimed =
                report.invitation_claims_reclaimed.saturating_add(1);
        }
        txn.open_table(INVITATION_CLAIM_EXPIRY)?.remove(&key)?;
    }

    // Authorization permits must not remain usable beyond their tightly bounded
    // persistence window.
    let mut permit_horizon = [0u8; 56];
    permit_horizon[..8].copy_from_slice(&now.as_secs().to_be_bytes());
    let (stale_permits, permit_work_remains, permit_scan_progress) =
        selectable_expired_child_permits(txn, &permit_horizon, budget)?;
    report.more_work |= permit_work_remains;
    report.scan_progress |= permit_scan_progress;
    for key in stale_permits {
        let permit_key = <[u8; 48]>::try_from(key.get(8..).ok_or(StoreError::Corrupt {
            context: "child permit index key",
        })?)
        .map_err(|_| StoreError::Corrupt {
            context: "child permit index key",
        })?;
        let expiry =
            Timestamp::from_secs(u64::from_be_bytes(key[..8].try_into().map_err(|_| {
                StoreError::Corrupt {
                    context: "child permit index expiry",
                }
            })?));
        let stale_permit = txn
            .open_table(CHILD_PERMIT)?
            .get(&permit_key)?
            .map(|stored| decode::<ChildPermit>(stored.value(), "child permit"))
            .transpose()?
            .filter(|permit| permit.permit_expiry == expiry && now.is_at_or_after(expiry));
        if let Some(mut permit) = stale_permit {
            if load(txn, permit.anchor)?.is_some_and(|anchor| anchor.deleting) {
                report.more_work = true;
                continue;
            }
            release_transition_reservation(
                txn,
                RequestNonce::from_bytes(permit_key[32..].try_into().map_err(|_| {
                    StoreError::Corrupt {
                        context: "child permit nonce",
                    }
                })?),
                &permit,
            )?;
            if permit.state != ChildPersistence::Persisted || !permit.consumed {
                let index_key = child_permit_locator_key(permit.anchor, permit.child_locator);
                let mut indexed = txn
                    .open_table(CHILD_INDEX)?
                    .get(&index_key)?
                    .map(|stored| {
                        decode::<ChildIndexRecord>(stored.value(), "child inventory entry")
                    })
                    .transpose()?
                    .ok_or(StoreError::Corrupt {
                        context: "expired child permit inventory",
                    })?;
                if indexed.permit_nonce.as_bytes() != &permit_key[32..]
                    || indexed.state != permit.state
                {
                    return Err(StoreError::Corrupt {
                        context: "expired child permit inventory binding",
                    });
                }
                if permit.state != ChildPersistence::Retired {
                    if permit.state == ChildPersistence::Persisted {
                        release_unselected_persisted_child(txn, &permit)?;
                    } else {
                        release_pending_child(txn, &permit)?;
                    }
                    permit.history_reserved = false;
                    permit.state = ChildPersistence::Retired;
                    indexed.state = ChildPersistence::Retired;
                    txn.open_table(CHILD_PERMIT)?
                        .insert(&permit_key, permit.to_canonical().as_slice())?;
                    txn.open_table(CHILD_INDEX)?
                        .insert(&index_key, indexed.to_canonical().as_slice())?;
                }
                report.expired_child_fences.push(ExpiredChildFence {
                    anchor: permit.anchor,
                    child: permit.child_locator,
                    absolute_max_expiry: permit.absolute_max_expiry,
                });
                // The expiry entry and retired inventory are the durable
                // cross-shard outbox. The facade removes them only after the
                // target locator has been fenced or buried.
                continue;
            }
            if permit.history_reserved
                && let Some(mut anchor_record) = load(txn, permit.anchor)?
            {
                anchor_record.pending_history_objects =
                    anchor_record.pending_history_objects.saturating_sub(1);
                txn.open_table(META)?.insert(
                    permit.anchor.as_bytes(),
                    anchor_record.to_canonical().as_slice(),
                )?;
            }
            txn.open_table(CHILD_PERMIT)?.remove(&permit_key)?;
            txn.open_table(CHILD_PERMIT_LOCATOR)?
                .remove(&child_permit_locator_key(
                    permit.anchor,
                    permit.child_locator,
                ))?;
            report.child_permits_reclaimed = report.child_permits_reclaimed.saturating_add(1);
        }
        txn.open_table(CHILD_PERMIT_EXPIRY)?.remove(&key)?;
    }
    let stale_permit_cursor = {
        let cursors = txn.open_table(CHILD_PERMIT_EXPIRY_CURSOR)?;
        let cursor = cursors
            .get(&COLLECT_CURSOR_KEY)?
            .map(|stored| *stored.value());
        drop(cursors);
        if let Some(cursor) = cursor {
            txn.open_table(CHILD_PERMIT_EXPIRY)?.get(&cursor)?.is_none()
        } else {
            false
        }
    };
    if stale_permit_cursor {
        txn.open_table(CHILD_PERMIT_EXPIRY_CURSOR)?
            .remove(&COLLECT_CURSOR_KEY)?;
    }

    // Terminal operations and target dispositions are independently reclaimable
    // only after this shard holds exact durable terminal evidence. A persistent
    // cursor rotates past not-yet-terminal entries without a global cleanup gate
    // or a zero-delay all-blocked loop.
    let mut purge_horizon = [0u8; 60];
    purge_horizon[..8].copy_from_slice(&now.as_secs().to_be_bytes());
    let (reclaimable, purge_work_remains, purge_scan_progress, corrupt_purge_cleanup_entries) =
        selectable_expired_purge_batches(txn, &purge_horizon, budget)?;
    report.more_work |= purge_work_remains;
    report.scan_progress |= purge_scan_progress;
    report.corrupt_purge_cleanup_entries = report
        .corrupt_purge_cleanup_entries
        .saturating_add(corrupt_purge_cleanup_entries);
    for key in reclaimable {
        let batch_key = <[u8; 52]>::try_from(key.get(8..).ok_or(StoreError::Corrupt {
            context: "purge expiry index key",
        })?)
        .map_err(|_| StoreError::Corrupt {
            context: "purge expiry index key",
        })?;
        crate::node::remove_terminal(txn, &batch_key)?;
        clear_purge_dispositions(txn, &batch_key)?;
        remove_pending_purge(txn, &batch_key)?;
        txn.open_table(PURGE_SYNCED)?.remove(&batch_key)?;
        txn.open_table(PURGE_TERMINAL_EVIDENCE)?
            .remove(&batch_key)?;
        txn.open_table(PURGE_BATCH)?.remove(&batch_key)?;
        txn.open_table(PURGE_BATCH_EXPIRY)?.remove(&key)?;
        report.purge_batches_reclaimed = report.purge_batches_reclaimed.saturating_add(1);
    }

    // Keep the exclusive boundary even when the last examined row was
    // reclaimed. Resetting here would repeatedly rescan the blocked prefix.
    Ok(report)
}

/// The result of a cross-table consistency check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ConsistencyReport {
    /// Objects present.
    pub objects: u64,
    /// Metadata with no payload.
    pub missing_payloads: u64,
    /// Payloads with no metadata.
    pub orphan_payloads: u64,
    /// Objects with no expiry-index entry, which would never be collected.
    pub missing_index: u64,
    /// Index entries with no object.
    pub orphan_index: u64,
    /// Tombstones present.
    pub tombstones: u64,
    /// Durable destructive-operation records present.
    pub purge_operations: u64,
    /// Destructive-operation rows whose key, authorization, or accounting is invalid.
    pub malformed_purge_operations: u64,
    /// Destructive rows or terminal proofs missing their expiry index.
    pub missing_purge_expiry: u64,
    /// Operations missing required pending/synchronization work.
    pub missing_purge_work: u64,
    /// Pending-work entries with no operation record.
    pub orphan_purge_work: u64,
    /// Operations carrying contradictory pending and synchronized state.
    pub conflicting_purge_state: u64,
    /// Destructive expiry entries with no operation, disposition, or terminal proof.
    pub orphan_purge_expiry: u64,
    /// Per-target dispositions with an invalid result code.
    pub invalid_purge_dispositions: u64,
    /// Replicated terminal receipts that fail identity or accounting validation.
    pub malformed_terminal_evidence: u64,
    /// Persistent collector cursors that no longer name an indexed entry.
    pub stale_collection_cursors: u64,
}

impl ConsistencyReport {
    /// Whether the store is internally consistent.
    pub const fn is_consistent(&self) -> bool {
        self.missing_payloads == 0
            && self.orphan_payloads == 0
            && self.missing_index == 0
            && self.orphan_index == 0
            && self.malformed_purge_operations == 0
            && self.missing_purge_expiry == 0
            && self.missing_purge_work == 0
            && self.orphan_purge_work == 0
            && self.conflicting_purge_state == 0
            && self.orphan_purge_expiry == 0
            && self.invalid_purge_dispositions == 0
            && self.malformed_terminal_evidence == 0
            && self.stale_collection_cursors == 0
    }

    pub(crate) fn merge(&mut self, other: Self) {
        self.objects = self.objects.saturating_add(other.objects);
        self.missing_payloads = self.missing_payloads.saturating_add(other.missing_payloads);
        self.orphan_payloads = self.orphan_payloads.saturating_add(other.orphan_payloads);
        self.missing_index = self.missing_index.saturating_add(other.missing_index);
        self.orphan_index = self.orphan_index.saturating_add(other.orphan_index);
        self.tombstones = self.tombstones.saturating_add(other.tombstones);
        self.purge_operations = self.purge_operations.saturating_add(other.purge_operations);
        self.malformed_purge_operations = self
            .malformed_purge_operations
            .saturating_add(other.malformed_purge_operations);
        self.missing_purge_expiry = self
            .missing_purge_expiry
            .saturating_add(other.missing_purge_expiry);
        self.missing_purge_work = self
            .missing_purge_work
            .saturating_add(other.missing_purge_work);
        self.orphan_purge_work = self
            .orphan_purge_work
            .saturating_add(other.orphan_purge_work);
        self.conflicting_purge_state = self
            .conflicting_purge_state
            .saturating_add(other.conflicting_purge_state);
        self.orphan_purge_expiry = self
            .orphan_purge_expiry
            .saturating_add(other.orphan_purge_expiry);
        self.invalid_purge_dispositions = self
            .invalid_purge_dispositions
            .saturating_add(other.invalid_purge_dispositions);
        self.malformed_terminal_evidence = self
            .malformed_terminal_evidence
            .saturating_add(other.malformed_terminal_evidence);
        self.stale_collection_cursors = self
            .stale_collection_cursors
            .saturating_add(other.stale_collection_cursors);
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "the destructive-state checker makes all cross-table relations explicit"
)]
fn check_purge_state(
    txn: &WriteTransaction,
    repair: bool,
    report: &mut ConsistencyReport,
) -> Result<()> {
    let mut operation_keys = std::collections::BTreeSet::new();
    let mut valid_operation_expiry = std::collections::BTreeSet::new();
    let mut add_expiry = Vec::new();
    let mut add_work = Vec::new();
    let mut remove_work = Vec::new();
    let mut remove_synced = Vec::new();
    let mut rewrite_operations = Vec::new();

    {
        let operations = txn.open_table(PURGE_BATCH)?;
        let pending = txn.open_table(PURGE_PENDING)?;
        let synced = txn.open_table(PURGE_SYNCED)?;
        let expiry = txn.open_table(PURGE_BATCH_EXPIRY)?;
        for entry in operations.iter()? {
            let (key, value) = entry?;
            let key = *key.value();
            operation_keys.insert(key);
            report.purge_operations = report.purge_operations.saturating_add(1);
            let mut record: PurgeOperationRecord = match decode(value.value(), "purge operation") {
                Ok(record) => record,
                Err(StoreError::Corrupt { .. }) => {
                    report.malformed_purge_operations =
                        report.malformed_purge_operations.saturating_add(1);
                    continue;
                }
                Err(error) => return Err(error),
            };
            let Some(anchor) = Locator::from_slice(&key[..32]) else {
                report.malformed_purge_operations =
                    report.malformed_purge_operations.saturating_add(1);
                continue;
            };
            let executable = purge_record_is_executable(anchor, &record);
            let anchor_valid = if record.terminal {
                true
            } else if executable {
                match purge_anchor_state_valid(txn, anchor, &record) {
                    Ok(valid) => valid,
                    Err(StoreError::Corrupt { .. }) => false,
                    Err(error) => return Err(error),
                }
            } else {
                false
            };
            if key[32..48] != *record.manifest.operation_id.as_bytes()
                || key[48..] != 0u32.to_be_bytes()
                || !executable
                || !anchor_valid
            {
                report.malformed_purge_operations =
                    report.malformed_purge_operations.saturating_add(1);
                continue;
            }

            let expected_expiry = purge_batch_expiry_key(record.absolute_max_expiry, key);
            valid_operation_expiry.insert(expected_expiry);
            if expiry.get(&expected_expiry)?.is_none() {
                report.missing_purge_expiry = report.missing_purge_expiry.saturating_add(1);
                add_expiry.push(expected_expiry);
            }
            let has_work = pending.get(&key)?.is_some();
            let is_synced = synced.get(&key)?.is_some();
            if record.terminal {
                let sync_complete = record.terminal_sync_next as usize == record.targets.len();
                if is_synced && !sync_complete {
                    report.conflicting_purge_state =
                        report.conflicting_purge_state.saturating_add(1);
                    remove_synced.push(key);
                    if !has_work {
                        report.missing_purge_work = report.missing_purge_work.saturating_add(1);
                        add_work.push(key);
                    }
                } else if is_synced && has_work {
                    report.conflicting_purge_state =
                        report.conflicting_purge_state.saturating_add(1);
                    remove_work.push(key);
                } else if !is_synced {
                    if sync_complete {
                        // The final cursor and synchronized marker are committed
                        // together. If only the cursor remains, replay the
                        // idempotent evidence fan-out from the beginning rather
                        // than trusting incomplete derived state.
                        report.conflicting_purge_state =
                            report.conflicting_purge_state.saturating_add(1);
                        record.terminal_sync_next = 0;
                        rewrite_operations.push((key, record.clone()));
                    }
                    if !has_work {
                        report.missing_purge_work = report.missing_purge_work.saturating_add(1);
                        add_work.push(key);
                    }
                }
            } else {
                if !has_work {
                    report.missing_purge_work = report.missing_purge_work.saturating_add(1);
                    add_work.push(key);
                }
                if is_synced {
                    report.conflicting_purge_state =
                        report.conflicting_purge_state.saturating_add(1);
                    remove_synced.push(key);
                }
            }
        }
    }

    {
        let pending = txn.open_table(PURGE_PENDING)?;
        for entry in pending.iter()? {
            let (key, _) = entry?;
            let key = *key.value();
            if !operation_keys.contains(&key) {
                report.orphan_purge_work = report.orphan_purge_work.saturating_add(1);
                remove_work.push(key);
            }
        }
    }
    {
        let synced = txn.open_table(PURGE_SYNCED)?;
        for entry in synced.iter()? {
            let (key, _) = entry?;
            let key = *key.value();
            if !operation_keys.contains(&key) {
                report.conflicting_purge_state = report.conflicting_purge_state.saturating_add(1);
                remove_synced.push(key);
            }
        }
    }

    let mut evidence_batches = std::collections::BTreeSet::new();
    let mut valid_evidence_expiry = std::collections::BTreeSet::new();
    {
        let evidence = txn.open_table(PURGE_TERMINAL_EVIDENCE)?;
        let expiry = txn.open_table(PURGE_BATCH_EXPIRY)?;
        for entry in evidence.iter()? {
            let (key, value) = entry?;
            let key = *key.value();
            evidence_batches.insert(key);
            let receipt: DestructiveReceipt = match decode(value.value(), "terminal purge evidence")
            {
                Ok(receipt) => receipt,
                Err(StoreError::Corrupt { .. }) => {
                    report.malformed_terminal_evidence =
                        report.malformed_terminal_evidence.saturating_add(1);
                    continue;
                }
                Err(error) => return Err(error),
            };
            if !terminal_evidence_matches(&key, &receipt, receipt.absolute_max_expiry)
                || match crate::node::verify_terminal(txn, &key, &receipt) {
                    Ok(()) => false,
                    Err(StoreError::Corrupt { .. }) => true,
                    Err(error) => return Err(error),
                }
            {
                report.malformed_terminal_evidence =
                    report.malformed_terminal_evidence.saturating_add(1);
                continue;
            }
            let expected_expiry = purge_batch_expiry_key(receipt.absolute_max_expiry, key);
            valid_evidence_expiry.insert(expected_expiry);
            if expiry.get(&expected_expiry)?.is_none() {
                report.missing_purge_expiry = report.missing_purge_expiry.saturating_add(1);
                add_expiry.push(expected_expiry);
            }
        }
    }

    let mut disposition_batches = std::collections::BTreeSet::new();
    {
        let dispositions = txn.open_table(PURGE_DISPOSITION)?;
        for entry in dispositions.iter()? {
            let (key, value) = entry?;
            let mut batch_key = [0u8; 52];
            batch_key[..48].copy_from_slice(&key.value()[..48]);
            disposition_batches.insert(batch_key);
            if !matches!(value.value(), 1 | 2) {
                report.invalid_purge_dispositions =
                    report.invalid_purge_dispositions.saturating_add(1);
            }
        }
    }

    let mut remove_expiry = Vec::new();
    {
        let expiry = txn.open_table(PURGE_BATCH_EXPIRY)?;
        for entry in expiry.iter()? {
            let (key, _) = entry?;
            let key = *key.value();
            let batch_key = <[u8; 52]>::try_from(&key[8..]).map_err(|_| StoreError::Corrupt {
                context: "purge expiry index key",
            })?;
            let exact =
                valid_operation_expiry.contains(&key) || valid_evidence_expiry.contains(&key);
            let pending_target = !operation_keys.contains(&batch_key)
                && !evidence_batches.contains(&batch_key)
                && disposition_batches.contains(&batch_key);
            if !exact && !pending_target {
                report.orphan_purge_expiry = report.orphan_purge_expiry.saturating_add(1);
                remove_expiry.push(key);
            }
        }
    }

    let mut stale_object_cursor = false;
    let mut stale_permit_cursor = false;
    let mut stale_pending_cursor = false;
    {
        let cursors = txn.open_table(OBJECT_EXPIRY_CURSOR)?;
        if let Some(cursor) = cursors.get(&COLLECT_CURSOR_KEY)?
            && txn.open_table(EXPIRY)?.get(cursor.value())?.is_none()
        {
            report.stale_collection_cursors = report.stale_collection_cursors.saturating_add(1);
            stale_object_cursor = true;
        }
    }
    {
        let cursors = txn.open_table(CHILD_PERMIT_EXPIRY_CURSOR)?;
        if let Some(cursor) = cursors.get(&COLLECT_CURSOR_KEY)?
            && txn
                .open_table(CHILD_PERMIT_EXPIRY)?
                .get(cursor.value())?
                .is_none()
        {
            report.stale_collection_cursors = report.stale_collection_cursors.saturating_add(1);
            stale_permit_cursor = true;
        }
    }
    {
        let cursors = txn.open_table(PURGE_PENDING_CURSOR)?;
        if let Some(cursor) = cursors.get(&COLLECT_CURSOR_KEY)?
            && txn
                .open_table(PURGE_PENDING)?
                .get(cursor.value())?
                .is_none()
        {
            report.stale_collection_cursors = report.stale_collection_cursors.saturating_add(1);
            stale_pending_cursor = true;
        }
    }
    // PURGE_BATCH_EXPIRY_CURSOR is an exclusive key boundary. An absent row
    // is valid, including after repair below removes an orphan expiry entry.

    if repair {
        for (key, record) in rewrite_operations {
            txn.open_table(PURGE_BATCH)?
                .insert(&key, record.to_canonical().as_slice())?;
        }
        for key in add_expiry {
            txn.open_table(PURGE_BATCH_EXPIRY)?.insert(&key, ())?;
        }
        for key in add_work {
            txn.open_table(PURGE_PENDING)?.insert(&key, ())?;
        }
        for key in remove_work {
            remove_pending_purge(txn, &key)?;
        }
        for key in remove_synced {
            txn.open_table(PURGE_SYNCED)?.remove(&key)?;
        }
        for key in remove_expiry {
            txn.open_table(PURGE_BATCH_EXPIRY)?.remove(&key)?;
        }
        if stale_object_cursor {
            txn.open_table(OBJECT_EXPIRY_CURSOR)?
                .remove(&COLLECT_CURSOR_KEY)?;
        }
        if stale_permit_cursor {
            txn.open_table(CHILD_PERMIT_EXPIRY_CURSOR)?
                .remove(&COLLECT_CURSOR_KEY)?;
        }
        if stale_pending_cursor {
            txn.open_table(PURGE_PENDING_CURSOR)?
                .remove(&COLLECT_CURSOR_KEY)?;
        }
    }
    Ok(())
}

/// Checks cross-table consistency, optionally repairing what it finds.
///
/// redb commits atomically, so a crash cannot produce an inconsistency here; this
/// exists because `R-STORAGE-01` requires startup repair to be implemented and
/// crash-tested rather than assumed, and because it is the assertion that turns
/// "we believe the writes are atomic" into a checkable claim.
pub(crate) fn check(txn: &WriteTransaction, repair: bool) -> Result<ConsistencyReport> {
    let mut report = ConsistencyReport::default();

    let mut missing_index = Vec::new();
    let mut missing_payload = Vec::new();
    let mut orphan_payloads = Vec::new();
    let mut orphan_index = Vec::new();
    {
        let meta = txn.open_table(META)?;
        let data = txn.open_table(DATA)?;
        let expiry = txn.open_table(EXPIRY)?;
        report.objects = meta.len()?;
        report.tombstones = txn.open_table(TOMB)?.len()?;

        for entry in meta.iter()? {
            let (key, value) = entry?;
            let locator = Locator::from_bytes(*key.value());
            let record: ObjectRecord = decode(value.value(), "object record")?;
            if data.get(locator.as_bytes())?.is_none() {
                report.missing_payloads = report.missing_payloads.saturating_add(1);
                missing_payload.push((locator, record.clone()));
            }
            if expiry.get(&expiry_key(record.expiry, locator))?.is_none() {
                report.missing_index = report.missing_index.saturating_add(1);
                missing_index.push((locator, record.expiry));
            }
        }

        for entry in data.iter()? {
            let (key, _) = entry?;
            let locator = *key.value();
            if meta.get(&locator)?.is_none() {
                report.orphan_payloads = report.orphan_payloads.saturating_add(1);
                orphan_payloads.push(locator);
            }
        }

        for entry in expiry.iter()? {
            let (key, _) = entry?;
            let key = *key.value();
            let locator = locator_from_index_key(&key)?;
            if meta.get(locator.as_bytes())?.is_none() {
                report.orphan_index = report.orphan_index.saturating_add(1);
                orphan_index.push(key);
            }
        }
    }

    if repair {
        // Re-index anything reachable but uncollectable; remove anything
        // unreachable. Metadata without a payload is buried with its original
        // boundary, so repair cannot reopen the locator while an old capability
        // can still circulate.
        for (locator, expiry) in missing_index {
            txn.open_table(EXPIRY)?
                .insert(&expiry_key(expiry, locator), ())?;
        }
        for (locator, record) in missing_payload {
            bury(txn, locator, &record, record.updated_at, Burial::Corrupt)?;
        }
        for locator in orphan_payloads {
            let previous = txn
                .open_table(DATA)?
                .remove(&locator)?
                .map_or(0, |value| value.value().len() as u64);
            replace_size(txn, previous, 0)?;
        }
        for key in orphan_index {
            txn.open_table(EXPIRY)?.remove(&key)?;
        }
    }

    check_purge_state(txn, repair, &mut report)?;

    Ok(report)
}

fn initialize_purge_state_schema(txn: &WriteTransaction) -> Result<()> {
    let stored = txn
        .open_table(PURGE_STATE_SCHEMA)?
        .get(&0)?
        .map(|version| version.value());
    match stored {
        Some(PURGE_STATE_SCHEMA_VERSION) => {
            // PURGE_BATCH and PURGE_PENDING are updated in the same redb write
            // transactions. Re-verifying every terminal receipt at every process
            // start would make restart work proportional to six months of
            // historical operations. Full consistency checking remains an
            // explicit offline/administrative operation.
            return Ok(());
        }
        Some(2) => {
            // Existing v10.1 operation/work/evidence layouts remain valid.
            // Node identity bootstrap pins legacy provenance separately before
            // Store::open returns. Preserve pending work and cleanup cursors.
            txn.open_table(PURGE_STATE_SCHEMA)?
                .insert(&0, &PURGE_STATE_SCHEMA_VERSION)?;
            return Ok(());
        }
        Some(1) | None => {
            // Version 1 has executable v10.1 rows but no replicated terminal
            // evidence; an unmarked destructive table also requires a complete
            // validation. Requeue every safe row for an idempotent fan-out.
        }
        Some(_) => {
            return Err(StoreError::Config(
                "destructive-operation storage schema is unsupported; migrate or use a new directory",
            ));
        }
    }

    // Protocol v10 used the same table name with a 13-field chunk format. It
    // lacks the exact canonical begin command, authorizing authority, and
    // durable progress required by v10.1. Perform this validation once while
    // installing the explicit v10.1 marker, before the listener starts, and
    // rebuild the derived pending index transactionally.
    let mut unfinished = Vec::new();
    {
        let operations = txn.open_table(PURGE_BATCH)?;
        for entry in operations.iter()? {
            let (key, value) = entry?;
            let key = *key.value();
            let record: PurgeOperationRecord = decode(value.value(), "purge operation")?;
            let anchor = Locator::from_slice(&key[..32]).ok_or(StoreError::Corrupt {
                context: "purge operation anchor key",
            })?;
            if key[32..48] != *record.manifest.operation_id.as_bytes()
                || key[48..] != 0u32.to_be_bytes()
                || !purge_record_is_executable(anchor, &record)
                || (!record.terminal && !purge_anchor_state_valid(txn, anchor, &record)?)
            {
                return Err(StoreError::Config(
                    "store contains pre-v10.1 or malformed destructive-operation records; run an offline migration or use a new directory",
                ));
            }
            unfinished.push(key);
        }
    }

    let existing_pending = {
        let pending = txn.open_table(PURGE_PENDING)?;
        pending
            .iter()?
            .map(|entry| entry.map(|(key, _)| *key.value()))
            .collect::<core::result::Result<Vec<_>, _>>()?
    };
    {
        let mut pending = txn.open_table(PURGE_PENDING)?;
        for key in existing_pending {
            pending.remove(&key)?;
        }
        for key in unfinished {
            pending.insert(&key, ())?;
        }
    }
    txn.open_table(PURGE_PENDING_CURSOR)?
        .remove(&COLLECT_CURSOR_KEY)?;
    txn.open_table(PURGE_STATE_SCHEMA)?
        .insert(&0, &PURGE_STATE_SCHEMA_VERSION)?;
    Ok(())
}

/// Ensures every table exists, so that a read transaction on a fresh database
/// does not fail with a missing-table error.
pub(crate) fn initialize(txn: &WriteTransaction) -> Result<()> {
    txn.open_table(META)?;
    txn.open_table(DATA)?;
    txn.open_table(EXPIRY)?;
    txn.open_table(TOMB)?;
    txn.open_table(TOMB_EXPIRY)?;
    txn.open_table(NONCE)?;
    txn.open_table(NONCE_EXPIRY)?;
    txn.open_table(NONCE_CLAIM)?;
    txn.open_table(NONCE_CLAIM_EXPIRY)?;
    txn.open_table(CHILD_PERMIT)?;
    txn.open_table(CHILD_PERMIT_EXPIRY)?;
    txn.open_table(CHILD_PERMIT_LOCATOR)?;
    txn.open_table(TRANSITION_RESERVATION)?;
    txn.open_table(CHILD_INDEX)?;
    txn.open_table(CHILD_FENCE)?;
    txn.open_table(CHILD_FENCE_EXPIRY)?;
    txn.open_table(GRANT_USAGE)?;
    txn.open_table(INVITATION_CLAIM)?;
    txn.open_table(INVITATION_CLAIM_EXPIRY)?;
    txn.open_table(PURGE_BATCH)?;
    txn.open_table(PURGE_PENDING)?;
    txn.open_table(PURGE_PENDING_CURSOR)?;
    txn.open_table(PURGE_SYNCED)?;
    txn.open_table(PURGE_TERMINAL_EVIDENCE)?;
    txn.open_table(PURGE_BATCH_EXPIRY)?;
    txn.open_table(PURGE_BATCH_EXPIRY_CURSOR)?;
    txn.open_table(PURGE_DISPOSITION)?;
    txn.open_table(PURGE_STATE_SCHEMA)?;
    txn.open_table(OBJECT_EXPIRY_CURSOR)?;
    txn.open_table(CHILD_PERMIT_EXPIRY_CURSOR)?;
    let populated = txn.open_table(META)?.len()? > 0
        || txn.open_table(DATA)?.len()? > 0
        || txn.open_table(TOMB)?.len()? > 0
        || txn.open_table(CHILD_FENCE)?.len()? > 0
        || txn.open_table(PURGE_BATCH)?.len()? > 0
        || txn.open_table(PURGE_DISPOSITION)?.len()? > 0;
    let mut schema = txn.open_table(SCHEMA)?;
    let stored_schema = schema.get(&0)?.map(|version| version.value());
    match stored_schema {
        Some(10) => {}
        Some(_) => {
            return Err(StoreError::Config(
                "store schema is not protocol v10; migrate or use a new directory",
            ));
        }
        None if populated => {
            return Err(StoreError::Config(
                "unmarked pre-v10 store contains data; migrate or use a new directory",
            ));
        }
        None => {
            schema.insert(&0, &10)?;
        }
    }
    drop(schema);
    initialize_purge_state_schema(txn)?;
    Ok(())
}

/// Reads an object for the fetch path, treating expired as missing.
pub(crate) fn fetch(
    txn: &redb::ReadTransaction,
    locator: Locator,
    now: Timestamp,
) -> Result<Option<(ObjectRecord, Vec<u8>)>> {
    let meta = txn.open_table(META)?;
    let Some(stored) = meta.get(locator.as_bytes())? else {
        return Ok(None);
    };
    let record: ObjectRecord = decode(stored.value(), "object record")?;
    if record.is_expired(now) || record.lifetime().is_none() {
        return Ok(None);
    }
    let data = txn.open_table(DATA)?;
    let Some(payload) = data.get(locator.as_bytes())? else {
        return Ok(None);
    };
    Ok(Some((record, payload.value().to_vec())))
}

/// Computes live object count and live payload bytes in one read transaction.
pub(crate) fn live_usage(txn: &redb::ReadTransaction) -> Result<(u64, u64)> {
    let meta = txn.open_table(META)?;
    let mut objects = 0u64;
    let mut bytes = 0u64;
    for entry in meta.iter()? {
        let (_, value) = entry?;
        let record: ObjectRecord = decode(value.value(), "object record")?;
        objects = objects.saturating_add(1);
        bytes = bytes.saturating_add(u64::from(record.payload_len));
    }
    Ok((objects, bytes))
}

/// Fast read-only check for whether any pending destructive work exists.
pub(crate) fn has_pending_purges(txn: &redb::ReadTransaction) -> Result<bool> {
    let table = txn.open_table(PURGE_PENDING)?;
    Ok(!table.is_empty()?)
}

/// Fast read-only check for whether `collect()` has any due expiry or cursor work.
///
/// Skipping write transactions when nothing is due eliminates idle fsync churn.
pub(crate) fn has_due_work(txn: &redb::ReadTransaction, now: Timestamp) -> Result<bool> {
    let horizon = expiry_key(now, Locator::from_bytes([0u8; 32]));
    if txn
        .open_table(EXPIRY)?
        .range::<&[u8; 40]>(..&horizon)?
        .next()
        .is_some()
        || txn
            .open_table(TOMB_EXPIRY)?
            .range::<&[u8; 40]>(..&horizon)?
            .next()
            .is_some()
    {
        return Ok(true);
    }

    let mut child_fence_horizon = [0u8; 72];
    child_fence_horizon[..8].copy_from_slice(&now.as_secs().to_be_bytes());
    if txn
        .open_table(CHILD_FENCE_EXPIRY)?
        .range::<&[u8; 72]>(..&child_fence_horizon)?
        .next()
        .is_some()
    {
        return Ok(true);
    }

    let mut nonce_horizon = [0u8; 57];
    nonce_horizon[..8].copy_from_slice(&now.as_secs().to_be_bytes());
    if txn
        .open_table(NONCE_EXPIRY)?
        .range::<&[u8; 57]>(..&nonce_horizon)?
        .next()
        .is_some()
    {
        return Ok(true);
    }

    let mut claim_horizon = [0u8; 24];
    claim_horizon[..8].copy_from_slice(&now.as_secs().to_be_bytes());
    if txn
        .open_table(NONCE_CLAIM_EXPIRY)?
        .range::<&[u8; 24]>(..&claim_horizon)?
        .next()
        .is_some()
        || txn
            .open_table(INVITATION_CLAIM_EXPIRY)?
            .range::<&[u8; 24]>(..&claim_horizon)?
            .next()
            .is_some()
    {
        return Ok(true);
    }

    let mut permit_horizon = [0u8; 56];
    permit_horizon[..8].copy_from_slice(&now.as_secs().to_be_bytes());
    if txn
        .open_table(CHILD_PERMIT_EXPIRY)?
        .range::<&[u8; 56]>(..&permit_horizon)?
        .next()
        .is_some()
    {
        return Ok(true);
    }

    let mut purge_horizon = [0u8; 60];
    purge_horizon[..8].copy_from_slice(&now.as_secs().to_be_bytes());
    if txn
        .open_table(PURGE_BATCH_EXPIRY)?
        .range::<&[u8; 60]>(..&purge_horizon)?
        .next()
        .is_some()
    {
        return Ok(true);
    }

    if txn
        .open_table(OBJECT_EXPIRY_CURSOR)?
        .get(&COLLECT_CURSOR_KEY)?
        .is_some()
        || txn
            .open_table(CHILD_PERMIT_EXPIRY_CURSOR)?
            .get(&COLLECT_CURSOR_KEY)?
            .is_some()
        || txn
            .open_table(PURGE_BATCH_EXPIRY_CURSOR)?
            .get(&COLLECT_CURSOR_KEY)?
            .is_some()
    {
        return Ok(true);
    }

    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fubix_proto::ids::DropScope;
    use fubix_proto::objects::{
        AttributionMode, Discriminator, HeadChange, HeadCiphertexts, ObjectHeader, TransitionRef,
    };
    use fubix_proto::suite::{PROTOCOL_VERSION, Version};
    use fubix_proto::wire::RequestContext;
    use redb::Database;

    fn quota_record() -> ObjectRecord {
        let created_at = Timestamp::from_secs(1_700_000_000);
        ObjectRecord {
            kind: ObjectKind::Head,
            generation: 1,
            created_at,
            updated_at: created_at,
            expiry: created_at.saturating_add(Duration::from_days(1)),
            absolute_max_expiry: created_at.saturating_add(MAX_LIFETIME),
            authorities: Vec::new(),
            payload_len: 0,
            control_anchor: None,
            history_objects: 0,
            pending_history_objects: 0,
            child_objects: 0,
            child_bytes: 0,
            pending_child_objects: 0,
            pending_child_bytes: 0,
            deleting: false,
        }
    }

    fn quota_authority(controller: bool) -> ServerAuthority {
        let key = fubix_proto::crypto::SigningKey::from_seed(
            &fubix_proto::crypto::SymmetricKey::new([0x71; 32]),
        );
        ServerAuthority {
            grant_id: if controller {
                ROOT_GRANT_ID
            } else {
                GrantId::from_bytes([0x71; 16])
            },
            grant_hash: Digest::default(),
            envelope: None,
            parent_grant_hash: None,
            depth: 0,
            public_key: key.verifying_key(),
            delegate_persona: None,
            rights: if controller {
                Rights::CONTROLLER
            } else {
                Rights::EDITOR
            },
            valid_from: Timestamp::EPOCH,
            valid_until: Timestamp::from_secs(u64::MAX),
            quota: if controller {
                fubix_proto::objects::GrantQuota::CONTROLLER
            } else {
                fubix_proto::objects::GrantQuota::FAIR
            },
            revoked: false,
        }
    }

    fn sealed_quota_head(record: &ObjectRecord) -> (Vec<u8>, Digest, Digest) {
        let cell = |marker: u8| {
            let mut bytes = vec![marker; fubix_proto::crypto::aead::OVERHEAD];
            bytes[0] = fubix_proto::crypto::aead::ENVELOPE_VERSION;
            bytes
        };
        let digest_cell = |digest: Digest| {
            let mut bytes = vec![0; fubix_proto::crypto::aead::OVERHEAD];
            bytes[0] = fubix_proto::crypto::aead::ENVELOPE_VERSION;
            bytes[1..33].copy_from_slice(digest.as_bytes());
            bytes
        };
        let selection = Digest::from_bytes([0x72; 32]);
        let grants = Digest::from_bytes([0x73; 32]);
        let cells = HeadCiphertexts {
            selected_heads: vec![selection],
            visibility_tip: None,
            generation: {
                let mut bytes = cell(8);
                bytes[1..9].copy_from_slice(&record.generation.to_be_bytes());
                bytes
            },
            immutable: cell(1),
            selection: digest_cell(selection),
            visibility: cell(3),
            epoch: cell(4),
            expiry: {
                let mut bytes = cell(5);
                bytes[1..9].copy_from_slice(&record.expiry.as_secs().to_be_bytes());
                bytes
            },
            grants: digest_cell(grants),
            witness: cell(7),
            bindings: (0..8).map(|index| cell(20 + index)).collect(),
        };
        let signer = fubix_proto::crypto::SigningKey::from_seed(
            &fubix_proto::crypto::SymmetricKey::new([0x71; 32]),
        );
        let manifest = cells.sign_manifest(
            DropScope::from_bytes([0x74; 16]),
            Version::CURRENT,
            AttributionMode::Audit,
            record.generation,
            None,
            HeadChange::Genesis,
            RequestNonce::from_bytes([0x75; 16]),
            None,
            0,
            0,
            0,
            0,
            record.expiry,
            record.absolute_max_expiry,
            None,
            None,
            fubix_proto::wire::canonical_authority_set_hash(&[quota_authority(true)]),
            ROOT_GRANT_ID,
            &signer,
        );
        let expected_manifest = manifest.commitment();
        let predecessor_authority_commitment = manifest.authority_commitment;
        let sealed = SealedObject {
            header: ObjectHeader::new(
                Version::CURRENT,
                ObjectKind::Head,
                0,
                Discriminator::from_generation(record.generation),
            )
            .with_head_manifest(manifest),
            ciphertext: cells.to_canonical(),
        }
        .to_canonical();
        (sealed, expected_manifest, predecessor_authority_commitment)
    }

    fn test_purge_record(
        anchor: Locator,
        record: &ObjectRecord,
        targets: Vec<Locator>,
        operation_id: RequestNonce,
        expected_manifest: Digest,
        predecessor_authority_commitment: Digest,
    ) -> PurgeOperationRecord {
        let signer = fubix_proto::crypto::SigningKey::from_seed(
            &fubix_proto::crypto::SymmetricKey::new([0x71; 32]),
        );
        let manifest = PurgeManifest {
            operation_id,
            target_set_hash: purge_target_set_hash(&targets),
            total_targets: u32::try_from(targets.len()).unwrap(),
            batch_count: u32::try_from(
                targets.len().div_ceil(fubix_proto::wire::MAX_PURGE_TARGETS),
            )
            .unwrap(),
        };
        let context = fubix_proto::wire::RequestContext {
            protocol_version: PROTOCOL_VERSION,
            operation: Operation::Purge,
            locator: anchor,
            expected_generation: record.generation,
            request_nonce: RequestNonce::from_bytes([0x76; 16]),
            body_hash: body_hash(&fubix_proto::wire::purge_body(&manifest, 0, true, &targets)),
            authority_set_hash: authority_set_hash(None),
            requested_expiry: Timestamp::EPOCH,
            grant_id: ROOT_GRANT_ID,
            key_epoch: 0,
            control_anchor: None,
            expected_manifest: Some(expected_manifest),
            object_kind: ObjectKind::Head,
        };
        let begin = PurgeRequest {
            compaction: None,
            request: context.sign(&signer),
            targets: targets.clone(),
            manifest,
            batch_index: 0,
            finalize: true,
        };
        PurgeOperationRecord {
            operation: Operation::Purge,
            expected_generation: record.generation,
            expected_manifest,
            manifest,
            batch_index: 0,
            finalize: true,
            targets,
            request_commitment: destructive_request_commitment(&begin),
            authorized_at: record.created_at,
            absolute_max_expiry: record.absolute_max_expiry,
            completed: false,
            terminal: false,
            expires_at: record.absolute_max_expiry,
            next_index: 0,
            removed_count: 0,
            missing_count: 0,
            canonical_begin_request: begin.to_canonical(),
            predecessor_authority_commitment,
            authorizing_authority: Some(quota_authority(true)),
            terminal_sync_next: 0,
        }
    }

    fn pending_grant_objects(txn: &WriteTransaction, anchor: Locator, grant: GrantId) -> u32 {
        load_grant_usage(txn, anchor, grant)
            .unwrap()
            .pending_objects
    }

    #[test]
    fn delegated_quota_exhaustion_preserves_controller_repair_capacity() {
        let mut record = quota_record();
        record.child_objects = MAX_DROP_CHILD_OBJECTS - CONTROLLER_OBJECT_RESERVE;
        assert!(!quota_allows(
            &record,
            GrantUsage::default(),
            GrantClassUsage::default(),
            ObjectKind::Revision,
            1,
            false,
            &quota_authority(false),
        ));
        assert!(quota_allows(
            &record,
            GrantUsage::default(),
            GrantClassUsage::default(),
            ObjectKind::Revision,
            1,
            false,
            &quota_authority(true),
        ));

        record = quota_record();
        record.history_objects = MAX_HISTORY_OBJECTS - CONTROLLER_HISTORY_RESERVE;
        assert!(!quota_allows(
            &record,
            GrantUsage::default(),
            GrantClassUsage::default(),
            ObjectKind::Revision,
            1,
            true,
            &quota_authority(false),
        ));
        assert!(quota_allows(
            &record,
            GrantUsage::default(),
            GrantClassUsage::default(),
            ObjectKind::Revision,
            1,
            true,
            &quota_authority(true),
        ));
    }

    #[test]
    fn authorization_proof_budget_matches_the_clean_client_boundary() {
        assert!(authorization_proof_budget(
            ObjectKind::HeadAuthorization,
            u64::from(MAX_AUTHORIZATION_PROOFS),
            true,
        ));
        assert!(!authorization_proof_budget(
            ObjectKind::HeadAuthorization,
            u64::from(MAX_AUTHORIZATION_PROOFS) + 1,
            true,
        ));
        assert!(authorization_proof_budget(
            ObjectKind::Revision,
            u64::MAX,
            false,
        ));
    }

    #[test]
    fn one_grant_cannot_hold_unbounded_pending_permits() {
        let record = quota_record();
        let usage = GrantUsage {
            pending_objects: MAX_GRANT_PENDING_OBJECTS,
            ..GrantUsage::default()
        };
        assert!(!quota_allows(
            &record,
            usage,
            GrantClassUsage::default(),
            ObjectKind::Revision,
            1,
            false,
            &quota_authority(false),
        ));
        assert!(!quota_allows(
            &record,
            usage,
            GrantClassUsage::default(),
            ObjectKind::Revision,
            1,
            false,
            &quota_authority(true),
        ));
    }

    #[test]
    fn nested_grants_share_their_top_level_resource_budget() {
        let top = quota_authority(false);
        let mut nested = quota_authority(false);
        nested.grant_id = GrantId::from_bytes([0x72; 16]);
        nested.grant_hash = Digest::from_bytes([0x72; 32]);
        nested.parent_grant_hash = Some(top.grant_hash);
        let authorities = vec![top, nested];

        assert_eq!(
            subtree_budget_authority(&authorities, &nested).map(|owner| owner.grant_id),
            Some(top.grant_id)
        );
        assert!(quota_allows(
            &quota_record(),
            GrantUsage::default(),
            GrantClassUsage::default(),
            ObjectKind::Revision,
            1,
            false,
            &nested,
        ));
        assert!(!quota_allows(
            &quota_record(),
            GrantUsage {
                live_objects: top.quota.child_objects,
                ..GrantUsage::default()
            },
            GrantClassUsage::default(),
            ObjectKind::Revision,
            1,
            false,
            &top,
        ));
    }

    #[test]
    fn one_semantic_child_has_only_one_active_transition_reservation() {
        let directory = tempfile::tempdir().unwrap();
        let database =
            Database::create(directory.path().join("transition-reservation.redb")).unwrap();
        let anchor = Locator::from_bytes([0x31; 32]);
        let child = Locator::from_bytes([0x32; 32]);
        let first = RequestNonce::from_bytes([0x33; 16]);
        let second = RequestNonce::from_bytes([0x34; 16]);

        let txn = database.begin_write().unwrap();
        initialize(&txn).unwrap();
        assert!(reserve_transition(&txn, anchor, child, first).unwrap());
        assert!(reserve_transition(&txn, anchor, child, first).unwrap());
        assert!(!reserve_transition(&txn, anchor, child, second).unwrap());
        assert!(transition_reservation_matches(&txn, anchor, child, first).unwrap());
    }

    #[test]
    fn semantic_child_must_match_the_head_observed_by_its_permit() {
        let observed = vec![Digest::from_bytes([0x35; 32])];
        let nonexistent = vec![Digest::from_bytes([0x36; 32])];
        let revision_id = fubix_proto::ids::RevisionId::from_bytes([0x37; 16]);
        let honest = ChildSemantic::revision(revision_id, &observed, 0, 0).unwrap();
        let forged = ChildSemantic::revision(revision_id, &nonexistent, 0, 0).unwrap();

        assert!(semantic_matches_observation(
            &honest,
            &observed,
            None,
            TransitionKind::BranchAdd,
        ));
        assert!(!semantic_matches_observation(
            &forged,
            &observed,
            None,
            TransitionKind::BranchAdd,
        ));

        let repair = ChildSemantic::revision(revision_id, &[], 0, 1).unwrap();
        assert!(semantic_matches_observation(
            &repair,
            &observed,
            None,
            TransitionKind::Repair,
        ));
        assert!(!semantic_matches_observation(
            &repair,
            &observed,
            None,
            TransitionKind::Edit,
        ));

        let visibility_tip = Some(Digest::from_bytes([0x38; 32]));
        let visibility = ChildSemantic::visibility(
            fubix_proto::ids::EventId::from_bytes([0x39; 16]),
            observed[0],
            visibility_tip,
            0,
            0,
        );
        assert!(semantic_matches_observation(
            &visibility,
            &observed,
            visibility_tip,
            TransitionKind::Visibility,
        ));
        assert!(!semantic_matches_observation(
            &visibility,
            &observed,
            None,
            TransitionKind::Visibility,
        ));
    }

    /// Binary regression for the v10 epoch-substitution model. The transition
    /// has no independent epoch field to relabel, and selection requires exact
    /// equality among the current Head and the permit's authoritative semantic
    /// envelope.
    #[test]
    fn honest_store_rejects_a_stale_child_after_epoch_rotation() {
        let anchor = Locator::from_bytes([0x71; 32]);
        let child = Locator::from_bytes([0x72; 32]);
        let grant = GrantId::from_bytes([0x73; 16]);
        let semantic = ChildSemantic::revision(
            fubix_proto::ids::RevisionId::from_bytes([0x74; 16]),
            &[Digest::from_bytes([0x75; 32])],
            0,
            0,
        )
        .unwrap();
        let permit = ChildPermit {
            anchor,
            head_manifest: Digest::from_bytes([0x76; 32]),
            head_generation: 4,
            selection_lineage: 0,
            grant_id: grant,
            budget_grant_id: grant,
            required_right: Rights::EDIT,
            child_kind: ObjectKind::Revision,
            child_locator: child,
            child_body_hash: Digest::from_bytes([0x77; 32]),
            child_semantic: Some(semantic.clone()),
            child_semantic_digest: Some(Digest::from_bytes([0x78; 32])),
            grant_commitment: Digest::from_bytes([0x79; 32]),
            observed_heads: vec![Digest::from_bytes([0x75; 32])],
            observed_visibility: None,
            observed_transition: Some(TransitionRef {
                locator: Locator::from_bytes([0x7a; 32]),
                commitment: Digest::from_bytes([0x7b; 32]),
            }),
            requested_expiry: Timestamp::from_secs(1_800_000_000),
            request_commitment: Digest::from_bytes([0x7c; 32]),
            created_at: Timestamp::from_secs(1_700_000_000),
            effective_expiry: Timestamp::from_secs(1_800_000_000),
            absolute_max_expiry: Timestamp::from_secs(1_900_000_000),
            permit_expiry: Timestamp::from_secs(1_700_000_600),
            state: ChildPersistence::Persisted,
            consumed: false,
            transition: None,
            authorization: None,
            grant_envelope: None,
            payload_len: 128,
            history_reserved: true,
        };
        let transition = HeadTransition {
            version: Version::CURRENT,
            scope: DropScope::from_bytes([0x7d; 16]),
            kind: TransitionKind::Edit,
            predecessor_manifest: permit.head_manifest,
            predecessor_generation: permit.head_generation,
            prior_heads: permit.observed_heads.clone(),
            next_heads: vec![Digest::from_bytes([0x7e; 32])],
            prior_visibility: None,
            next_visibility: None,
            child_kind: ObjectKind::Revision,
            child_locator: child,
            child_digest: Digest::from_bytes([0x7e; 32]),
            child_ciphertext: permit.child_body_hash,
            child_parents: permit.observed_heads.clone(),
            visibility_parent: None,
            visibility_target: None,
            child_parent_manifest: permit.head_manifest,
            child_parent_generation: permit.head_generation,
            previous: permit.observed_transition,
            grant_id: grant,
            grant_commitment: permit.grant_commitment,
            nonce: RequestNonce::from_bytes([0x7f; 16]),
            selection_lineage: 1,
            repair_evidence: None,
        };
        assert!(!child_epoch_lineage_match(&permit, &transition, 1, 1));

        let mut current = permit;
        current.child_semantic = Some(
            ChildSemantic::revision(
                fubix_proto::ids::RevisionId::from_bytes([0x74; 16]),
                &[Digest::from_bytes([0x75; 32])],
                1,
                1,
            )
            .unwrap(),
        );
        current.selection_lineage = 1;
        assert!(child_epoch_lineage_match(&current, &transition, 1, 1));
    }

    /// Binary regression for the v10 repair-lineage model: the repair cut and
    /// invalidation of a persisted permit plus its reservation happen in one
    /// transaction, after which neither confirm nor selection can revive it.
    #[test]
    fn repair_atomically_quarantines_every_prior_lineage_permit() {
        let directory = tempfile::tempdir().unwrap();
        let database = Database::create(directory.path().join("repair-lineage.redb")).unwrap();
        let anchor = Locator::from_bytes([0x81; 32]);
        let child = Locator::from_bytes([0x82; 32]);
        let grant = GrantId::from_bytes([0x83; 16]);
        let nonce = RequestNonce::from_bytes([0x84; 16]);
        let now = Timestamp::from_secs(1_700_000_000);
        let record = quota_record();
        let body = Digest::from_bytes([0x85; 32]);
        let permit = ChildPermit {
            anchor,
            head_manifest: Digest::from_bytes([0x86; 32]),
            head_generation: 5,
            selection_lineage: 0,
            grant_id: grant,
            budget_grant_id: grant,
            required_right: Rights::APPEND,
            child_kind: ObjectKind::Revision,
            child_locator: child,
            child_body_hash: body,
            child_semantic: Some(
                ChildSemantic::revision(
                    fubix_proto::ids::RevisionId::from_bytes([0x87; 16]),
                    &[],
                    0,
                    0,
                )
                .unwrap(),
            ),
            child_semantic_digest: Some(Digest::from_bytes([0x88; 32])),
            grant_commitment: Digest::from_bytes([0x89; 32]),
            observed_heads: Vec::new(),
            observed_visibility: None,
            observed_transition: None,
            requested_expiry: record.expiry,
            request_commitment: Digest::from_bytes([0x8a; 32]),
            created_at: record.created_at,
            effective_expiry: record.expiry,
            absolute_max_expiry: record.absolute_max_expiry,
            permit_expiry: now.saturating_add(CHILD_PERMIT_TTL),
            state: ChildPersistence::Pending,
            consumed: false,
            transition: None,
            authorization: None,
            grant_envelope: None,
            payload_len: 64,
            history_reserved: true,
        };

        let txn = database.begin_write().unwrap();
        initialize(&txn).unwrap();
        txn.open_table(META)
            .unwrap()
            .insert(anchor.as_bytes(), record.to_canonical().as_slice())
            .unwrap();
        txn.open_table(DATA)
            .unwrap()
            .insert(anchor.as_bytes(), &[1u8][..])
            .unwrap();
        assert!(reserve_child(&txn, anchor, nonce, &permit).unwrap());
        store_child_permit(&txn, nonce, &permit).unwrap();
        assert!(confirm_child(&txn, anchor, child, body, now).unwrap());
        assert!(reserve_transition(&txn, anchor, child, nonce).unwrap());

        quarantine_prior_lineage_permits(&txn, anchor, 1).unwrap();

        let (_, quarantined) = load_child_permit_by_locator(&txn, anchor, child)
            .unwrap()
            .unwrap();
        assert!(quarantined.consumed);
        assert_eq!(quarantined.state, ChildPersistence::QuarantinedPersisted);
        assert!(!transition_reservation_matches(&txn, anchor, child, nonce).unwrap());
        assert!(!confirm_child(&txn, anchor, child, body, now).unwrap());
        let indexed = indexed_children(&txn, anchor).unwrap();
        assert_eq!(indexed[0].1.state, ChildPersistence::QuarantinedPersisted);
    }

    #[test]
    fn deletion_fences_an_inflight_child_locator() {
        let directory = tempfile::tempdir().unwrap();
        let database = Database::create(directory.path().join("delete-fence.redb")).unwrap();
        let anchor = Locator::from_bytes([0x41; 32]);
        let child = Locator::from_bytes([0x42; 32]);
        let now = Timestamp::from_secs(1_700_000_000);
        let boundary = now.saturating_add(MAX_LIFETIME);

        let txn = database.begin_write().unwrap();
        initialize(&txn).unwrap();
        assert!(purge_targets(&txn, anchor, &[child], now, Burial::Deleted, boundary,).unwrap());
        assert!(is_tombstoned(&txn, child, now).unwrap());
        assert!(purge_targets(&txn, anchor, &[child], now, Burial::Deleted, boundary,).unwrap());

        let unrelated = Locator::from_bytes([0x43; 32]);
        assert!(
            !purge_targets(&txn, anchor, &[unrelated], now, Burial::Purged, boundary,).unwrap()
        );
    }

    #[test]
    fn an_expired_locator_collision_fences_only_the_authorizing_anchor() {
        let directory = tempfile::tempdir().unwrap();
        let database = Database::create(directory.path().join("foreign-child-fence.redb")).unwrap();
        let anchor = Locator::from_bytes([0x61; 32]);
        let foreign_anchor = Locator::from_bytes([0x62; 32]);
        let child = Locator::from_bytes([0x63; 32]);
        let now = Timestamp::from_secs(1_700_000_000);
        let boundary = now.saturating_add(Duration::from_days(2));
        let mut foreign = quota_record();
        foreign.kind = ObjectKind::Attachment;
        foreign.control_anchor = Some(foreign_anchor);

        let txn = database.begin_write().unwrap();
        initialize(&txn).unwrap();
        write_object(&txn, child, &foreign, Some(&[0x64]), None).unwrap();

        assert!(purge_targets(&txn, anchor, &[child], now, Burial::Expired, boundary).unwrap());
        assert_eq!(load(&txn, child).unwrap(), Some(foreign));
        assert!(is_child_fenced(&txn, anchor, child, now).unwrap());
        assert!(!is_child_fenced(&txn, foreign_anchor, child, now).unwrap());

        collect(&txn, boundary.saturating_add(Duration::from_secs(1)), 16).unwrap();
        assert!(
            txn.open_table(CHILD_FENCE)
                .unwrap()
                .get(&child_permit_locator_key(anchor, child))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn expired_unconfirmed_child_is_fenced_before_inventory_retirement() {
        let directory = tempfile::tempdir().unwrap();
        let database = Database::create(directory.path().join("expired-child-fence.redb")).unwrap();
        let anchor = Locator::from_bytes([0x45; 32]);
        let child = Locator::from_bytes([0x46; 32]);
        let nonce = RequestNonce::from_bytes([0x47; 16]);
        let grant = GrantId::from_bytes([0x48; 16]);
        let budget_grant = GrantId::from_bytes([0x49; 16]);
        let record = quota_record();
        let permit_expiry = record.created_at.saturating_add(CHILD_PERMIT_TTL);
        let permit = ChildPermit {
            anchor,
            head_manifest: Digest::from_bytes([0x49; 32]),
            head_generation: 1,
            selection_lineage: 0,
            grant_id: grant,
            budget_grant_id: budget_grant,
            required_right: Rights::APPEND,
            child_kind: ObjectKind::Attachment,
            child_locator: child,
            child_body_hash: Digest::from_bytes([0x4a; 32]),
            child_semantic: None,
            child_semantic_digest: None,
            grant_commitment: Digest::from_bytes([0x4b; 32]),
            observed_heads: Vec::new(),
            observed_visibility: None,
            observed_transition: None,
            requested_expiry: record.expiry,
            request_commitment: Digest::from_bytes([0x4c; 32]),
            created_at: record.created_at,
            effective_expiry: record.expiry,
            absolute_max_expiry: record.absolute_max_expiry,
            permit_expiry,
            state: ChildPersistence::Pending,
            consumed: false,
            transition: None,
            authorization: None,
            grant_envelope: None,
            payload_len: 7,
            history_reserved: false,
        };

        let txn = database.begin_write().unwrap();
        initialize(&txn).unwrap();
        txn.open_table(META)
            .unwrap()
            .insert(anchor.as_bytes(), record.to_canonical().as_slice())
            .unwrap();
        txn.open_table(DATA)
            .unwrap()
            .insert(anchor.as_bytes(), &[1u8][..])
            .unwrap();
        txn.open_table(EXPIRY)
            .unwrap()
            .insert(&expiry_key(record.expiry, anchor), ())
            .unwrap();
        assert!(reserve_child(&txn, anchor, nonce, &permit).unwrap());
        store_child_permit(&txn, nonce, &permit).unwrap();
        assert_eq!(pending_grant_objects(&txn, anchor, grant), 1);
        assert_eq!(pending_grant_objects(&txn, anchor, budget_grant), 1);

        let after_expiry = permit_expiry.saturating_add(Duration::from_secs(1));
        let report = collect(&txn, after_expiry, 16).unwrap();
        assert_eq!(report.child_permits_reclaimed, 0);
        assert_eq!(
            report.expired_child_fences,
            vec![ExpiredChildFence {
                anchor,
                child,
                absolute_max_expiry: record.absolute_max_expiry,
            }]
        );
        let (_, retired) = load_child_permit_by_locator(&txn, anchor, child)
            .unwrap()
            .unwrap();
        assert_eq!(retired.state, ChildPersistence::Retired);
        let indexed = indexed_children(&txn, anchor).unwrap();
        assert_eq!(indexed.len(), 1);
        assert_eq!(indexed[0].1.state, ChildPersistence::Retired);
        let accounted = load(&txn, anchor).unwrap().unwrap();
        assert_eq!(accounted.pending_child_objects, 0);
        assert_eq!(accounted.pending_child_bytes, 0);
        assert_eq!(pending_grant_objects(&txn, anchor, grant), 0);
        assert_eq!(pending_grant_objects(&txn, anchor, budget_grant), 0);

        assert!(
            purge_targets(
                &txn,
                anchor,
                &[child],
                after_expiry,
                Burial::Expired,
                record.absolute_max_expiry,
            )
            .unwrap()
        );
        assert!(account_purged_children(&txn, anchor, &[child]).unwrap());
        assert!(
            load_child_permit_by_locator(&txn, anchor, child)
                .unwrap()
                .is_none()
        );
        assert!(indexed_children(&txn, anchor).unwrap().is_empty());
        assert!(is_tombstoned(&txn, child, after_expiry).unwrap());
    }

    #[test]
    fn head_expiry_clears_its_authoritative_child_inventory() {
        let directory = tempfile::tempdir().unwrap();
        let database = Database::create(directory.path().join("expiry-inventory.redb")).unwrap();
        let anchor = Locator::from_bytes([0x51; 32]);
        let child = Locator::from_bytes([0x52; 32]);
        let grant = GrantId::from_bytes([0x53; 16]);
        let record = quota_record();

        let txn = database.begin_write().unwrap();
        initialize(&txn).unwrap();
        txn.open_table(META)
            .unwrap()
            .insert(anchor.as_bytes(), record.to_canonical().as_slice())
            .unwrap();
        txn.open_table(DATA)
            .unwrap()
            .insert(anchor.as_bytes(), &[1u8][..])
            .unwrap();
        txn.open_table(EXPIRY)
            .unwrap()
            .insert(&expiry_key(record.expiry, anchor), ())
            .unwrap();
        txn.open_table(CHILD_INDEX)
            .unwrap()
            .insert(
                &child_permit_locator_key(anchor, child),
                ChildIndexRecord {
                    grant_id: grant,
                    budget_grant_id: grant,
                    kind: ObjectKind::Attachment,
                    payload_len: 1,
                    permit_nonce: RequestNonce::from_bytes([0x54; 16]),
                    permit_expiry: record.expiry,
                    state: ChildPersistence::Persisted,
                    selection_lineage: 0,
                }
                .to_canonical()
                .as_slice(),
            )
            .unwrap();
        store_grant_usage(
            &txn,
            anchor,
            grant,
            GrantUsage {
                live_objects: 1,
                live_bytes: 1,
                ..GrantUsage::default()
            },
        )
        .unwrap();

        let report = collect(
            &txn,
            record.expiry.saturating_add(Duration::from_secs(1)),
            16,
        )
        .unwrap();
        assert_eq!(report.objects_expired, 1);
        assert_eq!(txn.open_table(CHILD_INDEX).unwrap().len().unwrap(), 0);
        assert_eq!(txn.open_table(GRANT_USAGE).unwrap().len().unwrap(), 0);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the crash-boundary fixture makes every durable table transition explicit"
    )]
    fn frozen_purge_replays_target_disposition_after_cursor_lag() {
        let directory = tempfile::tempdir().unwrap();
        let database_path = directory.path().join("purge-resume.redb");
        let database = Database::create(&database_path).unwrap();
        let anchor = Locator::from_bytes([0x61; 32]);
        let child = Locator::from_bytes([0x62; 32]);
        let missing = Locator::from_bytes([0x63; 32]);
        let operation_id = RequestNonce::from_bytes([0x63; 16]);
        let grant = GrantId::from_bytes([0x64; 16]);
        let permit_nonce = RequestNonce::from_bytes([0x65; 16]);
        let mut head = quota_record();
        head.deleting = true;
        head.child_objects = 2;
        head.child_bytes = 14;
        head.authorities = vec![quota_authority(true)];
        let (sealed_head, expected_manifest, predecessor_authority_commitment) =
            sealed_quota_head(&head);
        let mut child_record = quota_record();
        child_record.kind = ObjectKind::Revision;
        child_record.control_anchor = Some(anchor);
        child_record.payload_len = 7;
        child_record.expiry = head.absolute_max_expiry;
        child_record.absolute_max_expiry = head.absolute_max_expiry;
        let targets = vec![child, missing];
        let operation = test_purge_record(
            anchor,
            &head,
            targets.clone(),
            operation_id,
            expected_manifest,
            predecessor_authority_commitment,
        );
        let begin = PurgeRequest::from_canonical(&operation.canonical_begin_request).unwrap();
        let command = PurgeCommand {
            compaction: None,
            locator: anchor,
            targets: begin.targets,
            request: begin.request,
            now: head.created_at,
            manifest: begin.manifest,
            batch_index: begin.batch_index,
            finalize: begin.finalize,
        };

        let txn = database.begin_write().unwrap();
        initialize(&txn).unwrap();
        txn.open_table(META)
            .unwrap()
            .insert(anchor.as_bytes(), head.to_canonical().as_slice())
            .unwrap();
        txn.open_table(DATA)
            .unwrap()
            .insert(anchor.as_bytes(), sealed_head.as_slice())
            .unwrap();
        txn.open_table(META)
            .unwrap()
            .insert(child.as_bytes(), child_record.to_canonical().as_slice())
            .unwrap();
        txn.open_table(DATA)
            .unwrap()
            .insert(child.as_bytes(), &[2u8; 7][..])
            .unwrap();
        txn.open_table(EXPIRY)
            .unwrap()
            .insert(&expiry_key(child_record.expiry, child), ())
            .unwrap();
        txn.open_table(CHILD_INDEX)
            .unwrap()
            .insert(
                &child_permit_locator_key(anchor, child),
                ChildIndexRecord {
                    grant_id: grant,
                    budget_grant_id: grant,
                    kind: ObjectKind::Revision,
                    payload_len: 7,
                    permit_nonce,
                    permit_expiry: head.expiry,
                    state: ChildPersistence::Persisted,
                    selection_lineage: 0,
                }
                .to_canonical()
                .as_slice(),
            )
            .unwrap();
        txn.open_table(CHILD_INDEX)
            .unwrap()
            .insert(
                &child_permit_locator_key(anchor, missing),
                ChildIndexRecord {
                    grant_id: grant,
                    budget_grant_id: grant,
                    kind: ObjectKind::Revision,
                    payload_len: 7,
                    permit_nonce: RequestNonce::from_bytes([0x66; 16]),
                    permit_expiry: head.expiry,
                    state: ChildPersistence::Persisted,
                    selection_lineage: 0,
                }
                .to_canonical()
                .as_slice(),
            )
            .unwrap();
        let operation_key = purge_batch_key(anchor, operation_id, 0);
        let mut tampered_operation = operation.clone();
        tampered_operation.predecessor_authority_commitment = Digest::from_bytes([0x67; 32]);
        txn.open_table(PURGE_BATCH)
            .unwrap()
            .insert(&operation_key, tampered_operation.to_canonical().as_slice())
            .unwrap();
        txn.open_table(PURGE_PENDING)
            .unwrap()
            .insert(&operation_key, ())
            .unwrap();
        let corrupt_scan = pending_purges(&txn, 8).unwrap();
        assert!(corrupt_scan.executions.is_empty());
        assert_eq!(corrupt_scan.corrupt_records, 1);
        txn.open_table(PURGE_BATCH)
            .unwrap()
            .insert(&operation_key, operation.to_canonical().as_slice())
            .unwrap();
        remember(
            &txn,
            &command.idempotency(),
            head.created_at,
            Outcome::Accepted {
                generation: head.generation,
                expiry: head.expiry,
                absolute_max_expiry: head.absolute_max_expiry,
            },
        )
        .unwrap();
        let exact_replay = authorize_purge(&txn, &command).unwrap();
        assert!(exact_replay.outcome.is_accepted());
        assert!(
            exact_replay
                .execution
                .is_some_and(|execution| execution.same_operation(&operation.execution(anchor)))
        );
        txn.commit().unwrap();

        let txn = database.begin_write().unwrap();
        let first = purge_operation_targets(
            &txn,
            anchor,
            operation_id,
            &targets,
            head.created_at,
            Burial::Purged,
            head.absolute_max_expiry,
        )
        .unwrap();
        assert_eq!(first.removed_count, 1);
        assert_eq!(first.missing_count, 1);
        txn.commit().unwrap();

        // Simulated process crash: target deletion committed, anchor cursor did
        // not. The replacement process reconstructs the operation exclusively
        // from durable state and gets the same per-target dispositions.
        drop(database);
        let database = Database::open(&database_path).unwrap();
        let txn = database.begin_write().unwrap();
        let mut pending = pending_purges(&txn, 8).unwrap();
        assert_eq!(pending.corrupt_records, 0);
        let execution = pending.executions.remove(0);
        let replay = purge_operation_targets(
            &txn,
            anchor,
            operation_id,
            &targets,
            head.created_at,
            Burial::Purged,
            head.absolute_max_expiry,
        )
        .unwrap();
        assert_eq!(replay, first);
        assert!(
            complete_purge_batch(
                &txn,
                &execution,
                &targets,
                replay.removed_count,
                replay.missing_count,
            )
            .unwrap()
        );
        let terminal = purge_execution(&txn, anchor, operation_id)
            .unwrap()
            .unwrap();
        assert!(terminal.terminal);
        let receipt = terminal.receipt();
        assert!(receipt.accounting_valid());
        assert_eq!(receipt.removed_count, 1);
        assert_eq!(receipt.missing_count, 1);
        assert!(!load(&txn, anchor).unwrap().unwrap().deleting);
        assert!(indexed_children(&txn, anchor).unwrap().is_empty());
        assert!(mark_purge_terminal(&txn, &terminal).unwrap());
        assert!(advance_terminal_sync(&txn, &terminal, targets.len()).unwrap());
        assert!(pending_purges(&txn, 8).unwrap().executions.is_empty());

        // A terminal Purge releases the Head for ordinary mutations. Its exact
        // durable receipt must remain replayable even after the surviving Head
        // legitimately advances beyond the frozen predecessor generation.
        let mut advanced = load(&txn, anchor).unwrap().unwrap();
        advanced.generation = advanced.generation.saturating_add(1);
        txn.open_table(META)
            .unwrap()
            .insert(anchor.as_bytes(), advanced.to_canonical().as_slice())
            .unwrap();
        let replayed = purge_execution(&txn, anchor, operation_id)
            .unwrap()
            .unwrap();
        assert!(replayed.terminal);
        assert_eq!(replayed.receipt(), receipt);
        let terminal_replay = authorize_purge(&txn, &command).unwrap();
        assert_eq!(terminal_replay.outcome, Outcome::Terminal(receipt));
        assert!(terminal_replay.execution.is_none());
        assert!(pending_purges(&txn, 8).unwrap().executions.is_empty());
        txn.commit().unwrap();

        let txn = database.begin_write().unwrap();
        collect(
            &txn,
            head.absolute_max_expiry
                .saturating_add(Duration::from_secs(1)),
            16,
        )
        .unwrap();
        assert_eq!(txn.open_table(PURGE_BATCH).unwrap().len().unwrap(), 0);
        assert_eq!(txn.open_table(PURGE_DISPOSITION).unwrap().len().unwrap(), 0);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the isolation fixture makes both durable operations and their cleanup evidence explicit"
    )]
    fn terminal_evidence_decouples_cleanup_from_unrelated_pending_work() {
        let directory = tempfile::tempdir().unwrap();
        let database =
            Database::create(directory.path().join("purge-cleanup-isolation.redb")).unwrap();
        let terminal_anchor = Locator::from_bytes([0x21; 32]);
        let pending_anchor = Locator::from_bytes([0x31; 32]);
        let terminal_target = Locator::from_bytes([0x22; 32]);
        let pending_target = Locator::from_bytes([0x32; 32]);
        let terminal_id = RequestNonce::from_bytes([0x23; 16]);
        let pending_id = RequestNonce::from_bytes([0x33; 16]);

        let mut terminal_head = quota_record();
        terminal_head.authorities = vec![quota_authority(true)];
        let (terminal_payload, terminal_manifest, terminal_predecessor) =
            sealed_quota_head(&terminal_head);
        let mut terminal = test_purge_record(
            terminal_anchor,
            &terminal_head,
            vec![terminal_target],
            terminal_id,
            terminal_manifest,
            terminal_predecessor,
        );
        terminal.next_index = 1;
        terminal.missing_count = 1;
        terminal.completed = true;
        terminal.terminal = true;
        terminal.terminal_sync_next = 1;

        let mut pending_head = quota_record();
        pending_head.deleting = true;
        pending_head.authorities = vec![quota_authority(true)];
        let (pending_payload, pending_manifest, pending_predecessor) =
            sealed_quota_head(&pending_head);
        let pending = test_purge_record(
            pending_anchor,
            &pending_head,
            vec![pending_target],
            pending_id,
            pending_manifest,
            pending_predecessor,
        );

        let txn = database.begin_write().unwrap();
        initialize(&txn).unwrap();
        for (anchor, head, payload) in [
            (terminal_anchor, &terminal_head, terminal_payload.as_slice()),
            (pending_anchor, &pending_head, pending_payload.as_slice()),
        ] {
            txn.open_table(META)
                .unwrap()
                .insert(anchor.as_bytes(), head.to_canonical().as_slice())
                .unwrap();
            txn.open_table(DATA)
                .unwrap()
                .insert(anchor.as_bytes(), payload)
                .unwrap();
            txn.open_table(EXPIRY)
                .unwrap()
                .insert(&expiry_key(head.expiry, anchor), ())
                .unwrap();
        }
        let terminal_key = purge_batch_key(terminal_anchor, terminal_id, 0);
        let pending_key = purge_batch_key(pending_anchor, pending_id, 0);
        txn.open_table(PURGE_BATCH)
            .unwrap()
            .insert(&terminal_key, terminal.to_canonical().as_slice())
            .unwrap();
        txn.open_table(PURGE_SYNCED)
            .unwrap()
            .insert(&terminal_key, ())
            .unwrap();
        txn.open_table(PURGE_BATCH)
            .unwrap()
            .insert(&pending_key, pending.to_canonical().as_slice())
            .unwrap();
        txn.open_table(PURGE_PENDING)
            .unwrap()
            .insert(&pending_key, ())
            .unwrap();
        for (key, expiry) in [
            (terminal_key, terminal.absolute_max_expiry),
            (pending_key, pending.absolute_max_expiry),
        ] {
            txn.open_table(PURGE_BATCH_EXPIRY)
                .unwrap()
                .insert(&purge_batch_expiry_key(expiry, key), ())
                .unwrap();
        }
        txn.open_table(PURGE_DISPOSITION)
            .unwrap()
            .insert(
                &purge_disposition_key(terminal_anchor, terminal_id, terminal_target),
                2,
            )
            .unwrap();
        assert!(mark_purge_terminal(&txn, &terminal.execution(terminal_anchor)).unwrap());
        assert!(purge_record_is_executable(terminal_anchor, &terminal));
        assert!(purge_anchor_state_valid(&txn, terminal_anchor, &terminal).unwrap());
        assert!(purge_record_is_executable(pending_anchor, &pending));
        assert!(purge_anchor_state_valid(&txn, pending_anchor, &pending).unwrap());
        assert!(
            purge_cleanup_ready(
                &txn,
                &purge_batch_expiry_key(terminal.absolute_max_expiry, terminal_key)
            )
            .unwrap()
        );
        assert!(
            !purge_cleanup_ready(
                &txn,
                &purge_batch_expiry_key(pending.absolute_max_expiry, pending_key)
            )
            .unwrap()
        );
        assert!(check(&txn, false).unwrap().is_consistent());

        let report = collect(
            &txn,
            terminal
                .absolute_max_expiry
                .saturating_add(Duration::from_secs(1)),
            16,
        )
        .unwrap();
        assert_eq!(report.purge_batches_reclaimed, 1);
        assert!(
            txn.open_table(PURGE_BATCH)
                .unwrap()
                .get(&terminal_key)
                .unwrap()
                .is_none()
        );
        assert!(
            txn.open_table(PURGE_BATCH)
                .unwrap()
                .get(&pending_key)
                .unwrap()
                .is_some()
        );
        assert!(
            txn.open_table(PURGE_PENDING)
                .unwrap()
                .get(&pending_key)
                .unwrap()
                .is_some()
        );
        assert_eq!(txn.open_table(PURGE_DISPOSITION).unwrap().len().unwrap(), 0);
        assert!(check(&txn, false).unwrap().is_consistent());
    }

    #[test]
    fn malformed_purge_expiry_does_not_rollback_unrelated_terminal_cleanup() {
        let directory = tempfile::tempdir().unwrap();
        let database =
            Database::create(directory.path().join("purge-cleanup-corruption.redb")).unwrap();
        let expiry = Timestamp::from_secs(100);
        let poison_anchor = Locator::from_bytes([0x10; 32]);
        let poison_id = RequestNonce::from_bytes([0x11; 16]);
        let terminal_anchor = Locator::from_bytes([0x20; 32]);
        let terminal_id = RequestNonce::from_bytes([0x21; 16]);
        let terminal_target = Locator::from_bytes([0x22; 32]);
        let terminal_targets = [terminal_target];
        let target_set_hash = purge_target_set_hash(&terminal_targets);
        let receipt = DestructiveReceipt {
            operation: Operation::Purge,
            locator: terminal_anchor,
            expected_generation: 7,
            expected_manifest: Digest::from_bytes([0x23; 32]),
            manifest: PurgeManifest {
                operation_id: terminal_id,
                target_set_hash,
                total_targets: 1,
                batch_count: 1,
            },
            request_commitment: Digest::from_bytes([0x24; 32]),
            absolute_max_expiry: expiry,
            target_count: 1,
            removed_count: 1,
            missing_count: 0,
            terminal_manifest: target_set_hash,
        };
        assert!(receipt.accounting_valid());

        let poison_key = purge_batch_key(poison_anchor, poison_id, 0);
        let terminal_key = purge_batch_key(terminal_anchor, terminal_id, 0);
        let poison_expiry_key = purge_batch_expiry_key(expiry, poison_key);
        let terminal_expiry_key = purge_batch_expiry_key(expiry, terminal_key);
        assert!(poison_expiry_key < terminal_expiry_key);

        let txn = database.begin_write().unwrap();
        initialize(&txn).unwrap();
        txn.open_table(PURGE_BATCH)
            .unwrap()
            .insert(&poison_key, &[0xff_u8][..])
            .unwrap();
        for key in [poison_expiry_key, terminal_expiry_key] {
            txn.open_table(PURGE_BATCH_EXPIRY)
                .unwrap()
                .insert(&key, ())
                .unwrap();
        }
        txn.open_table(PURGE_TERMINAL_EVIDENCE)
            .unwrap()
            .insert(&terminal_key, receipt.to_canonical().as_slice())
            .unwrap();
        txn.open_table(PURGE_DISPOSITION)
            .unwrap()
            .insert(
                &purge_disposition_key(terminal_anchor, terminal_id, terminal_target),
                1,
            )
            .unwrap();

        let report = collect(&txn, Timestamp::from_secs(101), 16).unwrap();
        assert_eq!(report.corrupt_purge_cleanup_entries, 1);
        assert_eq!(report.purge_batches_reclaimed, 1);
        assert!(
            txn.open_table(PURGE_BATCH)
                .unwrap()
                .get(&poison_key)
                .unwrap()
                .is_some()
        );
        assert!(
            txn.open_table(PURGE_BATCH_EXPIRY)
                .unwrap()
                .get(&poison_expiry_key)
                .unwrap()
                .is_some()
        );
        assert!(
            txn.open_table(PURGE_TERMINAL_EVIDENCE)
                .unwrap()
                .get(&terminal_key)
                .unwrap()
                .is_none()
        );
        assert!(
            txn.open_table(PURGE_BATCH_EXPIRY)
                .unwrap()
                .get(&terminal_expiry_key)
                .unwrap()
                .is_none()
        );
        assert_eq!(txn.open_table(PURGE_DISPOSITION).unwrap().len().unwrap(), 0);
    }

    fn cleanup_test_receipt(anchor: Locator, expiry: Timestamp) -> DestructiveReceipt {
        let target_set_hash = purge_target_set_hash(&[Locator::from_bytes([0x55; 32])]);
        DestructiveReceipt {
            operation: Operation::Purge,
            locator: anchor,
            expected_generation: 7,
            expected_manifest: Digest::from_bytes([0x23; 32]),
            manifest: PurgeManifest {
                operation_id: RequestNonce::from_bytes([0x42; 16]),
                target_set_hash,
                total_targets: 1,
                batch_count: 1,
            },
            request_commitment: Digest::from_bytes([0x24; 32]),
            absolute_max_expiry: expiry,
            target_count: 1,
            removed_count: 1,
            missing_count: 0,
            terminal_manifest: target_set_hash,
        }
    }

    fn seed_cleanup_schedule(
        txn: &WriteTransaction,
        kinds: [u8; 4],
        malformed_evidence: bool,
    ) -> [[u8; 60]; 4] {
        let expiry = Timestamp::from_secs(100);
        core::array::from_fn(|index| {
            let anchor = Locator::from_bytes([u8::try_from(index + 1).unwrap(); 32]);
            let mut receipt = cleanup_test_receipt(anchor, expiry);
            let batch = purge_batch_key(anchor, receipt.manifest.operation_id, 0);
            let key = purge_batch_expiry_key(expiry, batch);
            txn.open_table(PURGE_BATCH_EXPIRY)
                .unwrap()
                .insert(&key, ())
                .unwrap();
            // Every row has retained state; absent or malformed evidence must
            // never authorize removal of that state's disposition.
            txn.open_table(PURGE_DISPOSITION)
                .unwrap()
                .insert(
                    &purge_disposition_key(
                        anchor,
                        receipt.manifest.operation_id,
                        Locator::from_bytes([0x55; 32]),
                    ),
                    1,
                )
                .unwrap();
            match kinds[index] {
                0 => {
                    txn.open_table(PURGE_BATCH)
                        .unwrap()
                        .insert(&batch, &[0xff_u8][..])
                        .unwrap();
                }
                1 => {
                    receipt.absolute_max_expiry = Timestamp::from_secs(102);
                    let bytes = if malformed_evidence {
                        vec![0xff]
                    } else {
                        receipt.to_canonical()
                    };
                    txn.open_table(PURGE_TERMINAL_EVIDENCE)
                        .unwrap()
                        .insert(&batch, bytes.as_slice())
                        .unwrap();
                }
                2 => {} // A target disposition awaiting local terminal evidence.
                3 => {
                    txn.open_table(PURGE_TERMINAL_EVIDENCE)
                        .unwrap()
                        .insert(&batch, receipt.to_canonical().as_slice())
                        .unwrap();
                }
                _ => unreachable!(),
            }
            key
        })
    }

    fn assert_cleanup_schedule(kinds: [u8; 4], budget: usize, malformed_evidence: bool) {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("schedule.redb");
        let database = Database::create(&path).unwrap();
        let txn = database.begin_write().unwrap();
        initialize(&txn).unwrap();
        let keys = seed_cleanup_schedule(&txn, kinds, malformed_evidence);
        txn.commit().unwrap();

        let txn = database.begin_write().unwrap();
        assert_eq!(
            collect(&txn, Timestamp::from_secs(100), 4).unwrap(),
            CollectReport::default()
        );
        let zero_budget = collect(&txn, Timestamp::from_secs(101), 0).unwrap();
        assert!(!zero_budget.made_progress());
        assert_eq!(zero_budget.corrupt_purge_cleanup_entries, 0);
        let candidate = collect(&txn, Timestamp::from_secs(101), 4).unwrap();
        assert_eq!(candidate.purge_batches_reclaimed, 1);
        assert_eq!(candidate.corrupt_purge_cleanup_entries, 2);
        txn.abort().unwrap();
        drop(database);

        let mut reclaimed = 0;
        let mut corrupt = 0;
        let mut finished = false;
        // At most four budget-one passes plus one
        // horizon pass; reopening verifies durable cursor progress.
        for pass in 0..5 {
            let database = Database::open(&path).unwrap();
            let txn = database.begin_write().unwrap();
            if pass == 0 {
                assert_eq!(
                    txn.open_table(PURGE_BATCH_EXPIRY).unwrap().len().unwrap(),
                    4
                );
                assert_eq!(txn.open_table(PURGE_DISPOSITION).unwrap().len().unwrap(), 4);
                assert!(
                    txn.open_table(PURGE_BATCH_EXPIRY_CURSOR)
                        .unwrap()
                        .get(&COLLECT_CURSOR_KEY)
                        .unwrap()
                        .is_none()
                );
            }
            let report = collect(&txn, Timestamp::from_secs(101), budget).unwrap();
            assert!(
                report.corrupt_purge_cleanup_entries + report.purge_batches_reclaimed <= budget
            );
            reclaimed += report.purge_batches_reclaimed;
            corrupt += report.corrupt_purge_cleanup_entries;
            finished = !report.more_work;
            let cursor = txn
                .open_table(PURGE_BATCH_EXPIRY_CURSOR)
                .unwrap()
                .get(&COLLECT_CURSOR_KEY)
                .unwrap()
                .map(|value| *value.value());
            assert_eq!(cursor.is_some(), report.more_work);
            // A zero-budget retry must preserve an existing cursor.
            let zero_budget = collect(&txn, Timestamp::from_secs(101), 0).unwrap();
            assert!(!zero_budget.made_progress());
            assert_eq!(zero_budget.corrupt_purge_cleanup_entries, 0);
            assert_eq!(
                txn.open_table(PURGE_BATCH_EXPIRY_CURSOR)
                    .unwrap()
                    .get(&COLLECT_CURSOR_KEY)
                    .unwrap()
                    .map(|value| *value.value()),
                cursor
            );
            txn.commit().unwrap();
            if finished {
                break;
            }
        }
        assert!(finished, "bounded sweep did not reach its horizon");
        assert_eq!(reclaimed, 1);
        assert_eq!(corrupt, 2);
        let database = Database::open(&path).unwrap();
        let txn = database.begin_write().unwrap();
        for (index, key) in keys.iter().enumerate() {
            assert_eq!(
                txn.open_table(PURGE_BATCH_EXPIRY)
                    .unwrap()
                    .get(key)
                    .unwrap()
                    .is_some(),
                kinds[index] != 3
            );
        }
        assert_eq!(txn.open_table(PURGE_DISPOSITION).unwrap().len().unwrap(), 3);
        // The cursor wraps and reports retained corruption again.
        let report = collect(&txn, Timestamp::from_secs(101), 4).unwrap();
        assert_eq!(report.corrupt_purge_cleanup_entries, 2);
        assert_eq!(report.purge_batches_reclaimed, 0);
        assert!(!report.more_work);
        txn.commit().unwrap();
    }

    #[test]
    fn poisoned_cleanup_cursor_commits_and_wraps_across_all_schedules() {
        let mut schedules = 0;
        // Enumerate all 4^4 assignments and keep exactly the 4! permutations.
        for encoded in 0..256usize {
            let kinds =
                core::array::from_fn(|index| u8::try_from((encoded >> (2 * index)) & 3).unwrap());
            if (0..4).any(|i| (i + 1..4).any(|j| kinds[i] == kinds[j])) {
                continue;
            }
            for budget in 1..=4 {
                for malformed_evidence in [false, true] {
                    assert_cleanup_schedule(kinds, budget, malformed_evidence);
                    schedules += 1;
                }
            }
        }
        assert_eq!(schedules, 192);
    }

    #[test]
    fn cleanup_boundary_survives_removal_and_consistency_repair() {
        let directory = tempfile::tempdir().unwrap();
        let database = Database::create(directory.path().join("removed-boundary.redb")).unwrap();
        let txn = database.begin_write().unwrap();
        initialize(&txn).unwrap();
        let keys = seed_cleanup_schedule(&txn, [3, 2, 2, 2], false);
        let first = collect(&txn, Timestamp::from_secs(101), 1).unwrap();
        assert_eq!(first.purge_batches_reclaimed, 1);
        assert!(first.more_work);
        assert!(check(&txn, false).unwrap().is_consistent());
        assert!(check(&txn, true).unwrap().is_consistent());
        assert_eq!(
            *txn.open_table(PURGE_BATCH_EXPIRY_CURSOR)
                .unwrap()
                .get(&COLLECT_CURSOR_KEY)
                .unwrap()
                .unwrap()
                .value(),
            keys[0]
        );
        txn.commit().unwrap();
        let txn = database.begin_write().unwrap();
        collect(&txn, Timestamp::from_secs(101), 1).unwrap();
        assert_eq!(
            *txn.open_table(PURGE_BATCH_EXPIRY_CURSOR)
                .unwrap()
                .get(&COLLECT_CURSOR_KEY)
                .unwrap()
                .unwrap()
                .value(),
            keys[1]
        );
    }

    #[test]
    fn cleanup_sweep_revisits_insertions_behind_the_boundary() {
        let directory = tempfile::tempdir().unwrap();
        let database = Database::create(directory.path().join("new-expiry.redb")).unwrap();
        let txn = database.begin_write().unwrap();
        initialize(&txn).unwrap();
        seed_cleanup_schedule(&txn, [3, 2, 2, 2], false);
        collect(&txn, Timestamp::from_secs(101), 1).unwrap();
        let receipt = cleanup_test_receipt(Locator::from_bytes([0; 32]), Timestamp::from_secs(100));
        let batch = purge_batch_key(receipt.locator, receipt.manifest.operation_id, 0);
        let key = purge_batch_expiry_key(receipt.absolute_max_expiry, batch);
        txn.open_table(PURGE_TERMINAL_EVIDENCE)
            .unwrap()
            .insert(&batch, receipt.to_canonical().as_slice())
            .unwrap();
        txn.open_table(PURGE_BATCH_EXPIRY)
            .unwrap()
            .insert(&key, ())
            .unwrap();
        txn.commit().unwrap();

        let txn = database.begin_write().unwrap();
        let tail = collect(&txn, Timestamp::from_secs(101), 4).unwrap();
        assert_eq!(tail.purge_batches_reclaimed, 0);
        assert!(!tail.more_work);
        assert!(
            txn.open_table(PURGE_BATCH_EXPIRY)
                .unwrap()
                .get(&key)
                .unwrap()
                .is_some()
        );
        txn.commit().unwrap();
        let txn = database.begin_write().unwrap();
        assert_eq!(
            collect(&txn, Timestamp::from_secs(101), 4)
                .unwrap()
                .purge_batches_reclaimed,
            1
        );
        assert!(
            txn.open_table(PURGE_BATCH_EXPIRY)
                .unwrap()
                .get(&key)
                .unwrap()
                .is_none()
        );
        // An arbitrary future boundary is derived scan state, not deletion
        // authority: the next pass ignores it and starts at the current horizon.
        txn.open_table(PURGE_BATCH_EXPIRY_CURSOR)
            .unwrap()
            .insert(&COLLECT_CURSOR_KEY, &[0xff; 60])
            .unwrap();
        let restarted = collect(&txn, Timestamp::from_secs(101), 4).unwrap();
        assert_eq!(restarted.purge_batches_reclaimed, 0);
        assert!(!restarted.more_work);
        assert!(
            txn.open_table(PURGE_BATCH_EXPIRY_CURSOR)
                .unwrap()
                .get(&COLLECT_CURSOR_KEY)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn purge_cleanup_storage_errors_remain_transaction_fatal() {
        let directory = tempfile::tempdir().unwrap();
        let database = Database::create(directory.path().join("storage-error.redb")).unwrap();
        let txn = database.begin_write().unwrap();
        initialize(&txn).unwrap();
        seed_cleanup_schedule(&txn, [3, 0, 1, 2], false);
        txn.commit().unwrap();

        let txn = database.begin_write().unwrap();
        // Real redb TableAlreadyOpen failure: only record corruption is deferred.
        let held_table = txn.open_table(PURGE_TERMINAL_EVIDENCE).unwrap();
        assert!(matches!(
            collect(&txn, Timestamp::from_secs(101), 4),
            Err(StoreError::Engine(_))
        ));
        drop(held_table);
        txn.abort().unwrap();
        let txn = database.begin_write().unwrap();
        assert_eq!(
            txn.open_table(PURGE_BATCH_EXPIRY).unwrap().len().unwrap(),
            4
        );
        assert_eq!(txn.open_table(PURGE_DISPOSITION).unwrap().len().unwrap(), 4);
        assert!(
            txn.open_table(PURGE_BATCH_EXPIRY_CURSOR)
                .unwrap()
                .get(&COLLECT_CURSOR_KEY)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn consistency_checker_repairs_purge_relations_and_stale_cursors() {
        let directory = tempfile::tempdir().unwrap();
        let database = Database::create(directory.path().join("purge-consistency.redb")).unwrap();
        let anchor = Locator::from_bytes([0x41; 32]);
        let target = Locator::from_bytes([0x42; 32]);
        let operation_id = RequestNonce::from_bytes([0x43; 16]);
        let mut head = quota_record();
        head.deleting = true;
        head.authorities = vec![quota_authority(true)];
        let (payload, expected_manifest, predecessor) = sealed_quota_head(&head);
        let operation = test_purge_record(
            anchor,
            &head,
            vec![target],
            operation_id,
            expected_manifest,
            predecessor,
        );
        let operation_key = purge_batch_key(anchor, operation_id, 0);
        let orphan_key = [0xee; 52];
        let orphan_expiry = purge_batch_expiry_key(head.absolute_max_expiry, [0xdd; 52]);

        let txn = database.begin_write().unwrap();
        initialize(&txn).unwrap();
        txn.open_table(META)
            .unwrap()
            .insert(anchor.as_bytes(), head.to_canonical().as_slice())
            .unwrap();
        txn.open_table(DATA)
            .unwrap()
            .insert(anchor.as_bytes(), payload.as_slice())
            .unwrap();
        txn.open_table(EXPIRY)
            .unwrap()
            .insert(&expiry_key(head.expiry, anchor), ())
            .unwrap();
        txn.open_table(PURGE_BATCH)
            .unwrap()
            .insert(&operation_key, operation.to_canonical().as_slice())
            .unwrap();
        txn.open_table(PURGE_PENDING)
            .unwrap()
            .insert(&orphan_key, ())
            .unwrap();
        txn.open_table(PURGE_BATCH_EXPIRY)
            .unwrap()
            .insert(&orphan_expiry, ())
            .unwrap();
        txn.open_table(OBJECT_EXPIRY_CURSOR)
            .unwrap()
            .insert(&COLLECT_CURSOR_KEY, &[0xaa; 40])
            .unwrap();

        let broken = check(&txn, false).unwrap();
        assert_eq!(broken.missing_purge_work, 1);
        assert_eq!(broken.missing_purge_expiry, 1);
        assert_eq!(broken.orphan_purge_work, 1);
        assert_eq!(broken.orphan_purge_expiry, 1);
        assert_eq!(broken.stale_collection_cursors, 1);
        assert!(!broken.is_consistent());

        let repaired = check(&txn, true).unwrap();
        assert!(!repaired.is_consistent());
        assert!(check(&txn, false).unwrap().is_consistent());
    }

    #[test]
    fn version_two_upgrades_node_policy_without_resetting_work_boundaries() {
        let directory = tempfile::tempdir().unwrap();
        let database = Database::create(directory.path().join("purge-schema-v2.redb")).unwrap();
        let boundary = [0xA1; 52];
        let txn = database.begin_write().unwrap();
        initialize(&txn).unwrap();
        txn.open_table(PURGE_STATE_SCHEMA)
            .unwrap()
            .insert(0, 2)
            .unwrap();
        txn.open_table(PURGE_PENDING_CURSOR)
            .unwrap()
            .insert(&COLLECT_CURSOR_KEY, &boundary)
            .unwrap();
        txn.commit().unwrap();
        let txn = database.begin_write().unwrap();
        initialize(&txn).unwrap();
        assert_eq!(
            txn.open_table(PURGE_STATE_SCHEMA)
                .unwrap()
                .get(0)
                .unwrap()
                .unwrap()
                .value(),
            3
        );
        assert_eq!(
            txn.open_table(PURGE_PENDING_CURSOR)
                .unwrap()
                .get(&COLLECT_CURSOR_KEY)
                .unwrap()
                .unwrap()
                .value(),
            &boundary
        );
        txn.commit().unwrap();
        let txn = database.begin_write().unwrap();
        txn.open_table(PURGE_STATE_SCHEMA)
            .unwrap()
            .insert(0, 4)
            .unwrap();
        assert!(matches!(initialize(&txn), Err(StoreError::Config(_))));
    }

    #[test]
    fn version_one_terminal_rows_are_requeued_for_evidence_migration() {
        let directory = tempfile::tempdir().unwrap();
        let database = Database::create(directory.path().join("purge-schema-v1.redb")).unwrap();
        let anchor = Locator::from_bytes([0x51; 32]);
        let target = Locator::from_bytes([0x52; 32]);
        let operation_id = RequestNonce::from_bytes([0x53; 16]);
        let head = quota_record();
        let mut operation = test_purge_record(
            anchor,
            &head,
            vec![target],
            operation_id,
            Digest::from_bytes([0x54; 32]),
            Digest::from_bytes([0x55; 32]),
        );
        operation.next_index = 1;
        operation.missing_count = 1;
        operation.completed = true;
        operation.terminal = true;
        let key = purge_batch_key(anchor, operation_id, 0);

        let txn = database.begin_write().unwrap();
        initialize(&txn).unwrap();
        txn.open_table(PURGE_BATCH)
            .unwrap()
            .insert(&key, operation.to_canonical().as_slice())
            .unwrap();
        txn.open_table(PURGE_STATE_SCHEMA)
            .unwrap()
            .insert(&0, &1)
            .unwrap();
        txn.commit().unwrap();

        let txn = database.begin_write().unwrap();
        initialize(&txn).unwrap();
        assert!(
            txn.open_table(PURGE_PENDING)
                .unwrap()
                .get(&key)
                .unwrap()
                .is_some()
        );
        assert_eq!(
            txn.open_table(PURGE_STATE_SCHEMA)
                .unwrap()
                .get(&0)
                .unwrap()
                .unwrap()
                .value(),
            PURGE_STATE_SCHEMA_VERSION
        );
    }

    #[test]
    fn collection_never_tears_down_a_frozen_anchor() {
        let directory = tempfile::tempdir().unwrap();
        let database = Database::create(directory.path().join("frozen-expiry.redb")).unwrap();
        let anchor = Locator::from_bytes([0x68; 32]);
        let mut head = quota_record();
        head.deleting = true;
        let unrelated = Locator::from_bytes([0x67; 32]);
        let unrelated_record = quota_record();

        let txn = database.begin_write().unwrap();
        initialize(&txn).unwrap();
        txn.open_table(META)
            .unwrap()
            .insert(anchor.as_bytes(), head.to_canonical().as_slice())
            .unwrap();
        txn.open_table(DATA)
            .unwrap()
            .insert(anchor.as_bytes(), &[1u8][..])
            .unwrap();
        txn.open_table(EXPIRY)
            .unwrap()
            .insert(&expiry_key(head.expiry, anchor), ())
            .unwrap();
        txn.open_table(META)
            .unwrap()
            .insert(
                unrelated.as_bytes(),
                unrelated_record.to_canonical().as_slice(),
            )
            .unwrap();
        txn.open_table(DATA)
            .unwrap()
            .insert(unrelated.as_bytes(), &[2u8][..])
            .unwrap();
        txn.open_table(EXPIRY)
            .unwrap()
            .insert(&expiry_key(unrelated_record.expiry, unrelated), ())
            .unwrap();
        let report = collect(&txn, head.expiry.saturating_add(Duration::from_secs(1)), 16).unwrap();
        assert_eq!(report.objects_expired, 1);
        assert!(!report.more_work);
        assert!(load(&txn, anchor).unwrap().unwrap().deleting);
        assert!(load(&txn, unrelated).unwrap().is_none());
        assert!(
            txn.open_table(TOMB)
                .unwrap()
                .get(anchor.as_bytes())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn bounded_collection_rotates_past_a_frozen_expiry_prefix() {
        let directory = tempfile::tempdir().unwrap();
        let database = Database::create(directory.path().join("frozen-prefix.redb")).unwrap();
        let frozen = Locator::from_bytes([0x01; 32]);
        let eligible = Locator::from_bytes([0x02; 32]);
        let mut frozen_record = quota_record();
        frozen_record.deleting = true;
        let eligible_record = quota_record();
        let after_expiry = frozen_record.expiry.saturating_add(Duration::from_secs(1));

        let txn = database.begin_write().unwrap();
        initialize(&txn).unwrap();
        write_object(&txn, frozen, &frozen_record, Some(&[1]), None).unwrap();
        write_object(&txn, eligible, &eligible_record, Some(&[2]), None).unwrap();

        // The first one-entry pass examines only the lexicographically earlier
        // frozen Head and persists a cursor rather than spinning on it forever.
        let first = collect(&txn, after_expiry, 1).unwrap();
        assert_eq!(first.objects_expired, 0);
        assert!(first.more_work);
        assert!(load(&txn, frozen).unwrap().is_some());
        assert!(load(&txn, eligible).unwrap().is_some());

        // The next bounded pass starts after that cursor and reaches unrelated
        // eligible work without increasing the scan budget.
        let second = collect(&txn, after_expiry, 1).unwrap();
        assert_eq!(second.objects_expired, 1);
        assert!(load(&txn, frozen).unwrap().unwrap().deleting);
        assert!(load(&txn, eligible).unwrap().is_none());
    }

    #[test]
    fn bounded_collection_waits_after_a_complete_all_frozen_sweep() {
        let directory = tempfile::tempdir().unwrap();
        let database = Database::create(directory.path().join("all-frozen.redb")).unwrap();
        let frozen = Locator::from_bytes([0x03; 32]);
        let mut frozen_record = quota_record();
        frozen_record.deleting = true;
        let after_expiry = frozen_record.expiry.saturating_add(Duration::from_secs(1));

        let txn = database.begin_write().unwrap();
        initialize(&txn).unwrap();
        write_object(&txn, frozen, &frozen_record, Some(&[1]), None).unwrap();

        // An exact-budget pass cannot know whether another entry follows, so it
        // advances the cursor and schedules one bounded continuation.
        let first = collect(&txn, after_expiry, 1).unwrap();
        assert!(first.more_work);
        assert!(first.made_progress());

        // The continuation reaches the horizon, clears the cursor, and does not
        // request another immediate pass merely because the same object remains
        // frozen. A valid pending destructive operation is resumed separately.
        let second = collect(&txn, after_expiry, 1).unwrap();
        assert!(!second.more_work);
        assert!(!second.made_progress());
        assert!(load(&txn, frozen).unwrap().unwrap().deleting);
    }

    #[test]
    fn frozen_anchor_rejects_every_head_mutation_class() {
        let directory = tempfile::tempdir().unwrap();
        let database = Database::create(directory.path().join("frozen-mutations.redb")).unwrap();
        let anchor = Locator::from_bytes([0x69; 32]);
        let signer = fubix_proto::crypto::SigningKey::from_seed(
            &fubix_proto::crypto::SymmetricKey::new([0x6a; 32]),
        );
        let mut head = quota_record();
        head.deleting = true;
        head.authorities = vec![quota_authority(true)];

        let txn = database.begin_write().unwrap();
        initialize(&txn).unwrap();
        txn.open_table(META)
            .unwrap()
            .insert(anchor.as_bytes(), head.to_canonical().as_slice())
            .unwrap();
        txn.open_table(DATA)
            .unwrap()
            .insert(anchor.as_bytes(), &[1u8][..])
            .unwrap();

        let operations = [
            Operation::HeadEdit,
            Operation::HeadMerge,
            Operation::HeadVisibility,
            Operation::HeadExpiry,
            Operation::HeadRotate,
            Operation::HeadDelegate,
            Operation::HeadRevoke,
            Operation::HeadWitness,
            Operation::HeadRepair,
            Operation::HeadHistoricalImport,
        ];
        for (index, operation) in operations.into_iter().enumerate() {
            let marker = u8::try_from(index).unwrap();
            let payload = vec![marker];
            let context = RequestContext {
                protocol_version: PROTOCOL_VERSION,
                operation,
                locator: anchor,
                expected_generation: head.generation,
                request_nonce: RequestNonce::from_bytes([marker + 1; 16]),
                body_hash: body_hash(&payload),
                authority_set_hash: authority_set_hash(None),
                requested_expiry: head.expiry,
                grant_id: ROOT_GRANT_ID,
                key_epoch: 0,
                control_anchor: None,
                expected_manifest: Some(Digest::from_bytes([0x6b; 32])),
                object_kind: ObjectKind::Head,
            };
            let outcome = compare_and_swap(
                &txn,
                &CasCommand {
                    locator: anchor,
                    payload,
                    authorities: None,
                    request: context.sign(&signer),
                    now: head.created_at,
                },
            )
            .unwrap();
            assert_eq!(outcome, Outcome::Unavailable, "{operation}");
        }
        assert!(load(&txn, anchor).unwrap().unwrap().deleting);
    }

    #[test]
    fn purge_progress_validation_rejects_malformed_cursors_and_manifests() {
        let anchor = Locator::from_bytes([0x6f; 32]);
        let targets = vec![
            Locator::from_bytes([0x70; 32]),
            Locator::from_bytes([0x71; 32]),
        ];
        let record = quota_record();
        let valid = test_purge_record(
            anchor,
            &record,
            targets,
            RequestNonce::from_bytes([0x72; 16]),
            Digest::from_bytes([0x73; 32]),
            Digest::from_bytes([0x74; 32]),
        );
        assert!(purge_record_is_executable(anchor, &valid));

        let mut malformed = Vec::new();
        let mut candidate = valid.clone();
        candidate.next_index = 3;
        malformed.push(candidate);
        let mut candidate = valid.clone();
        candidate.removed_count = 1;
        malformed.push(candidate);
        let mut candidate = valid.clone();
        candidate.targets[1] = candidate.targets[0];
        malformed.push(candidate);
        let mut candidate = valid.clone();
        candidate.manifest.total_targets = 1;
        malformed.push(candidate);
        let mut candidate = valid.clone();
        candidate.manifest.batch_count = 2;
        malformed.push(candidate);
        let mut candidate = valid.clone();
        candidate.expected_manifest = Digest::from_bytes([0x75; 32]);
        malformed.push(candidate);
        let mut candidate = valid.clone();
        candidate.request_commitment = Digest::from_bytes([0x76; 32]);
        malformed.push(candidate);
        let mut candidate = valid.clone();
        candidate.canonical_begin_request[0] ^= 0x80;
        malformed.push(candidate);
        let mut candidate = valid.clone();
        candidate.authorizing_authority.as_mut().unwrap().rights = Rights::NONE;
        malformed.push(candidate);
        let mut candidate = valid.clone();
        candidate.batch_index = 1;
        malformed.push(candidate);
        let mut candidate = valid.clone();
        candidate.finalize = false;
        malformed.push(candidate);
        let mut candidate = valid.clone();
        candidate.expires_at = candidate.authorized_at;
        malformed.push(candidate);
        let mut candidate = valid.clone();
        candidate.authorized_at = candidate.absolute_max_expiry;
        malformed.push(candidate);
        let mut candidate = valid.clone();
        candidate.completed = true;
        malformed.push(candidate);
        let mut candidate = valid;
        candidate.terminal = true;
        candidate.completed = true;
        malformed.push(candidate);

        for candidate in malformed {
            assert!(!purge_record_is_executable(anchor, &candidate));
        }
    }

    #[test]
    fn populated_unmarked_stores_are_not_reinterpreted_as_v10() {
        let directory = tempfile::tempdir().unwrap();
        let database = Database::create(directory.path().join("pre-v10.redb")).unwrap();
        let locator = Locator::from_bytes([0x91; 32]);

        let txn = database.begin_write().unwrap();
        txn.open_table(META)
            .unwrap()
            .insert(locator.as_bytes(), &[0x01][..])
            .unwrap();
        txn.commit().unwrap();

        let txn = database.begin_write().unwrap();
        assert!(
            matches!(initialize(&txn), Err(StoreError::Config(message)) if message.contains("pre-v10"))
        );
    }

    #[test]
    fn a_non_v10_schema_marker_is_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let database = Database::create(directory.path().join("wrong-schema.redb")).unwrap();

        let txn = database.begin_write().unwrap();
        txn.open_table(SCHEMA).unwrap().insert(&0, &7).unwrap();
        txn.commit().unwrap();

        let txn = database.begin_write().unwrap();
        assert!(
            matches!(initialize(&txn), Err(StoreError::Config(message)) if message.contains("not protocol v10"))
        );
    }

    #[test]
    fn repair_buries_metadata_whose_payload_is_missing() {
        let directory = tempfile::tempdir().unwrap();
        let database = Database::create(directory.path().join("repair.redb")).unwrap();
        let locator = Locator::from_bytes([0xA1; 32]);
        let created_at = Timestamp::from_secs(1_700_000_000);
        let expiry = created_at.saturating_add(Duration::from_days(7));
        let boundary = created_at.saturating_add(MAX_LIFETIME);
        let record = ObjectRecord {
            kind: ObjectKind::Revision,
            generation: 1,
            created_at,
            updated_at: created_at,
            expiry,
            absolute_max_expiry: boundary,
            authorities: Vec::new(),
            payload_len: 64,
            control_anchor: None,
            history_objects: 0,
            pending_history_objects: 0,
            child_objects: 0,
            child_bytes: 0,
            pending_child_objects: 0,
            pending_child_bytes: 0,
            deleting: false,
        };

        let txn = database.begin_write().unwrap();
        initialize(&txn).unwrap();
        txn.open_table(META)
            .unwrap()
            .insert(locator.as_bytes(), record.to_canonical().as_slice())
            .unwrap();
        txn.open_table(EXPIRY)
            .unwrap()
            .insert(&expiry_key(expiry, locator), ())
            .unwrap();
        let report = check(&txn, true).unwrap();
        assert_eq!(report.missing_payloads, 1);
        txn.commit().unwrap();

        let txn = database.begin_write().unwrap();
        let repaired = check(&txn, false).unwrap();
        assert!(repaired.is_consistent());
        assert_eq!(repaired.objects, 0);
        assert_eq!(repaired.tombstones, 1);
        let tombstone = txn.open_table(TOMB).unwrap();
        let stored = tombstone.get(locator.as_bytes()).unwrap().unwrap();
        let tombstone: Tombstone = decode(stored.value(), "tombstone").unwrap();
        assert_eq!(tombstone.absolute_max_expiry, boundary);
    }
}
