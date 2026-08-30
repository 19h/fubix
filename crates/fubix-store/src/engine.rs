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
use fubix_proto::ids::{Locator, ROOT_GRANT_ID, RequestNonce};
use fubix_proto::objects::catalog::EPOCH_SECS;
use fubix_proto::objects::grant::MAX_DELEGATION_DEPTH;
use fubix_proto::objects::{
    Discriminator, Grant, GrantAuthorityPolicy, GrantRecord, HeadCiphertexts, HeadTransition,
    MAX_HISTORY_OBJECTS, ObjectKind, SealedObject, TargetScope, TransitionKind,
};
use fubix_proto::rights::Rights;
use fubix_proto::time::{Duration, Lifetime, MAX_LIFETIME, Timestamp};
use fubix_proto::wire::{
    Operation, PurgeManifest, RejectionCode, ServerAuthority, SignedRequest, authority_set_hash,
    body_hash, purge_target_set_hash,
};
use redb::{ReadableTable, ReadableTableMetadata, TableDefinition, WriteTransaction};

use crate::command::{
    CasCommand, CreateCommand, IdempotencyBinding, IdempotencyNamespace, PurgeCommand,
};
use crate::error::{Result, StoreError};
use crate::record::{Burial, NonceClaim, NonceRecord, ObjectRecord, Outcome, Tombstone};

/// Trusted result of linearizing a child create against its live Head anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ChildPermit {
    pub(crate) anchor: Locator,
    pub(crate) head_manifest: Digest,
    pub(crate) head_generation: u64,
    pub(crate) grant_id: fubix_proto::ids::GrantId,
    pub(crate) required_right: Rights,
    pub(crate) child_kind: ObjectKind,
    pub(crate) child_locator: Locator,
    pub(crate) child_body_hash: Digest,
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
    pub(crate) persisted: bool,
    pub(crate) consumed: bool,
    pub(crate) transition: Option<HeadTransition>,
    pub(crate) grant_envelope: Option<Grant>,
}

impl ChildPermit {
    fn matches(&self, command: &CreateCommand, commitment: Digest) -> bool {
        let context = &command.request.context;
        self.anchor == command.control_anchor.unwrap_or(command.locator)
            && self.head_manifest == context.expected_manifest.unwrap_or_default()
            && self.head_generation == context.expected_generation
            && self.grant_id == context.grant_id
            && (Some(self.required_right) == child_right(command.kind)
                || command.kind == ObjectKind::HeadTransition)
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
        let mut map = writer.map(22);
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
        map.key(18).bool(self.persisted);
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
            grant_id: fubix_proto::ids::GrantId::decode(map.key(4)?)?,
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
            persisted: false,
            consumed: false,
            observed_transition: None,
            transition: None,
            grant_envelope: None,
        };
        value.grant_commitment = Digest::decode(map.key(15)?)?;
        value.observed_heads = map
            .key(16)?
            .array(fubix_proto::objects::head::MAX_HEADS)?
            .collect(Digest::decode)?;
        value.observed_visibility = map.key(17)?.option(Digest::decode)?;
        value.persisted = map.key(18)?.bool()?;
        value.consumed = map.key(19)?.bool()?;
        value.observed_transition = map
            .key(20)?
            .option(fubix_proto::objects::TransitionRef::decode)?;
        value.transition = map.key(21)?.option(HeadTransition::decode)?;
        value.grant_envelope = map.key(22)?.option(Grant::decode)?;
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
    TableDefinition::new("nonce_v6");
/// Outcome expiry index: `u64be(expiry) || namespace || locator || nonce`.
pub(crate) const NONCE_EXPIRY: TableDefinition<'static, &[u8; 57], ()> =
    TableDefinition::new("nonce_expiry_v6");
/// Shard-local ownership of a nonce by one complete external command.
pub(crate) const NONCE_CLAIM: TableDefinition<'static, &[u8; 16], &[u8]> =
    TableDefinition::new("nonce_claim_v6");
/// Nonce-claim expiry index: `u64be(expiry) || nonce`.
pub(crate) const NONCE_CLAIM_EXPIRY: TableDefinition<'static, &[u8; 24], ()> =
    TableDefinition::new("nonce_claim_expiry_v6");
/// Durable child authorization permits, keyed by `anchor || request_nonce`.
pub(crate) const CHILD_PERMIT: TableDefinition<'static, &[u8; 48], &[u8]> =
    TableDefinition::new("child_permit_v6");
/// Permit expiry index: `u64be(expiry) || anchor || request_nonce`.
pub(crate) const CHILD_PERMIT_EXPIRY: TableDefinition<'static, &[u8; 56], ()> =
    TableDefinition::new("child_permit_expiry_v6");
/// Permit lookup by exact `anchor || immutable child locator`.
pub(crate) const CHILD_PERMIT_LOCATOR: TableDefinition<'static, &[u8; 64], &[u8; 16]> =
    TableDefinition::new("child_permit_locator_v6");
/// Hard storage-schema marker. A populated v4 shard is never reinterpreted.
pub(crate) const SCHEMA: TableDefinition<'static, u64, u64> = TableDefinition::new("schema_v6");
/// Durable signed purge chunks, keyed by anchor, operation id, and batch index.
pub(crate) const PURGE_BATCH: TableDefinition<'static, &[u8; 52], &[u8]> =
    TableDefinition::new("purge_batch");
/// Expiry index for abandoned purge operations.
pub(crate) const PURGE_BATCH_EXPIRY: TableDefinition<'static, &[u8; 60], ()> =
    TableDefinition::new("purge_batch_expiry");

/// How long a recorded request outcome is retained for idempotent replay.
pub const NONCE_RETENTION: Duration = Duration::from_secs(24 * 3600);
/// Maximum time between a linearized child authorization and its persistence.

#[derive(Debug, Clone, PartialEq, Eq)]
struct PurgeBatchRecord {
    operation: Operation,
    expected_generation: u64,
    expected_manifest: Digest,
    manifest: PurgeManifest,
    batch_index: u32,
    finalize: bool,
    targets: Vec<Locator>,
    request_commitment: Digest,
    authorized_at: Timestamp,
    completed: bool,
    expires_at: Timestamp,
}

impl Encode for PurgeBatchRecord {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(11);
        map.key(1).uint(match self.operation {
            Operation::Purge => 1,
            Operation::Delete => 2,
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
        map.finish();
    }
}

impl Decode for PurgeBatchRecord {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let operation = match map.key(1)?.uint()? {
            1 => Operation::Purge,
            2 => Operation::Delete,
            _ => return Err(codec::CodecError::Invalid("invalid purge operation")),
        };
        let expected_generation = map.key(2)?.uint()?;
        let expected_manifest = Digest::decode(map.key(3)?)?;
        let manifest = PurgeManifest::decode(map.key(4)?)?;
        let batch_index = map.key(5)?.u32()?;
        let finalize = map.key(6)?.bool()?;
        let targets = map
            .key(7)?
            .array(fubix_proto::wire::MAX_PURGE_TARGETS)?
            .collect(Locator::decode)?;
        let request_commitment = Digest::decode(map.key(8)?)?;
        let authorized_at = Timestamp::decode(map.key(9)?)?;
        let completed = map.key(10)?.bool()?;
        let expires_at = Timestamp::decode(map.key(11)?)?;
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
            completed,
            expires_at,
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthorizedPurge {
    pub(crate) outcome: Outcome,
    pub(crate) execution: Option<PurgeExecution>,
}

impl PurgeBatchRecord {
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
        }
    }

    fn matches_execution(&self, execution: &PurgeExecution) -> bool {
        self.execution(execution.anchor) == *execution
    }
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

fn authorities_well_formed(authorities: &[ServerAuthority]) -> bool {
    let Some(root) = authorities
        .iter()
        .find(|authority| authority.grant_id == ROOT_GRANT_ID)
    else {
        return false;
    };
    if root.grant_hash != fubix_proto::crypto::Digest::default()
        || root.envelope.is_some()
        || root.parent_grant_hash.is_some()
        || root.delegate_persona.is_none()
        || root.depth != MAX_DELEGATION_DEPTH
        || authorities
            .windows(2)
            .any(|pair| pair[0].grant_id >= pair[1].grant_id)
        || authorities.iter().any(|authority| {
            authority.valid_from >= authority.valid_until
                || authority.depth > MAX_DELEGATION_DEPTH
                || (authority.grant_id != ROOT_GRANT_ID
                    && (authority.grant_hash == fubix_proto::crypto::Digest::default()
                        || authority.envelope.is_none()
                        || authority.delegate_persona.is_none()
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
) -> bool {
    if new.len() != old.len().saturating_add(1)
        || !authorities_well_formed(new)
        || !old.iter().all(|authority| new.contains(authority))
    {
        return false;
    }
    let Some(child) = new.iter().find(|candidate| {
        !old.iter()
            .any(|authority| authority.grant_id == candidate.grant_id)
    }) else {
        return false;
    };
    let expected_parent = (delegator.grant_id != ROOT_GRANT_ID).then_some(delegator.grant_hash);
    let depth_ok = if delegator.grant_id == ROOT_GRANT_ID {
        child.depth <= delegator.depth
    } else {
        child.depth < delegator.depth
    };
    !child.revoked
        && child.parent_grant_hash == expected_parent
        && delegator.rights.attenuates_to(child.rights)
        && child.valid_from >= delegator.valid_from
        && child.valid_until <= delegator.valid_until
        && depth_ok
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
) -> bool {
    if old.len() != new.len() {
        return false;
    }
    let mut changed: Option<&ServerAuthority> = None;
    for before in old {
        let Some(after) = new
            .iter()
            .find(|candidate| candidate.grant_id == before.grant_id)
        else {
            return false;
        };
        if before.grant_hash != after.grant_hash
            || before.envelope != after.envelope
            || before.parent_grant_hash != after.parent_grant_hash
            || before.depth != after.depth
            || before.public_key != after.public_key
            || before.delegate_persona != after.delegate_persona
            || before.rights != after.rights
            || before.valid_from != after.valid_from
            || before.valid_until != after.valid_until
            || (before.revoked && !after.revoked)
        {
            return false;
        }
        if !before.revoked && after.revoked && changed.replace(before).is_some() {
            return false;
        }
    }
    changed.is_some_and(|target| {
        authorities_well_formed(new)
            && target.grant_id != revoker.grant_id
            && is_descendant_of(old, target, revoker)
    })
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
                && certificate.key_epoch == new_manifest.key_epoch
                && new_manifest
                    .transition
                    .is_some_and(|reference| reference.commitment == certificate.commitment())
        })
    } else {
        certificate.is_none() && new_manifest.transition == old_manifest.transition
    };
    let next_authorities = authorities.unwrap_or(&record.authorities);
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
                && expiry_same
                && authorities.is_none()
        }
        Operation::HeadVisibility => {
            selection_same
                && !visibility_same
                && grants_same
                && witness_same
                && epoch_same
                && expiry_same
                && authorities.is_none()
        }
        Operation::HeadExpiry => {
            selection_same
                && visibility_same
                && grants_same
                && witness_same
                && epoch_same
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
                && expiry_same
                && authorities.is_none()
        }
        Operation::HeadDelegate => {
            selection_same
                && visibility_same
                && witness_same
                && epoch_same
                && expiry_same
                && !grants_same
                && authorities
                    .is_some_and(|next| delegated_authorities(&record.authorities, next, signer))
        }
        Operation::HeadRevoke => {
            selection_same
                && visibility_same
                && witness_same
                && epoch_same
                && expiry_same
                && !grants_same
                && authorities
                    .is_some_and(|next| revoked_authorities(&record.authorities, next, signer))
        }
        Operation::HeadWitness => {
            selection_same
                && visibility_same
                && grants_same
                && !witness_same
                && epoch_same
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
        txn.open_table(DATA)?.insert(locator.as_bytes(), payload)?;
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
    txn.open_table(DATA)?.remove(locator.as_bytes())?;
    txn.open_table(EXPIRY)?
        .remove(&expiry_key(record.expiry, locator))?;

    let tombstone = Tombstone {
        absolute_max_expiry: record.absolute_max_expiry,
        buried_at: now.coarse(),
        cause,
        control_anchor: record.control_anchor,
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
    if command.control_anchor.is_some()
        || !matches!(command.kind, ObjectKind::Head | ObjectKind::CatalogSlot)
    {
        return remember(txn, &idempotency, now, Outcome::Unavailable);
    }

    // A locator that is occupied, or that a tombstone still guards, is refused
    // with the same answer as one that is simply unavailable.
    if is_tombstoned(txn, command.locator, now)? || load(txn, command.locator)?.is_some() {
        return remember(txn, &idempotency, now, Outcome::Unavailable);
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
        && authorities_well_formed(&command.authorities)
        && (command.kind != ObjectKind::Head
            || (command.authorities.len() == 1
                && command.authorities[0].grant_id == ROOT_GRANT_ID))
        && (!command.kind.is_mutable() || command.control_anchor.is_none())
        && header_matches
        && signer.is_some();
    if !well_formed {
        return remember(txn, &idempotency, now, Outcome::Unavailable);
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
            return remember(txn, &idempotency, now, Outcome::Unavailable);
        };
        let Some(manifest) = head_sealed.header.head_manifest else {
            return remember(txn, &idempotency, now, Outcome::Unavailable);
        };
        let Some(signer) = signer else {
            return remember(txn, &idempotency, now, Outcome::Unavailable);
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
        {
            return remember(txn, &idempotency, now, Outcome::Unavailable);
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
) -> Result<bool> {
    let Some((nonce, mut permit)) = load_child_permit_by_locator(txn, anchor, child)? else {
        return Ok(false);
    };
    if permit.child_body_hash != body || permit.consumed {
        return Ok(false);
    }
    if !permit.persisted {
        permit.persisted = true;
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
        Replay::Exact(Outcome::Unavailable | Outcome::Rejected(_)) | Replay::Mismatch => {
            return Ok(None);
        }
        Replay::Miss => {}
    }
    let Some(anchor) = command.control_anchor else {
        remember(txn, &idempotency, command.now, Outcome::Unavailable)?;
        return Ok(None);
    };
    let sealed_child = SealedObject::from_canonical(&command.payload)
        .ok()
        .filter(|sealed| sealed.header.kind == command.kind);
    let child_header = sealed_child
        .as_ref()
        .and_then(|sealed| sealed.header.child_context);
    let transition = sealed_child
        .as_ref()
        .filter(|_| command.kind == ObjectKind::HeadTransition)
        .and_then(|sealed| HeadTransition::from_canonical(&sealed.ciphertext).ok());
    let grant_envelope = sealed_child
        .as_ref()
        .filter(|_| command.kind == ObjectKind::GrantEnvelope)
        .and_then(|sealed| Grant::from_canonical(&sealed.ciphertext).ok());
    let required = transition.as_ref().map_or_else(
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
                }
                .normalize(),
            )
        },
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
        let anchor_record = load(txn, anchor)?;
        let anchor_sealed = load_sealed(txn, anchor)?;
        anchor_record
            .zip(anchor_sealed)
            .and_then(|(record, sealed)| {
                let manifest = sealed.header.head_manifest?;
                let cells = HeadCiphertexts::from_canonical(&sealed.ciphertext).ok()?;
                let child = child_header?;
                let history_budget =
                    !matches!(command.kind, ObjectKind::Revision | ObjectKind::Visibility)
                        || record.history_objects < MAX_HISTORY_OBJECTS;
                let signing_authority = authorize(
                    &record.authorities,
                    &command.request,
                    required.unwrap_or(Rights::NONE),
                    command.now,
                );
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
                        && grant.grantor_persona == signer.delegate_persona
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
                let live = record.kind == ObjectKind::Head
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
                    && history_budget
                    && signing_authority.is_some()
                    && (command.kind != ObjectKind::GrantEnvelope || grant_envelope.is_some())
                    && grant_valid;
                live.then_some(ChildPermit {
                    anchor,
                    head_manifest: manifest.commitment(),
                    head_generation: record.generation,
                    grant_id: context.grant_id,
                    required_right: required.unwrap_or(Rights::NONE),
                    child_kind: command.kind,
                    child_locator: command.locator,
                    child_body_hash: body_hash(&command.payload),
                    grant_commitment: child.grant_commitment,
                    observed_heads: cells.selected_heads,
                    observed_visibility: cells.visibility_tip,
                    observed_transition: manifest.transition,
                    requested_expiry: context.requested_expiry,
                    request_commitment: idempotency.request_commitment,
                    created_at: record.created_at,
                    effective_expiry: record.expiry,
                    absolute_max_expiry: record.absolute_max_expiry,
                    permit_expiry: record.expiry,
                    persisted: false,
                    consumed: false,
                    transition: transition.clone(),
                    grant_envelope: grant_envelope.clone(),
                })
            })
    } else {
        None
    };
    let mut permit = permit;
    if let (Some(certificate), Some(candidate)) = (&transition, permit.as_ref()) {
        let referenced = load_child_permit_by_locator(txn, anchor, certificate.child_locator)?;
        let valid = referenced.as_ref().is_some_and(|(_, child)| {
            child.persisted
                && !child.consumed
                && child.child_kind == certificate.child_kind
                && child.child_body_hash == certificate.child_ciphertext
                && child.head_manifest == certificate.child_parent_manifest
                && child.head_generation == certificate.child_parent_generation
                && child.grant_id == certificate.grant_id
                && child.grant_commitment == certificate.grant_commitment
                && ((child.child_kind == ObjectKind::Revision
                    && child.observed_heads == certificate.child_parents)
                    || (child.child_kind == ObjectKind::Visibility
                        && child.observed_visibility == certificate.visibility_parent))
                && candidate.head_manifest == certificate.predecessor_manifest
                && candidate.head_generation == certificate.predecessor_generation
                && candidate.observed_heads == certificate.prior_heads
                && candidate.observed_visibility == certificate.prior_visibility
                && candidate.observed_transition == certificate.previous
                && candidate.grant_id == certificate.grant_id
                && candidate.grant_commitment == certificate.grant_commitment
        });
        if !valid {
            permit = None;
        }
    }
    let outcome = permit
        .as_ref()
        .map_or(Outcome::Unavailable, |permit| Outcome::Accepted {
            generation: context.expected_generation,
            expiry: permit.effective_expiry,
            absolute_max_expiry: permit.absolute_max_expiry,
        });
    if let Some(permit) = &permit {
        if matches!(
            permit.child_kind,
            ObjectKind::Revision | ObjectKind::Visibility
        ) {
            let Some(mut anchor_record) = load(txn, anchor)? else {
                return Ok(None);
            };
            anchor_record.history_objects = anchor_record.history_objects.saturating_add(1);
            txn.open_table(META)?
                .insert(anchor.as_bytes(), anchor_record.to_canonical().as_slice())?;
        }
        store_child_permit(txn, context.request_nonce, permit)?;
    }
    remember(txn, &idempotency, command.now, outcome)?;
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
        || load(txn, command.locator)?.is_some()
        || command.control_anchor.is_none()
        || !command.authorities.is_empty()
        || (child_right(command.kind).is_none() && command.kind != ObjectKind::HeadTransition)
        || context.body_hash != body_hash(&command.payload)
        || context.control_anchor != command.control_anchor
        || context.requested_expiry > permit.effective_expiry
        || !permit.matches(command, idempotency.request_commitment)
    {
        return remember(txn, &idempotency, command.now, Outcome::Unavailable);
    }
    let Some(sealed) = SealedObject::from_canonical(&command.payload).ok() else {
        return remember(txn, &idempotency, command.now, Outcome::Unavailable);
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
        return remember(txn, &idempotency, command.now, Outcome::Unavailable);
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
    };
    if record.lifetime().is_none() {
        return remember(txn, &idempotency, command.now, Outcome::Unavailable);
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
#[expect(
    clippy::too_many_lines,
    reason = "CAS validates the complete signed transition and commits it atomically"
)]
pub(crate) fn compare_and_swap(txn: &WriteTransaction, command: &CasCommand) -> Result<Outcome> {
    let now = command.now;
    let context = &command.request.context;
    let idempotency = command.idempotency();
    match replay(txn, &idempotency, now)? {
        Replay::Exact(outcome) => return Ok(outcome),
        Replay::Mismatch => return Ok(Outcome::Unavailable),
        Replay::Miss => {}
    }

    let Some(mut record) = load(txn, command.locator)? else {
        return remember(txn, &idempotency, now, Outcome::Unavailable);
    };
    if record.is_expired(now) {
        return remember(txn, &idempotency, now, Outcome::Unavailable);
    }
    let Some(lifetime) = record.lifetime() else {
        return remember(txn, &idempotency, now, Outcome::Unavailable);
    };
    if context.locator != command.locator
        || context.object_kind != record.kind
        || !context.operation.is_compare_and_swap()
    {
        return remember(txn, &idempotency, now, Outcome::Unavailable);
    }
    let Some(signer) = authorize(
        &record.authorities,
        &command.request,
        context.operation.required_rights(),
        now,
    ) else {
        return remember(txn, &idempotency, now, Outcome::Unavailable);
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
    let semantic = record.kind == ObjectKind::Head
        && matches!(
            context.operation,
            Operation::HeadEdit
                | Operation::HeadMerge
                | Operation::HeadVisibility
                | Operation::HeadRotate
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
        let valid = permit.persisted
            && !permit.consumed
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
        let valid = permit.persisted
            && !permit.consumed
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
        let valid = permit.persisted
            && !permit.consumed
            && permit.child_kind == certificate.child_kind
            && permit.child_body_hash == certificate.child_ciphertext
            && permit.head_manifest == certificate.child_parent_manifest
            && permit.head_generation == certificate.child_parent_generation
            && permit.grant_id == certificate.grant_id
            && permit.grant_commitment == certificate.grant_commitment
            && ((permit.child_kind == ObjectKind::Revision
                && permit.observed_heads == certificate.child_parents)
                || (permit.child_kind == ObjectKind::Visibility
                    && permit.observed_visibility == certificate.visibility_parent));
        if !valid {
            return reject(txn, RejectionCode::NotApplicable);
        }
        Some((nonce, permit))
    } else {
        None
    };
    if !transition_allowed(
        context.operation,
        &record,
        &current_sealed,
        &next_sealed,
        command.authorities.as_deref(),
        signer,
        context.requested_expiry,
        transition_certificate.as_ref(),
    ) {
        return reject(txn, RejectionCode::NotApplicable);
    }
    let Some(expiry) = lifetime.clamp(context.requested_expiry, now) else {
        return reject(txn, RejectionCode::Expiry);
    };
    if let Some((nonce, permit)) = &mut transition_permit {
        permit.consumed = true;
        txn.open_table(CHILD_PERMIT)?.insert(
            &child_permit_key(command.locator, *nonce),
            permit.to_canonical().as_slice(),
        )?;
    }
    if let Some((nonce, permit)) = &mut semantic_child_permit {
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

/// Authorizes one signed purge-manifest chunk against the live Head anchor.
///
/// This phase never removes data. The store facade performs it on the anchor's
/// shard before dispatching trusted, anchor-bound target removals to other
/// shards. The generation check makes a concurrent revocation linearizable.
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
    match replay(txn, &idempotency, now)? {
        Replay::Exact(outcome) => {
            let execution = if outcome.is_accepted() {
                load_purge_record(txn, command.locator, command.manifest, command.batch_index)?
                    .filter(|record| record.request_commitment == idempotency.request_commitment)
                    .map(|record| record.execution(command.locator))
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

    let required = context.operation.required_rights();
    let expected_body = body_hash(&fubix_proto::wire::purge_body(
        &command.manifest,
        command.batch_index,
        command.finalize,
        &command.targets,
    ));
    let expected_batches = command
        .manifest
        .total_targets
        .div_ceil(u32::try_from(fubix_proto::wire::MAX_PURGE_TARGETS).unwrap_or(u32::MAX));
    let ordered = command.targets.windows(2).all(|pair| pair[0] < pair[1]);
    let chunk_shape = if command.finalize {
        command.targets.is_empty() && command.batch_index == command.manifest.batch_count
    } else {
        !command.targets.is_empty() && command.batch_index < command.manifest.batch_count
    };
    if !matches!(context.operation, Operation::Purge | Operation::Delete)
        || context.locator != command.locator
        || context.body_hash != expected_body
        || context.authority_set_hash != authority_set_hash(None)
        || context.control_anchor.is_some()
        || context.object_kind != ObjectKind::Head
        || context.expected_manifest.is_none()
        || command.manifest.total_targets > fubix_proto::wire::MAX_PURGE_TOTAL_TARGETS
        || command.manifest.batch_count > fubix_proto::wire::MAX_PURGE_BATCHES
        || command.manifest.batch_count != expected_batches
        || !ordered
        || command.targets.contains(&command.locator)
        || !chunk_shape
    {
        let outcome = remember(txn, &idempotency, now, Outcome::Unavailable)?;
        return Ok(AuthorizedPurge {
            outcome,
            execution: None,
        });
    }

    let mut execution = None;
    let outcome = if let Some(record) = load(txn, command.locator)?
        && record.kind == ObjectKind::Head
        && !record.is_expired(now)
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
        let authorization = if command.finalize {
            if purge_manifest_complete(txn, command)? {
                register_purge_record(txn, command, idempotency.request_commitment, true)?
            } else {
                None
            }
        } else {
            register_purge_record(txn, command, idempotency.request_commitment, false)?
        };
        if let Some(authorization) = authorization {
            execution = Some(authorization.execution(command.locator));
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

    let outcome = remember(txn, &idempotency, now, outcome)?;
    if !outcome.is_accepted() {
        execution = None;
    }
    Ok(AuthorizedPurge { outcome, execution })
}

fn load_purge_record(
    txn: &WriteTransaction,
    anchor: Locator,
    manifest: PurgeManifest,
    batch_index: u32,
) -> Result<Option<PurgeBatchRecord>> {
    let key = purge_batch_key(anchor, manifest.operation_id, batch_index);
    txn.open_table(PURGE_BATCH)?
        .get(&key)?
        .map(|stored| decode(stored.value(), "purge batch"))
        .transpose()
}

fn register_purge_record(
    txn: &WriteTransaction,
    command: &PurgeCommand,
    request_commitment: Digest,
    completed: bool,
) -> Result<Option<PurgeBatchRecord>> {
    let key = purge_batch_key(
        command.locator,
        command.manifest.operation_id,
        command.batch_index,
    );
    let Some(expected_manifest) = command.request.context.expected_manifest else {
        return Ok(None);
    };
    let expected = PurgeBatchRecord {
        operation: command.request.context.operation,
        expected_generation: command.request.context.expected_generation,
        expected_manifest,
        manifest: command.manifest,
        batch_index: command.batch_index,
        finalize: command.finalize,
        targets: command.targets.clone(),
        request_commitment,
        authorized_at: command.now,
        completed,
        expires_at: command.now.saturating_add(NONCE_RETENTION),
    };
    let mut table = txn.open_table(PURGE_BATCH)?;
    if let Some(stored) = table.get(&key)? {
        let existing: PurgeBatchRecord = decode(stored.value(), "purge batch")?;
        let same = existing.operation == expected.operation
            && existing.expected_generation == expected.expected_generation
            && existing.expected_manifest == expected.expected_manifest
            && existing.manifest == expected.manifest
            && existing.batch_index == expected.batch_index
            && existing.finalize == expected.finalize
            && existing.targets == expected.targets
            && existing.request_commitment == expected.request_commitment;
        return Ok(same.then_some(existing));
    }
    table.insert(&key, expected.to_canonical().as_slice())?;
    drop(table);
    txn.open_table(PURGE_BATCH_EXPIRY)?
        .insert(&purge_batch_expiry_key(expected.expires_at, key), ())?;
    Ok(Some(expected))
}

fn purge_manifest_complete(txn: &WriteTransaction, command: &PurgeCommand) -> Result<bool> {
    let table = txn.open_table(PURGE_BATCH)?;
    let mut all_targets = Vec::with_capacity(command.manifest.total_targets as usize);
    for batch_index in 0..command.manifest.batch_count {
        let key = purge_batch_key(command.locator, command.manifest.operation_id, batch_index);
        let Some(stored) = table.get(&key)? else {
            return Ok(false);
        };
        let batch: PurgeBatchRecord = decode(stored.value(), "purge batch")?;
        if !batch.completed
            || batch.operation != command.request.context.operation
            || batch.expected_generation != command.request.context.expected_generation
            || Some(batch.expected_manifest) != command.request.context.expected_manifest
            || batch.manifest != command.manifest
            || batch.batch_index != batch_index
            || batch.finalize
        {
            return Ok(false);
        }
        all_targets.extend(batch.targets);
    }
    Ok(all_targets.len() == command.manifest.total_targets as usize
        && all_targets.windows(2).all(|pair| pair[0] < pair[1])
        && purge_target_set_hash(&all_targets) == command.manifest.target_set_hash)
}

/// Marks a fully accounted child chunk durable on the anchor shard.
pub(crate) fn complete_purge_batch(
    txn: &WriteTransaction,
    execution: &PurgeExecution,
) -> Result<bool> {
    if execution.finalize {
        return Ok(false);
    }
    let key = purge_batch_key(
        execution.anchor,
        execution.manifest.operation_id,
        execution.batch_index,
    );
    let mut table = txn.open_table(PURGE_BATCH)?;
    let mut batch: PurgeBatchRecord = {
        let Some(stored) = table.get(&key)? else {
            return Ok(false);
        };
        decode(stored.value(), "purge batch")?
    };
    if !batch.matches_execution(execution) {
        return Ok(false);
    }
    batch.completed = true;
    table.insert(&key, batch.to_canonical().as_slice())?;
    Ok(true)
}

/// Confirms that the exact durable finalizer is still present. Records remain
/// until the nonce replay window closes so every accepted retry can reconstruct
/// the same trusted execution without consulting caller-supplied fields.
pub(crate) fn finish_purge(txn: &WriteTransaction, execution: &PurgeExecution) -> Result<bool> {
    if !execution.finalize {
        return Ok(false);
    }
    Ok(load_purge_record(
        txn,
        execution.anchor,
        execution.manifest,
        execution.batch_index,
    )?
    .is_some_and(|record| record.completed && record.matches_execution(execution)))
}

/// Removes an already-authorized chunk, accepting only objects cryptographically
/// registered under the authorized Head anchor. Tombstones retain that binding,
/// which makes retries both idempotent and fully accounted.
pub(crate) fn purge_targets(
    txn: &WriteTransaction,
    anchor: Locator,
    targets: &[Locator],
    now: Timestamp,
    cause: Burial,
) -> Result<bool> {
    let mut accounted = true;
    for locator in targets {
        if let Some(record) = load(txn, *locator)? {
            if record.control_anchor != Some(anchor) {
                accounted = false;
                continue;
            }
            bury(txn, *locator, &record, now, cause)?;
            continue;
        }
        let table = txn.open_table(TOMB)?;
        let already_accounted = table.get(locator.as_bytes())?.is_some_and(|stored| {
            decode::<Tombstone>(stored.value(), "tombstone")
                .is_ok_and(|tombstone| tombstone.control_anchor == Some(anchor))
        });
        accounted &= already_accounted;
    }
    Ok(accounted)
}

/// Removes a Delete operation's Head only if it is still the generation that
/// authorized the manifest.
pub(crate) fn finalize_delete(txn: &WriteTransaction, execution: &PurgeExecution) -> Result<bool> {
    let authorization = load_purge_record(
        txn,
        execution.anchor,
        execution.manifest,
        execution.batch_index,
    )?;
    if execution.operation != Operation::Delete
        || !execution.finalize
        || !authorization
            .is_some_and(|record| record.completed && record.matches_execution(execution))
    {
        return Ok(false);
    }

    let Some(record) = load(txn, execution.anchor)? else {
        let table = txn.open_table(TOMB)?;
        let Some(stored) = table.get(execution.anchor.as_bytes())? else {
            return Ok(false);
        };
        let tombstone: Tombstone = decode(stored.value(), "tombstone")?;
        return Ok(tombstone.cause == Burial::Deleted);
    };
    if record.kind != ObjectKind::Head
        || record.generation != execution.expected_generation
        || !load_sealed(txn, execution.anchor)?.is_some_and(|sealed| {
            sealed
                .header
                .head_manifest
                .map(|manifest| manifest.commitment())
                == Some(execution.expected_manifest)
        })
    {
        return Ok(false);
    }
    bury(
        txn,
        execution.anchor,
        &record,
        execution.authorized_at,
        Burial::Deleted,
    )?;
    Ok(true)
}

/// What one collection pass did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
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
    /// Abandoned purge-manifest batches that were reclaimed.
    pub purge_batches_reclaimed: usize,
    /// Whether the budget was exhausted, meaning more work remains.
    pub more_work: bool,
}

impl CollectReport {
    /// Whether the pass changed anything.
    pub const fn is_empty(&self) -> bool {
        self.objects_expired == 0
            && self.tombstones_released == 0
            && self.nonces_reclaimed == 0
            && self.nonce_claims_reclaimed == 0
            && self.child_permits_reclaimed == 0
            && self.purge_batches_reclaimed == 0
    }

    pub(crate) fn merge(&mut self, other: Self) {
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
        self.purge_batches_reclaimed = self
            .purge_batches_reclaimed
            .saturating_add(other.purge_batches_reclaimed);
        self.more_work |= other.more_work;
    }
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
    let due: Vec<[u8; 40]> = {
        let index = txn.open_table(EXPIRY)?;
        index
            .range::<&[u8; 40]>(..&horizon)?
            .take(budget)
            .map(|entry| entry.map(|(key, _)| *key.value()))
            .collect::<core::result::Result<_, _>>()?
    };
    report.more_work |= due.len() == budget;
    for key in due {
        let locator = locator_from_index_key(&key)?;
        if let Some(record) = load(txn, locator)? {
            bury(txn, locator, &record, now, Burial::Expired)?;
            report.objects_expired = report.objects_expired.saturating_add(1);
        } else {
            // An index entry with no record: the object was already removed by a
            // purge or delete. Drop the stale index entry.
            txn.open_table(EXPIRY)?.remove(&key)?;
        }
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
        txn.open_table(TOMB)?.remove(locator.as_bytes())?;
        txn.open_table(TOMB_EXPIRY)?.remove(&key)?;
        report.tombstones_released = report.tombstones_released.saturating_add(1);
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

    // Authorization permits must not remain usable beyond their tightly bounded
    // persistence window.
    let mut permit_horizon = [0u8; 56];
    permit_horizon[..8].copy_from_slice(&now.as_secs().to_be_bytes());
    let stale_permits: Vec<[u8; 56]> = {
        let index = txn.open_table(CHILD_PERMIT_EXPIRY)?;
        index
            .range::<&[u8; 56]>(..&permit_horizon)?
            .take(budget)
            .map(|entry| entry.map(|(key, _)| *key.value()))
            .collect::<core::result::Result<_, _>>()?
    };
    report.more_work |= stale_permits.len() == budget;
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
        if let Some(permit) = stale_permit {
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

    // Abandoned purge manifests past their replay window.
    let mut purge_horizon = [0u8; 60];
    purge_horizon[..8].copy_from_slice(&now.as_secs().to_be_bytes());
    let abandoned: Vec<[u8; 60]> = {
        let index = txn.open_table(PURGE_BATCH_EXPIRY)?;
        index
            .range::<&[u8; 60]>(..&purge_horizon)?
            .take(budget)
            .map(|entry| entry.map(|(key, _)| *key.value()))
            .collect::<core::result::Result<_, _>>()?
    };
    report.more_work |= abandoned.len() == budget;
    for key in abandoned {
        let batch_key = <[u8; 52]>::try_from(key.get(8..).ok_or(StoreError::Corrupt {
            context: "purge expiry index key",
        })?)
        .map_err(|_| StoreError::Corrupt {
            context: "purge expiry index key",
        })?;
        txn.open_table(PURGE_BATCH)?.remove(&batch_key)?;
        txn.open_table(PURGE_BATCH_EXPIRY)?.remove(&key)?;
        report.purge_batches_reclaimed = report.purge_batches_reclaimed.saturating_add(1);
    }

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
}

impl ConsistencyReport {
    /// Whether the store is internally consistent.
    pub const fn is_consistent(&self) -> bool {
        self.missing_payloads == 0
            && self.orphan_payloads == 0
            && self.missing_index == 0
            && self.orphan_index == 0
    }

    pub(crate) fn merge(&mut self, other: Self) {
        self.objects = self.objects.saturating_add(other.objects);
        self.missing_payloads = self.missing_payloads.saturating_add(other.missing_payloads);
        self.orphan_payloads = self.orphan_payloads.saturating_add(other.orphan_payloads);
        self.missing_index = self.missing_index.saturating_add(other.missing_index);
        self.orphan_index = self.orphan_index.saturating_add(other.orphan_index);
        self.tombstones = self.tombstones.saturating_add(other.tombstones);
    }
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
            txn.open_table(DATA)?.remove(&locator)?;
        }
        for key in orphan_index {
            txn.open_table(EXPIRY)?.remove(&key)?;
        }
    }

    Ok(report)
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
    txn.open_table(PURGE_BATCH)?;
    txn.open_table(PURGE_BATCH_EXPIRY)?;
    let populated = txn.open_table(META)?.len()? > 0
        || txn.open_table(DATA)?.len()? > 0
        || txn.open_table(TOMB)?.len()? > 0
        || txn.open_table(PURGE_BATCH)?.len()? > 0;
    let mut schema = txn.open_table(SCHEMA)?;
    let stored_schema = schema.get(&0)?.map(|version| version.value());
    match stored_schema {
        Some(6) => {}
        Some(_) => {
            return Err(StoreError::Config(
                "store schema is not protocol v6; migrate or use a new directory",
            ));
        }
        None if populated => {
            return Err(StoreError::Config(
                "unmarked pre-v6 store contains data; migrate or use a new directory",
            ));
        }
        None => {
            schema.insert(&0, &6)?;
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use redb::Database;

    #[test]
    fn populated_unmarked_stores_are_not_reinterpreted_as_v6() {
        let directory = tempfile::tempdir().unwrap();
        let database = Database::create(directory.path().join("pre-v6.redb")).unwrap();
        let locator = Locator::from_bytes([0x91; 32]);

        let txn = database.begin_write().unwrap();
        txn.open_table(META)
            .unwrap()
            .insert(locator.as_bytes(), &[0x01][..])
            .unwrap();
        txn.commit().unwrap();

        let txn = database.begin_write().unwrap();
        assert!(
            matches!(initialize(&txn), Err(StoreError::Config(message)) if message.contains("pre-v6"))
        );
    }

    #[test]
    fn a_non_v6_schema_marker_is_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let database = Database::create(directory.path().join("wrong-schema.redb")).unwrap();

        let txn = database.begin_write().unwrap();
        txn.open_table(SCHEMA).unwrap().insert(&0, &4).unwrap();
        txn.commit().unwrap();

        let txn = database.begin_write().unwrap();
        assert!(
            matches!(initialize(&txn), Err(StoreError::Config(message)) if message.contains("not protocol v6"))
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
