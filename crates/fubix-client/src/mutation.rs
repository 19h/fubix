//! Durable mutation intents shared by native and browser clients.
//!
//! A successful compare-and-swap is not a durable client observation.  The
//! service may acknowledge it and later present the predecessor after the
//! client crashes. Every strong-success mutation therefore records the complete
//! canonical signed request and exact expected successor before CAS, then
//! durably anchors that successor before the operation may return success.

use core::future::Future;
use core::pin::Pin;

use fubix_proto::capability::Capability;
use fubix_proto::codec::{Decode, Encode, Reader, Writer};
use fubix_proto::crypto::{SymmetricKey, aead};
use fubix_proto::ids::{DropScope, RequestNonce};
use fubix_proto::objects::{Checkpoint, ObjectKind, open_head};
use fubix_proto::time::Timestamp;
use fubix_proto::wire::{
    DestructiveReceipt, MAX_PURGE_TARGETS, Operation, PurgeRequest, authority_set_hash, body_hash,
    canonical_authority_set_hash, destructive_request_commitment, purge_target_set_hash,
};

use crate::session::PreparedCas;
use crate::{ClientError, Result};

/// Progress of one externally visible mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MutationPhase {
    /// The exact signed request and successor are durable, but CAS has not yet
    /// been acknowledged.
    Prepared = 1,
    /// CAS was acknowledged and the successor is in the durable local Shelf.
    LocallyAnchored = 2,
}

impl MutationPhase {
    const fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::Prepared),
            2 => Some(Self::LocallyAnchored),
            _ => None,
        }
    }
}

/// Exact crash-recovery evidence for one Head mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingMutation {
    /// The request nonce used for the exact CAS attempt.
    pub request_nonce: RequestNonce,
    /// Human-readable operation name, bounded on decode.
    pub operation: String,
    /// Drop whose Head is changing.
    pub scope: DropScope,
    /// Capability needed to retain the strongest known authority.
    pub capability: String,
    /// Exact predecessor, absent only while creating a new Drop.
    pub predecessor: Option<Checkpoint>,
    /// Exact successor that must be observed on restart.
    pub successor: Checkpoint,
    /// Authenticated effective expiry of that successor.
    pub expiry: Timestamp,
    /// Exact canonical signed CAS request, persisted before its first send.
    pub canonical_request: Vec<u8>,
    /// Current durable phase.
    pub phase: MutationPhase,
}

impl PendingMutation {
    /// Builds the intent that must be persisted before the first CAS send.
    pub fn new(
        request_nonce: RequestNonce,
        operation: impl Into<String>,
        capability: &Capability,
        predecessor: Option<Checkpoint>,
        successor: Checkpoint,
        expiry: Timestamp,
        canonical_request: Vec<u8>,
    ) -> Self {
        Self {
            request_nonce,
            operation: operation.into(),
            scope: capability.scope,
            capability: capability.to_fragment(),
            predecessor,
            successor,
            expiry,
            canonical_request,
            phase: MutationPhase::Prepared,
        }
    }

    /// Verifies that every security-relevant journal field is bound by the
    /// exact signed request, then reconstructs the replayable request.
    pub fn prepared_request(&self, capability: &Capability) -> Result<PreparedCas> {
        self.prepared_request_inner(capability, false)
    }

    fn prepared_request_inner(
        &self,
        capability: &Capability,
        compaction: bool,
    ) -> Result<PreparedCas> {
        if capability.scope != self.scope {
            return Err(ClientError::Tampered);
        }
        let predecessor = self.predecessor.as_ref().ok_or_else(|| {
            ClientError::LocalState("Head mutation journal has no predecessor".into())
        })?;
        let prepared = PreparedCas::from_canonical(&self.canonical_request)?;
        let request = prepared.request();
        let context = request.request.context;
        let manifest = request
            .payload
            .header
            .head_manifest
            .ok_or(ClientError::Tampered)?;
        let locator = capability.head_locator()?;
        let authority = capability
            .authority
            .as_ref()
            .ok_or(ClientError::Unauthorized)?;
        let locator_key = capability.content.locator_key()?;
        let head = open_head(&request.payload, locator, &locator_key, capability.scope)?;
        let successor_witnesses: Vec<_> = head
            .witnesses
            .iter()
            .map(|receipt| receipt.tree_head)
            .collect();
        let head_operation = (context.operation.is_compare_and_swap()
            && context.operation != Operation::CatalogCas)
            || (compaction && context.operation == Operation::CompactHistory);
        let successor_generation = predecessor.generation.checked_add(1);
        if !head_operation
            || context.object_kind != ObjectKind::Head
            || request.payload.header.kind != ObjectKind::Head
            || manifest.version != capability.version
            || head.version != capability.version
            || context.locator != locator
            || context.request_nonce != self.request_nonce
            || context.expected_generation != predecessor.generation
            || context.expected_manifest != Some(predecessor.manifest_digest)
            || successor_generation != Some(self.successor.generation)
            || manifest.generation != self.successor.generation
            || manifest.previous != Some(predecessor.manifest_digest)
            || manifest.commitment() != self.successor.manifest_digest
            || manifest.authority_commitment != self.successor.authority_commitment
            || manifest.absolute_max_expiry != self.successor.absolute_max_expiry
            || manifest.effective_expiry != self.expiry
            || context.requested_expiry != self.expiry
            || context.key_epoch != head.key_epoch
            || context.grant_id != authority.grant
            || context.body_hash != body_hash(&request.payload.to_canonical())
            || context.authority_set_hash != authority_set_hash(request.authorities.as_deref())
            || request.authorities.as_ref().is_some_and(|authorities| {
                canonical_authority_set_hash(authorities) != head.authority_commitment()
            })
            || context.control_anchor.is_some()
            || head.generation != self.successor.generation
            || head.expiry != self.expiry
            || head.absolute_max_expiry != self.successor.absolute_max_expiry
            || head.authority_commitment() != self.successor.authority_commitment
            || successor_witnesses != self.successor.witness_tree_heads
            || !request
                .request
                .verify(capability.signing_key()?.verifying_key())
        {
            return Err(ClientError::LocalState(
                "mutation journal does not match its exact signed CAS request".into(),
            ));
        }
        Ok(prepared)
    }
}

impl Encode for PendingMutation {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(9);
        self.request_nonce.encode(map.key(1));
        map.key(2).text(&self.operation);
        self.scope.encode(map.key(3));
        map.key(4).text(&self.capability);
        match &self.predecessor {
            Some(checkpoint) => checkpoint.encode(map.key(5)),
            None => map.key(5).null(),
        }
        self.successor.encode(map.key(6));
        self.expiry.encode(map.key(7));
        map.key(8).uint(self.phase as u64);
        map.key(9).bytes(&self.canonical_request);
        map.finish();
    }
}

impl Decode for PendingMutation {
    fn decode(reader: &mut Reader<'_>) -> fubix_proto::codec::Result<Self> {
        let mut map = reader.map()?;
        let request_nonce = RequestNonce::decode(map.key(1)?)?;
        let operation = map.key(2)?.text_max(128)?.to_owned();
        let scope = DropScope::decode(map.key(3)?)?;
        let capability = map.key(4)?.text_max(8192)?.to_owned();
        let predecessor = map.key(5)?.option(Checkpoint::decode)?;
        let successor = Checkpoint::decode(map.key(6)?)?;
        let expiry = Timestamp::decode(map.key(7)?)?;
        let phase = MutationPhase::from_code(map.key(8)?.uint()?).ok_or(
            fubix_proto::codec::CodecError::Invalid("unknown mutation phase"),
        )?;
        let canonical_request = map
            .key(9)?
            .bytes_max(fubix_proto::wire::MAX_FRAME)?
            .to_vec();
        map.end()?;
        Ok(Self {
            request_nonce,
            operation,
            scope,
            capability,
            predecessor,
            successor,
            expiry,
            canonical_request,
            phase,
        })
    }
}

/// Durable phase of an irreversible purge/delete operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DestructivePhase {
    /// Every exact signed request is durable; no terminal receipt is anchored.
    Prepared = 1,
    /// The exact matching terminal receipt is durable in the Shelf.
    TerminalAnchored = 2,
}

impl DestructivePhase {
    const fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::Prepared),
            2 => Some(Self::TerminalAnchored),
            _ => None,
        }
    }
}

/// Crash-surviving exact begin command for one purge or whole-Drop Delete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingDestructiveOperation {
    /// Stable server-owned operation identity.
    pub operation_id: RequestNonce,
    /// Purge or Delete.
    pub operation: Operation,
    /// Drop whose authenticated Head authorized the operation.
    pub scope: DropScope,
    /// Capability that verifies every exact signed request.
    pub capability: String,
    /// Exact authenticated predecessor.
    pub predecessor: Checkpoint,
    /// Exact successor for atomic history compaction; absent for Purge/Delete.
    pub successor: Option<Checkpoint>,
    /// Exactly one canonical signed complete-plan command.
    pub canonical_requests: Vec<Vec<u8>>,
    /// Immutable terminal receipt identity expected during reconciliation.
    pub expected_receipt: DestructiveReceipt,
    /// Current durable phase.
    pub phase: DestructivePhase,
}

impl PendingDestructiveOperation {
    /// Verifies terminal accounting and, for compaction, proves the exact
    /// journaled successor in an authenticated observation of this same Drop.
    pub fn verify_terminal(
        &self,
        receipt: &DestructiveReceipt,
        observation: Option<&crate::AuthenticatedObservation>,
    ) -> Result<()> {
        self.prepared_requests()?;
        if !receipt.matches_expected(&self.expected_receipt) {
            return Err(ClientError::Tampered);
        }
        match (&self.successor, observation) {
            (None, None) => Ok(()),
            (Some(successor), Some(observation))
                if observation.capability.scope == self.scope
                    && observation.capability.head_locator()? == receipt.locator =>
            {
                observation.authenticates_checkpoint(successor)
            }
            _ => Err(ClientError::Tampered),
        }
    }

    /// Whether this Purge is the exact destructive successor of one already
    /// locally anchored parentless-snapshot mutation.
    ///
    /// Native recoverable publication can lag local anchoring. This is the only
    /// safe journal overlap: the snapshot CAS is already authenticated and the
    /// purge predecessor must equal its exact successor in every stable field.
    pub fn follows_locally_anchored_snapshot(&self, mutation: &PendingMutation) -> Result<bool> {
        self.prepared_requests()?;
        if self.operation != Operation::Purge
            || self.scope != mutation.scope
            || mutation.phase != MutationPhase::LocallyAnchored
        {
            return Ok(false);
        }
        let capability = Capability::parse(&mutation.capability)?;
        let prepared = mutation.prepared_request(&capability)?;
        let successor = &mutation.successor;
        Ok(
            prepared.request().request.context.operation == Operation::HeadHistoricalImport
                && self.predecessor.generation == successor.generation
                && self.predecessor.manifest_digest == successor.manifest_digest
                && self.predecessor.authority_commitment == successor.authority_commitment
                && self.predecessor.absolute_max_expiry == successor.absolute_max_expiry,
        )
    }

    /// Reconstructs and verifies the complete signed plan before replay.
    pub fn prepared_requests(&self) -> Result<Vec<PurgeRequest>> {
        let capability = Capability::parse(&self.capability)?;
        capability.require(self.operation.required_rights())?;
        if capability.scope != self.scope
            || (self.successor.is_some() != (self.operation == Operation::CompactHistory))
            || self.operation_id != self.expected_receipt.manifest.operation_id
            || self.operation != self.expected_receipt.operation
            || self.predecessor.generation != self.expected_receipt.expected_generation
            || self.predecessor.manifest_digest != self.expected_receipt.expected_manifest
            || self.predecessor.absolute_max_expiry != self.expected_receipt.absolute_max_expiry
            || capability.head_locator()? != self.expected_receipt.locator
        {
            return Err(ClientError::LocalState(
                "destructive journal identity is inconsistent".into(),
            ));
        }
        if self.canonical_requests.len() != 1 {
            return Err(ClientError::LocalState(
                "destructive journal request count is inconsistent".into(),
            ));
        }
        let signing_key = capability.signing_key()?;
        let request = PurgeRequest::from_canonical(&self.canonical_requests[0]).map_err(|_| {
            ClientError::LocalState("destructive journal request is malformed".into())
        })?;
        let context = request.request.context;
        let manifest = request.manifest;
        let expected_batches = manifest
            .total_targets
            .div_ceil(u32::try_from(MAX_PURGE_TARGETS).unwrap_or(u32::MAX));
        let target_shape = match self.operation {
            Operation::Purge => {
                !request.targets.is_empty()
                    && request.targets.len() == manifest.total_targets as usize
                    && manifest.batch_count == expected_batches
                    && request.targets.windows(2).all(|pair| pair[0] < pair[1])
                    && purge_target_set_hash(&request.targets) == manifest.target_set_hash
            }
            Operation::Delete | Operation::CompactHistory => {
                request.targets.is_empty()
                    && manifest.total_targets == 0
                    && manifest.batch_count == 0
                    && manifest.target_set_hash == purge_target_set_hash(&[])
            }
            _ => false,
        };
        let authority = capability
            .authority
            .as_ref()
            .ok_or(ClientError::Unauthorized)?;
        if context.operation != self.operation
            || context.locator != self.expected_receipt.locator
            || context.expected_generation != self.predecessor.generation
            || context.expected_manifest != Some(self.predecessor.manifest_digest)
            || context.object_kind != ObjectKind::Head
            || context.body_hash != body_hash(&request.body())
            || (request.compaction.is_some() != (self.operation == Operation::CompactHistory))
            || context.authority_set_hash != authority_set_hash(None)
            || context.control_anchor.is_some()
            || context.requested_expiry != Timestamp::EPOCH
            || context.key_epoch != 0
            || context.grant_id != authority.grant
            || manifest != self.expected_receipt.manifest
            || request.batch_index != 0
            || !request.finalize
            || !target_shape
            || !request.request.verify(signing_key.verifying_key())
            || self.expected_receipt.target_count != manifest.total_targets
            || self.expected_receipt.removed_count != 0
            || self.expected_receipt.missing_count != 0
            || self.expected_receipt.terminal_manifest != manifest.target_set_hash
        {
            return Err(ClientError::LocalState(
                "destructive journal does not match its exact signed request".into(),
            ));
        }
        if destructive_request_commitment(&request) != self.expected_receipt.request_commitment {
            return Err(ClientError::LocalState(
                "destructive request commitment does not match its receipt".into(),
            ));
        }
        if let Some(cutover) = &request.compaction {
            let successor = self.successor.as_ref().ok_or(ClientError::Tampered)?;
            if cutover.request.context.operation != Operation::CompactHistory
                || cutover.authorities.is_some()
            {
                return Err(ClientError::Tampered);
            }
            let inner = PendingMutation::new(
                cutover.request.context.request_nonce,
                "compact history",
                &capability,
                Some(self.predecessor.clone()),
                successor.clone(),
                cutover.request.context.requested_expiry,
                cutover.to_canonical(),
            );
            inner.prepared_request_inner(&capability, true)?;
        }
        Ok(vec![request])
    }
}

impl Encode for PendingDestructiveOperation {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(if self.successor.is_some() { 9 } else { 8 });
        self.operation_id.encode(map.key(1));
        map.key(2).text(self.operation.name());
        self.scope.encode(map.key(3));
        map.key(4).text(&self.capability);
        self.predecessor.encode(map.key(5));
        let mut requests = map.key(6).array(self.canonical_requests.len());
        for request in &self.canonical_requests {
            requests.item().bytes(request);
        }
        requests.finish();
        self.expected_receipt.encode(map.key(7));
        map.key(8).uint(self.phase as u64);
        if let Some(successor) = &self.successor {
            successor.encode(map.key(9));
        }
        map.finish();
    }
}

impl Decode for PendingDestructiveOperation {
    fn decode(reader: &mut Reader<'_>) -> fubix_proto::codec::Result<Self> {
        let mut map = reader.map()?;
        let operation_id = RequestNonce::decode(map.key(1)?)?;
        let operation = match map.key(2)?.text_max(16)? {
            "purge" => Operation::Purge,
            "delete" => Operation::Delete,
            "compact-history" => Operation::CompactHistory,
            _ => {
                return Err(fubix_proto::codec::CodecError::Invalid(
                    "invalid destructive operation",
                ));
            }
        };
        let scope = DropScope::decode(map.key(3)?)?;
        let capability = map.key(4)?.text_max(8192)?.to_owned();
        let predecessor = Checkpoint::decode(map.key(5)?)?;
        let canonical_requests = map
            .key(6)?
            .array(1)?
            .collect(|reader| Ok(reader.bytes_max(fubix_proto::wire::MAX_FRAME)?.to_vec()))?;
        let expected_receipt = DestructiveReceipt::decode(map.key(7)?)?;
        let phase = DestructivePhase::from_code(map.key(8)?.uint()?).ok_or(
            fubix_proto::codec::CodecError::Invalid("unknown destructive journal phase"),
        )?;
        let successor = if map.remaining() == 0 {
            None
        } else {
            Some(Checkpoint::decode(map.key(9)?)?)
        };
        map.end()?;
        Ok(Self {
            operation_id,
            operation,
            scope,
            capability,
            predecessor,
            successor,
            canonical_requests,
            expected_receipt,
            phase,
        })
    }
}

/// Durability boundary invoked by [`crate::Drop`] around its exact CAS.
pub trait MutationJournal: core::fmt::Debug {
    /// Persists the complete canonical request and exact expected successor
    /// before the CAS request is sent.
    fn prepare<'a>(
        &'a self,
        mutation: &'a PendingMutation,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + 'a>>;

    /// Atomically anchors the highest authenticated remote state observed while
    /// reconciling this mutation before success is returned. A descendant is
    /// evidence that the exact successor committed, but must never be replaced
    /// locally by that older successor.
    fn accepted<'a>(
        &'a self,
        mutation: &'a PendingMutation,
        observation: &'a crate::AuthenticatedObservation,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + 'a>>;

    /// Persists the exact signed complete plan before the first send.
    fn prepare_destructive<'a>(
        &'a self,
        _operation: &'a PendingDestructiveOperation,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + 'a>> {
        Box::pin(async {
            Err(ClientError::LocalState(
                "destructive operation has no durable journal".into(),
            ))
        })
    }

    /// Atomically anchors an exact terminal receipt before journal retirement.
    fn terminal_destructive<'a>(
        &'a self,
        _operation: &'a PendingDestructiveOperation,
        _receipt: &'a DestructiveReceipt,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + 'a>> {
        Box::pin(async {
            Err(ClientError::LocalState(
                "destructive operation has no durable terminal anchor".into(),
            ))
        })
    }

    /// Anchors both the independently authenticated successor and the matching
    /// terminal receipt before retiring a compaction's exact recovery command.
    fn terminal_compaction<'a>(
        &'a self,
        _operation: &'a PendingDestructiveOperation,
        _receipt: &'a DestructiveReceipt,
        _observation: &'a crate::AuthenticatedObservation,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + 'a>> {
        Box::pin(async {
            Err(ClientError::LocalState(
                "compaction has no durable successor and receipt anchor".into(),
            ))
        })
    }
}

/// Seals a browser's pending mutation set for opaque host persistence.
pub fn export_pending(mutations: &[PendingMutation], key: &SymmetricKey) -> Result<Vec<u8>> {
    let mut writer = Writer::with_capacity(1024);
    let mut array = writer.array(mutations.len());
    for mutation in mutations {
        mutation.encode(array.item());
    }
    array.finish();
    Ok(aead::seal(
        key,
        fubix_proto::labels::LOCAL_MUTATION_AAD,
        &writer.into_vec(),
    )?)
}

/// Opens the browser mutation set. Authentication failure is never treated as
/// an empty journal.
pub fn import_pending(sealed: &[u8], key: &SymmetricKey) -> Result<Vec<PendingMutation>> {
    let plaintext = aead::open(key, fubix_proto::labels::LOCAL_MUTATION_AAD, sealed)
        .map_err(|_| crate::ClientError::LocalState("mutation journal did not decrypt".into()))?;
    let mut reader = Reader::new(&plaintext);
    let mutations = reader
        .array(1024)
        .and_then(|array| array.collect(PendingMutation::decode))
        .map_err(|_| crate::ClientError::LocalState("mutation journal is malformed".into()))?;
    reader
        .finish()
        .map_err(|_| crate::ClientError::LocalState("mutation journal is malformed".into()))?;
    Ok(mutations)
}

/// Seals browser destructive journals for opaque host persistence.
pub fn export_pending_destructive(
    operations: &[PendingDestructiveOperation],
    key: &SymmetricKey,
) -> Result<Vec<u8>> {
    let mut writer = Writer::with_capacity(2048);
    let mut array = writer.array(operations.len());
    for operation in operations {
        operation.encode(array.item());
    }
    array.finish();
    Ok(aead::seal(
        key,
        fubix_proto::labels::LOCAL_DESTRUCTIVE_AAD,
        &writer.into_vec(),
    )?)
}

/// Opens browser destructive journals, failing closed on corruption.
pub fn import_pending_destructive(
    sealed: &[u8],
    key: &SymmetricKey,
) -> Result<Vec<PendingDestructiveOperation>> {
    let plaintext = aead::open(key, fubix_proto::labels::LOCAL_DESTRUCTIVE_AAD, sealed)
        .map_err(|_| ClientError::LocalState("destructive journal did not decrypt".into()))?;
    let mut reader = Reader::new(&plaintext);
    let operations = reader
        .array(1024)
        .and_then(|array| array.collect(PendingDestructiveOperation::decode))
        .map_err(|_| ClientError::LocalState("destructive journal is malformed".into()))?;
    reader
        .finish()
        .map_err(|_| ClientError::LocalState("destructive journal is malformed".into()))?;
    for operation in &operations {
        operation.prepared_requests()?;
    }
    Ok(operations)
}
