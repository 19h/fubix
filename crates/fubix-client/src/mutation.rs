//! Durable mutation intents shared by native and browser clients.
//!
//! A successful compare-and-swap is not a durable client observation.  The
//! service may acknowledge it and later present the predecessor after the
//! client crashes.  Every strong-success mutation therefore records the exact
//! expected successor before CAS and durably anchors that successor before the
//! operation is allowed to return success.

use core::future::Future;
use core::pin::Pin;

use fubix_proto::capability::Capability;
use fubix_proto::codec::{Decode, Encode, Reader, Writer};
use fubix_proto::crypto::{SymmetricKey, aead};
use fubix_proto::ids::{DropScope, RequestNonce};
use fubix_proto::objects::Checkpoint;
use fubix_proto::time::Timestamp;

use crate::Result;

/// Progress of one externally visible mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MutationPhase {
    /// The exact successor is durable, but CAS has not yet been acknowledged.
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
    /// Current durable phase.
    pub phase: MutationPhase,
}

impl PendingMutation {
    /// Builds the intent that must be persisted before CAS.
    pub fn new(
        request_nonce: RequestNonce,
        operation: impl Into<String>,
        capability: &Capability,
        predecessor: Option<Checkpoint>,
        successor: Checkpoint,
        expiry: Timestamp,
    ) -> Self {
        Self {
            request_nonce,
            operation: operation.into(),
            scope: capability.scope,
            capability: capability.to_fragment(),
            predecessor,
            successor,
            expiry,
            phase: MutationPhase::Prepared,
        }
    }
}

impl Encode for PendingMutation {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(8);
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
        map.end()?;
        Ok(Self {
            request_nonce,
            operation,
            scope,
            capability,
            predecessor,
            successor,
            expiry,
            phase,
        })
    }
}

/// Durability boundary invoked by [`crate::Drop`] around its exact CAS.
pub trait MutationJournal: core::fmt::Debug {
    /// Persists the exact expected successor before the CAS request is sent.
    fn prepare<'a>(
        &'a self,
        mutation: &'a PendingMutation,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + 'a>>;

    /// Atomically anchors the accepted successor before success is returned.
    fn accepted<'a>(
        &'a self,
        mutation: &'a PendingMutation,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + 'a>>;

    /// Removes an intent after an authenticated rejection proves CAS did not
    /// commit. Transport ambiguity must never call this method.
    fn rejected<'a>(
        &'a self,
        mutation: &'a PendingMutation,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + 'a>>;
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
