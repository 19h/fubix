//! Canonical CBOR wire messages for the witness HTTP API.

use fubix_proto::codec::{self, Decode, Encode, Reader, Writer};
use fubix_proto::crypto::Digest;
use fubix_proto::witness::{MAX_PROOF_LEN, SignedTreeHead};

/// Submit a manifest commitment and receive a signed `WitnessCheckpoint`.
pub const ENDPOINT_SUBMIT: &str = "/v10/witness/submit";
/// Fetch the latest `SignedTreeHead`.
pub const ENDPOINT_STH: &str = "/v10/witness/sth";
/// Fetch a Merkle consistency proof from an earlier tree size to current head.
pub const ENDPOINT_CONSISTENCY: &str = "/v10/witness/consistency";
/// Liveness probe.
pub const ENDPOINT_LIVEZ: &str = "/livez";
/// Readiness probe.
pub const ENDPOINT_READYZ: &str = "/readyz";

pub use fubix_proto::witness::SubmitRequest;

/// Request for a consistency proof from `old_size` to the witness's latest head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsistencyRequest {
    /// Previously pinned tree size.
    pub old_size: u64,
}

impl Encode for ConsistencyRequest {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(1);
        map.key(1).uint(self.old_size);
        map.finish();
    }
}

impl Decode for ConsistencyRequest {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let old_size = map.key(1)?.uint()?;
        map.end()?;
        Ok(Self { old_size })
    }
}

/// Consistency proof tying an earlier tree size to the latest signed head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsistencyResponse {
    /// Current witness-signed tree head.
    pub tree_head: SignedTreeHead,
    /// RFC 6962 / RFC 9162 consistency proof nodes.
    pub proof: Vec<Digest>,
}

impl Encode for ConsistencyResponse {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(2);
        self.tree_head.encode(map.key(1));
        let mut nodes = map.key(2).array(self.proof.len());
        for node in &self.proof {
            node.encode(nodes.item());
        }
        nodes.finish();
        map.finish();
    }
}

impl Decode for ConsistencyResponse {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let tree_head = SignedTreeHead::decode(map.key(1)?)?;
        let proof = map.key(2)?.array(MAX_PROOF_LEN)?.collect(Digest::decode)?;
        map.end()?;
        Ok(Self { tree_head, proof })
    }
}
